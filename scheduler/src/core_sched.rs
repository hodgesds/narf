// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - kernel/sched/core_sched.c (GPL-2.0-only)
// - kernel/sched/core.c (GPL-2.0-only)
// - kernel/sched/fair.c (GPL-2.0)
// Linux kernel credits: see LICENSES.md.

//! Core scheduling: which tasks may share a core (Linux `CONFIG_SCHED_CORE`,
//! `Documentation/admin-guide/hw-vuln/core-scheduling.rst`).
//!
//! A task may carry a cookie. While a thread of a core runs a task, its SMT
//! siblings run only tasks of the same cookie, or idle. Tasks without a cookie,
//! kernel tasks among them, have cookie 0 and trust each other.
//!
//! Linux picks for a whole core at once, under the lock of all its run queues.
//! Here each CPU picks for itself and then asks its core ([`start`]): the core
//! has one seat per thread that says what the thread runs, or would run if it
//! were not held back ([`Core`]). The strongest of them decides the cookie, as
//! `max` does in `pick_next_task`:
//!
//! - It is the caller's: the caller runs. Siblings that run another cookie are
//!   evicted, that is marked ([`must_leave`]) and interrupted. As in Linux, the
//!   caller does not wait for them: the interrupt takes them into the kernel,
//!   and the way back to user mode is closed until they have picked again. A
//!   system call that is under way on the sibling finishes meanwhile; Linux
//!   does not protect kernel code from a sibling either.
//! - It is a sibling's: the caller runs its best queued task of that cookie
//!   ([`pick_matching`], `sched_core_find`), or is forced idle.
//!
//! A forced idle CPU halts like an idle one. It looks again when a sibling's
//! seat changes in its favour, when it is given another task, and when its task
//! has waited long enough to win ([`Core::pick`]), so its siblings need no tick
//! for it.
//!
//! Every switch to a task asks: both executor rounds, and a direct handoff,
//! which is made only to a task of the cookie the CPU holds already. The kernel
//! tasks that a nested round polls inside a system call are kernel work of the
//! task that made the call, as softirqs are, and hold no seat of their own.
//!
//! All of it is off until the first cookie is made (Linux `sched_core_get`) and
//! again some time after the last is gone: one relaxed load ([`enabled`]).

use narf_lib::tcb_arena::{TcbArc, TcbBox, TcbVec};

use crate::tcb::ArenaDeque;
use core::sync::atomic::{fence, AtomicBool, AtomicPtr, AtomicU64, AtomicUsize, Ordering};

use narf_lib::cpumask::CpuMask;
use narf_lib::sync::SharedRegistryLock;

use crate::affinity::CpuId;
use crate::priority::{Priority, SchedClass};
use crate::{policy, TaskSlot};

/// Linux `MIN_NR_TASKS_DURING_FORCEIDLE`: the part of a slice that a task gets
/// before a forced idle sibling's may take its turn.
const SLICE_PARTS: u64 = 2;

/// A forced idle CPU looks again after this long whatever its siblings do.
const RECHECK_NS: u64 = 100_000_000;

/// Core scheduling stays on for this long after the last cookie. Turning it on
/// interrupts every CPU, and a loop that makes and drops a cookie must not do so
/// each time (Linux leaves the last `sched_core_put` to a work item).
const LINGER_NS: u64 = 1_000_000_000;

/// How a task competes for the core.
#[derive(Clone, Copy, Debug)]
struct Entity {
    task: u64,
    cookie: u64,
    class: SchedClass,
    priority: Priority,
    /// The absolute deadline of a task of the deadline class.
    deadline: u64,
    vruntime: u64,
    weight: u32,
}

impl Entity {
    const NONE: Self = Self {
        task: 0,
        cookie: 0,
        class: SchedClass::Idle,
        priority: Priority::NORMAL,
        deadline: 0,
        vruntime: 0,
        weight: 1,
    };

    fn of(slot: &TaskSlot) -> Self {
        Self {
            task: slot.id.raw(),
            // `start` reads it under the core's lock.
            cookie: 0,
            class: slot.spec.class,
            priority: slot.spec.priority,
            deadline: crate::user_policy::dl_abs_deadline(slot)
                .or(slot.spec.budget.deadline_cycles)
                .unwrap_or(u64::MAX),
            vruntime: slot.sched_vruntime(),
            weight: slot.sched_weight(),
        }
    }
}

/// A place in Linux's `prio_less` order: the higher tier wins, and within one
/// the lower `order`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Rank {
    tier: u8,
    order: i64,
}

impl Rank {
    fn less(self, other: Self) -> bool {
        self.tier < other.tier || (self.tier == other.tier && self.order > other.order)
    }
}

/// What a thread of the core does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// It has nothing to run.
    Idle,
    Running,
    /// Forced idle.
    Waiting,
    /// Its task had to make room for another cookie, and it has not picked
    /// again. It competes for nothing until then.
    Evicted,
}

/// One thread of a core.
#[derive(Clone, Copy, Debug)]
struct Seat {
    cpu: usize,
    state: State,
    /// What it runs or would run.
    entity: Entity,
    /// The cycle at which the entity began to run.
    since: u64,
    /// The CPU's virtual-time floors that its tasks are measured from (Linux
    /// `cfs_rq->zero_vruntime_fi`), and the forced idle period they belong to
    /// (`cfs_rq->forceidle_seq`).
    floors: [u64; SchedClass::COUNT],
    seq: u64,
    /// When a forced idle CPU looks again by itself.
    retry_at: u64,
    /// Forced idle cycles to charge to the task that ran here.
    forced: u64,
}

impl Seat {
    const fn new(cpu: usize) -> Self {
        Self {
            cpu,
            state: State::Idle,
            entity: Entity::NONE,
            since: 0,
            floors: [0; SchedClass::COUNT],
            seq: 0,
            retry_at: 0,
            forced: 0,
        }
    }

    /// Linux `task_prio` and, among fair tasks, `cfs_prio_less`: virtual
    /// runtimes of two CPUs compare by how far each is past its CPU's floor.
    fn rank(&self, now: u64) -> Rank {
        let entity = &self.entity;
        match entity.class {
            SchedClass::Deadline => Rank {
                tier: 3,
                order: i64::try_from(entity.deadline).unwrap_or(i64::MAX),
            },
            SchedClass::Realtime => Rank {
                tier: 2,
                order: i64::from(entity.priority.raw()),
            },
            class => {
                let ran = match self.state {
                    State::Running => {
                        crate::eevdf::calc_delta_fair(now.saturating_sub(self.since), entity.weight)
                    }
                    _ => 0,
                };
                let floor = self.floors[class.rank() as usize];
                Rank {
                    // Tier 0 is Linux's fair class, 1 the native class for
                    // kernel tasks above it. `SCHED_IDLE` is a fair task whose
                    // weight holds it back, so it is not starved here.
                    tier: u8::from(class == SchedClass::Interactive),
                    order: entity.vruntime.wrapping_add(ran).wrapping_sub(floor) as i64,
                }
            }
        }
    }
}

/// Real cycles in which a task of `weight` gathers `virt` of virtual runtime.
fn real_cycles(virt: u64, weight: u32) -> u64 {
    let real = (u128::from(virt) * u128::from(weight.max(1)))
        .div_ceil(u128::from(crate::eevdf::NICE0_WEIGHT));
    u64::try_from(real).unwrap_or(u64::MAX)
}

/// The times a pick goes by, in cycles.
#[derive(Clone, Copy, Debug)]
struct Limits {
    /// What a running task gets before a forced idle sibling may win.
    turn: u64,
    /// The longest a forced idle CPU waits before it looks again.
    recheck: u64,
}

/// What a pick decided. The sets have a bit per seat.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Decision {
    run: bool,
    /// The core's cookie now.
    cookie: u64,
    /// When the caller, forced idle, looks again by itself.
    retry_at: u64,
    /// Seats whose running task has to go.
    evict: u64,
    /// Forced idle seats that may run now.
    wake: u64,
}

/// The seats of one core, and Linux's `rq->core` state.
#[derive(Debug)]
struct Core {
    seats: TcbVec<Seat>,
    /// `core_cookie`.
    cookie: u64,
    /// `core_forceidle_seq`: counts the periods with a forced idle thread.
    seq: u64,
    /// `core_forceidle_start`; zero while nothing is to be charged.
    forced_since: u64,
}

impl Core {
    fn new(cpus: impl Iterator<Item = usize>) -> Self {
        Self {
            // The sets of a `Decision` name 64 threads; no core has as many.
            seats: cpus.take(64).map(Seat::new).collect(),
            cookie: 0,
            seq: 0,
            forced_since: 0,
        }
    }

    fn seat_of(&self, cpu: usize) -> Option<usize> {
        self.seats.iter().position(|seat| seat.cpu == cpu)
    }

    fn count(&self, state: State) -> u64 {
        self.seats.iter().filter(|seat| seat.state == state).count() as u64
    }

    /// Whether a thread is forced idle, or about to be: one that was evicted
    /// has yet to say what it would run (Linux knows at once, `fi_before`).
    fn in_forced_idle(&self) -> bool {
        self.seats
            .iter()
            .any(|seat| matches!(seat.state, State::Waiting | State::Evicted))
    }

    /// Linux `__sched_core_account_forceidle`: charge the time since the last
    /// change to the running threads, more of it when several are forced idle
    /// and less when several run. Call before a seat changes, and
    /// [`Self::restart_accounting`] after.
    fn account(&mut self, now: u64) {
        let (waiting, running) = (self.count(State::Waiting), self.count(State::Running));
        if self.forced_since == 0 || waiting == 0 || running == 0 {
            return;
        }
        let delta = now.saturating_sub(self.forced_since);
        self.forced_since = now;
        let share = delta.saturating_mul(waiting) / running;
        for seat in &mut self.seats {
            if seat.state == State::Running {
                seat.forced = seat.forced.saturating_add(share);
            }
        }
    }

    fn restart_accounting(&mut self, now: u64) {
        let charged = self.count(State::Waiting) != 0 && self.count(State::Running) != 0;
        self.forced_since = if charged { now.max(1) } else { 0 };
    }

    /// Linux `pick_next_task` as seen from the seat `at`, whose CPU chose
    /// `entity` and has the virtual-time floors `floors`. The siblings' choices
    /// are those of their last pick; a sibling that gets a better one picks
    /// again by itself. With `wait` false a refusal changes nothing.
    fn pick(
        &mut self,
        at: usize,
        entity: Entity,
        floors: &[u64; SchedClass::COUNT],
        now: u64,
        limits: Limits,
        wait: bool,
    ) -> Decision {
        self.account(now);
        let forced_before = self.in_forced_idle();
        let before = self.seats[at];
        let seq = self.seq;
        let own = &mut self.seats[at];
        // `cfs_rq_fi_update`: while the core has a forced idle thread, the
        // floors stay as they were, or the wait of its task would not count.
        if !forced_before || own.seq != seq {
            own.floors = *floors;
            own.seq = seq;
        }
        own.entity = entity;
        own.since = now;
        own.state = State::Waiting;

        // Of equals, one that runs keeps the core. In Linux nobody picks again
        // while it runs, but here a refused CPU does, and two realtime tasks of
        // one priority would evict each other for ever. One that waits loses to
        // the CPU that picks, as in Linux.
        let mine = self.seats[at].rank(now);
        let (mut max, mut best) = (mine, at);
        for (index, seat) in self.seats.iter().enumerate() {
            if index == at || !matches!(seat.state, State::Running | State::Waiting) {
                continue;
            }
            let rank = seat.rank(now);
            let keeps = rank == max
                && seat.state == State::Running
                && self.seats[best].state != State::Running;
            if max.less(rank) || keeps {
                (max, best) = (rank, index);
            }
        }
        let cookie = self.seats[best].entity.cookie;
        let run = cookie == entity.cookie;
        let mut decision = Decision {
            run,
            cookie,
            retry_at: 0,
            evict: 0,
            wake: 0,
        };
        if !run && !wait {
            self.seats[at] = before;
            self.restart_accounting(now);
            return decision;
        }

        // With a new cookie, a forced idle sibling may have a weaker task that
        // fits, or a better chance.
        let changed = self.cookie != cookie;
        self.cookie = cookie;
        for (index, seat) in self.seats.iter_mut().enumerate() {
            if index == at {
                continue;
            }
            if seat.state == State::Running && seat.entity.cookie != cookie {
                seat.state = State::Evicted;
                decision.evict |= 1 << index;
            } else if seat.state == State::Waiting && (changed || seat.entity.cookie == cookie) {
                decision.wake |= 1 << index;
            }
        }
        if run {
            self.seats[at].state = State::Running;
            // The task that a forced idle sibling waits behind may be another
            // one than before, and easier to overtake.
            for (index, seat) in self.seats.iter().enumerate() {
                if seat.state == State::Waiting && seat.entity.cookie != cookie {
                    let retry_at = self.retry_at(seat.rank(now), at, now, limits);
                    if retry_at.saturating_add(limits.turn) < seat.retry_at {
                        decision.wake |= 1 << index;
                    }
                }
            }
        } else {
            decision.retry_at = self.retry_at(mine, best, now, limits);
            self.seats[at].retry_at = decision.retry_at;
        }
        if !forced_before && self.in_forced_idle() {
            // The floors of the last picks stand for this period.
            self.seq += 1;
            for seat in &mut self.seats {
                if seat.state != State::Idle {
                    seat.seq = self.seq;
                }
            }
        }
        self.restart_accounting(now);
        decision
    }

    /// When the caller of a refused pick, whose task ranks `mine`, should look
    /// again: once the task of the seat `best` has gathered more virtual runtime
    /// than its own, though not before that one had its turn (Linux
    /// `task_tick_core`). A task that no amount of running puts behind is left
    /// to give up its seat.
    fn retry_at(&self, mine: Rank, best: usize, now: u64, limits: Limits) -> u64 {
        let latest = now.saturating_add(limits.recheck);
        let winner = &self.seats[best];
        let rank = winner.rank(now);
        if winner.state != State::Running
            || rank.tier != mine.tier
            || matches!(
                winner.entity.class,
                SchedClass::Realtime | SchedClass::Deadline
            )
        {
            return latest;
        }
        // Past it, not level with it: a running task keeps a tie.
        let gap = mine.order.saturating_sub(rank.order).max(0) as u64;
        now.saturating_add(real_cycles(gap.saturating_add(1), winner.entity.weight))
            .max(winner.since.saturating_add(limits.turn))
            .min(latest)
    }

    /// The seat `at` has nothing to run. Returns the forced idle seats, which
    /// may now have their turn.
    fn release(&mut self, at: usize, now: u64) -> u64 {
        self.account(now);
        self.seats[at].state = State::Idle;
        let mut wake = 0;
        for (index, seat) in self.seats.iter().enumerate() {
            if seat.state == State::Waiting {
                wake |= 1 << index;
            }
        }
        self.restart_accounting(now);
        wake
    }

    /// Whether a task of `cookie` may join what the core does (Linux
    /// `sched_core_cookie_match`).
    fn fits(&self, cookie: u64) -> bool {
        self.cookie == cookie || self.seats.iter().all(|seat| seat.state == State::Idle)
    }

    /// Which tasks the seat `at`, whose CPU is free, may run: any while the
    /// siblings are idle, else those of the core's cookie.
    fn accepts(&self, at: usize) -> Accepts {
        let idle = self
            .seats
            .iter()
            .enumerate()
            .all(|(index, seat)| index == at || seat.state == State::Idle);
        if idle {
            Accepts::Any
        } else {
            Accepts::Cookie(self.cookie)
        }
    }
}

/// The tasks that a CPU's core leaves it to run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Accepts {
    Any,
    Cookie(u64),
}

impl Accepts {
    #[inline]
    pub(crate) fn admits(self, cookie: u64) -> bool {
        match self {
            Self::Any => true,
            Self::Cookie(core) => core == cookie,
        }
    }
}

/// What a CPU reads of its own seat without the core's lock.
#[derive(Debug)]
#[repr(align(64))]
struct CpuState {
    /// The running task was evicted: no return to user mode before the next
    /// pick. Set under the core's lock.
    must_leave: AtomicBool,
    /// The CPU is forced idle.
    forced_idle: AtomicBool,
    /// The CPU has a seat other than an idle one. Written by the CPU itself.
    seated: AtomicBool,
    /// The cookie the CPU was last allowed to run.
    cookie: AtomicU64,
    /// The mark of the tasks among which the last pick chose. It changes with
    /// each pick and when the core changes in the CPU's favour, and no other CPU
    /// ever has the same.
    epoch: AtomicU64,
    /// When the tasks of a forced idle CPU may be asked about again whatever
    /// the core does, and the cookie that keeps them from running. Written and
    /// read by the CPU itself.
    retry_at: AtomicU64,
    held_by: AtomicU64,
}

impl CpuState {
    fn new(cpu: usize) -> Self {
        Self {
            must_leave: AtomicBool::new(false),
            forced_idle: AtomicBool::new(false),
            seated: AtomicBool::new(false),
            cookie: AtomicU64::new(0),
            epoch: AtomicU64::new((cpu as u64 + 1) << 48),
            retry_at: AtomicU64::new(0),
            held_by: AtomicU64::new(0),
        }
    }
}

/// The cores of the system.
#[derive(Debug)]
struct Table {
    cpus: TcbVec<CpuState>,
    /// The index in `cores` of each CPU's.
    core_of: TcbVec<usize>,
    cores: TcbVec<SharedRegistryLock<Core>>,
}

impl Table {
    /// The CPUs below `nr`, grouped by `siblings` (Linux `cpu_smt_mask`).
    fn new(nr: usize, siblings: &dyn Fn(usize) -> CpuMask) -> Self {
        let mut cores: TcbVec<SharedRegistryLock<Core>> = TcbVec::new();
        let mut core_of: TcbVec<usize> = TcbVec::new();
        for cpu in 0..nr {
            let mask = siblings(cpu).with(cpu).below(nr);
            let known = mask.first().filter(|&first| first < cpu).and_then(|first| {
                let index = core_of[first];
                cores[index].lock().seat_of(cpu).map(|_| index)
            });
            core_of.push(known.unwrap_or_else(|| {
                cores.push(SharedRegistryLock::new(Core::new(mask.iter())));
                cores.len() - 1
            }));
        }
        Self {
            cpus: (0..nr).map(CpuState::new).collect(),
            core_of,
            cores,
        }
    }

    /// Whether this is what [`Table::new`] would make of the same arguments.
    fn describes(&self, nr: usize, siblings: &dyn Fn(usize) -> CpuMask) -> bool {
        self.cpus.len() == nr
            && (0..nr).all(|cpu| {
                let mask = siblings(cpu).with(cpu).below(nr);
                let core = self.cores[self.core_of[cpu]].lock();
                core.seats.len() == mask.count()
                    && core.seats.iter().all(|seat| mask.contains(seat.cpu))
            })
    }

    /// Run `f` on the core of `cpu`, with the index of its seat.
    #[inline]
    fn with_core<R>(&self, cpu: usize, f: impl FnOnce(&mut Core, usize) -> R) -> Option<R> {
        let mut core = self.cores[*self.core_of.get(cpu)?].lock();
        let at = core.seat_of(cpu)?;
        Some(f(&mut core, at))
    }

    /// The CPUs of the seats `set` of `core`.
    fn cpus_of(core: &Core, set: u64) -> CpuMask {
        let mut cpus = CpuMask::EMPTY;
        for (index, seat) in core.seats.iter().enumerate() {
            if set & (1 << index) != 0 {
                cpus.set(seat.cpu);
            }
        }
        cpus
    }

    /// Have the forced idle CPUs `cpus` pick again. The caller kicks them once
    /// it has released the core's lock.
    fn reopen(&self, cpus: &CpuMask) {
        for cpu in cpus.iter() {
            self.cpus[cpu].epoch.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// Close the way back to user mode on `cpus`.
    fn evict(&self, cpus: &CpuMask) {
        for cpu in cpus.iter() {
            self.cpus[cpu].must_leave.store(true, Ordering::SeqCst);
        }
    }
}

/// Linux `__sched_core_enabled`.
static ENABLED: AtomicBool = AtomicBool::new(false);
/// Never freed: a CPU may be reading it at any time. It is replaced only when a
/// CPU with new siblings has started.
static TABLE: AtomicPtr<Table> = AtomicPtr::new(core::ptr::null_mut());
/// Linux `sched_core_count`, and the lock that turns the feature on and off with
/// it (`sched_core_mutex`).
static COOKIES: AtomicUsize = AtomicUsize::new(0);
static FLIP: SharedRegistryLock<()> = SharedRegistryLock::new(());
static NEXT_COOKIE: AtomicU64 = AtomicU64::new(1);
/// When core scheduling may go off while there is no cookie, in cycles.
static OFF_AT: AtomicU64 = AtomicU64::new(0);

/// Linux `sched_core_enabled`: some task has a cookie.
#[inline]
pub(crate) fn enabled() -> bool {
    ENABLED.load(Ordering::Relaxed)
}

fn table() -> Option<&'static Table> {
    // SAFETY: null, or a `Table` that `install` leaked and nothing frees.
    unsafe { TABLE.load(Ordering::Acquire).as_ref() }
}

fn cpu_state(cpu: usize) -> Option<&'static CpuState> {
    table()?.cpus.get(cpu)
}

/// Interrupt the CPUs `cpus` and have their executors pick again.
fn kick(cpus: &CpuMask) {
    let here = narf_lib::percpu::current_cpu();
    for cpu in cpus.iter() {
        if cpu == here {
            crate::resched_current();
        } else if narf_lib::smp::is_online(cpu as u32) {
            crate::resched_remote_force(cpu as u32);
        }
    }
}

fn install(mut table: TcbBox<Table>) {
    // Leaked deliberately (see `TABLE`): replaced tables stay
    // readable by any CPU mid-read, in arena storage.
    let ptr = &mut *table as *mut Table;
    core::mem::forget(table);
    TABLE.store(ptr, Ordering::SeqCst);
}

/// Bring every CPU through its executor, so that no task runs that has no seat
/// (Linux `__sched_core_flip`). A CPU that misses [`ENABLED`] in a dispatch
/// under way is interrupted after it, and an interrupted CPU does not go back
/// to user mode past [`must_leave`].
fn restart_all() {
    let Some(table) = table() else {
        return;
    };
    let cpus = CpuMask::first_n(table.cpus.len());
    for core in table.cores.iter() {
        let mut core = core.lock();
        for seat in &mut core.seats {
            seat.state = State::Idle;
        }
        core.cookie = 0;
        core.forced_since = 0;
    }
    table.evict(&cpus);
    table.reopen(&cpus);
    fence(Ordering::SeqCst);
    kick(&cpus);
}

fn live_siblings(cpu: usize) -> CpuMask {
    crate::topology::current().smt_mask(cpu)
}

fn live_cpus() -> usize {
    let online = narf_lib::smp::online_bitmap();
    narf_lib::smp::cpu_id_bound()
        .max(online.last().map_or(0, |cpu| cpu + 1))
        .clamp(1, narf_lib::percpu::MAX_CPUS)
}

/// A table for the topology as it is, unless the present one will do.
fn new_table() -> Option<TcbBox<Table>> {
    (!up_to_date(None)).then(|| TcbBox::new(Table::new(live_cpus(), &live_siblings)))
}

/// Whether `new`, or without it the table in place, is that of the topology as
/// it is.
fn up_to_date(new: Option<&Table>) -> bool {
    let current = |table: &Table| table.describes(live_cpus(), &live_siblings);
    match new {
        Some(new) => current(new),
        None => table().is_some_and(current),
    }
}

/// A CPU has started and published its core.
pub(crate) fn topology_changed() {
    let mut built: Option<TcbBox<Table>> = None;
    loop {
        {
            // Whoever turns core scheduling on compares under this lock too: the
            // second of the two sees what the first one published. A table is
            // built without the lock, so another CPU may have started since.
            let _flip = FLIP.lock();
            if !enabled() || up_to_date(None) {
                return;
            }
            if built.is_some() && up_to_date(built.as_deref()) {
                if let Some(built) = built.take() {
                    install(built);
                    restart_all();
                }
                return;
            }
        }
        built = new_table();
    }
}

/// Turn core scheduling off if no cookie has existed for [`LINGER_NS`] at `now`.
/// A dispatch asks, for only a dispatch costs more while it is on.
#[cold]
#[inline(never)]
fn retire(now: u64) {
    let _flip = FLIP.lock();
    if !enabled() || COOKIES.load(Ordering::SeqCst) != 0 || now < OFF_AT.load(Ordering::Relaxed) {
        return;
    }
    ENABLED.store(false, Ordering::SeqCst);
    // Nothing is held back from here on.
    if let Some(table) = table() {
        let forced = (0..table.cpus.len())
            .filter(|&cpu| {
                // The lock orders this after a refusal that saw the feature on.
                table
                    .with_core(cpu, |core, at| core.seats[at].state == State::Waiting)
                    .unwrap_or(false)
            })
            .collect::<CpuMask>();
        kick(&forced);
    }
}

/// Linux `struct sched_core_cookie`: exists as long as a task has it.
#[derive(Debug)]
pub(crate) struct CoreCookie {
    id: u64,
}

impl CoreCookie {
    /// Linux `sched_core_alloc_cookie`.
    pub(crate) fn alloc() -> TcbArc<Self> {
        loop {
            // Memory is allocated before the lock and freed after it.
            let built = if enabled() { None } else { new_table() };
            let _flip = FLIP.lock();
            if !enabled() {
                if !up_to_date(built.as_deref()) {
                    // A CPU has started since.
                    continue;
                }
                if let Some(built) = built {
                    install(built);
                }
                ENABLED.store(true, Ordering::SeqCst);
                restart_all();
            }
            COOKIES.fetch_add(1, Ordering::SeqCst);
            break;
        }
        TcbArc::new(Self {
            id: NEXT_COOKIE.fetch_add(1, Ordering::Relaxed),
        })
    }

    pub(crate) fn id(&self) -> u64 {
        self.id
    }
}

impl Drop for CoreCookie {
    /// Linux `sched_core_put`.
    fn drop(&mut self) {
        let _flip = FLIP.lock();
        if COOKIES.fetch_sub(1, Ordering::SeqCst) == 1 {
            let linger = narf_time::ns_to_cycles(LINGER_NS);
            OFF_AT.store(
                narf_time::now_cycles().saturating_add(linger),
                Ordering::Relaxed,
            );
        }
    }
}

/// Linux `sched_smt_active()`, without which the prctl answers ENODEV. The way
/// back to user mode is watched only for tasks with a kernel stack of their
/// own, which is how every production boot runs them.
pub fn core_sched_available() -> bool {
    #[cfg(feature = "kernel-test")]
    if ASSUME_SMT.load(Ordering::Relaxed) {
        return true;
    }
    crate::topology::current().smt_active() && crate::stackful::user_own_stack_enabled()
}

/// Ask the core of `cpu` for the seat to run `slot`, which this CPU's executor
/// has picked. A refusal names the core's cookie. With `wait` it leaves the
/// CPU's claim with the core, and the caller must run a task of that cookie
/// next, or idle ([`holds_back`]).
#[cold]
#[inline(never)]
pub(crate) fn start(cpu: usize, slot: &TaskSlot, wait: bool) -> Result<(), u64> {
    if COOKIES.load(Ordering::Relaxed) == 0 {
        let now = narf_time::now_cycles();
        if now >= OFF_AT.load(Ordering::Relaxed) {
            retire(now);
        }
        if !enabled() {
            return Ok(());
        }
    }
    let Some(table) = table() else {
        return Ok(());
    };
    let mut entity = Entity::of(slot);
    if entity.class.rank() < SchedClass::Realtime.rank() {
        if let Some(deadline) = crate::deadline::serving_deadline(cpu) {
            // "p->dl_server" makes it one of the deadline class (`__task_prio`).
            entity.class = SchedClass::Deadline;
            entity.priority = Priority::NORMAL;
            entity.deadline = deadline;
        }
    }
    let floors = crate::vfloors(cpu);
    let limits = Limits {
        turn: crate::tunables::base_slice_cycles() / SLICE_PARTS,
        recheck: narf_time::ns_to_cycles(RECHECK_NS),
    };
    let picked = table.with_core(cpu, |core, at| {
        // Pairs with the store in `UserControl::set_core_cookie`: whoever
        // changes the cookie takes this lock next, and finds the task in its
        // seat if this load missed the change.
        entity.cookie = slot.awake.core_cookie.load(Ordering::SeqCst);
        let now = narf_time::now_cycles();
        let decision = core.pick(at, entity, &floors, now, limits, wait);
        let state = &table.cpus[cpu];
        let (evict, wake) = (
            Table::cpus_of(core, decision.evict),
            Table::cpus_of(core, decision.wake),
        );
        table.evict(&evict);
        table.reopen(&wake);
        if decision.run || wait {
            state.must_leave.store(false, Ordering::SeqCst);
            state.seated.store(true, Ordering::Relaxed);
            state.forced_idle.store(!decision.run, Ordering::SeqCst);
            state.held_by.store(decision.cookie, Ordering::Relaxed);
            state.retry_at.store(decision.retry_at, Ordering::Relaxed);
        }
        if decision.run {
            state.cookie.store(entity.cookie, Ordering::SeqCst);
        }
        (decision, evict | wake)
    });
    // A CPU beyond the table has no siblings that anybody knows of.
    let Some((decision, kicked)) = picked else {
        return Ok(());
    };
    kick(&kicked);
    if decision.run {
        Ok(())
    } else {
        Err(decision.cookie)
    }
}

/// The executor of `cpu` is about to pick from `queue`, whose lock it holds:
/// mark what the pick chooses among. If the winner is refused, none of the
/// others would do better ([`holds_back`]). A task queued later has no mark, or
/// an old one, and is asked for.
#[cold]
#[inline(never)]
pub(crate) fn mark_candidates(cpu: usize, queue: &ArenaDeque<TaskSlot>) {
    if let Some(state) = cpu_state(cpu) {
        let epoch = state.epoch.fetch_add(1, Ordering::SeqCst) + 1;
        for slot in queue {
            slot.awake.core_epoch.store(epoch, Ordering::Relaxed);
        }
    }
}

/// The place in `queue` of the task that `cpu` would run first among those of
/// `cookie` (Linux `sched_core_find`).
fn matching(cpu: usize, queue: &ArenaDeque<TaskSlot>, cookie: u64) -> Option<usize> {
    let now = narf_time::now_cycles();
    let mut best: Option<(usize, crate::StealKey)> = None;
    for (index, slot) in queue.iter().enumerate() {
        if slot.awake.core_cookie.load(Ordering::Relaxed) != cookie
            || !crate::slot_is_dispatchable(slot, now)
        {
            continue;
        }
        let eligibility = crate::user_policy::budget_view(slot, now).eligibility;
        let key = crate::steal_key(slot, eligibility, cpu);
        if best.is_none_or(|(_, other)| crate::steal_better(key, other)) {
            best = Some((index, key));
        }
    }
    best.map(|(index, _)| index)
}

/// Whether `cpu` has a queued task of `cookie` that can run.
pub(crate) fn has_matching(cpu: usize, cookie: u64) -> bool {
    crate::READY[cpu]
        .lock()
        .as_ref()
        .is_some_and(|queue| matching(cpu, queue, cookie).is_some())
}

/// Take the best task of `cookie` from the queue of `cpu`, in place of
/// `policy::pick_next_slot`.
#[cold]
#[inline(never)]
pub(crate) fn pick_matching(
    scheduler: Option<&dyn policy::Scheduler>,
    cpu: CpuId,
    queue: &mut ArenaDeque<TaskSlot>,
    cookie: u64,
) -> Option<(policy::TaskHandle, TaskSlot)> {
    let index = matching(cpu.0 as usize, queue, cookie)?;
    let slot = queue.remove(index)?;
    if let Some(scheduler) = scheduler.filter(|policy| policy::observes_queue_events(*policy)) {
        scheduler.on_task_queue_event(
            cpu,
            policy::TaskQueueEvent::Dequeued {
                task: policy::TaskMeta::from_slot(&slot),
                reason: policy::TaskDequeueReason::Selected,
            },
        );
    }
    Some((policy::TaskHandle::from_id(slot.id), slot))
}

/// Whether `slot`, runnable in the queue of the forced idle `cpu`, has to wait:
/// it is of another cookie than the core, and it or a better one was refused
/// since anything changed. One relaxed load while there are no cookies.
#[inline]
pub(crate) fn holds_back(cpu: usize, slot: &TaskSlot, now: u64) -> bool {
    enabled()
        && cpu_state(cpu).is_some_and(|state| {
            slot.awake.core_epoch.load(Ordering::Relaxed) == state.epoch.load(Ordering::SeqCst)
                && now < state.retry_at.load(Ordering::Relaxed)
                && slot.awake.core_cookie.load(Ordering::Relaxed)
                    != state.held_by.load(Ordering::Relaxed)
        })
}

/// When `cpu`, which is about to halt, has to look at the tasks held back
/// again.
#[inline]
pub(crate) fn retry_deadline(cpu: usize) -> Option<u64> {
    if !forced_idle(cpu) {
        return None;
    }
    cpu_state(cpu).map(|state| state.retry_at.load(Ordering::Relaxed))
}

/// `cpu` has nothing to run, or leaves its executor: give up the seat, and let
/// the siblings that waited for it look again.
#[inline]
pub(crate) fn release(cpu: usize) {
    if enabled() {
        release_seat(cpu);
    }
}

#[cold]
#[inline(never)]
fn release_seat(cpu: usize) {
    let Some(table) = table() else {
        return;
    };
    let Some(state) = table.cpus.get(cpu) else {
        return;
    };
    if !state.seated.swap(false, Ordering::Relaxed) {
        return;
    }
    let woken = table.with_core(cpu, |core, at| {
        let wake = core.release(at, narf_time::now_cycles());
        let mut cpus = Table::cpus_of(core, wake);
        table.reopen(&cpus);
        if state.forced_idle.swap(false, Ordering::SeqCst) {
            // The claim is gone with the seat: ask again before halting.
            state.epoch.fetch_add(1, Ordering::SeqCst);
        }
        state.must_leave.store(false, Ordering::SeqCst);
        cpus.clear(cpu);
        cpus
    });
    if let Some(woken) = woken {
        kick(&woken);
    }
}

/// `slot` has run on `cpu`: charge it the forced idle time of its siblings
/// (Linux `__account_forceidle_time`).
#[inline]
pub(crate) fn charge(cpu: usize, slot: &TaskSlot) {
    if !enabled() {
        return;
    }
    let forced = table()
        .and_then(|table| {
            table.with_core(cpu, |core, at| {
                core.account(narf_time::now_cycles());
                core::mem::take(&mut core.seats[at].forced)
            })
        })
        .unwrap_or(0);
    if forced != 0 {
        slot.awake
            .core_forced_idle
            .fetch_add(forced, Ordering::Relaxed);
    }
}

/// Whether the task running on `cpu` must go through the executor before it may
/// be in user mode again. One relaxed load while there are no cookies.
#[inline]
pub(crate) fn must_leave(cpu: usize) -> bool {
    enabled() && cpu_state(cpu).is_some_and(|state| state.must_leave.load(Ordering::SeqCst))
}

/// Whether `cpu` is halted although it has tasks (Linux `idle_cpu` is false for
/// it: `rq->nr_running` is not zero).
#[inline]
pub(crate) fn forced_idle(cpu: usize) -> bool {
    enabled() && cpu_state(cpu).is_some_and(|state| state.forced_idle.load(Ordering::SeqCst))
}

/// Whether the task running on `cpu` may switch directly to one of `cookie`.
#[inline]
pub(crate) fn may_switch_to(cpu: usize, cookie: u64) -> bool {
    !enabled()
        || cpu_state(cpu).is_some_and(|state| {
            state.cookie.load(Ordering::SeqCst) == cookie
                && !state.must_leave.load(Ordering::SeqCst)
        })
}

/// A direct switch on `cpu` to the task of `cell` is published. A cookie given
/// to that task since the switch was decided has not seen it running, or sees
/// it now ([`cookies_changed`]).
#[inline]
pub(crate) fn switched_to(cpu: usize, cell: &crate::WakeCell) {
    if !enabled() {
        return;
    }
    fence(Ordering::SeqCst);
    if !may_switch_to(cpu, cell.core_cookie.load(Ordering::SeqCst)) {
        if let Some(state) = cpu_state(cpu) {
            state.must_leave.store(true, Ordering::SeqCst);
            crate::resched_current();
        }
    }
}

/// Linux `sched_core_cookie_match`, for the placement of a new task on a CPU
/// that may be busy: the core of `cpu` is idle, or runs `cookie`.
#[inline]
pub(crate) fn fits(cpu: usize, cookie: u64) -> bool {
    !enabled()
        || table()
            .and_then(|table| table.with_core(cpu, |core, _| core.fits(cookie)))
            .unwrap_or(true)
}

/// What `cpu`, which is free, could run now without an eviction, for a thief or
/// a waker.
#[inline]
pub(crate) fn accepts(cpu: usize) -> Accepts {
    if !enabled() {
        return Accepts::Any;
    }
    table()
        .and_then(|table| table.with_core(cpu, |core, at| core.accepts(at)))
        .unwrap_or(Accepts::Any)
}

/// Those of `cpus`, which are free, that could run a task of `cookie` now.
#[inline]
pub(crate) fn accepting(cpus: CpuMask, cookie: u64) -> CpuMask {
    if !enabled() {
        return cpus;
    }
    cpus.iter()
        .filter(|&cpu| accepts(cpu).admits(cookie))
        .collect()
}

/// The tasks `tasks`, sorted, have other cookies than before. Those that run
/// may not fit their siblings any more and pick again (Linux
/// `sched_core_update_cookie`), and so does every forced idle CPU, for one of
/// them may be its own.
pub(crate) fn cookies_changed(tasks: &[u64]) {
    if !enabled() {
        return;
    }
    let Some(table) = table() else {
        return;
    };
    // Pairs with the fence in `switched_to`.
    fence(Ordering::SeqCst);
    let changed = |task: u64| task != 0 && tasks.binary_search(&task).is_ok();
    let mut kicked = CpuMask::EMPTY;
    for core in table.cores.iter() {
        let mut core = core.lock();
        let now = narf_time::now_cycles();
        core.account(now);
        let (mut evict, mut wake) = (0u64, 0u64);
        for (index, seat) in core.seats.iter_mut().enumerate() {
            if seat.state == State::Waiting {
                wake |= 1 << index;
            } else if changed(crate::current_task_id_on(seat.cpu).raw())
                || (seat.state == State::Running && changed(seat.entity.task))
            {
                seat.state = State::Evicted;
                evict |= 1 << index;
            }
        }
        core.restart_accounting(now);
        let (evict, wake) = (Table::cpus_of(&core, evict), Table::cpus_of(&core, wake));
        table.evict(&evict);
        table.reopen(&wake);
        kicked |= evict | wake;
    }
    kick(&kicked);
}

#[cfg(feature = "kernel-test")]
static ASSUME_SMT: AtomicBool = AtomicBool::new(false);

/// Make the prctl work on a machine without SMT. Each CPU is then a core. Undone,
/// it turns core scheduling off at once if the test has dropped its cookies: the
/// next test does not expect it.
///
/// It is there in every build, as the tests of the system calls are compiled in
/// every build, and does nothing without `kernel-test`.
#[doc(hidden)]
pub fn __test_assume_smt(on: bool) {
    #[cfg(feature = "kernel-test")]
    {
        ASSUME_SMT.store(on, Ordering::Relaxed);
        if !on {
            retire(u64::MAX);
        }
    }
    #[cfg(not(feature = "kernel-test"))]
    let _ = on;
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use core::future::Future;
    use core::pin::Pin;
    use core::sync::atomic::AtomicU32;
    use core::task::{Context, Poll};

    use crate::{Affinity, TaskSpec};
    use narf_kernel_test::{kernel_test_in, TestResult};

    const FLOORS: [u64; SchedClass::COUNT] = [0; SchedClass::COUNT];
    const LIMITS: Limits = Limits {
        turn: 1_000,
        recheck: 1_000_000,
    };

    /// A nice-0 task, whose virtual time is real time.
    fn fair(task: u64, cookie: u64, vruntime: u64) -> Entity {
        Entity {
            task,
            cookie,
            class: SchedClass::Default,
            vruntime,
            weight: crate::eevdf::NICE0_WEIGHT as u32,
            ..Entity::NONE
        }
    }

    fn realtime(task: u64, cookie: u64, priority: i8) -> Entity {
        Entity {
            class: SchedClass::Realtime,
            priority: Priority(-priority),
            ..fair(task, cookie, 0)
        }
    }

    fn two_threads() -> Core {
        Core::new(0..2)
    }

    impl Core {
        fn picks(&mut self, at: usize, entity: Entity, now: u64) -> Decision {
            self.pick(at, entity, &FLOORS, now, LIMITS, true)
        }

        /// Linux's `WARN_ON_ONCE(!cookie_match(next, rq_i->core_pick))`.
        fn is_sound(&self) -> bool {
            let mut running = self
                .seats
                .iter()
                .filter(|seat| seat.state == State::Running)
                .map(|seat| seat.entity.cookie);
            let first = running.next();
            running.all(|cookie| Some(cookie) == first)
        }
    }

    /// Tasks of one cookie, or of none, share a core.
    fn smoke_core_sched_same_cookie_shares() -> TestResult {
        for cookie in [0, 7] {
            let mut core = two_threads();
            let first = core.picks(0, fair(1, cookie, 0), 100);
            let second = core.picks(1, fair(2, cookie, 50), 200);
            if !first.run || !second.run || first.evict | second.evict != 0 {
                return TestResult::Fail("two tasks of one cookie did not run together");
            }
            if core.accepts(0) != Accepts::Cookie(cookie)
                || !core.fits(cookie)
                || core.fits(cookie + 1)
            {
                return TestResult::Fail("the core does not say what it runs");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("scheduler/core_sched", smoke_core_sched_same_cookie_shares);

    /// The stronger task has the core: a weaker one of another cookie is forced
    /// idle, a stronger one evicts, and a task without a cookie is no friend of
    /// one that has one.
    fn smoke_core_sched_strongest_decides() -> TestResult {
        let mut core = two_threads();
        core.picks(0, fair(1, 7, 0), 100);
        // Task 1 has 100 of virtual runtime by now.
        let weaker = core.picks(1, fair(2, 0, 500), 200);
        if weaker.run || weaker.evict != 0 || weaker.cookie != 7 || !core.is_sound() {
            return TestResult::Fail("a weaker task took the core");
        }
        let stronger = core.picks(1, fair(3, 0, 50), 200);
        if !stronger.run || stronger.evict != 0b01 || !core.is_sound() {
            return TestResult::Fail("a stronger task did not get the core");
        }
        let back = core.picks(0, fair(1, 7, 101), 201);
        if back.run {
            return TestResult::Fail("an evicted task came back at once");
        }
        let urgent = core.picks(0, realtime(4, 8, 1), 202);
        if !urgent.run || urgent.evict != 0b10 || !core.is_sound() {
            return TestResult::Fail("a realtime task did not evict a fair one");
        }
        // A third thread that waited behind the first one has another cookie to
        // compare with now.
        let mut wide = Core::new(0..3);
        wide.picks(0, fair(1, 7, 0), 100);
        wide.picks(2, fair(5, 9, 500), 100);
        let taken = wide.picks(1, realtime(6, 8, 1), 200);
        if !taken.run || taken.evict != 0b001 || taken.wake != 0b100 || !wide.is_sound() {
            return TestResult::Fail("the core's new cookie was not made known");
        }
        TestResult::Pass
    }
    kernel_test_in!("scheduler/core_sched", smoke_core_sched_strongest_decides);

    /// Two realtime tasks of one priority and different cookies: the one that runs
    /// keeps the core until it gives it up, however often the other asks, and one
    /// that only waits is no obstacle.
    fn smoke_core_sched_equals_do_not_evict_each_other() -> TestResult {
        let mut core = two_threads();
        if !core.picks(0, realtime(1, 7, 5), 100).run {
            return TestResult::Fail("a free core refused a task");
        }
        for now in [200, 2_000_000, 4_000_000] {
            let equal = core.picks(1, realtime(2, 8, 5), now);
            if equal.run || equal.evict != 0 || equal.retry_at != now + LIMITS.recheck {
                return TestResult::Fail("a task took the core from its equal");
            }
            // The one that runs is picked again, as after a tick.
            let again = core.picks(0, realtime(1, 7, 5), now + 1);
            if !again.run || again.evict != 0 || !core.is_sound() {
                return TestResult::Fail("a task lost the core to its equal that waits");
            }
        }
        if core.release(0, 5_000_000) != 0b10 {
            return TestResult::Fail("the equal that waited was not asked again");
        }
        if !core.picks(1, realtime(2, 8, 5), 5_000_001).run {
            return TestResult::Fail("the equal that waited did not get the free core");
        }
        if !core.picks(0, realtime(3, 9, 6), 5_000_002).run || !core.is_sound() {
            return TestResult::Fail("a higher priority did not win");
        }
        // A weaker CPU that asks does not take the core from one that runs to
        // give it to its equal that waits.
        let mut wide = Core::new(0..3);
        wide.picks(1, realtime(1, 7, 5), 100);
        wide.picks(0, realtime(2, 8, 5), 100);
        let weaker = wide.picks(2, fair(3, 9, 0), 200);
        if weaker.run || weaker.cookie != 7 || weaker.evict != 0 {
            return TestResult::Fail("a third CPU moved the core between two equals");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/core_sched",
        smoke_core_sched_equals_do_not_evict_each_other
    );

    /// A forced idle task wins once the other has run for long enough, and the
    /// two then take turns: neither starves, whatever their weights.
    fn smoke_core_sched_turns() -> TestResult {
        for weight in [crate::eevdf::NICE0_WEIGHT as u32, 4096, 15] {
            let mut core = two_threads();
            let mut tasks = [fair(1, 7, 0), fair(2, 8, 10)];
            tasks[1].weight = weight;
            let mut ran = [0u64; 2];
            let mut now = 1_000u64;
            let mut on = 0usize;
            if !core.picks(0, tasks[0], now).run || core.picks(1, tasks[1], now).run {
                return TestResult::Fail("the first pick was not in order");
            }
            let mut retry_at = core.seats[1].retry_at;
            for _ in 0..200 {
                if retry_at <= now || retry_at > now + LIMITS.recheck {
                    return TestResult::Fail("a forced idle CPU has no time to look again");
                }
                let started = now;
                now = retry_at;
                let off = 1 - on;
                let decision = core.picks(off, tasks[off], now);
                if !decision.run {
                    retry_at = decision.retry_at;
                    // Its turn may be further off than one recheck.
                    if now - started < LIMITS.recheck {
                        return TestResult::Fail("the task that was due did not win");
                    }
                    ran[on] += now - started;
                    continue;
                }
                if decision.evict != 1 << on || !core.is_sound() {
                    return TestResult::Fail("two cookies ran on one core");
                }
                ran[on] += now - started;
                tasks[on].vruntime +=
                    crate::eevdf::calc_delta_fair(now - core.seats[on].since, tasks[on].weight);
                // The floors that the evicted CPU has by now must not count, or
                // its run would be forgotten.
                let mut floors = FLOORS;
                floors[SchedClass::Default.rank() as usize] = tasks[on].vruntime;
                let decision = core.pick(on, tasks[on], &floors, now, LIMITS, true);
                if decision.run {
                    return TestResult::Fail("the evicted task took the turn back");
                }
                retry_at = decision.retry_at;
                on = off;
            }
            if ran.contains(&0) {
                return TestResult::Fail("one of two cookies starved");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("scheduler/core_sched", smoke_core_sched_turns);

    /// A CPU that goes idle lets the forced idle one run, a pick that must not
    /// wait leaves no claim, and the running task pays for the forced idle time.
    fn smoke_core_sched_release_and_accounting() -> TestResult {
        let mut core = two_threads();
        core.picks(0, fair(1, 7, 0), 1_000);
        let round = core.pick(1, fair(2, 0, 9_999), &FLOORS, 1_000, LIMITS, false);
        if round.run || core.seats[1].state != State::Idle {
            return TestResult::Fail("a pick without a claim left one");
        }
        core.picks(1, fair(2, 8, 9_999), 1_000);
        core.account(1_500);
        core.restart_accounting(1_500);
        if core.seats[0].forced != 500 || core.seats[1].forced != 0 {
            return TestResult::Fail("forced idle time was not charged to the running task");
        }
        if core.release(0, 1_700) != 0b10 {
            return TestResult::Fail("the forced idle sibling was not asked again");
        }
        if core.seats[0].forced != 700 {
            return TestResult::Fail("the time up to the release was not charged");
        }
        if !core.picks(1, fair(2, 8, 9_999), 1_700).run || core.accepts(0) != Accepts::Cookie(8) {
            return TestResult::Fail("the sibling did not get the free core");
        }
        if core.accepts(1) != Accepts::Any {
            return TestResult::Fail("an idle sibling restricts a CPU");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/core_sched",
        smoke_core_sched_release_and_accounting
    );

    /// The table groups siblings, and tells when a CPU has a new one.
    fn smoke_core_sched_table_follows_topology() -> TestResult {
        let pairs = |cpu: usize| CpuMask::single(cpu).with(cpu ^ 1);
        let alone = CpuMask::single;
        let table = Table::new(5, &pairs);
        if table.cores.len() != 3
            || table.core_of[0] != table.core_of[1]
            || table.core_of[1] == table.core_of[2]
            || table.cores[table.core_of[4]].lock().seats.len() != 1
        {
            return TestResult::Fail("siblings were not grouped by core");
        }
        if !table.describes(5, &pairs) || table.describes(6, &pairs) || table.describes(5, &alone) {
            return TestResult::Fail("the table does not know the topology it was made of");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/core_sched",
        smoke_core_sched_table_follows_topology
    );

    /// Counts its polls and ends.
    struct Once(TcbArc<AtomicU32>);

    impl Future for Once {
        type Output = ();

        fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Poll::Ready(())
        }
    }

    /// Core scheduling with this CPU and one that is not there as siblings.
    struct Pair {
        here: usize,
        other: usize,
        cookie: Option<TcbArc<CoreCookie>>,
        before: *mut Table,
    }

    impl Pair {
        fn new() -> Option<Self> {
            let here = narf_lib::percpu::current_cpu();
            let other = (live_cpus()..narf_lib::percpu::MAX_CPUS).next()?;
            // What an earlier test left on.
            retire(u64::MAX);
            if enabled() {
                return None;
            }
            let cookie = Some(CoreCookie::alloc());
            let before = TABLE.load(Ordering::SeqCst);
            install(TcbBox::new(Table::new(other + 1, &|cpu| {
                if cpu == here || cpu == other {
                    CpuMask::single(here).with(other)
                } else {
                    CpuMask::single(cpu)
                }
            })));
            Some(Self {
                here,
                other,
                cookie,
                before,
            })
        }

        /// The sibling runs `entity` from now on.
        fn occupy(&self, entity: Entity) {
            if let Some(table) = table() {
                table.with_core(self.other, |core, at| {
                    let seat = &mut core.seats[at];
                    seat.entity = entity;
                    seat.state = State::Running;
                    seat.since = narf_time::now_cycles();
                    seat.floors = FLOORS;
                    core.cookie = entity.cookie;
                });
            }
        }

        fn sibling_was_evicted(&self) -> bool {
            must_leave(self.other)
        }

        /// A kernel task pinned to this CPU that carries `cookie`.
        fn spawn(&self, cookie: u64) -> TcbArc<AtomicU32> {
            let polls = TcbArc::new(AtomicU32::new(0));
            let id = crate::spawn_with_spec(
                Once(polls.clone()),
                TaskSpec {
                    affinity: Affinity::pinned(CpuId(self.here as u32)),
                    ..TaskSpec::default()
                },
            );
            for slot in crate::READY[self.here].lock().iter().flatten() {
                if slot.id == id {
                    slot.awake.core_cookie.store(cookie, Ordering::SeqCst);
                }
            }
            polls
        }
    }

    impl Drop for Pair {
        fn drop(&mut self) {
            self.cookie = None;
            retire(u64::MAX);
            TABLE.store(self.before, Ordering::SeqCst);
            crate::clear_need_resched(self.here);
        }
    }

    /// Both executor rounds ask the core: a task does not start beside one of
    /// another cookie. The round of a caller that cannot wait passes it over; the
    /// executor idles over it until it has waited long enough, evicts the
    /// sibling, and runs it.
    fn smoke_core_sched_executor_asks_the_core() -> TestResult {
        crate::__reset_queues_for_test();
        let Some(pair) = Pair::new() else {
            return TestResult::Skip("no CPU id is free to stand in for a sibling");
        };
        let strong = Entity {
            class: SchedClass::Interactive,
            ..fair(u64::MAX, 7, 0)
        };
        pair.occupy(strong);
        let welcome = pair.spawn(7);
        crate::poll_one_round();
        if welcome.load(Ordering::SeqCst) != 1 {
            return TestResult::Fail("a round did not run a task of the sibling's cookie");
        }
        let refused = pair.spawn(8);
        crate::poll_one_round();
        if refused.load(Ordering::SeqCst) != 0 {
            return TestResult::Fail("a round ran a task beside another cookie");
        }
        if pair.sibling_was_evicted() {
            return TestResult::Fail("a weaker task evicted the sibling");
        }
        // One of the same class that has a millisecond more to its credit, so
        // that waiting decides.
        let credit = narf_time::ns_to_cycles(1_000_000);
        pair.occupy(fair(u64::MAX, 7, 0u64.wrapping_sub(credit)));
        crate::run_until_empty();
        if refused.load(Ordering::SeqCst) != 1 {
            return TestResult::Fail("a forced idle task never had its turn");
        }
        if !pair.sibling_was_evicted() {
            return TestResult::Fail("a task ran beside another cookie");
        }
        drop(pair);
        if enabled() {
            return TestResult::Fail("core scheduling outlived the last cookie");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/core_sched",
        smoke_core_sched_executor_asks_the_core
    );

    /// A direct switch goes only to a task of the cookie that the CPU holds, and
    /// a running task whose cookie changes has to leave: no direct switch, and
    /// the next tick preempts it although nothing else waits.
    fn smoke_core_sched_changed_cookie_leaves() -> TestResult {
        crate::__reset_queues_for_test();
        let Some(pair) = Pair::new() else {
            return TestResult::Skip("no CPU id is free to stand in for a sibling");
        };
        let slot = crate::user_policy::tests::slot();
        slot.awake.core_cookie.store(8, Ordering::SeqCst);
        if start(pair.here, &slot, true).is_err() {
            return TestResult::Fail("an idle sibling kept a task out");
        }
        if !may_switch_to(pair.here, 8) || may_switch_to(pair.here, 0) {
            return TestResult::Fail("direct switches do not go by the cookie");
        }
        if must_leave(pair.here) {
            return TestResult::Fail("a task was evicted as it started");
        }
        slot.awake.core_cookie.store(9, Ordering::SeqCst);
        cookies_changed(&[slot.id.raw()]);
        crate::clear_need_resched(pair.here);
        if !must_leave(pair.here) || may_switch_to(pair.here, 8) {
            return TestResult::Fail("a task with a new cookie kept its seat");
        }
        if !crate::tick_preemption_required(slot.id.raw(), narf_time::now_cycles(), false) {
            return TestResult::Fail("the tick let an evicted task run on");
        }
        release(pair.here);
        if must_leave(pair.here) || accepts(pair.other) != Accepts::Any {
            return TestResult::Fail("a released seat still restricts the core");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/core_sched",
        smoke_core_sched_changed_cookie_leaves
    );

    /// The last cookie does not turn core scheduling off at once, and the next one
    /// does not interrupt the CPUs then: a loop of the two costs one restart a
    /// second.
    fn smoke_core_sched_lingers_after_the_last_cookie() -> TestResult {
        crate::__reset_queues_for_test();
        let Some(mut pair) = Pair::new() else {
            return TestResult::Skip("no CPU id is free to stand in for a sibling");
        };
        let slot = crate::user_policy::tests::slot();
        if start(pair.here, &slot, true).is_err() || must_leave(pair.here) {
            return TestResult::Fail("a task did not start on a free core");
        }
        for _ in 0..3 {
            pair.cookie = None;
            retire(narf_time::now_cycles());
            if !enabled() {
                return TestResult::Fail("core scheduling went off with the last cookie");
            }
            pair.cookie = Some(CoreCookie::alloc());
            if must_leave(pair.here) || must_leave(pair.other) {
                return TestResult::Fail("a new cookie restarted the CPUs");
            }
        }
        retire(u64::MAX);
        if !enabled() {
            return TestResult::Fail("core scheduling went off under a cookie");
        }
        pair.cookie = None;
        retire(OFF_AT.load(Ordering::Relaxed));
        if enabled() || must_leave(pair.here) {
            return TestResult::Fail("core scheduling stayed on without a cookie");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/core_sched",
        smoke_core_sched_lingers_after_the_last_cookie
    );

    /// A kernel task is placed without the cookie of the user task that spawns
    /// it, as Linux forks it from `kthreadd`; a user task has its parent's.
    fn smoke_core_sched_kernel_task_has_no_cookie_from_its_spawner() -> TestResult {
        let Some(pair) = Pair::new() else {
            return TestResult::Skip("no CPU id is free to stand in for a sibling");
        };
        let user = TaskSpec {
            work_kind: crate::WorkKind::UserThread,
            ..TaskSpec::kernel_any()
        };
        let kernel = [
            TaskSpec::unthrottled(),
            TaskSpec::kernel_any(),
            TaskSpec::kernel_any().with_work_kind(crate::WorkKind::SoftIrq),
        ];
        let spawner = crate::alloc_user_task_id();
        crate::core_sched_create(spawner);
        let cookie = crate::core_sched_cookie(spawner);
        let current = &crate::CURRENT_TASK[pair.here];
        let before = current.swap(spawner.raw(), Ordering::SeqCst);
        let of_user = crate::placement_cookie(crate::fork_parent(&user));
        let of_kernel = kernel.map(|spec| crate::placement_cookie(crate::fork_parent(&spec)));
        current.store(before, Ordering::SeqCst);
        crate::release_user_scheduling(spawner);
        if cookie == 0 || of_user != cookie {
            return TestResult::Fail("a user task was not placed by its parent's cookie");
        }
        if of_kernel != [0; 3] {
            return TestResult::Fail("a kernel task was placed by its spawner's cookie");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/core_sched",
        smoke_core_sched_kernel_task_has_no_cookie_from_its_spawner
    );

    /// The cookie of a task changes on another CPU again and again while this one
    /// dispatches it. Whatever change is complete, the task holds its seat by the
    /// new cookie or has to leave.
    fn smoke_core_sched_cookie_changes_during_a_dispatch() -> TestResult {
        static STOP: AtomicBool = AtomicBool::new(false);
        static CHANGED: AtomicU64 = AtomicU64::new(0);
        static ENDED: AtomicBool = AtomicBool::new(false);

        crate::__reset_queues_for_test();
        let here = narf_lib::percpu::current_cpu();
        let live = narf_lib::smp::ever_online_bitmap() & narf_lib::smp::online_bitmap();
        let Some(ap) = live.without(here).first() else {
            return TestResult::Skip("needs a second CPU that really came up");
        };
        let Some(pair) = Pair::new() else {
            return TestResult::Skip("no CPU id is free to stand in for a sibling");
        };
        STOP.store(false, Ordering::SeqCst);
        CHANGED.store(0, Ordering::SeqCst);
        ENDED.store(false, Ordering::SeqCst);
        let slot = crate::user_policy::tests::slot();
        let (cell, task) = (slot.awake.clone(), slot.id.raw());
        crate::spawn_with_spec(
            async move {
                let mut cookie = 0;
                while !STOP.load(Ordering::SeqCst) {
                    cookie += 1;
                    cell.core_cookie.store(cookie, Ordering::SeqCst);
                    cookies_changed(&[task]);
                    CHANGED.store(cookie, Ordering::SeqCst);
                    core::hint::spin_loop();
                }
                ENDED.store(true, Ordering::SeqCst);
            },
            TaskSpec {
                affinity: Affinity::pinned(CpuId(ap as u32)),
                ..TaskSpec::kernel_any()
            },
        );
        let started = wait_for(|| CHANGED.load(Ordering::SeqCst) != 0);
        let mut missed = false;
        for _ in 0..2_000 {
            let _ = start(pair.here, &slot, true);
            let complete = CHANGED.load(Ordering::SeqCst);
            let held = table()
                .and_then(|table| table.with_core(here, |core, at| core.seats[at].entity.cookie));
            missed |= held.is_none_or(|held| held < complete) && !must_leave(here);
        }
        STOP.store(true, Ordering::SeqCst);
        let ended = wait_for(|| ENDED.load(Ordering::SeqCst));
        if !started || !ended {
            return TestResult::Fail("the other CPU did not change the cookie");
        }
        if missed {
            return TestResult::Fail("a task kept its seat by an old cookie");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/core_sched",
        smoke_core_sched_cookie_changes_during_a_dispatch
    );

    /// Work that waits asks only idle CPUs to come that may run it, the ones whose
    /// core is idle or runs its cookie, and stays with its cache only for those.
    /// Work with a cookie does not stay for its cache.
    fn smoke_core_sched_queued_work_asks_a_cpu_that_fits() -> TestResult {
        use crate::policy::{CpuState, __test_set_cpu_state};

        crate::__reset_queues_for_test();
        let Some(pair) = Pair::new() else {
            return TestResult::Skip("no CPU id is free to stand in for a sibling");
        };
        let running = crate::user_policy::tests::slot();
        running.awake.core_cookie.store(7, Ordering::SeqCst);
        if start(pair.here, &running, true).is_err() {
            return TestResult::Fail("an idle sibling kept a task out");
        }
        let sibling = CpuId(pair.other as u32);
        __test_set_cpu_state(sibling, CpuState::Active);
        crate::__test_set_cpu_halted(pair.other, true);
        let asks = |cookie: u64| {
            let mut queued = crate::user_policy::tests::slot();
            queued.spec.affinity.allowed = crate::CpuSet::ALL;
            queued.awake.core_cookie.store(cookie, Ordering::SeqCst);
            let mut mask = CpuMask::EMPTY;
            crate::add_pullers(&mut mask, &queued, true);
            let kept = crate::cache_aware::tests::kept_for(pair.other, &queued);
            (mask.contains(pair.other), kept)
        };
        let ((own, own_kept), (foreign, foreign_kept)) = (asks(7), asks(8));
        let (_, kept_beside_cookie) = asks(0);
        release(pair.here);
        let (beside_nobody, _) = asks(8);
        let (_, plain_kept) = asks(0);
        crate::__test_set_cpu_halted(pair.other, false);
        __test_set_cpu_state(sibling, CpuState::Offline);
        if !own || !beside_nobody {
            return TestResult::Fail("an idle CPU was not asked for a task that it may run");
        }
        if foreign {
            return TestResult::Fail("an idle CPU was asked for a task that its core refuses");
        }
        if !plain_kept && !crate::topology::current().asym_capacity() {
            return TestResult::Fail("a task was not left to an idle CPU of its cache");
        }
        if kept_beside_cookie {
            return TestResult::Fail("a task waits for a CPU of its cache whose core bars it");
        }
        if own_kept || foreign_kept {
            return TestResult::Fail("a task with a cookie was kept for its cache");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/core_sched",
        smoke_core_sched_queued_work_asks_a_cpu_that_fits
    );

    /// `sched_cpu_cookie_match`: an idle CPU beside a thread of another cookie is
    /// neither woken to pull a task nor, on CPUs of unequal capacity, chosen for
    /// one that wakes up.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn smoke_core_sched_idle_cpu_beside_another_cookie_is_passed_over() -> TestResult {
        crate::__reset_queues_for_test();
        let here = narf_lib::percpu::current_cpu();
        let live = narf_lib::smp::ever_online_bitmap() & narf_lib::smp::online_bitmap();
        let Some(ap) = live.without(here).first() else {
            return TestResult::Skip("needs a second CPU that really came up");
        };
        let Some(_pair) = Pair::new() else {
            return TestResult::Skip("no CPU id is free to stand in for a sibling");
        };
        // The real CPU in place of the one that is not there.
        install(TcbBox::new(Table::new(live_cpus(), &|cpu| {
            if cpu == here || cpu == ap {
                CpuMask::single(here).with(ap)
            } else {
                CpuMask::single(cpu)
            }
        })));
        let running = crate::user_policy::tests::slot();
        running.awake.core_cookie.store(7, Ordering::SeqCst);
        if start(here, &running, true).is_err() {
            return TestResult::Fail("an idle sibling kept a task out");
        }

        let kick = |cookie: u64| crate::kick_idle_puller(here, CpuMask::single(ap), cookie);
        let idle = || crate::cpu_halted_and_schedulable(ap) && !crate::__test_need_resched(ap);
        crate::enable_work_stealing();
        let own = wait_for(|| kick(7));
        let settled = wait_for(idle);
        let foreign = kick(8);
        crate::disable_work_stealing();

        let wakee = crate::new_wake_cell(crate::TaskId(u64::MAX - 1), here as u32, true);
        let place = |cookie: u64| {
            wakee.core_cookie.store(cookie, Ordering::SeqCst);
            let need = crate::cpu_capacity::Need::unclamped(1);
            crate::select_idle_by_capacity(ap, &wakee, need, &|cpu| cpu == ap)
        };
        let (placed, misplaced) = (place(7), place(8));
        if foreign {
            return TestResult::Fail("an idle CPU was woken for a task that its core refuses");
        }
        if misplaced.is_some() {
            return TestResult::Fail("a wakee went to a CPU whose core refuses it");
        }
        if !own || !settled {
            return TestResult::Skip("the other CPU was not idle");
        }
        if placed != Some(ap) {
            return TestResult::Skip("the cache is too busy to look for an idle CPU");
        }
        TestResult::Pass
    }
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    kernel_test_in!(
        "scheduler/core_sched",
        smoke_core_sched_idle_cpu_beside_another_cookie_is_passed_over
    );

    /// Spin until `done` holds, for at most ten seconds.
    fn wait_for(mut done: impl FnMut() -> bool) -> bool {
        let limit = narf_time::ns_to_cycles(10_000_000_000);
        let deadline = narf_time::now_cycles().saturating_add(limit);
        while !done() {
            if narf_time::now_cycles() >= deadline {
                return false;
            }
            core::hint::spin_loop();
        }
        true
    }

    /// User tasks have a kernel stack of their own while this lives, as in every
    /// production boot.
    struct OwnStacks(bool);

    impl OwnStacks {
        fn on() -> Self {
            let before = crate::stackful::user_own_stack_enabled();
            crate::stackful::enable_user_own_stack();
            Self(before)
        }
    }

    impl Drop for OwnStacks {
        fn drop(&mut self) {
            if !self.0 {
                crate::stackful::__reset_user_own_stack_for_test();
            }
        }
    }

    /// A task that is evicted between its dispatch and user mode does not get
    /// there, on its first entry or an exec's and on a return from the kernel
    /// alike: it goes back to the executor from its own stack, and enters once the
    /// core is its again.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn smoke_core_sched_evicted_task_stays_out_of_user_mode() -> TestResult {
        #[cfg(target_arch = "aarch64")]
        use narf_arch::aarch64::kernel_ctx::KernelContext;
        #[cfg(target_arch = "x86_64")]
        use narf_arch::x86_64::kernel_ctx::KernelContext;

        const NOT_YET: u32 = 0;
        const ENTERED: u32 = 1;
        const ENTERED_EVICTED: u32 = 2;
        static USER_MODE: AtomicU32 = AtomicU32::new(NOT_YET);

        for returns in [false, true] {
            crate::__reset_queues_for_test();
            let Some(pair) = Pair::new() else {
                return TestResult::Skip("no CPU id is free to stand in for a sibling");
            };
            let _own_stacks = OwnStacks::on();
            USER_MODE.store(NOT_YET, Ordering::SeqCst);
            let slot = crate::user_policy::tests::slot();
            slot.awake.core_cookie.store(8, Ordering::SeqCst);
            let mut urgent = crate::user_policy::tests::slot();
            urgent.spec.class = SchedClass::Realtime;
            urgent.awake.core_cookie.store(9, Ordering::SeqCst);

            let mut task = crate::stackful::KernelTask::new(async move {
                let unmask = narf_arch::interrupts_enabled();
                // SAFETY: on the task's own stack, which holds no lock.
                unsafe {
                    if returns {
                        crate::stackful::finish_user_return();
                    } else {
                        crate::stackful::settle_core_before_user_entry();
                    }
                }
                let evicted = must_leave(narf_lib::percpu::current_cpu());
                let seen = if evicted { ENTERED_EVICTED } else { ENTERED };
                USER_MODE.store(seen, Ordering::SeqCst);
                if unmask {
                    // SAFETY: they were on when the task began.
                    unsafe { narf_arch::enable_interrupts() };
                }
            });
            task.set_user_preempt(true);
            let mut executor = KernelContext::default();
            let mut poll = || {
                // SAFETY: this frame is the task's executor, and the task, the
                // context and the waker outlive the switch.
                unsafe { task.poll_to_yield(&mut executor, core::task::Waker::noop()) }
            };

            if start(pair.here, &slot, true).is_err() || start(pair.other, &urgent, true).is_err() {
                return TestResult::Fail("the sibling did not take the core");
            }
            let kept_out = poll().is_pending() && USER_MODE.load(Ordering::SeqCst) == NOT_YET;
            // The executor picks again.
            let refused = must_leave(pair.here) && start(pair.here, &slot, true) == Err(9);
            release(pair.other);
            let fits = start(pair.here, &slot, true).is_ok();
            // A tick may ask for another switch on the way.
            let ends = kept_out
                && fits
                && (0..16).any(|_| {
                    crate::clear_need_resched(pair.here);
                    poll().is_ready()
                });
            if !kept_out {
                return TestResult::Fail("an evicted task entered user mode");
            }
            if !refused || !fits {
                return TestResult::Fail("the evicted task was not picked in its turn");
            }
            if !ends || USER_MODE.load(Ordering::SeqCst) != ENTERED {
                return TestResult::Fail("the task did not enter user mode in its turn");
            }
        }
        TestResult::Pass
    }
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    kernel_test_in!(
        "scheduler/core_sched",
        smoke_core_sched_evicted_task_stays_out_of_user_mode
    );

    /// What the two threads of [`smoke_core_sched_smt_siblings_hold_one_cookie`]
    /// do in place of user mode: the number of the entry, zero outside of it.
    static INSIDE: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
    static ENTRIES: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
    static BESIDE: AtomicU64 = AtomicU64::new(0);
    static STOP: AtomicBool = AtomicBool::new(false);
    static LEFT: AtomicU32 = AtomicU32::new(0);

    /// Stands for a user task of `cookie` on the thread `at` of the core `cpus`:
    /// it goes to "user mode" again and again, by the way of a first entry.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn enter_repeatedly(at: usize, cpus: [usize; 2], cookie: u64) {
        let waker = crate::stackful::current_stackful_waker();
        if let Some(cell) = waker.as_ref().and_then(crate::scheduler_wake_cell) {
            cell.core_cookie.store(cookie, Ordering::SeqCst);
            cookies_changed(&[cell.task]);
        }
        let mut entry = 0;
        while !STOP.load(Ordering::SeqCst) {
            // SAFETY: on the task's own stack, which holds no lock.
            unsafe { crate::stackful::settle_core_before_user_entry() };
            entry += 1;
            INSIDE[at].store(entry, Ordering::SeqCst);
            // The sibling may be inside only while the interrupt that evicts one
            // of the two is on its way.
            let beside = INSIDE[1 - at].load(Ordering::SeqCst);
            let evicted = cpus.iter().any(|&cpu| must_leave(cpu));
            if beside != 0 && !evicted && INSIDE[1 - at].load(Ordering::SeqCst) == beside {
                BESIDE.fetch_add(1, Ordering::SeqCst);
            }
            INSIDE[at].store(0, Ordering::SeqCst);
            // SAFETY: as a trap from user mode does.
            unsafe { narf_arch::enable_interrupts() };
            ENTRIES[at].fetch_add(1, Ordering::SeqCst);
        }
    }

    /// On the two threads of a real core: tasks of two cookies are never in user
    /// mode together, and both get their turn.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn smoke_core_sched_smt_siblings_hold_one_cookie() -> TestResult {
        crate::__reset_queues_for_test();
        retire(u64::MAX);
        let me = narf_lib::percpu::current_cpu();
        let live = narf_lib::smp::ever_online_bitmap() & narf_lib::smp::online_bitmap();
        let topology = crate::topology::current();
        let core = live.iter().find_map(|cpu| {
            let threads = topology.smt_mask(cpu) & live;
            let sibling = threads.without(cpu).first()?;
            (!threads.contains(me)).then_some([cpu, sibling])
        });
        let Some(cpus) = core else {
            return TestResult::Skip("needs a second core with two threads");
        };
        let _own_stacks = OwnStacks::on();
        let cookies = [CoreCookie::alloc(), CoreCookie::alloc()];
        STOP.store(false, Ordering::SeqCst);
        BESIDE.store(0, Ordering::SeqCst);
        LEFT.store(2, Ordering::SeqCst);
        for (at, cookie) in cookies.iter().enumerate() {
            INSIDE[at].store(0, Ordering::SeqCst);
            ENTRIES[at].store(0, Ordering::SeqCst);
            let cookie = cookie.id();
            crate::spawn_stackful_pinned(
                async move {
                    enter_repeatedly(at, cpus, cookie);
                    LEFT.fetch_sub(1, Ordering::SeqCst);
                },
                cpus[at] as u32,
            );
        }
        let entries = |at: usize| ENTRIES[at].load(Ordering::SeqCst);
        // The ticks of the two CPUs: a test boot may run without timers.
        let core = CpuMask::single(cpus[0]).with(cpus[1]);
        let period = narf_time::ns_to_cycles(10_000_000);
        let mut next_tick = 0;
        let mut ticking = |done: &dyn Fn() -> bool| {
            wait_for(|| {
                let now = narf_time::now_cycles();
                if now >= next_tick {
                    next_tick = now.saturating_add(period);
                    kick(&core);
                }
                done()
            })
        };
        // Each of the two goes on after the other did.
        let taken = (0..8).all(|turn| {
            let seen = entries(turn % 2);
            ticking(&|| entries(turn % 2) != seen)
        });
        STOP.store(true, Ordering::SeqCst);
        let ended = ticking(&|| LEFT.load(Ordering::SeqCst) == 0);
        drop(cookies);
        retire(u64::MAX);
        if BESIDE.load(Ordering::SeqCst) != 0 {
            return TestResult::Fail("two cookies were in user mode on one core");
        }
        if !taken || !ended {
            return TestResult::Fail("one of two cookies did not get its turn");
        }
        TestResult::Pass
    }
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    kernel_test_in!(
        "scheduler/core_sched",
        smoke_core_sched_smt_siblings_hold_one_cookie
    );
}
