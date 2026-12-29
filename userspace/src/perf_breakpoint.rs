// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `PERF_TYPE_BREAKPOINT`: events that count, and sample, what a debug register
//! reports. `perf_breakpoint_arm64.rs` has what is different on arm64, where the
//! handler of a breakpoint takes the place of that of the #DB.
//!
//! An event reserves a register when it is opened ([`Slots`]) and gives it back
//! when it is closed. It has one for each child that inherited it, until the
//! child exits ([`Breakpoint::inherit`]). On each CPU, the breakpoints of the
//! CPU's own events and of the task that runs there are in the CPU's registers
//! ([`INSTALLED`]): [`on_switch`] puts them there with the task, and [`settle`]
//! wherever an event was enabled, disabled or changed. The #DB handler counts a
//! hit ([`on_user_hits`], `on_kernel_hits`) and stages its sample as a counter's
//! overflow does.
//!
//! What the handler needs of an event is in a [`Core`] of its own, since it can
//! interrupt code that holds the locks of the events. A CPU changes its list
//! with interrupts masked and none of the listed breakpoints armed, and not
//! while the handler goes through it ([`IN_HITS`]), so the handler never sees a
//! list that changes.
//!
//! A breakpoint on a kernel address is refused as one that Linux has on its
//! list of places that must not trap (`within_cpu_entry`,
//! `within_kprobe_blacklist`): NARF does not know which of its addresses the
//! #DB entry itself uses.
//!
//! # Linux references (GPL-2.0-or-later)
//!
//! - `kernel/events/hw_breakpoint.c`: `register_perf_hw_breakpoint`,
//!   `reserve_bp_slot`, `max_bp_pinned_slots`,
//!   `modify_user_hw_breakpoint_check`, `hw_breakpoint_event_init`
//! - `arch/x86/kernel/hw_breakpoint.c`: `arch_install_hw_breakpoint`,
//!   `arch_build_bp_info`, `hw_breakpoint_handler`
//! - `kernel/events/core.c`: `perf_bp_event`, `perf_event_modify_breakpoint`

use super::*;
use core::cell::UnsafeCell;
use core::sync::atomic::fence;
#[cfg(target_arch = "aarch64")]
use narf_arch::aarch64::debug::{self as debugreg, prepare, PerfBreakpoint};
#[cfg(target_arch = "x86_64")]
use narf_arch::x86_64::debugreg::{self, PerfBreakpoint};
#[cfg(target_arch = "x86_64")]
use narf_linux_perf_uapi::{
    validate_breakpoint, BreakpointRefusal, HW_BREAKPOINT_LEN_4, HW_BREAKPOINT_LEN_8,
    HW_BREAKPOINT_X,
};

#[cfg(target_arch = "aarch64")]
#[path = "perf_breakpoint_arm64.rs"]
mod arm64;
#[cfg(target_arch = "aarch64")]
pub(super) use arm64::on_user_hits;
#[cfg(target_arch = "aarch64")]
use arm64::{kind_of, parse, ptrace_breakpoints, slots_of, KINDS, REGISTERS};

/// `TYPE_MAX`: the kinds of breakpoints that have registers of their own.
#[cfg(target_arch = "x86_64")]
const KINDS: usize = 1;
/// `HBP_NUM`.
#[cfg(target_arch = "x86_64")]
const REGISTERS: usize = 4;
/// `TASK_SIZE_MAX`.
#[cfg(target_arch = "x86_64")]
const TASK_SIZE_MAX: u64 = 0x7fff_ffff_f000;
#[cfg(target_arch = "x86_64")]
const CAP_SYS_ADMIN: u32 = 21;
/// `HW_BREAKPOINT_EMPTY` and `HW_BREAKPOINT_INVALID`.
const TYPE_EMPTY: u32 = 0;
const TYPE_INVALID: u32 = 7;

/// The breakpoint events that are open.
static OPEN: AtomicUsize = AtomicUsize::new(0);

/// Whether there is the memory that the CPUs need to have breakpoints. x86 has
/// it in any case.
#[cfg(target_arch = "x86_64")]
fn prepare() -> bool {
    true
}

/// `find_slot_idx`.
#[cfg(target_arch = "x86_64")]
fn kind_of(_: u32) -> usize {
    0
}

/// `hw_breakpoint_slots`.
#[cfg(target_arch = "x86_64")]
fn slots_of(_: usize) -> usize {
    REGISTERS
}

/// How many breakpoints each thread that is or was traced has.
#[cfg(target_arch = "x86_64")]
fn ptrace_breakpoints(_: usize) -> BTreeMap<u64, usize> {
    crate::ptrace::debugreg::breakpoints()
}

/// `arch_build_bp_info`: the debug register's settings for a breakpoint that
/// [`validate_breakpoint`] accepts.
#[cfg(target_arch = "x86_64")]
fn registers_of(bp_type: u32, bp_addr: u64, bp_len: u64) -> PerfBreakpoint {
    // X86_BREAKPOINT_EXECUTE, X86_BREAKPOINT_WRITE and X86_BREAKPOINT_RW.
    let access = match bp_type {
        HW_BREAKPOINT_X => 0,
        narf_linux_perf_uapi::HW_BREAKPOINT_W => 1,
        _ => 3,
    };
    // X86_BREAKPOINT_LEN_*. An instruction breakpoint is one byte to the CPU,
    // and so is a range, whose length is its mask.
    let len = match bp_len {
        _ if access == 0 => 0,
        2 => 1,
        HW_BREAKPOINT_LEN_4 => 3,
        HW_BREAKPOINT_LEN_8 => 2,
        _ => 0,
    };
    let mask = if access != 0 && bp_len > HW_BREAKPOINT_LEN_8 {
        bp_len - 1
    } else {
        0
    };
    PerfBreakpoint {
        addr: bp_addr,
        control: access | (len << 2),
        mask,
    }
}

/// `hw_breakpoint_parse` for `attr`.
#[cfg(target_arch = "x86_64")]
fn parse(attr: &PerfEventAttr) -> Result<PerfBreakpoint, i64> {
    let (bp_type, addr, len) = (
        attr.bp_type,
        attr.bp_addr_or_config1,
        attr.bp_len_or_config2,
    );
    validate_breakpoint(
        bp_type,
        addr,
        len,
        TASK_SIZE_MAX,
        attr.flags & PERF_ATTR_FLAG_EXCLUDE_KERNEL != 0,
        crate::handlers::capable(CAP_SYS_ADMIN),
        debugreg::bpext(),
    )
    .map_err(|refusal| match refusal {
        BreakpointRefusal::Invalid => EINVAL,
        BreakpointRefusal::Permission => EPERM,
        BreakpointRefusal::Unsupported => EOPNOTSUPP,
    })?;
    let registers = registers_of(bp_type, addr, len);
    if addr + registers.mask >= TASK_SIZE_MAX {
        return Err(EINVAL);
    }
    Ok(registers)
}

/// How many registers of one kind are spoken for (`struct bp_slots_histogram`,
/// `task_bps_ht`). A thread's ptrace breakpoints are counted apart
/// ([`ptrace_breakpoints`]).
struct Slots {
    /// By CPU, those of events of the CPU (`cpu_pinned`).
    cpu: BTreeMap<usize, usize>,
    /// By task and CPU, -1 for any, those of events of the task.
    task: BTreeMap<(u64, i32), usize>,
}

/// By kind. Lock order: before the table of the ptrace breakpoints, and nothing
/// else. Those and the ones of events are counted and made with it held, so that
/// no two of them take the same register.
static SLOTS: IrqSafeSpinLock<[Slots; KINDS]> =
    IrqSafeSpinLock::new([const { Slots::new() }; KINDS]);

impl Slots {
    const fn new() -> Self {
        Self {
            cpu: BTreeMap::new(),
            task: BTreeMap::new(),
        }
    }

    fn of_cpu(&self, cpu: usize) -> usize {
        self.cpu.get(&cpu).copied().unwrap_or(0)
    }

    /// `task_bp_pinned`.
    fn of_task(&self, task: u64, cpu: usize) -> usize {
        let on = |cpu| self.task.get(&(task, cpu)).copied().unwrap_or(0);
        on(-1) + on(cpu as i32)
    }

    /// `max_task_bp_pinned`, with each task's ptrace breakpoints `ptrace`.
    fn busiest_task(&self, cpu: usize, ptrace: &BTreeMap<u64, usize>) -> usize {
        let mut most = ptrace.values().copied().max().unwrap_or(0);
        let mut current = None;
        // The entries of a task are next to each other.
        for &(task, _) in self.task.keys() {
            if current.replace(task) != Some(task) {
                let traced = ptrace.get(&task).copied().unwrap_or(0);
                most = most.max(self.of_task(task, cpu) + traced);
            }
        }
        most
    }

    /// `max_bp_pinned_slots`: how many registers are taken, on the CPU where it
    /// is most, from the point of view of a breakpoint of `task`, or of the CPU,
    /// on `cpu`, -1 for any.
    fn taken(
        &self,
        task: Option<u64>,
        cpu: i32,
        cpus: usize,
        ptrace: &BTreeMap<u64, usize>,
    ) -> usize {
        let range = match usize::try_from(cpu) {
            Ok(cpu) => cpu..cpu + 1,
            Err(_) => 0..cpus,
        };
        range
            .map(|cpu| {
                self.of_cpu(cpu)
                    + match task {
                        Some(task) => {
                            self.of_task(task, cpu) + ptrace.get(&task).copied().unwrap_or(0)
                        }
                        None => self.busiest_task(cpu, ptrace),
                    }
            })
            .max()
            .unwrap_or(0)
    }

    /// `__reserve_bp_slot`, on `cpus` CPUs with `registers` of the kind each.
    fn reserve(
        &mut self,
        task: Option<u64>,
        cpu: i32,
        (cpus, registers): (usize, usize),
        ptrace: &BTreeMap<u64, usize>,
    ) -> Result<(), i64> {
        if self.taken(task, cpu, cpus, ptrace) >= registers {
            return Err(ENOSPC);
        }
        match task {
            Some(task) => self.add(task, cpu),
            None => *self.cpu.entry(cpu as usize).or_insert(0) += 1,
        }
        Ok(())
    }

    /// `__reserve_bp_slot` of a breakpoint that is known to fit.
    fn add(&mut self, task: u64, cpu: i32) {
        *self.task.entry((task, cpu)).or_insert(0) += 1;
    }

    /// `__release_bp_slot`.
    fn release(&mut self, task: Option<u64>, cpu: i32) {
        match task {
            Some(task) => release_in(&mut self.task, (task, cpu)),
            None => release_in(&mut self.cpu, cpu as usize),
        }
    }
}

fn release_in<K: Ord>(counts: &mut BTreeMap<K, usize>, key: K) {
    if let Some(count) = counts.get_mut(&key) {
        *count -= 1;
        if *count == 0 {
            counts.remove(&key);
        }
    }
}

/// Run `change`, which makes ptrace breakpoints of `kind` for the thread `task`,
/// with how many it may have beside the perf events that there are. No perf
/// breakpoint is reserved meanwhile.
pub(super) fn with_room_for_ptrace<R>(
    task: u64,
    kind: usize,
    change: impl FnOnce(usize) -> R,
) -> R {
    let cpus = narf_lib::smp::cpu_id_bound();
    let slots = SLOTS.lock();
    let taken = slots[kind].taken(Some(task), -1, cpus, &BTreeMap::new());
    change(slots_of(kind).saturating_sub(taken))
}

/// What the #DB handler knows of an event.
struct Core {
    id: u64,
    /// The id of its group's leader.
    group: u64,
    clock: PerfClock,
    attr: PerfEventAttr,
    /// `attr.sig_data`, which [`Breakpoint::modify`] can change.
    sig_data: AtomicU64,
    needs: Needs,
    /// [`PerfBreakpoint`], which only changes while the event is off.
    addr: AtomicU64,
    control: AtomicU8,
    mask: AtomicU64,
    /// The event is enabled.
    on: AtomicBool,
    /// The last of a `PERF_EVENT_IOC_REFRESH` budget is used up, and the drain
    /// has still to disable the event.
    spent: AtomicBool,
    /// The event is closed.
    closed: AtomicBool,
    count: AtomicU64,
    /// With `attr.inherit`, the part of `count` by CPU that no task has been
    /// credited with yet ([`Breakpoint::take_hits_on`]). Empty without.
    hits: Vec<AtomicU64>,
    /// Taken by the #DB handler. Nothing that holds it can cause a #DB.
    meter: IrqSafeSpinLock<rate::TraceMeter>,
    /// `event->event_limit`.
    limit: AtomicU32,
    /// The samples whose SIGTRAP is sent, for the drain not to send another.
    signalled: AtomicU32,
    /// Where it is [`INSTALLED`].
    cpus: AtomicCpuMask,
}

impl Core {
    fn registers(&self) -> PerfBreakpoint {
        PerfBreakpoint {
            addr: self.addr.load(Ordering::Acquire),
            control: self.control.load(Ordering::Acquire),
            mask: self.mask.load(Ordering::Acquire),
        }
    }

    fn set_registers(&self, to: PerfBreakpoint) {
        self.addr.store(to.addr, Ordering::Release);
        self.control.store(to.control, Ordering::Release);
        self.mask.store(to.mask, Ordering::Release);
    }

    /// `perf_bp_event` on this CPU, `cpu`, in the #DB handler. Whether the task
    /// is owed a SIGTRAP for a sample.
    fn hit(&self, cpu: usize, user: bool) -> bool {
        if !self.on.load(Ordering::Acquire)
            || self.spent.load(Ordering::Acquire)
            // perf_bp_event: "if (!bp->hw.state && ...".
            || rate::group_throttled(cpu, self.group)
            || swevent::excluded(&self.attr, Some(user))
        {
            return false;
        }
        self.count.fetch_add(1, Ordering::AcqRel);
        if let Some(hits) = self.hits.get(cpu) {
            hits.fetch_add(1, Ordering::AcqRel);
        }
        if self.attr.sample_period_or_freq == 0 {
            return false;
        }
        let every = self.attr.sample_type & PERF_SAMPLE_PERIOD != 0;
        let now = narf_time::local_clock();
        let (samples, period) = self.meter.lock().hit(now, 1, every);
        let mut signal = false;
        for _ in 0..samples {
            let addr = self.registers().first_byte();
            let goes_on = || bpf::allows(self.id, period, None, addr);
            // The kernel hits one with any lock held.
            let goes_on = if user {
                goes_on()
            } else {
                narf_bpf::nmi::without_waiting(goes_on)
            };
            if !goes_on {
                continue;
            }
            let spent = rate::take_from_budget(&self.limit);
            if spent {
                self.spent.store(true, Ordering::Release);
            }
            let mut overflow = Overflows::new();
            overflow.counters = 1;
            overflow.spent = u32::from(spent);
            overflow.periods[0] = period;
            overflow.addr = addr;
            // A signal for what the kernel did for the task is left to the
            // drain.
            let direct = user && self.attr.flags & PERF_ATTR_FLAG_SIGTRAP != 0;
            if direct {
                self.signalled.fetch_add(1, Ordering::AcqRel);
            }
            let staged = capture_sample(
                cpu,
                &overflow,
                Some((self.id, self.needs, self.clock)),
                None,
                None,
            );
            if direct && !staged {
                self.take_signalled();
            }
            signal |= direct;
            if spent {
                if !staged {
                    // With no sample for the drain, nothing would disable the
                    // event: the next one is the last.
                    self.limit.fetch_add(1, Ordering::AcqRel);
                    self.spent.store(false, Ordering::Release);
                }
                break;
            }
        }
        if samples != 0 {
            queue_sample_drain(cpu.min(SAMPLE_CPU_SLOTS - 1));
        }
        signal
    }

    fn take_signalled(&self) -> bool {
        self.signalled
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
            .is_ok()
    }
}

/// The breakpoint of an event, with the registers reserved for it.
pub(super) struct Breakpoint {
    core: Arc<Core>,
    /// The tasks that have a register reserved for it: the one that the event was
    /// opened for, also once that has exited, and the children that inherited it.
    /// `None` for an event of the CPU `cpu`. Lock order: after [`SLOTS`].
    tasks: Option<IrqSafeSpinLock<TcbChunks<u64>>>,
    cpu: i32,
    /// The kind of the registers ([`kind_of`]). Changes with [`SLOTS`] locked.
    kind: AtomicUsize,
    /// `attr.disabled`, which [`Self::modify`] can change.
    disabled: AtomicBool,
}

impl Breakpoint {
    /// `register_perf_hw_breakpoint` for an event of `task`, or of the CPU
    /// `cpu`.
    pub(super) fn open(attr: &PerfEventAttr, task: Option<u64>, cpu: i32) -> Result<Self, i64> {
        if !prepare() || !ensure_installed() {
            return Err(ENOMEM);
        }
        if matches!(attr.bp_type, TYPE_EMPTY | TYPE_INVALID) {
            return Err(EINVAL);
        }
        let frequency = if attr.flags & PERF_ATTR_FLAG_FREQ != 0 {
            attr.sample_period_or_freq
        } else {
            0
        };
        let cpus = narf_lib::smp::cpu_id_bound();
        let mut hits = Vec::new();
        if attr.flags & PERF_ATTR_FLAG_INHERIT != 0 {
            hits.try_reserve_exact(cpus).map_err(|_| ENOMEM)?;
            hits.resize_with(cpus, || AtomicU64::new(0));
        }
        let core = Arc::try_new(Core {
            id: 0,
            group: 0,
            clock: PerfClock::Local,
            attr: *attr,
            sig_data: AtomicU64::new(attr.sig_data),
            needs: Needs::of(attr),
            addr: AtomicU64::new(0),
            control: AtomicU8::new(0),
            mask: AtomicU64::new(0),
            on: AtomicBool::new(false),
            spent: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            count: AtomicU64::new(0),
            hits,
            meter: IrqSafeSpinLock::new(rate::TraceMeter::new(
                attr.sample_period_or_freq,
                frequency,
            )),
            limit: AtomicU32::new(0),
            signalled: AtomicU32::new(0),
            cpus: AtomicCpuMask::new(),
        })
        .map_err(|_| ENOMEM)?;
        let mut tasks = TcbChunks::new();
        tasks.try_reserve(1).map_err(|()| ENOMEM)?;
        tasks.extend(task);
        let kind = kind_of(attr.bp_type);
        {
            let mut slots = SLOTS.lock();
            let ptrace = ptrace_breakpoints(kind);
            slots[kind].reserve(task, cpu, (cpus, slots_of(kind)), &ptrace)?;
        }
        OPEN.fetch_add(1, Ordering::AcqRel);
        // Gives the register back if the rest fails.
        let breakpoint = Self {
            core,
            tasks: task.map(|_| IrqSafeSpinLock::new(tasks)),
            cpu,
            kind: AtomicUsize::new(kind),
            disabled: AtomicBool::new(attr.flags & PERF_ATTR_FLAG_DISABLED != 0),
        };
        breakpoint.core.set_registers(parse(attr)?);
        Ok(breakpoint)
    }

    /// Before the event exists: its number, that of its group's leader, and the
    /// clock of its samples.
    pub(super) fn bind(&mut self, id: u64, group: u64, clock: PerfClock) {
        if let Some(core) = Arc::get_mut(&mut self.core) {
            core.id = id;
            core.group = group;
            core.clock = clock;
        }
    }

    /// `register_perf_hw_breakpoint` for the copy of the event that the new task
    /// `child` inherits (`inherit_event`). There is always room: the parent has
    /// as many, and the breakpoints of a CPU fit beside those of any task
    /// ([`Slots::busiest_task`]). The parent keeps its own meanwhile.
    pub(super) fn inherit(&self, child: u64) {
        let Some(tasks) = &self.tasks else {
            return;
        };
        let mut slots = SLOTS.lock();
        slots[self.kind.load(Ordering::Relaxed)].add(child, self.cpu);
        tasks.lock().push(child);
    }

    /// `bp_perf_event_destroy` for the copy of the event that `child` inherited.
    pub(super) fn disinherit(&self, child: u64) {
        let Some(tasks) = &self.tasks else {
            return;
        };
        let mut slots = SLOTS.lock();
        let mut tasks = tasks.lock();
        if let Some(index) = tasks.iter().position(|&task| task == child) {
            tasks.swap_remove(index);
            slots[self.kind.load(Ordering::Relaxed)].release(Some(child), self.cpu);
        }
    }

    /// The thread `task` execs and is `leader` from now on, whose old thread is
    /// gone. What an event has reserved for that thread stays until it is closed,
    /// under the id that nothing has any more.
    pub(super) fn exec_transfer(&self, task: u64, leader: u64) {
        let Some(tasks) = &self.tasks else {
            return;
        };
        let mut slots = SLOTS.lock();
        let slots = &mut slots[self.kind.load(Ordering::Relaxed)];
        let mut tasks = tasks.lock();
        for held in tasks.iter_mut() {
            let to = if *held == task {
                leader
            } else if *held == leader {
                task
            } else {
                continue;
            };
            slots.release(Some(*held), self.cpu);
            slots.add(to, self.cpu);
            *held = to;
        }
    }

    /// `modify_bp_slot`: registers of `kind` for those that it has, or none of
    /// them.
    fn change_kind(&self, kind: usize) -> Result<(), i64> {
        let mut slots = SLOTS.lock();
        let old = self.kind.load(Ordering::Relaxed);
        if old == kind {
            return Ok(());
        }
        let room = (narf_lib::smp::cpu_id_bound(), slots_of(kind));
        let ptrace = ptrace_breakpoints(kind);
        let Some(tasks) = &self.tasks else {
            slots[kind].reserve(None, self.cpu, room, &ptrace)?;
            slots[old].release(None, self.cpu);
            self.kind.store(kind, Ordering::Relaxed);
            return Ok(());
        };
        let tasks = tasks.lock();
        for (done, &task) in tasks.iter().enumerate() {
            if let Err(errno) = slots[kind].reserve(Some(task), self.cpu, room, &ptrace) {
                for &task in tasks.iter().take(done) {
                    slots[kind].release(Some(task), self.cpu);
                }
                return Err(errno);
            }
        }
        for &task in tasks.iter() {
            slots[old].release(Some(task), self.cpu);
        }
        self.kind.store(kind, Ordering::Relaxed);
        Ok(())
    }

    /// `modify_user_hw_breakpoint_check` of the event opened with `old`, which
    /// is off: only the address, type and length may differ, the `disabled` bit
    /// ([`Self::starts_enabled`]), and `sig_data`, which is taken even if the
    /// rest is refused (`perf_event_modify_copy_attr`).
    pub(super) fn modify(&self, old: &PerfEventAttr, new: &PerfEventAttr) -> Result<(), i64> {
        self.core.sig_data.store(new.sig_data, Ordering::Release);
        let registers = parse(new)?;
        let same = PerfEventAttr {
            bp_type: new.bp_type,
            bp_addr_or_config1: new.bp_addr_or_config1,
            bp_len_or_config2: new.bp_len_or_config2,
            flags: (old.flags & !PERF_ATTR_FLAG_DISABLED) | (new.flags & PERF_ATTR_FLAG_DISABLED),
            sig_data: new.sig_data,
            ..*old
        };
        if same != *new {
            return Err(EINVAL);
        }
        self.change_kind(kind_of(new.bp_type))?;
        self.core.set_registers(registers);
        let disabled = new.flags & PERF_ATTR_FLAG_DISABLED != 0;
        self.disabled.store(disabled, Ordering::Release);
        Ok(())
    }

    /// Whether the event is on after [`Self::modify`], refused or not.
    pub(super) fn starts_enabled(&self) -> bool {
        !self.disabled.load(Ordering::Acquire)
    }

    /// The event is enabled: hits count from now on, wherever it is installed.
    pub(super) fn start(&self) {
        self.core.spent.store(false, Ordering::Release);
        self.core.on.store(true, Ordering::Release);
    }

    /// The event is disabled.
    pub(super) fn stop(&self) {
        self.core.on.store(false, Ordering::Release);
    }

    pub(super) fn count(&self) -> u64 {
        self.core.count.load(Ordering::Acquire)
    }

    /// What was counted on `cpu` for the task whose context is switched in there,
    /// if children inherit the event.
    pub(super) fn hits_on(&self, cpu: usize) -> u64 {
        (self.core.hits.get(cpu)).map_or(0, |hits| hits.load(Ordering::Acquire))
    }

    /// [`Self::hits_on`], which the caller credits the task with.
    pub(super) fn take_hits_on(&self, cpu: usize) -> u64 {
        (self.core.hits.get(cpu)).map_or(0, |hits| hits.swap(0, Ordering::AcqRel))
    }

    /// `_perf_event_reset` of the parts of the tasks.
    pub(super) fn forget_hits(&self) {
        for hits in &self.core.hits {
            hits.store(0, Ordering::Release);
        }
    }

    pub(super) fn limit(&self) -> &AtomicU32 {
        &self.core.limit
    }

    /// `attr.sig_data` as it is now.
    pub(super) fn sig_data(&self) -> u64 {
        self.core.sig_data.load(Ordering::Acquire)
    }

    /// `__perf_event_period`: a period, or a frequency if it has one.
    pub(super) fn set_period(&self, value: u64) {
        self.core.meter.lock().set(value);
    }

    /// Whether the signal of a sample that the drain has now is sent already.
    pub(super) fn take_signalled(&self) -> bool {
        self.core.take_signalled()
    }
}

impl Drop for Breakpoint {
    /// `bp_perf_event_destroy`, after the event has left the registry.
    fn drop(&mut self) {
        self.core.on.store(false, Ordering::Release);
        self.core.closed.store(true, Ordering::Release);
        // With the one in `apply`: either this sees the CPU that installs it,
        // or that CPU sees that it is closed.
        fence(Ordering::SeqCst);
        let core = Arc::as_ptr(&self.core) as u64;
        for cpu in self.core.cpus.load(Ordering::Acquire).iter() {
            // A CPU that does not answer keeps the entry until it installs
            // another list. It counts no more.
            let _ = cross_cpu::cpu_function_call(cpu, remove_here, core);
        }
        {
            let mut slots = SLOTS.lock();
            let slots = &mut slots[self.kind.load(Ordering::Relaxed)];
            match &self.tasks {
                Some(tasks) => {
                    for &task in tasks.lock().iter() {
                        slots.release(Some(task), self.cpu);
                    }
                }
                None => slots.release(None, self.cpu),
            }
        }
        OPEN.fetch_sub(1, Ordering::AcqRel);
    }
}

type List = [Option<Arc<Core>>; REGISTERS];

/// The perf breakpoints in the registers of each CPU, in the order that
/// [`debugreg::set_perf_breakpoints`] had them, which numbers them. Only its CPU
/// uses an entry, with interrupts masked, and changes it only while no breakpoint
/// of it is armed, so that not even the #DB handler can come in between.
/// [`ensure_installed`] makes them.
static INSTALLED: [AtomicPtr<UnsafeCell<List>>; narf_lib::percpu::MAX_CPUS] =
    [const { AtomicPtr::new(core::ptr::null_mut()) }; narf_lib::percpu::MAX_CPUS];
/// How many breakpoints each CPU's entry has.
static INSTALLED_LEN: [AtomicUsize; narf_lib::percpu::MAX_CPUS] =
    [const { AtomicUsize::new(0) }; narf_lib::percpu::MAX_CPUS];

/// Allocate the entry of every CPU that can run, which stays. `false` when there
/// is no memory.
fn ensure_installed() -> bool {
    (INSTALLED.iter().take(narf_lib::smp::cpu_id_bound())).all(|slot| {
        if !slot.load(Ordering::Acquire).is_null() {
            return true;
        }
        let empty: List = [const { None }; REGISTERS];
        let Ok(entry) = Box::try_new(UnsafeCell::new(empty)) else {
            return false;
        };
        let entry = Box::into_raw(entry);
        let published = slot.compare_exchange(
            core::ptr::null_mut(),
            entry,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
        if published.is_err() {
            // SAFETY: made above, and nothing else has it.
            drop(unsafe { Box::from_raw(entry) });
        }
        true
    })
}

/// The entry of `cpu`. `None` before the first breakpoint is opened.
fn installed(cpu: usize) -> Option<&'static UnsafeCell<List>> {
    let entry = INSTALLED[cpu].load(Ordering::Acquire);
    // SAFETY: an entry that is not null was published by `ensure_installed` and
    // is never freed.
    unsafe { entry.as_ref() }
}

/// Whether each CPU is in [`hits`]. A CPU that waits for a lock runs the calls
/// that others make to it ([`cross_cpu`]), so a call can come in the middle of the
/// #DB handler: it leaves the list and the registers alone then, and answers
/// [`cross_cpu::AGAIN`].
static IN_HITS: [AtomicBool; narf_lib::percpu::MAX_CPUS] =
    [const { AtomicBool::new(false) }; narf_lib::percpu::MAX_CPUS];

/// Make `list` the breakpoints of this CPU, `cpu`. Interrupts are masked.
fn apply(cpu: usize, list: List) {
    let Some(entry) = installed(cpu) else {
        return;
    };
    let mut kept: List = [const { None }; REGISTERS];
    let mut registers = [PerfBreakpoint::default(); REGISTERS];
    let mut len = 0;
    for core in list.into_iter().flatten() {
        core.cpus.set(cpu, Ordering::AcqRel);
        fence(Ordering::SeqCst);
        if core.closed.load(Ordering::Acquire) {
            core.cpus.clear(cpu, Ordering::AcqRel);
            continue;
        }
        registers[len] = core.registers();
        kept[len] = Some(core);
        len += 1;
    }
    // SAFETY: the kernel runs at CPL0, and with interrupts masked stays on
    // `cpu`.
    unsafe { debugreg::set_perf_breakpoints(cpu, &[]) };
    // SAFETY: nothing of the entry is armed, and nothing else on this CPU can
    // run before this is done.
    let old = unsafe { core::mem::replace(&mut *entry.get(), kept) };
    INSTALLED_LEN[cpu].store(len, Ordering::Release);
    // SAFETY: as above. Every address is a user one (`parse`).
    unsafe { debugreg::set_perf_breakpoints(cpu, &registers[..len]) };
    // SAFETY: a shared look at what this CPU has just written.
    let now = unsafe { &*entry.get() };
    for gone in old.iter().flatten() {
        if !now.iter().flatten().any(|core| Arc::ptr_eq(core, gone)) {
            gone.cpus.clear(cpu, Ordering::AcqRel);
        }
    }
    // Last, since the allocator's locks can have this CPU run a call.
    drop(old);
}

/// Take the [`Core`] at `core` out of this CPU's registers. Takes no lock, for
/// [`cross_cpu::cpu_function_call`]; the caller keeps the core.
fn remove_here(core: u64) -> u64 {
    let cpu = narf_lib::percpu::current_cpu();
    if IN_HITS[cpu].load(Ordering::Acquire) {
        return cross_cpu::AGAIN;
    }
    let Some(entry) = installed(cpu) else {
        return 0;
    };
    // SAFETY: this CPU's entry, with interrupts masked.
    let mut list = unsafe { &*entry.get() }.clone();
    let mut found = false;
    for entry in &mut list {
        if entry
            .as_ref()
            .is_some_and(|installed| Arc::as_ptr(installed) as u64 == core)
        {
            *entry = None;
            found = true;
        }
    }
    if found {
        apply(cpu, list);
    }
    0
}

/// The breakpoints that this CPU, `cpu`, is to have: those of its own events and
/// of the ones that `contexts` has of the task there. `None` if a lock is taken
/// and `wait` is not set.
///
/// [`install`] puts them in the registers once the locks of `contexts` are free
/// again, since the last reference to a [`Core`] can go there. Interrupts stay
/// masked meanwhile.
fn breakpoints_of(contexts: &context::Contexts, cpu: usize, wait: bool) -> Option<List> {
    let mut list: List = [const { None }; REGISTERS];
    if hotplug::is_down(cpu) {
        return Some(list);
    }
    let mut len = 0;
    for event in contexts.all() {
        let Some(breakpoint) = &event.breakpoint else {
            continue;
        };
        if !event.enabled.load(Ordering::Acquire)
            || event.is_detached()
            || (event.target_cpu() >= 0 && event.target_cpu() as usize != cpu)
        {
            continue;
        }
        if event.is_cgroup_event() {
            let on = if wait {
                event.sched.lock().ctx_in(cpu)
            } else {
                event.sched.try_lock()?.ctx_in(cpu)
            };
            if !on {
                continue;
            }
        }
        if let Some(slot) = list.get_mut(len) {
            *slot = Some(Arc::clone(&breakpoint.core));
            len += 1;
        }
    }
    Some(list)
}

/// [`apply`], if this CPU, `cpu`, has breakpoints or gets some. Interrupts are
/// masked, and no list of events is locked.
fn install(cpu: usize, list: List) {
    if list.iter().any(Option::is_some) || INSTALLED_LEN[cpu].load(Ordering::Acquire) != 0 {
        apply(cpu, list);
    }
}

/// Give this CPU, `cpu`, the breakpoints of its own events and of those of
/// `task`, which runs there, or [`NO_TASK`].
fn follow(task: u64, cpu: usize) {
    narf_lib::sync::without_interrupts(|| {
        let list = breakpoints_of(&context::lock(cpu, task), cpu, true);
        if let Some(list) = list {
            install(cpu, list);
        }
    });
}

/// [`follow`] for what runs on this CPU, for [`cross_cpu::cpu_function_call`]:
/// not in [`hits`], nor when a lock is taken.
fn sync_here(_: u64) -> u64 {
    let cpu = narf_lib::percpu::current_cpu();
    if IN_HITS[cpu].load(Ordering::Acquire) {
        return cross_cpu::AGAIN;
    }
    let list = context::try_lock(cpu, current_task_id())
        .and_then(|contexts| breakpoints_of(&contexts, cpu, false));
    let Some(list) = list else {
        return cross_cpu::AGAIN;
    };
    install(cpu, list);
    0
}

/// [`sync_here`] on a CPU that may have lost its registers.
fn restore_here(arg: u64) -> u64 {
    let cpu = narf_lib::percpu::current_cpu();
    if IN_HITS[cpu].load(Ordering::Acquire) {
        return cross_cpu::AGAIN;
    }
    // SAFETY: a call runs at CPL0 on its CPU with interrupts masked, and not in
    // the middle of the #DB handler.
    unsafe { debugreg::restore(cpu) };
    sync_here(arg)
}

/// An event was enabled, disabled or changed: have every CPU's registers follow
/// before this returns. Call it with no lock held.
pub(super) fn settle() {
    if OPEN.load(Ordering::Acquire) == 0 {
        return;
    }
    // Not a CPU that only a test claims to be there.
    let running = narf_lib::smp::online_bitmap() & narf_lib::smp::ever_online_bitmap();
    for cpu in running.iter() {
        // A CPU that does not answer has its registers follow when it next
        // switches tasks.
        let _ = cross_cpu::cpu_function_call(cpu, sync_here, 0);
    }
}

/// [`settle`] on this CPU alone, for events that only the running task had.
pub(super) fn settle_here() {
    if OPEN.load(Ordering::Acquire) != 0 {
        // Wherever this runs, the CPU that the task leaves follows by itself.
        let cpu = narf_lib::percpu::current_cpu();
        let _ = cross_cpu::cpu_function_call(cpu, sync_here, 0);
    }
}

/// The CPU `cpu`, which [`hotplug::is_down`], gives up its breakpoints.
pub(super) fn on_cpu_down(cpu: usize) {
    if OPEN.load(Ordering::Acquire) != 0 {
        // One that is off already has nothing to give up.
        let _ = cross_cpu::cpu_function_call(cpu, sync_here, 0);
    }
}

/// The CPU `cpu` runs again, maybe after a reset of its registers.
pub(super) fn on_cpu_up(cpu: usize) {
    // One that does not answer follows when it next switches tasks.
    let _ = cross_cpu::cpu_function_call(cpu, restore_here, 0);
}

/// `task` starts (`running`) or stops running on this CPU, `cpu`, after its
/// events were scheduled in or out.
pub(super) fn on_switch(task: u64, running: bool, cpu: usize) {
    if OPEN.load(Ordering::Acquire) != 0 || INSTALLED_LEN[cpu].load(Ordering::Acquire) != 0 {
        follow(if running { task } else { NO_TASK }, cpu);
    }
}

/// The cgroup events of this CPU, `cpu`, followed `task`, which runs there, to
/// another cgroup. In the mux timer's interrupt, with no list of events locked.
pub(super) fn on_cgroup_switch(task: u64, cpu: usize) {
    if OPEN.load(Ordering::Acquire) != 0 {
        follow(task, cpu);
    }
}

/// `perf_bp_event` for each of this CPU's breakpoints in `numbers`, which code
/// in the mode `user` hit. `step`: a single step came with it, after which an
/// instruction breakpoint fires again. Calls `signal` for each that the task is
/// owed a SIGTRAP for. Returns whether an instruction breakpoint was among them.
fn hits(numbers: u32, step: bool, user: bool, mut signal: impl FnMut(&Core)) -> bool {
    let cpu = narf_lib::percpu::current_cpu();
    let Some(entry) = installed(cpu) else {
        return false;
    };
    IN_HITS[cpu].store(true, Ordering::Release);
    // SAFETY: this CPU's entry, in its #DB handler: it does not change while
    // `IN_HITS` is set.
    let list = unsafe { &*entry.get() };
    let mut resume = false;
    for (n, core) in list.iter().enumerate() {
        let Some(core) = core.as_ref().filter(|_| numbers & (1 << n) != 0) else {
            continue;
        };
        let execute = core.control.load(Ordering::Acquire) & 3 == 0;
        if execute && step {
            continue;
        }
        resume |= execute;
        if core.hit(cpu, user) {
            signal(core);
        }
    }
    IN_HITS[cpu].store(false, Ordering::Release);
    resume
}

/// The running task hit the breakpoints `numbers` ([`debugreg::perf_hits`]) of
/// this CPU in user mode, with the registers `state`. In the #DB handler with
/// interrupts masked. Returns whether it has to resume with RF set.
#[cfg(target_arch = "x86_64")]
pub(super) fn on_user_hits(numbers: u8, step: bool, state: &narf_scheduler::UserState) -> bool {
    use narf_arch::x86_64::segments::{USER_CS, USER_DS};
    let mut regs = [0; 34];
    regs[..20].copy_from_slice(&[
        state.rax,
        state.rbx,
        state.rcx,
        state.rdx,
        state.rsi,
        state.rdi,
        state.rbp,
        state.rsp,
        state.rip,
        state.rflags,
        u64::from(USER_CS),
        u64::from(USER_DS),
        state.r8,
        state.r9,
        state.r10,
        state.r11,
        state.r12,
        state.r13,
        state.r14,
        state.r15,
    ]);
    let interrupted = narf_interrupts::InterruptedUserState {
        user: true,
        abi: 1,
        ip: state.rip,
        sp: state.rsp,
        regs,
    };
    report_user_hits(u32::from(numbers), step, &interrupted)
}

/// [`hits`] in user mode with the registers `interrupted`, and the signals that
/// the running task is owed for them.
fn report_user_hits(
    numbers: u32,
    step: bool,
    interrupted: &narf_interrupts::InterruptedUserState,
) -> bool {
    let mut signals = [None; REGISTERS];
    let resume = {
        // A sample may read what is watched. An arm64 kernel hits nothing.
        #[cfg(target_arch = "x86_64")]
        let _disarmed = debugreg::NmiGuard::enter();
        narf_interrupts::with_interrupted_state(interrupted.ip, Some(interrupted), || {
            let mut free = signals.iter_mut();
            hits(numbers, step, true, |core| {
                if let Some(slot) = free.next() {
                    *slot = Some((
                        core.registers().first_byte(),
                        core.sig_data.load(Ordering::Acquire),
                    ));
                }
            })
        })
    };
    for (addr, sig_data) in signals.into_iter().flatten() {
        send_sigtrap(current_task_id(), addr, PERF_TYPE_BREAKPOINT, sig_data);
    }
    resume
}

/// The kernel hit the breakpoints `numbers` of this CPU for the running task.
/// In the #DB handler, within `with_interrupted_state` of what it interrupted.
#[cfg(target_arch = "x86_64")]
pub(super) fn on_kernel_hits(numbers: u8) {
    let _ = hits(u32::from(numbers), false, false, |_| ());
}

/// `bp_slots` as `max_bp_pinned_slots` counts them: a task's own and those of
/// each CPU it can run on, with its ptrace breakpoints, and for a CPU those of
/// the task that has the most.
fn smoke_perf_breakpoint_slots() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    // Four CPUs with four registers.
    const ROOM: (usize, usize) = (4, 4);
    let mut slots = Slots::new();
    let none = BTreeMap::new();
    let mut reserve =
        |task, cpu, ptrace: &BTreeMap<u64, usize>| slots.reserve(task, cpu, ROOM, ptrace);
    // Two for the task anywhere, one on CPU 1 alone and one of CPU 1.
    let first = [(Some(7), -1), (Some(7), -1), (Some(7), 1), (None, 1)];
    if first
        .iter()
        .any(|&(task, cpu)| reserve(task, cpu, &none).is_err())
    {
        return TestResult::Fail("a free register was refused");
    }
    // CPU 1 is full for the task, and so is every CPU for one that may run
    // there; CPU 2 and another task have room.
    if reserve(Some(7), 1, &none) != Err(ENOSPC)
        || reserve(Some(7), -1, &none) != Err(ENOSPC)
        || reserve(None, 1, &none) != Err(ENOSPC)
    {
        return TestResult::Fail("a fifth breakpoint was accepted");
    }
    if reserve(Some(7), 2, &none).is_err() || reserve(Some(8), 1, &none).is_err() {
        return TestResult::Fail("a register of another CPU or task was counted");
    }
    let traced = BTreeMap::from([(9, 3)]);
    if reserve(Some(9), 1, &traced) != Err(ENOSPC) || reserve(Some(9), 0, &traced).is_err() {
        return TestResult::Fail("ptrace breakpoints are not counted");
    }
    slots.release(Some(7), 1);
    if slots.reserve(Some(7), 1, ROOM, &none).is_err() {
        return TestResult::Fail("a register was not given back");
    }
    for (task, cpu) in first {
        slots.release(task, cpu);
    }
    for (task, cpu) in [(Some(7), 2), (Some(8), 1), (Some(9), 0)] {
        slots.release(task, cpu);
    }
    if !slots.cpu.is_empty() || !slots.task.is_empty() {
        return TestResult::Fail("a released register left an entry");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("syscall_abi/perf_breakpoint", smoke_perf_breakpoint_slots);

/// `inherit_event`: a child has a register reserved for each breakpoint that it
/// inherited until it exits, and after an exec under the id that it then has.
fn smoke_perf_breakpoint_children() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    const PARENT: u64 = 0x7fff_0001;
    const CHILD: u64 = 0x7fff_0002;
    const LEADER: u64 = 0x7fff_0003;
    let attr = PerfEventAttr {
        type_: PERF_TYPE_BREAKPOINT,
        flags: PERF_ATTR_FLAG_INHERIT | PERF_ATTR_FLAG_DISABLED,
        bp_type: narf_linux_perf_uapi::HW_BREAKPOINT_W,
        bp_addr_or_config1: 0x1000,
        bp_len_or_config2: 1,
        ..PerfEventAttr::default()
    };
    let kind = kind_of(attr.bp_type);
    let has = |task: u64| SLOTS.lock()[kind].of_task(task, 0);
    let (Ok(first), Ok(second)) = (
        Breakpoint::open(&attr, Some(PARENT), -1),
        Breakpoint::open(&attr, Some(PARENT), -1),
    ) else {
        return TestResult::Fail("two breakpoints of a task were refused");
    };
    first.inherit(CHILD);
    second.inherit(CHILD);
    if [PARENT, CHILD].map(has) != [2, 2] {
        return TestResult::Fail("a child's breakpoints have no registers");
    }
    second.exec_transfer(CHILD, LEADER);
    if [PARENT, CHILD, LEADER].map(has) != [2, 1, 1] {
        return TestResult::Fail("an exec left a register with the old id");
    }
    second.disinherit(LEADER);
    second.disinherit(PARENT + 0x10);
    if [PARENT, CHILD, LEADER].map(has) != [2, 1, 0] {
        return TestResult::Fail("a child that exits does not give up its register alone");
    }
    drop(first);
    drop(second);
    if [PARENT, CHILD, LEADER].map(has) != [0, 0, 0] {
        return TestResult::Fail("a closed event left a register reserved");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "syscall_abi/perf_breakpoint",
    smoke_perf_breakpoint_children
);

/// The register settings of `arch_build_bp_info`.
#[cfg(target_arch = "x86_64")]
fn smoke_perf_breakpoint_registers() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    use narf_linux_perf_uapi::{HW_BREAKPOINT_RW, HW_BREAKPOINT_W};
    for (bp_type, len, control, mask) in [
        (HW_BREAKPOINT_X, 8, 0, 0),
        (HW_BREAKPOINT_W, 1, 0b0001, 0),
        (HW_BREAKPOINT_W, 2, 0b0101, 0),
        (HW_BREAKPOINT_RW, 4, 0b1111, 0),
        (HW_BREAKPOINT_RW, 8, 0b1011, 0),
        (HW_BREAKPOINT_W, 64, 0b0001, 63),
    ] {
        let expected = PerfBreakpoint {
            addr: 0x1000,
            control,
            mask,
        };
        if registers_of(bp_type, 0x1000, len) != expected {
            return TestResult::Fail("a breakpoint has the wrong register settings");
        }
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
narf_kernel_test::kernel_test_in!(
    "syscall_abi/perf_breakpoint",
    smoke_perf_breakpoint_registers
);
