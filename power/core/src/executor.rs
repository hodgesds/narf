// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! CPU idle selection, residency feedback, and hardware entry.

use super::{CState, CStateIdx, IdleGovernor, Power, PowerError};
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use narf_capabilities::{Cap, Grant};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbVec;

pub const MAX_IDLE_STATES: usize = 16;
const MAX_CPUS: usize = narf_lib::percpu::MAX_CPUS;

/// Facts provided by the executor, in the same counter domain as the timer wheel.
#[derive(Clone, Copy, Debug)]
pub struct IdleHints {
    pub cpu: usize,
    pub now_cycles: u64,
    pub next_deadline_cycles: Option<u64>,
}

/// Governor inputs after applying per-CPU history and the wake-latency constraint.
#[derive(Clone, Copy, Debug)]
pub struct IdleContext {
    pub cpu: usize,
    pub deadline_us: u64,
    pub predicted_idle_us: u64,
    pub latency_limit_us: u64,
}

/// A governor recommends a state and whether the periodic scheduler tick may stop.
#[derive(Clone, Copy, Debug)]
pub struct IdleDecision {
    pub state: CStateIdx,
    pub stop_tick: bool,
}

/// Architecture entry parameters. Firmware discovery supplies exact hints/ports;
/// an ACPI state number is never translated into an invented MWAIT encoding.
#[derive(Clone, Copy, Debug)]
pub enum IdleEntry {
    Poll,
    Halt,
    /// Linux `mwait_idle`: MONITOR, then `sti; mwait` with EAX=0/ECX=0. The
    /// built-in C1 where `prefer_mwait_c1_over_halt` holds; never firmware.
    MwaitIdle,
    Mwait {
        hint: u32,
    },
    SystemIo {
        port: u16,
        acpi_type: u8,
    },
    /// Registered kernel callback; must accept and return with IRQs masked and
    /// preserve the pending-interrupt wake condition. Registration is cap-gated.
    Callback(fn()),
    /// PSCI `CPU_SUSPEND` with a firmware-described retention `power_state`
    /// (Linux `psci_cpu_suspend_enter` without context loss): the call
    /// returns after the wake, like WFI. Power-down states are never
    /// registered.
    PsciSuspend {
        power_state: u32,
    },
}

#[derive(Clone, Copy, Debug)]
pub struct IdleState {
    pub id: u8,
    pub exit_latency_us: u32,
    pub target_residency_us: u32,
    pub entry: IdleEntry,
}

impl IdleState {
    /// `cpuidle_state::enter_s2idle`: whether the state may be entered with the
    /// clocks stopped. That takes one that returns with interrupts still off,
    /// so not a halt. `acpi_processor_setup_cstates` leaves out every C1.
    pub fn enters_s2idle(&self) -> bool {
        self.id > 1
            && matches!(
                self.entry,
                IdleEntry::Mwait { .. } | IdleEntry::SystemIo { .. }
            )
    }
}

const POLL: IdleState = IdleState {
    id: 0,
    exit_latency_us: 0,
    target_residency_us: 0,
    entry: IdleEntry::Poll,
};
/// The architectural halt: HLT, or WFI with Linux `cpuidle-psci`'s state 0
/// figures (exit latency 1, target residency 1) on aarch64.
const HALT: IdleState = IdleState {
    id: 1,
    exit_latency_us: 1,
    target_residency_us: if cfg!(target_arch = "aarch64") { 1 } else { 2 },
    entry: IdleEntry::Halt,
};

/// The first table position a cpuidle driver exposes: POLL is Linux's
/// state 0 on x86 (`cpuidle_poll_state_init`); arm64 has no polling state
/// and WFI is state 0, so NARF's POLL there is internal only.
pub const FIRST_DRIVER_STATE: usize = if cfg!(target_arch = "aarch64") { 1 } else { 0 };

/// Selected and revalidated before the executor's final wake check. The value
/// owns no locks or borrowed registry data across hardware idle entry.
#[derive(Clone, Copy, Debug)]
pub struct IdlePlan {
    state: IdleState,
    /// The state's position in the CPU's table at `generation`.
    index: u8,
    stop_tick: bool,
    polls: bool,
    generation: u64,
    cpu: usize,
}

impl IdlePlan {
    pub fn state(&self) -> IdleState {
        self.state
    }
    /// The state's number as user space sees it: `stateN` in sysfs.
    pub fn state_index(&self) -> u32 {
        usize::from(self.index).saturating_sub(FIRST_DRIVER_STATE) as u32
    }
    pub fn stop_tick(&self) -> bool {
        self.stop_tick
    }
    /// Whether the chosen state is a polling idle: it watches the wake word
    /// handed to [`enter_idle`], so a store there ends it without an
    /// interrupt (Linux `TIF_POLLING_NRFLAG`). The scheduler publishes its
    /// polling flag only for such a plan.
    pub fn polls(&self) -> bool {
        self.polls
    }
}

impl Default for IdlePlan {
    fn default() -> Self {
        Self {
            state: HALT,
            index: 1,
            stop_tick: true,
            polls: false,
            generation: 0,
            cpu: usize::MAX,
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct IdleStats {
    pub entries: u64,
    pub residency_cycles: u64,
    pub last_state: u8,
    pub predicted_idle_us: u64,
}

/// Linux `struct cpuidle_state_usage`: one state's entry accounting.
#[derive(Clone, Copy, Debug, Default)]
struct StateCounters {
    usage: u64,
    time_ns: u64,
    above: u64,
    below: u64,
    rejected: u64,
    s2idle_usage: u64,
    s2idle_time_us: u64,
}
impl StateCounters {
    const ZERO: Self = Self {
        usage: 0,
        time_ns: 0,
        above: 0,
        below: 0,
        rejected: 0,
        s2idle_usage: 0,
        s2idle_time_us: 0,
    };
}

struct CpuIdle {
    generation: u64,
    states: [IdleState; MAX_IDLE_STATES],
    len: usize,
    /// MWAIT on this CPU is woken by a store to the monitored line (no
    /// `X86_BUG_MONITOR`), so its MWAIT states poll.
    mwait_polls: bool,
    stats: IdleStats,
    latency_limit_us: u64,
    /// Per table position; POLL (position 0) counts in [`POLL_ACCT`]
    /// instead, except `rejected`.
    counters: [StateCounters; MAX_IDLE_STATES],
    /// Bit per table position: `CPUIDLE_STATE_DISABLED_BY_USER`.
    disabled: u16,
}
impl CpuIdle {
    const fn new() -> Self {
        Self {
            generation: 0,
            states: [POLL; MAX_IDLE_STATES],
            len: 0,
            mwait_polls: false,
            stats: IdleStats {
                entries: 0,
                residency_cycles: 0,
                last_state: 0,
                predicted_idle_us: 0,
            },
            latency_limit_us: u64::MAX,
            counters: [StateCounters::ZERO; MAX_IDLE_STATES],
            disabled: 0,
        }
    }

    fn enabled(&self, index: usize) -> bool {
        self.disabled & (1 << index) == 0
    }

    /// Linux `cpuidle_enter_state`'s accounting for one entry of the state
    /// at `index`, resident `ns`: usage, time, and `above` (woke before
    /// the target residency while a shallower state is enabled) or
    /// `below` (a deeper enabled state's target residency would have fit).
    fn account(&mut self, index: usize, ns: u64) {
        let state = self.states[index];
        let target_ns = u64::from(state.target_residency_us) * 1_000;
        let delay_ns = u64::from(state.exit_latency_us) * 1_000;
        let above = ns < target_ns && (FIRST_DRIVER_STATE..index).any(|i| self.enabled(i));
        let below = ns >= target_ns
            && ns > delay_ns
            && (index + 1..self.len)
                .find(|&i| self.enabled(i))
                .is_some_and(|i| {
                    ns - delay_ns >= u64::from(self.states[i].target_residency_us) * 1_000
                });
        let counters = &mut self.counters[index];
        counters.usage = counters.usage.wrapping_add(1);
        counters.time_ns = counters.time_ns.wrapping_add(ns);
        counters.above = counters.above.wrapping_add(u64::from(above));
        counters.below = counters.below.wrapping_add(u64::from(below));
    }

    /// The shortest POLL residency (cycles) a deeper enabled state would
    /// have fit (`below` for POLL, whose exit latency is 0).
    fn poll_below_cycles(&self) -> u64 {
        (1..self.len)
            .find(|&i| self.enabled(i))
            .map_or(u64::MAX, |i| {
                narf_time::ns_to_cycles(u64::from(self.states[i].target_residency_us) * 1_000)
                    .max(1)
            })
    }
}

/// POLL accounting, kept outside the per-CPU lock: a POLL entry is one
/// relax in the scheduler's idle loop and never reaches [`reflect_idle`].
/// Only the owning CPU, with IRQs masked in [`enter_idle`], writes its
/// counters, so an update is a relaxed load and store (no locked
/// read-modify-write); readers on other CPUs load them relaxed.
#[repr(align(64))]
struct PollAcct {
    usage: AtomicU64,
    time_cycles: AtomicU64,
    below: AtomicU64,
    /// [`CpuIdle::poll_below_cycles`], republished under the CPU's lock
    /// whenever its table or disable mask changes.
    below_cycles: AtomicU64,
}
impl PollAcct {
    #[inline]
    fn note(&self, cycles: u64) {
        let bump = |counter: &AtomicU64, by: u64| {
            counter.store(
                counter.load(Ordering::Relaxed).wrapping_add(by),
                Ordering::Relaxed,
            )
        };
        bump(&self.usage, 1);
        bump(&self.time_cycles, cycles);
        if cycles >= self.below_cycles.load(Ordering::Relaxed) {
            bump(&self.below, 1);
        }
    }
}
static POLL_ACCT: [PollAcct; MAX_CPUS] = [const {
    PollAcct {
        usage: AtomicU64::new(0),
        time_cycles: AtomicU64::new(0),
        below: AtomicU64::new(0),
        below_cycles: AtomicU64::new(u64::MAX),
    }
}; MAX_CPUS];
#[repr(align(64))]
struct CpuSlot(IrqSafeSpinLock<CpuIdle>);
static CPUS: [CpuSlot; MAX_CPUS] =
    [const { CpuSlot(IrqSafeSpinLock::new(CpuIdle::new())) }; MAX_CPUS];

struct CachedGovernor {
    generation: u64,
    governor: Option<Arc<dyn IdleGovernor>>,
}
#[repr(align(64))]
struct GovernorSlot(IrqSafeSpinLock<CachedGovernor>);
static GOVERNORS: [GovernorSlot; MAX_CPUS] = [const {
    GovernorSlot(IrqSafeSpinLock::new(CachedGovernor {
        generation: 0,
        governor: None,
    }))
}; MAX_CPUS];
pub(super) static POLICY_GENERATION: AtomicU64 = AtomicU64::new(1);
pub(super) static STATE_GENERATION: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy)]
struct FirmwareStates {
    apic_id: u32,
    states: [IdleState; MAX_IDLE_STATES],
    // Only the x86_64 candidate walk reads the firmware table back.
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    len: usize,
}
static FIRMWARE: IrqSafeSpinLock<TcbVec<FirmwareStates>> = IrqSafeSpinLock::new(TcbVec::new());

/// Boot/cold-path firmware publication, keyed by hardware APIC identity, not
/// namespace enumeration order. Unsupported entries are filtered on the CPU
/// that would execute them before they become governor candidates.
pub fn register_firmware_states(
    cap: &Cap<Power, Grant>,
    apic_id: u32,
    states: &[IdleState],
) -> Result<(), PowerError> {
    cap.check_live()?;
    if states.len() > MAX_IDLE_STATES {
        return Err(PowerError::NoMatchingState);
    }
    let mut entry = FirmwareStates {
        apic_id,
        states: [POLL; MAX_IDLE_STATES],
        len: states.len(),
    };
    entry.states[..states.len()].copy_from_slice(states);
    let mut table = FIRMWARE.lock();
    if let Some(old) = table.iter_mut().find(|s| s.apic_id == apic_id) {
        *old = entry;
    } else {
        if table.len() == MAX_CPUS {
            return Err(PowerError::NoMatchingState);
        }
        table.push(entry);
    }
    STATE_GENERATION.fetch_add(1, Ordering::Release);
    Ok(())
}

pub fn set_idle_latency_limit(
    cap: &Cap<Power, Grant>,
    cpu: usize,
    limit_us: u64,
) -> Result<(), PowerError> {
    cap.check_live()?;
    let slot = CPUS.get(cpu).ok_or(PowerError::NoMatchingState)?;
    slot.0.lock().latency_limit_us = limit_us;
    STATE_GENERATION.fetch_add(1, Ordering::Release);
    Ok(())
}

pub fn idle_stats(cpu: usize) -> Option<IdleStats> {
    CPUS.get(cpu).map(|slot| slot.0.lock().stats)
}

fn refresh_states(cpu: usize) {
    let generation = STATE_GENERATION.load(Ordering::Acquire);
    if CPUS[cpu].0.lock().generation == generation {
        return;
    }
    let mut states = [POLL; MAX_IDLE_STATES];
    states[1] = HALT;
    let mut len = 2;
    // Whether a store to the monitored line wakes MWAIT on this CPU (no
    // `X86_BUG_MONITOR`); only x86 has MWAIT states to classify.
    #[cfg(not(target_arch = "x86_64"))]
    let mwait_polls = false;
    #[cfg(target_arch = "x86_64")]
    let mwait_polls;
    // Legacy registered callbacks remain supported, including BPF-visible IDs.
    {
        let registered = super::CSTATES.lock();
        for state in registered
            .iter()
            .filter(|s| s.id > 1)
            .take(MAX_IDLE_STATES - 2)
        {
            states[len] = IdleState {
                id: state.id,
                exit_latency_us: state.exit_latency_us,
                target_residency_us: state.target_residency_us,
                entry: IdleEntry::Callback(state.entry),
            };
            len += 1;
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        let caps = super::x86::CpuIdleCaps::probe();
        super::x86::note_caps(caps);
        mwait_polls = !caps.monitor_bug;
        // Linux `select_idle_routine`: the default idle is `mwait_idle` when
        // `prefer_mwait_c1_over_halt` holds, else HALT. A firmware C1 below
        // still replaces it, as a cpuidle driver replaces `x86_idle`.
        if caps.supports(IdleEntry::MwaitIdle) {
            states[1] = IdleState {
                entry: IdleEntry::MwaitIdle,
                ..HALT
            };
        }
        let firmware = FIRMWARE
            .lock()
            .iter()
            .find(|entry| entry.apic_id == caps.apic_id)
            .copied();
        if let Some(firmware) = firmware {
            for state in &firmware.states[..firmware.len] {
                if len == MAX_IDLE_STATES {
                    break;
                }
                if state.id == 0 || !caps.supports(state.entry) {
                    continue;
                }
                if state.id == 1 {
                    states[1] = *state;
                    continue;
                }
                if states[..len].iter().any(|s| s.id == state.id) {
                    continue;
                }
                states[len] = *state;
                len += 1;
            }
        }
    }
    // cpuidle-psci: this CPU's DT retention states after WFI, keyed by its
    // packed MPIDR affinity.
    #[cfg(target_arch = "aarch64")]
    {
        let aff = narf_arch::aarch64::cpu::mpidr_aff();
        let firmware = FIRMWARE
            .lock()
            .iter()
            .find(|entry| entry.apic_id == aff)
            .copied();
        if let Some(firmware) = firmware {
            for state in &firmware.states[..firmware.len] {
                if len == MAX_IDLE_STATES {
                    break;
                }
                let IdleEntry::PsciSuspend { power_state } = state.entry else {
                    continue;
                };
                if state.id <= 1
                    || !narf_arch::aarch64::psci::power_state_is_valid(power_state)
                    || narf_arch::aarch64::psci::power_state_loses_context(power_state)
                    || states[..len].iter().any(|s| s.id == state.id)
                {
                    continue;
                }
                states[len] = *state;
                len += 1;
            }
        }
    }
    // WFI stays at position 1 on aarch64 (Linux's state 0); elsewhere the
    // whole table sorts, POLL (all zeros) first.
    let sort_from = if cfg!(target_arch = "aarch64") { 2 } else { 0 };
    states[sort_from..len]
        .sort_unstable_by_key(|s| (s.target_residency_us, s.exit_latency_us, s.id));
    let mut current = CPUS[cpu].0.lock();
    // Accounting and a user disable follow the state (by id) into the
    // new table; a state that left the table takes its counters with it.
    let mut counters = [StateCounters::ZERO; MAX_IDLE_STATES];
    let mut disabled = 0u16;
    for (i, state) in states[..len].iter().enumerate() {
        if let Some(old) = current.states[..current.len]
            .iter()
            .position(|s| s.id == state.id)
        {
            counters[i] = current.counters[old];
            if !current.enabled(old) {
                disabled |= 1 << i;
            }
        }
    }
    current.states = states;
    current.len = len;
    current.mwait_polls = mwait_polls;
    current.generation = generation;
    current.counters = counters;
    current.disabled = disabled;
    POLL_ACCT[cpu]
        .below_cycles
        .store(current.poll_below_cycles(), Ordering::Relaxed);
}

/// Whether `entry` is a polling idle given this CPU's MONITOR behaviour.
#[inline]
fn entry_polls(entry: IdleEntry, mwait_polls: bool) -> bool {
    match entry {
        IdleEntry::Poll => true,
        IdleEntry::MwaitIdle | IdleEntry::Mwait { .. } => mwait_polls,
        _ => false,
    }
}

fn with_governor<R>(cpu: usize, f: impl FnOnce(Option<&dyn IdleGovernor>) -> R) -> R {
    // Refresh only after a cold policy replacement. The steady path neither
    // locks a global slot nor changes a shared Arc reference count.
    let generation = POLICY_GENERATION.load(Ordering::Acquire);
    let stale = GOVERNORS[cpu].0.lock().generation != generation;
    if stale {
        let (generation, next) = {
            let slot = super::IDLE_GOVERNOR.lock();
            (
                POLICY_GENERATION.load(Ordering::Acquire),
                slot.as_ref().map(|s| s.governor.clone()),
            )
        };
        let old = {
            let mut slot = GOVERNORS[cpu].0.lock();
            slot.generation = generation;
            core::mem::replace(&mut slot.governor, next)
        };
        drop(old);
    }
    let slot = GOVERNORS[cpu].0.lock();
    f(slot.governor.as_deref())
}

pub fn prepare_idle(hints: IdleHints) -> IdlePlan {
    if hints.cpu >= MAX_CPUS || hints.cpu != narf_lib::percpu::current_cpu() {
        return IdlePlan::default();
    }
    refresh_states(hints.cpu);
    let (states, len, history, latency, generation, mwait_polls, disabled) = {
        let state = CPUS[hints.cpu].0.lock();
        (
            state.states,
            state.len,
            state.stats,
            state.latency_limit_us.min(super::qos::governor_limit_us()),
            state.generation,
            state.mwait_polls,
            state.disabled,
        )
    };
    let deadline_us = hints.next_deadline_cycles.map_or(u64::MAX, |deadline| {
        narf_time::cycles_to_ns(deadline.saturating_sub(hints.now_cycles)) / 1_000
    });
    // arm64 has no polling state: NARF's internal POLL is offered there only
    // when the latency limit rules out WFI, so a governor never polls where
    // Linux would wait in state 0.
    let hidden = if cfg!(target_arch = "aarch64")
        && len > FIRST_DRIVER_STATE
        && latency.min(deadline_us) >= u64::from(states[FIRST_DRIVER_STATE].exit_latency_us)
    {
        disabled | ((1u16 << FIRST_DRIVER_STATE) - 1)
    } else {
        disabled
    };
    // A user-disabled state is never offered (Linux governors skip
    // `cpuidle_state_usage.disable`). `slot` maps an offered position back
    // to the table's.
    let (offered, offered_len, slot) = if hidden == 0 {
        (states, len, IDENTITY_SLOTS)
    } else {
        let mut offered = states;
        let mut slot = IDENTITY_SLOTS;
        let mut n = 0;
        for (i, state) in states[..len].iter().enumerate() {
            if hidden & (1 << i) == 0 {
                offered[n] = *state;
                slot[n] = i as u8;
                n += 1;
            }
        }
        (offered, n, slot)
    };
    let predicted = if history.entries == 0 {
        deadline_us
    } else {
        history.predicted_idle_us.min(deadline_us)
    };
    let context = IdleContext {
        cpu: hints.cpu,
        deadline_us,
        predicted_idle_us: predicted,
        latency_limit_us: latency.min(deadline_us),
    };
    let decision = with_governor(hints.cpu, |governor| {
        governor.map_or(
            IdleDecision {
                state: CStateIdx(1),
                stop_tick: true,
            },
            |g| g.select(&context, &offered[..offered_len]),
        )
    });
    let fits = |s: &IdleState| {
        u64::from(s.exit_latency_us) <= context.latency_limit_us
            && (s.id <= 1 || u64::from(s.target_residency_us) <= predicted)
    };
    let pick = |id: u8| {
        offered[..offered_len]
            .iter()
            .position(|s| s.id == id && fits(s))
    };
    // An inaccurate short-idle prediction must not trap the CPU in an
    // unbounded polling loop. C1 remains a fallback if the latency limit
    // fits; the last resort is Linux's state 0 even when disabled: POLL,
    // or WFI on aarch64.
    let last_resort = (
        states[FIRST_DRIVER_STATE.min(len.saturating_sub(1))],
        FIRST_DRIVER_STATE.min(len.saturating_sub(1)) as u8,
    );
    let (chosen, index) = pick(decision.state.0)
        .or_else(|| pick(1))
        .map_or(last_resort, |k| (offered[k], slot[k]));
    IdlePlan {
        state: chosen,
        index,
        stop_tick: decision.stop_tick,
        polls: entry_polls(chosen.entry, mwait_polls),
        generation,
        cpu: hints.cpu,
    }
}

/// Enter a previously validated plan after the scheduler has published halted,
/// fenced, and rechecked all wake sources. No lock or policy callback spans idle.
///
/// `wake` is the scheduler's per-CPU wake word and `armed` the value it stored
/// there when it published this CPU as polling. A polling plan
/// ([`IdlePlan::polls`]) monitors that word and waits only while it still
/// holds `armed`, so a waker's store ends the wait without an interrupt (Linux
/// `mwait_idle`: monitor `&ti->flags`, recheck `need_resched()`, MWAIT). Other
/// plans ignore it and wait for an interrupt.
///
/// # Safety
/// Must execute on the CPU that prepared the plan, with IRQs masked, outside
/// any task poll/RCU read section, and with a live clockevent for its deadlines.
/// `wake` must be a permanently mapped word owned by the caller's wake
/// protocol. Returns with IRQs masked. `true` means a hardware idle state was
/// entered.
pub unsafe fn enter_idle(plan: IdlePlan, wake: &AtomicU32, armed: u32) -> bool {
    if plan.cpu != narf_lib::percpu::current_cpu() {
        return false;
    }
    if plan.generation != STATE_GENERATION.load(Ordering::Acquire) {
        // Cold: the table changed after selection. Linux counts a refused
        // entry as `rejected` on the selected state.
        let mut current = CPUS[plan.cpu].0.lock();
        let index = usize::from(plan.index);
        if current.generation == plan.generation && index < current.len {
            let counters = &mut current.counters[index];
            counters.rejected = counters.rejected.wrapping_add(1);
        }
        return false;
    }
    match plan.state.entry {
        IdleEntry::Poll => {
            let start = narf_time::now_cycles();
            core::hint::spin_loop();
            POLL_ACCT[plan.cpu].note(narf_time::now_cycles().wrapping_sub(start));
            false
        }
        IdleEntry::Halt => {
            // SAFETY: the caller owns the wake handshake and IRQ state.
            unsafe { narf_arch::idle_halt_then_disable() };
            true
        }
        IdleEntry::Callback(entry) => {
            entry();
            true
        }
        #[cfg(target_arch = "aarch64")]
        IdleEntry::PsciSuspend { power_state } => {
            let _ = (wake, armed);
            // Linux `psci_cpu_suspend_enter` for a retention state: no
            // entry point, the call returns once a wake event arrives (a
            // pending interrupt wakes the core with IRQs masked, as WFI).
            if narf_arch::aarch64::psci::cpu_suspend(power_state, 0, 0) == 0 {
                return true;
            }
            // cpuidle_enter_state: a failed entry counts as `rejected` and
            // not as usage. Wait in WFI so a firmware refusal cannot spin.
            {
                let mut current = CPUS[plan.cpu].0.lock();
                let index = usize::from(plan.index);
                if current.generation == plan.generation && index < current.len {
                    let counters = &mut current.counters[index];
                    counters.rejected = counters.rejected.wrapping_add(1);
                }
            }
            // SAFETY: the caller owns the wake handshake and IRQ state.
            unsafe { narf_arch::idle_halt_then_disable() };
            false
        }
        #[cfg(target_arch = "x86_64")]
        entry => {
            if plan.polls {
                // SAFETY: refresh_states validated this CPU's driver
                // capabilities and that a store to the monitored line wakes
                // MWAIT here; the caller owns `wake`.
                unsafe { super::x86::enter_monitored(entry, wake, armed) };
            } else {
                // SAFETY: refresh_states validated this CPU's driver capabilities.
                unsafe { super::x86::enter(entry) };
            }
            true
        }
        #[cfg(not(target_arch = "x86_64"))]
        _ => {
            let _ = (wake, armed);
            // SAFETY: unsupported architecture falls back to its normal idle.
            unsafe { narf_arch::idle_halt_then_disable() };
            true
        }
    }
}

/// Feed measured residency back after IRQs have been restored. History and
/// telemetry are CPU-local; no shared accounting write occurs per wake.
pub fn reflect_idle(cpu: usize, plan: IdlePlan, elapsed_cycles: u64) {
    if cpu >= MAX_CPUS || matches!(plan.state.entry, IdleEntry::Poll) {
        return;
    }
    let sample_ns = narf_time::cycles_to_ns(elapsed_cycles);
    let sample = sample_ns / 1_000;
    {
        let mut current = CPUS[cpu].0.lock();
        let old = current.stats.predicted_idle_us;
        current.stats.predicted_idle_us = if current.stats.entries == 0 {
            sample
        } else if sample >= old {
            old.saturating_add((sample - old) / 8)
        } else {
            old - (old - sample) / 8
        };
        current.stats.entries = current.stats.entries.saturating_add(1);
        current.stats.residency_cycles = current
            .stats
            .residency_cycles
            .saturating_add(elapsed_cycles);
        current.stats.last_state = plan.state.id;
        // Per-state accounting rides the same lock: no extra shared write.
        let index = if current.generation == plan.generation {
            Some(usize::from(plan.index))
        } else {
            current.states[..current.len]
                .iter()
                .position(|s| s.id == plan.state.id)
        };
        if let Some(index) = index.filter(|&i| i > 0 && i < current.len) {
            current.account(index, sample_ns);
        }
    }
    with_governor(cpu, |governor| {
        if let Some(governor) = governor {
            governor.reflect(cpu, CStateIdx(plan.state.id), sample);
        }
    });
}

/// `find_deepest_state`: the position in `states`, a CPU's table, of the state
/// with the longest exit latency that is not above `latency_limit_us` and not in
/// `disabled`, a bit for each position. With `s2idle` only a state that
/// [`IdleState::enters_s2idle`] counts. Linux's state 0 when none is left.
pub fn deepest_state(
    states: &[IdleState],
    disabled: u16,
    latency_limit_us: u64,
    s2idle: bool,
) -> usize {
    let mut latency = 0;
    let mut deepest = FIRST_DRIVER_STATE;
    let candidates = states.iter().enumerate().take(MAX_IDLE_STATES);
    for (index, state) in candidates.skip(FIRST_DRIVER_STATE + 1) {
        if disabled & (1 << index) != 0
            || state.exit_latency_us <= latency
            || u64::from(state.exit_latency_us) > latency_limit_us
            || (s2idle && !state.enters_s2idle())
        {
            continue;
        }
        latency = state.exit_latency_us;
        deepest = index;
    }
    deepest
}

/// The state this CPU enters while the system is suspended to idle.
#[derive(Clone, Copy, Debug)]
pub struct S2idlePlan {
    state: IdleState,
    index: u8,
    generation: u64,
    cpu: usize,
}

impl S2idlePlan {
    pub fn state(&self) -> IdleState {
        self.state
    }
}

impl CpuIdle {
    fn deepest(&self, latency_limit_us: u64, s2idle: bool) -> usize {
        let states = &self.states[..self.len];
        deepest_state(states, self.disabled, latency_limit_us, s2idle)
    }
}

/// `cpuidle_enter_s2idle`'s choice for this CPU, whose interrupts are off: a
/// state that may be entered with the clocks stopped and whose exit latency is
/// not above `latency_limit_us`. `None` when it has none.
pub fn prepare_s2idle(latency_limit_us: u64) -> Option<S2idlePlan> {
    let cpu = narf_lib::percpu::current_cpu();
    if cpu >= MAX_CPUS {
        return None;
    }
    refresh_states(cpu);
    let current = CPUS[cpu].0.lock();
    let index = current.deepest(latency_limit_us, true);
    (index > FIRST_DRIVER_STATE).then(|| S2idlePlan {
        state: current.states[index],
        index: index as u8,
        generation: current.generation,
        cpu,
    })
}

/// `cpuidle_find_deepest_state` for this CPU, whose interrupts are off: what it
/// enters in suspend-to-idle without a state for [`prepare_s2idle`], and with
/// the clocks running. The plan is for [`enter_idle`]; only an interrupt ends
/// its wait.
pub fn prepare_deepest(latency_limit_us: u64) -> IdlePlan {
    let cpu = narf_lib::percpu::current_cpu();
    if cpu >= MAX_CPUS {
        return IdlePlan::default();
    }
    refresh_states(cpu);
    let current = CPUS[cpu].0.lock();
    let index = current.deepest(latency_limit_us, false);
    IdlePlan {
        state: current.states[index],
        index: index as u8,
        stop_tick: true,
        polls: false,
        generation: current.generation,
        cpu,
    }
}

/// `cpuidle_state::enter_s2idle`: wait in the state of `plan` for an interrupt,
/// which stays pending.
///
/// # Safety
/// On the CPU that prepared the plan, with interrupts off since then, no lock
/// held and the last wakeup check done. Returns with interrupts off.
pub unsafe fn enter_s2idle(plan: &S2idlePlan) {
    debug_assert_eq!(plan.cpu, narf_lib::percpu::current_cpu());
    #[cfg(target_arch = "x86_64")]
    // SAFETY: `refresh_states` checked the state against this CPU; the rest is
    // the caller's contract.
    unsafe {
        super::x86::enter(plan.state.entry);
    }
    // No state of another architecture enters suspend-to-idle.
}

/// `cpuidle_state_usage::s2idle_usage` and `s2idle_time`, after a wait of
/// `cycles` in the state of `plan`.
pub fn account_s2idle(plan: &S2idlePlan, cycles: u64) {
    let mut current = CPUS[plan.cpu].0.lock();
    let index = usize::from(plan.index);
    if current.generation != plan.generation || index >= current.len {
        return;
    }
    let counters = &mut current.counters[index];
    counters.s2idle_usage = counters.s2idle_usage.wrapping_add(1);
    counters.s2idle_time_us = counters
        .s2idle_time_us
        .wrapping_add(narf_time::cycles_to_ns(cycles) / 1_000);
}

/// `cpuidle_enter_state`'s accounting of a wait of `cycles` in the state of
/// `plan`, which no governor chose. POLL counts itself.
pub fn account_idle(plan: &IdlePlan, cycles: u64) {
    if plan.cpu >= MAX_CPUS || matches!(plan.state.entry, IdleEntry::Poll) {
        return;
    }
    let mut current = CPUS[plan.cpu].0.lock();
    let index = usize::from(plan.index);
    if current.generation == plan.generation && index < current.len {
        current.account(index, narf_time::cycles_to_ns(cycles));
    }
}

/// Whether `cpu` has a state for suspend-to-idle within `latency_limit_us`.
/// False for a CPU that has not built its table yet.
pub fn has_s2idle_state(cpu: usize, latency_limit_us: u64) -> bool {
    CPUS.get(cpu)
        .is_some_and(|slot| slot.0.lock().deepest(latency_limit_us, true) > FIRST_DRIVER_STATE)
}

const IDENTITY_SLOTS: [u8; MAX_IDLE_STATES] = {
    let mut slots = [0u8; MAX_IDLE_STATES];
    let mut i = 0;
    while i < MAX_IDLE_STATES {
        slots[i] = i as u8;
        i += 1;
    }
    slots
};

/// One state of a CPU's idle table with its accounting (Linux
/// `cpuidle_state` + `cpuidle_state_usage`).
#[derive(Clone, Copy, Debug)]
pub struct IdleStateUsage {
    pub state: IdleState,
    /// Entries.
    pub usage: u64,
    /// Total residency, ns.
    pub time_ns: u64,
    /// Entries that woke before the target residency while a shallower
    /// state was enabled.
    pub above: u64,
    /// Entries a deeper enabled state's target residency would have fit.
    pub below: u64,
    /// Selected plans that were dropped at entry because the table changed.
    pub rejected: u64,
    /// Entries while the system was suspended to idle.
    pub s2idle_usage: u64,
    /// The time spent in those, in microseconds.
    pub s2idle_time_us: u64,
    /// `CPUIDLE_STATE_DISABLED_BY_USER`.
    pub disabled: bool,
}

/// Build this CPU's idle table now, as its next idle would.
pub fn refresh_local_idle_states() {
    refresh_states(narf_lib::percpu::current_cpu());
}

/// `cpu`'s idle table in selection order (POLL first) with each state's
/// accounting; `None` until that CPU has built its table.
pub fn idle_state_usage(cpu: usize) -> Option<alloc::vec::Vec<IdleStateUsage>> {
    let current = CPUS.get(cpu)?.0.lock();
    if current.generation == 0 || current.len == 0 {
        return None;
    }
    let poll = &POLL_ACCT[cpu];
    Some(
        (0..current.len)
            .map(|i| {
                let counters = current.counters[i];
                let mut row = IdleStateUsage {
                    state: current.states[i],
                    usage: counters.usage,
                    time_ns: counters.time_ns,
                    above: counters.above,
                    below: counters.below,
                    rejected: counters.rejected,
                    s2idle_usage: counters.s2idle_usage,
                    s2idle_time_us: counters.s2idle_time_us,
                    disabled: !current.enabled(i),
                };
                if i == 0 {
                    // POLL's target residency is 0: it is never `above`.
                    row.usage = poll.usage.load(Ordering::Relaxed);
                    row.time_ns = narf_time::cycles_to_ns(poll.time_cycles.load(Ordering::Relaxed));
                    row.above = 0;
                    row.below = poll.below.load(Ordering::Relaxed);
                }
                row
            })
            .collect(),
    )
}

/// Disable or re-enable the state at `index` of `cpu`'s table for idle
/// selection (`/sys/devices/system/cpu/cpuN/cpuidle/stateK/disable`).
pub fn set_idle_state_disabled(
    cap: &Cap<Power, Grant>,
    cpu: usize,
    index: usize,
    disabled: bool,
) -> Result<(), PowerError> {
    cap.check_live()?;
    let mut current = CPUS.get(cpu).ok_or(PowerError::NoMatchingState)?.0.lock();
    if index >= current.len {
        return Err(PowerError::NoMatchingState);
    }
    if disabled {
        current.disabled |= 1 << index;
    } else {
        current.disabled &= !(1 << index);
    }
    POLL_ACCT[cpu]
        .below_cycles
        .store(current.poll_below_cycles(), Ordering::Relaxed);
    Ok(())
}

pub(super) fn reset() {
    FIRMWARE.lock().clear();
    for cpu in &CPUS {
        *cpu.0.lock() = CpuIdle::new();
    }
    for poll in &POLL_ACCT {
        poll.usage.store(0, Ordering::Relaxed);
        poll.time_cycles.store(0, Ordering::Relaxed);
        poll.below.store(0, Ordering::Relaxed);
        poll.below_cycles.store(u64::MAX, Ordering::Relaxed);
    }
    STATE_GENERATION.fetch_add(1, Ordering::Release);
}

impl From<CState> for IdleState {
    fn from(state: CState) -> Self {
        Self {
            id: state.id,
            exit_latency_us: state.exit_latency_us,
            target_residency_us: state.target_residency_us,
            entry: IdleEntry::Callback(state.entry),
        }
    }
}

#[cfg(feature = "kernel-test")]
fn idle_rejects_remote_capability_discovery() -> narf_kernel_test::TestResult {
    super::init();
    // Not one that is online: it fills its cache itself when it goes idle.
    let Some(peer) = (0..MAX_CPUS)
        .rev()
        .find(|&cpu| cpu != narf_lib::percpu::current_cpu() && CPUS[cpu].0.lock().generation == 0)
    else {
        return narf_kernel_test::TestResult::Skip("every CPU has been idle");
    };
    let _ = prepare_idle(IdleHints {
        cpu: peer,
        now_cycles: 0,
        next_deadline_cycles: None,
    });
    if CPUS[peer].0.lock().generation != 0 {
        return narf_kernel_test::TestResult::Fail(
            "local CPUID populated a remote CPU's state cache",
        );
    }
    narf_kernel_test::TestResult::Pass
}
#[cfg(feature = "kernel-test")]
narf_kernel_test::kernel_test_in!("power/idle", idle_rejects_remote_capability_discovery);
