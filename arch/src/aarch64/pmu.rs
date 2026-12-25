// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: 2012 ARM Limited
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for this file (Linux 7.3, GPL-2.0-only):
// - drivers/perf/arm_pmuv3.c, drivers/perf/arm_pmu.c,
//   arch/arm64/include/asm/arm_pmuv3.h
//   Original author: Will Deacon <will.deacon@arm.com>
// Rewritten in Rust for NARF, 2026-12-24.
// Linux kernel credits: see LICENSES.md.

//! Arm PMUv3 counters.
//!
//! One [`ArmPmu`] is registered for each type of CPU, as Linux registers one
//! `struct arm_pmu`, and each CPU of it has a [`CpuPmu`] with the state of its
//! counters. An event gets a counter of the CPU it is scheduled on
//! ([`alloc`]), and the counter runs from there: every counter, sampling or
//! not, is started below its overflow with its interrupt on
//! ([`CpuPmu::set_period`]), and the interrupt adds what it counted to a 64-bit
//! count and starts it again ([`handle_irq`]). A counter that wraps loses
//! nothing, and an interrupt touches only the counters that overflowed.
//!
//! What happens to an overflow is up to the perf core ([`OverflowClient`]): it
//! counts the event's interrupts, throttles it, moves its period and records
//! the sample, with the functions of [`sampling`], while the counters stand
//! still.
//!
//! A CPU's registers are only ever touched on that CPU with interrupts
//! masked. The functions that take a [`Counter`] may be called on any CPU
//! unless they say otherwise; for a counter of another CPU they run there
//! through [`narf_lib::smp_call`], as Linux does from `perf_event_read` and
//! `event_function_call`. A [`Counter`] that was released is recognised by its
//! serial number, so a stale one changes nothing.

use alloc::boxed::Box;
use alloc::string::String;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, AtomicU64, Ordering};

use narf_lib::cpumask::CpuMask;
use narf_lib::percpu::{current_cpu, MAX_CPUS};
use narf_lib::perf_pmu::MuxInterval;
use narf_lib::sync::{without_interrupts, IrqSafeSpinLock};

pub use super::pmu_events::CYCLE_IDX;
use super::pmu_events::{
    event_config, CacheMap, EventAttr, EventConfig, MapError, PmuCaps, CHAIN, INCLUDE_EL2,
};
use super::{cpu, cpu_facts, sysreg};

#[path = "pmu_sampling.rs"]
pub mod sampling;

/// Counters a CPU can have, by number: the event counters 0..31 and the cycle
/// counter, [`CYCLE_IDX`]. The bit of a counter in the masks here is the one it
/// has in the PMU's registers.
pub const MAX_COUNTERS: usize = 32;

/// `ARMV8_PMU_PMCR_E`: enable the counters.
const PMCR_E: u64 = 1 << 0;
/// `ARMV8_PMU_PMCR_P` and `_C`: reset the event counters, the cycle counter.
const PMCR_P: u64 = 1 << 1;
const PMCR_C: u64 = 1 << 2;
/// `ARMV8_PMU_PMCR_LC`: the cycle counter overflows at 64 bits.
const PMCR_LC: u64 = 1 << 6;
/// `ARMV8_PMU_PMCR_LP`: the event counters do too (PMUv3p5).
const PMCR_LP: u64 = 1 << 7;
/// `ARMV8_PMU_PMCR_MASK`: the writable bits.
const PMCR_MASK: u64 = 0xff;

/// `ARMV8_PMU_USERENR_CR` and `_ER`: EL0 may read the cycle counter, the event
/// counters.
const USERENR_CR: u64 = 1 << 2;
const USERENR_ER: u64 = 1 << 3;

const CYCLE_BIT: u64 = 1 << CYCLE_IDX;

/// `MIDR_NVIDIA_OLYMPUS`, the one model of `armv8pmu_avoid_pmccntr_cpus`.
const MIDR_NVIDIA_OLYMPUS: u32 = cpu_facts::midr_model(0x4e, 0x010);

/// Why an operation on a counter did nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PmuError {
    /// This CPU has no registered PMU.
    NoPmu,
    /// `-EAGAIN`: other events have the counters.
    NoFreeCounter,
    /// The counter was released, or it is another CPU's where only the CPU's
    /// own will do.
    Stale,
    /// The counter's CPU did not take the call.
    Unreachable,
}

/// One PMU: the counters of the CPUs of one type (`struct arm_pmu`).
#[derive(Debug)]
pub struct ArmPmu {
    /// Its directory in `/sys/bus/event_source/devices`.
    pub name: String,
    /// `pmu->type`.
    pub type_: u32,
    /// `supported_cpus`.
    pub cpus: CpuMask,
    /// No `PERF_PMU_CAP_NO_INTERRUPT`: its events can sample.
    pub has_irq: bool,
    pub caps: PmuCaps,
    /// `hrtimer_interval_ms`.
    pub mux_interval: MuxInterval,
    cache_map: CacheMap,
}

impl ArmPmu {
    /// `armpmu_event_init`, for an event that the CPU filter accepts.
    pub fn event_config(&self, attr: &EventAttr) -> Result<EventConfig, MapError> {
        event_config(&self.caps, self.cache_map, attr)
    }
}

/// What firmware says of a PMU, for [`register`].
#[derive(Clone, Debug)]
pub struct PmuDesc {
    pub name: String,
    pub cpus: CpuMask,
    pub has_irq: bool,
    pub cache_map: CacheMap,
}

/// PMU types this kernel can register (`pmu_idr`).
const MAX_PMUS: usize = 16;
/// The type of the first PMU: above `PERF_TYPE_MAX` (6), with room for the PMUs
/// that are not a CPU's, whose types follow that one.
const FIRST_TYPE: u32 = 32;
static PMUS: [AtomicPtr<ArmPmu>; MAX_PMUS] =
    [const { AtomicPtr::new(core::ptr::null_mut()) }; MAX_PMUS];
/// Serialises [`register`].
static REGISTER: IrqSafeSpinLock<()> = IrqSafeSpinLock::new(());

/// `hw_events` of each CPU, allocated when its PMU is registered and never
/// freed.
static CPU_PMUS: [AtomicPtr<CpuPmu>; MAX_CPUS] =
    [const { AtomicPtr::new(core::ptr::null_mut()) }; MAX_CPUS];

/// `sysctl_perf_user_access` (`kernel.perf_user_access`).
static USER_ACCESS: AtomicBool = AtomicBool::new(false);

const OWNED: u32 = 1 << 0;
/// `ARMPMU_EVT_64BIT`.
const LONG: u32 = 1 << 1;
/// `armv8pmu_event_is_chained`: the low half is the counter below.
const CHAINED: u32 = 1 << 2;
/// `armv8pmu_event_needs_bias`: a 64-bit counter that has to overflow at 32
/// bits, so its upper half is kept all ones.
const BIASED: u32 = 1 << 3;
/// `is_sampling_event`.
const SAMPLING: u32 = 1 << 4;
/// `PERF_EVENT_FLAG_USER_READ_CNT`.
const USER: u32 = 1 << 5;
/// `!(hwc->state & PERF_HES_STOPPED)`.
const RUNNING: u32 = 1 << 6;
/// `kvm_pmu_counter_deferred`: never enabled.
const DEFERRED: u32 = 1 << 7;
/// [`cpu_pm_enter`] stopped the counter.
const SUSPENDED: u32 = 1 << 8;
/// [`stop`] stopped the counter for its event to leave it: only [`start`] lets
/// it run again, and not the end of a throttle.
const LEAVING: u32 = 1 << 9;

/// `arm_pmu_event_max_period`.
const fn max_period(flags: u32) -> u64 {
    if flags & LONG != 0 {
        u64::MAX
    } else {
        u32::MAX as u64
    }
}

/// `armv8pmu_event_cnten_mask`.
const fn counter_mask(idx: u8, flags: u32) -> u64 {
    let mask = 1u64 << idx;
    if flags & CHAINED != 0 {
        mask | (mask >> 1)
    } else {
        mask
    }
}

/// `armpmu_event_set_period` without its registers: the period left once the
/// one that just ended is taken off, the distance to program, and whether a
/// period ended.
pub(crate) fn next_period(left: i64, period: i64, max_period: u64) -> (i64, u64, bool) {
    let mut left = left;
    let mut ended = false;
    if left <= -period {
        left = period;
        ended = true;
    }
    if left <= 0 {
        left += period;
        ended = true;
    }
    // "Limit the maximum period to prevent the counter value from overtaking
    // the one we are about to program."
    (left, (left as u64).min(max_period >> 1), ended)
}

/// Where an event is in its period (`struct hw_perf_event`): what a counter
/// starts with, and what the event takes along when it leaves the counter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SamplePeriod {
    /// `hwc->sample_period`, 0 for an event that only counts.
    pub period: u64,
    /// `hwc->period_left`: nothing or less, and the next period begins with the
    /// start of the counter.
    pub left: i64,
    /// `hwc->last_period`: the period that is running.
    pub last: u64,
}

impl SamplePeriod {
    /// An event that does not sample.
    pub const COUNTING: Self = Self::new(0);

    /// The start of a whole period.
    pub const fn new(period: u64) -> Self {
        Self {
            period,
            left: period as i64,
            last: period,
        }
    }
}

/// The state of one counter (`struct hw_perf_event` of the event it counts).
/// Written on its CPU with interrupts masked; other CPUs only read it.
struct CounterState {
    /// Changes with every owner, so that an old [`Counter`] is not taken for
    /// the present one.
    serial: AtomicU32,
    flags: AtomicU32,
    /// `hwc->config_base`.
    config: AtomicU64,
    /// `hwc->prev_count`.
    prev: AtomicU64,
    /// What the event counted since it got the counter.
    count: AtomicU64,
    /// `hwc->period_left`, signed.
    left: AtomicU64,
    /// `hwc->sample_period`.
    period: AtomicU64,
    /// `hwc->last_period`.
    last_period: AtomicU64,
    /// `count` less what EL0 reads in the counter: `userpg->offset`'s part of
    /// it. Changes only when the counter is programmed.
    user_base: AtomicU64,
}

impl CounterState {
    const fn new() -> Self {
        Self {
            serial: AtomicU32::new(0),
            flags: AtomicU32::new(0),
            config: AtomicU64::new(0),
            prev: AtomicU64::new(0),
            count: AtomicU64::new(0),
            left: AtomicU64::new(0),
            period: AtomicU64::new(0),
            last_period: AtomicU64::new(0),
            user_base: AtomicU64::new(0),
        }
    }
}

/// The counters of one CPU (`struct pmu_hw_events`). The methods that touch
/// registers run on that CPU with interrupts masked.
struct CpuPmu {
    pmu: &'static ArmPmu,
    /// `used_mask`. Taken on its own CPU, given back from any.
    used: AtomicU64,
    /// Counters whose event EL0 may read (`ctx->nr_user`, of the events that
    /// have a counter here).
    users: AtomicU32,
    /// EL0 has access now.
    user_access: AtomicBool,
    /// A counter that EL0 reads was programmed anew, and the user page of its
    /// event does not have that yet ([`take_user_pages`]).
    user_pages: AtomicBool,
    counters: [CounterState; MAX_COUNTERS],
}

impl CpuPmu {
    fn new(pmu: &'static ArmPmu) -> Self {
        Self {
            pmu,
            used: AtomicU64::new(0),
            users: AtomicU32::new(0),
            user_access: AtomicBool::new(false),
            user_pages: AtomicBool::new(false),
            counters: [const { CounterState::new() }; MAX_COUNTERS],
        }
    }

    /// The state of counter `idx` while it belongs to the owner `serial`.
    fn owned(&self, idx: u8, serial: u32) -> Option<&CounterState> {
        let state = self.counters.get(idx as usize)?;
        (state.serial.load(Ordering::Acquire) == serial
            && state.flags.load(Ordering::Acquire) & OWNED != 0)
            .then_some(state)
    }

    /// `armv8pmu_read_counter`.
    fn read_counter(&self, idx: u8, flags: u32) -> u64 {
        let value = if idx == CYCLE_IDX {
            // SAFETY: a CpuPmu exists only for a CPU with a PMUv3, at EL1.
            unsafe { sysreg::read_pmccntr_el0() }
        } else if flags & CHAINED != 0 {
            // The low half may carry into the high one between two reads.
            let mut high = read_event_counter(idx);
            loop {
                let low = read_event_counter(idx - 1);
                let again = read_event_counter(idx);
                if again == high {
                    break (high << 32) | (low & 0xffff_ffff);
                }
                high = again;
            }
        } else {
            read_event_counter(idx)
        };
        if flags & BIASED != 0 {
            value & 0xffff_ffff
        } else {
            value
        }
    }

    /// `armv8pmu_write_counter`.
    fn write_counter(&self, idx: u8, flags: u32, value: u64) {
        let value = if flags & BIASED != 0 {
            value | 0xffff_ffff_0000_0000
        } else {
            value
        };
        if idx == CYCLE_IDX {
            // SAFETY: as in `read_counter`.
            unsafe { sysreg::write_pmccntr_el0(value) };
        } else if flags & CHAINED != 0 {
            write_event_counter(idx, value >> 32);
            write_event_counter(idx - 1, value & 0xffff_ffff);
        } else {
            write_event_counter(idx, value);
        }
    }

    /// `armv8pmu_write_event_type`: "For chained events, the low counter is
    /// programmed to count the event of interest and the high counter is
    /// programmed with CHAIN event code with filters set to count at all ELs."
    fn write_event_type(&self, idx: u8, flags: u32, config: u64) {
        if idx == CYCLE_IDX {
            // SAFETY: as in `read_counter`.
            unsafe { sysreg::write_pmccfiltr_el0(config) };
        } else if flags & CHAINED != 0 {
            write_event_counter_type(idx - 1, config);
            write_event_counter_type(idx, u64::from(CHAIN) | INCLUDE_EL2);
        } else {
            write_event_counter_type(idx, config);
        }
    }

    /// `armpmu_event_update`.
    fn update(&self, idx: u8) {
        let state = &self.counters[idx as usize];
        let flags = state.flags.load(Ordering::Relaxed);
        let now = self.read_counter(idx, flags);
        let delta = now.wrapping_sub(state.prev.load(Ordering::Relaxed)) & max_period(flags);
        state.prev.store(now, Ordering::Relaxed);
        let count = state.count.load(Ordering::Relaxed);
        state
            .count
            .store(count.wrapping_add(delta), Ordering::Release);
        let left = state.left.load(Ordering::Relaxed);
        state
            .left
            .store(left.wrapping_sub(delta), Ordering::Relaxed);
    }

    /// `armpmu_event_set_period`: program the counter to overflow when the
    /// period is over. Whether one has just ended.
    fn set_period(&self, idx: u8) -> bool {
        let state = &self.counters[idx as usize];
        let flags = state.flags.load(Ordering::Relaxed);
        let period = state.period.load(Ordering::Acquire);
        let (left, distance, ended) = next_period(
            state.left.load(Ordering::Relaxed) as i64,
            period as i64,
            max_period(flags),
        );
        state.left.store(left as u64, Ordering::Relaxed);
        if ended {
            state.last_period.store(period, Ordering::Relaxed);
        }
        let start = 0u64.wrapping_sub(distance);
        state.prev.store(start, Ordering::Relaxed);
        self.write_counter(idx, flags, start & max_period(flags));
        // `perf_event_update_userpage`: offset = count - prev_count.
        let count = state.count.load(Ordering::Relaxed);
        state
            .user_base
            .store(count.wrapping_sub(start), Ordering::Release);
        ended
    }

    /// `armpmu_start`. The PMU itself is on or off as it was.
    fn start(&self, idx: u8) {
        let state = &self.counters[idx as usize];
        self.set_period(idx);
        // armv8pmu_enable_event.
        let flags = state.flags.fetch_or(RUNNING, Ordering::AcqRel);
        self.write_event_type(idx, flags, state.config.load(Ordering::Relaxed));
        // SAFETY: as in `read_counter`; the counter is this event's.
        unsafe {
            sysreg::write_pmintenset_el1(1u64 << idx);
            if flags & DEFERRED == 0 {
                sysreg::write_pmcntenset_el0(counter_mask(idx, flags));
            }
        }
    }

    /// `armpmu_stop`.
    fn stop(&self, idx: u8) {
        let state = &self.counters[idx as usize];
        let flags = state.flags.load(Ordering::Relaxed);
        if flags & RUNNING == 0 {
            return;
        }
        disable_counters(counter_mask(idx, flags));
        self.update(idx);
        state.flags.fetch_and(!RUNNING, Ordering::AcqRel);
    }

    /// A counter with these `flags` was programmed anew, and not by [`start`],
    /// whose caller brings the user page of the event up to date.
    fn programmed(&self, flags: u32) {
        if flags & USER != 0 {
            self.user_pages.store(true, Ordering::Release);
        }
    }

    /// `armv8pmu_stop`: every counter stands still. Whether they ran.
    fn stop_all(&self) -> bool {
        // SAFETY: as in `read_counter`.
        unsafe {
            let pmcr = sysreg::read_pmcr_el0();
            write_pmcr(pmcr & !PMCR_E);
            pmcr & PMCR_E != 0
        }
    }

    /// `armv8pmu_start`: let the counters run, with EL0's access as the events
    /// here have it.
    fn resume_all(&self) {
        self.set_user_access();
        // SAFETY: as in `read_counter`.
        unsafe { write_pmcr(sysreg::read_pmcr_el0() | PMCR_E) };
    }

    /// `armv8pmu_enable_user_access` or `armv8pmu_disable_user_access`.
    fn set_user_access(&self) {
        if !USER_ACCESS.load(Ordering::Acquire) || self.users.load(Ordering::Acquire) == 0 {
            if self.user_access.swap(false, Ordering::AcqRel) {
                // SAFETY: as in `read_counter`.
                unsafe { sysreg::write_pmuserenr_el0(0) };
            }
            return;
        }
        // "Clear any unused counters to avoid leaking their contents".
        let unused = self.pmu.caps.counter_mask() & !self.used.load(Ordering::Acquire);
        for idx in (0..MAX_COUNTERS as u8).filter(|idx| unused & (1u64 << idx) != 0) {
            self.write_counter(idx, 0, 0);
        }
        let mut userenr = USERENR_ER;
        if !self.pmu.caps.avoid_pmccntr {
            userenr |= USERENR_CR;
        }
        self.user_access.store(true, Ordering::Release);
        // SAFETY: as in `read_counter`.
        unsafe { sysreg::write_pmuserenr_el0(userenr) };
    }

    /// `armv8pmu_clear_event_idx`: the counter is nobody's any more. Touches no
    /// register.
    fn give_back(&self, idx: u8) {
        let flags = self.counters[idx as usize].flags.swap(0, Ordering::AcqRel);
        if flags & OWNED == 0 {
            return;
        }
        if flags & USER != 0 {
            self.users.fetch_sub(1, Ordering::AcqRel);
        }
        self.used
            .fetch_and(!counter_mask(idx, flags), Ordering::AcqRel);
    }

    /// What `perf_pmu_disable` and `perf_pmu_enable` leave behind once an event
    /// gave its counter back: "if (enabled) armpmu->start(armpmu)", and a PMU
    /// without events stays off.
    fn settle(&self) {
        if self.used.load(Ordering::Acquire) == 0 {
            self.stop_all();
        }
        self.set_user_access();
    }
}

/// `armv8pmu_pmcr_write`.
///
/// # Safety
/// EL1, on a CPU with a PMUv3.
unsafe fn write_pmcr(value: u64) {
    // SAFETY: the caller's contract.
    unsafe { sysreg::write_pmcr_el0(value & PMCR_MASK) };
}

/// `armv8pmu_read_evcntr`. The selector is this CPU's and interrupts are
/// masked, so nothing selects another counter in between.
fn read_event_counter(idx: u8) -> u64 {
    // SAFETY: the callers are CpuPmu methods: EL1, on a CPU with this counter.
    unsafe {
        sysreg::write_pmselr_el0(u64::from(idx));
        sysreg::read_pmxevcntr_el0()
    }
}

/// `armv8pmu_write_evcntr`.
fn write_event_counter(idx: u8, value: u64) {
    // SAFETY: as in `read_event_counter`.
    unsafe {
        sysreg::write_pmselr_el0(u64::from(idx));
        sysreg::write_pmxevcntr_el0(value);
    }
}

/// `armv8pmu_write_evtype`.
fn write_event_counter_type(idx: u8, value: u64) {
    // SAFETY: as in `read_event_counter`.
    unsafe {
        sysreg::write_pmselr_el0(u64::from(idx));
        sysreg::write_pmxevtyper_el0(value);
    }
}

/// `armv8pmu_disable_counter` and `armv8pmu_disable_intens`: stop the counters,
/// their interrupts, and one that is pending.
fn disable_counters(mask: u64) {
    // SAFETY: the callers run at EL1 on a CPU with a PMUv3.
    unsafe {
        sysreg::write_pmcntenclr_el0(mask);
        sysreg::write_pmintenclr_el1(mask);
        sysreg::write_pmovsclr_el0(mask);
    }
}

/// `pmuv3_implemented` for this CPU.
pub fn available() -> bool {
    let version = pmu_version();
    version != 0 && version != 0xf
}

/// `read_pmuver`.
fn pmu_version() -> u8 {
    // SAFETY: ID_AA64DFR0_EL1 is an EL1 feature-identification register.
    ((unsafe { sysreg::read_id_aa64dfr0_el1() } >> 8) & 0xf) as u8
}

/// `armv8pmu_reset` for this CPU: "The counter and interrupt enable registers
/// are unknown at reset", and so is the overflow status. Runs on every CPU
/// that comes up, before its PMU interrupt is enabled, and takes away what
/// access EL0 had.
pub fn reset_current_cpu() {
    if !available() {
        return;
    }
    without_interrupts(|| {
        // SAFETY: the CPU has a PMUv3 and this is EL1.
        let counters = (unsafe { sysreg::read_pmcr_el0() } >> 11) & 0x1f;
        disable_counters(((1u64 << counters) - 1) | CYCLE_BIT);
        let mut pmcr = PMCR_P | PMCR_C | PMCR_LC;
        // "Enable long event counter support where available".
        if pmu_version() >= 6 {
            pmcr |= PMCR_LP;
        }
        // SAFETY: as above.
        unsafe {
            write_pmcr(pmcr);
            // `reset_pmuserenr_el0` of __cpu_setup and cpu_do_resume.
            sysreg::write_pmuserenr_el0(0);
        }
    });
}

/// What [`probe_here`] found.
#[derive(Clone, Copy, Debug, Default)]
struct Probe {
    caps: PmuCaps,
    /// `MPIDR_EL1.MT`: affinity level 0 numbers threads.
    threads: bool,
}

/// `__armv8pmu_probe_pmu` on this CPU, into the [`Probe`] at `out`.
fn probe_here(out: u64) -> u64 {
    if !available() {
        return 0;
    }
    let (midr, mpidr): (u64, u64);
    // SAFETY: identification registers, readable at EL1.
    unsafe {
        core::arch::asm!("mrs {}, midr_el1", out(reg) midr, options(nomem, nostack));
        core::arch::asm!("mrs {}, mpidr_el1", out(reg) mpidr, options(nomem, nostack));
    }
    let pmuver = pmu_version();
    // SAFETY: the CPU has a PMUv3; PMMIR_EL1 is read from PMUv3p4 on.
    let (pmcr, pmceid0, pmceid1, pmmir) = unsafe {
        (
            sysreg::read_pmcr_el0(),
            sysreg::read_pmceid0_el0(),
            sysreg::read_pmceid1_el0(),
            if pmuver >= 5 {
                sysreg::read_pmmir_el1()
            } else {
                0
            },
        )
    };
    let (pmceid, pmceid_ext) = PmuCaps::split_pmceid(pmceid0, pmceid1);
    let probe = Probe {
        caps: PmuCaps {
            pmuver,
            counters: ((pmcr >> 11) & 0x1f) as u8,
            pmceid,
            pmceid_ext,
            pmmir: pmmir as u32,
            avoid_pmccntr: midr as u32 & cpu_facts::MIDR_CPU_MODEL_MASK == MIDR_NVIDIA_OLYMPUS,
        },
        threads: mpidr & (1 << 24) != 0,
    };
    // SAFETY: `register` passes a pointer to a `Probe` of its own and waits
    // for this call, which runs at most once.
    unsafe { (out as *mut Probe).write(probe) };
    1
}

/// `topology_core_has_smt`: another CPU is a thread of the core of `cpu`,
/// whose MPIDR numbers threads.
fn core_has_smt(cpu: usize) -> bool {
    let core = |cpu: u32| cpu::mpidr_aff_of(cpu).map(|aff| aff >> 8);
    let own = core(cpu as u32);
    own.is_some()
        && (0..narf_lib::smp::cpu_count()).any(|other| other as usize != cpu && core(other) == own)
}

/// `armpmu_register` with the probe of `armv8_pmu_init`: one of the CPUs says
/// what the PMU can do. `None` when none of them has a PMUv3 (`-ENODEV`), when
/// it cannot be asked, or when no more PMUs fit. Runs in task or boot context,
/// after the secondary CPUs are up.
pub fn register(desc: PmuDesc) -> Option<&'static ArmPmu> {
    // smp_call_function_any.
    let (probed_on, probe) = desc.cpus.iter().find_map(|cpu| {
        let mut probe = Probe::default();
        let out = core::ptr::addr_of_mut!(probe) as u64;
        // A call that times out has not run and never will.
        (narf_lib::smp_call::call_on_cpu(cpu as u32, probe_here, out) == Ok(1))
            .then_some((cpu, probe))
    })?;
    let mut caps = probe.caps;
    // "On SMT CPUs, the PMCCNTR_EL0 increments from the processor clock rather
    // than the PE clock [...] So don't use it on SMT cores."
    caps.avoid_pmccntr |= probe.threads && core_has_smt(probed_on);

    let _register = REGISTER.lock();
    let index = PMUS
        .iter()
        .position(|pmu| pmu.load(Ordering::Acquire).is_null())?;
    let pmu: &'static ArmPmu = Box::leak(Box::new(ArmPmu {
        name: desc.name,
        type_: FIRST_TYPE + index as u32,
        cpus: desc.cpus,
        has_irq: desc.has_irq,
        caps,
        mux_interval: MuxInterval::new(),
        cache_map: desc.cache_map,
    }));
    for cpu in desc.cpus.iter() {
        let slot = &CPU_PMUS[cpu];
        if slot.load(Ordering::Acquire).is_null() {
            slot.store(Box::leak(Box::new(CpuPmu::new(pmu))), Ordering::Release);
        }
    }
    PMUS[index].store(core::ptr::from_ref(pmu).cast_mut(), Ordering::Release);
    Some(pmu)
}

/// The registered PMUs, in the order they were registered.
pub fn pmus() -> impl DoubleEndedIterator<Item = &'static ArmPmu> {
    PMUS.iter().filter_map(|pmu| {
        // SAFETY: a non-null entry was leaked by `register`.
        unsafe { pmu.load(Ordering::Acquire).as_ref() }
    })
}

/// The PMU of type `type_` (`idr_find(&pmu_idr, type)`).
pub fn pmu_by_type(type_: u32) -> Option<&'static ArmPmu> {
    pmus().find(|pmu| pmu.type_ == type_)
}

fn cpu_pmu(cpu: usize) -> Option<&'static CpuPmu> {
    let pmu = CPU_PMUS.get(cpu)?.load(Ordering::Acquire);
    // SAFETY: a non-null entry was leaked by `register`.
    unsafe { pmu.as_ref() }
}

/// A counter an event has on one CPU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Counter {
    /// The CPU it counts on.
    pub cpu: u16,
    /// `hwc->idx`.
    pub idx: u8,
    serial: u32,
}

impl Counter {
    /// The counter's place among those of its CPU, for [`sampling`].
    pub const fn sample_slot(&self) -> usize {
        self.idx as usize
    }

    fn state(&self) -> Option<(&'static CpuPmu, &'static CounterState)> {
        let pmu = cpu_pmu(self.cpu as usize)?;
        Some((pmu, pmu.owned(self.idx, self.serial)?))
    }
}

/// `armv8pmu_get_event_idx` on the current CPU: a stopped counter for `config`,
/// or `NoFreeCounter`. The event's PMU must be this CPU's.
pub fn alloc(config: &EventConfig) -> Result<Counter, PmuError> {
    without_interrupts(|| {
        let cpu = current_cpu();
        let pmu = cpu_pmu(cpu).ok_or(PmuError::NoPmu)?;
        let mut used = pmu.used.load(Ordering::Acquire);
        let idx = loop {
            let mut taken = used;
            let idx = pmu
                .pmu
                .caps
                .get_event_idx(&mut taken, config)
                .ok_or(PmuError::NoFreeCounter)?;
            match pmu
                .used
                .compare_exchange(used, taken, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => break idx,
                Err(now) => used = now,
            }
        };
        let cycle = idx == CYCLE_IDX;
        let long_counter = cycle || pmu.pmu.caps.has_long_event();
        let mut flags = OWNED;
        for (set, flag) in [
            (config.long, LONG),
            (!cycle && pmu.pmu.caps.is_chained(config), CHAINED),
            (!config.long && long_counter, BIASED),
            (config.user_read, USER),
            (config.deferred, DEFERRED),
        ] {
            if set {
                flags |= flag;
            }
        }
        // "The newly-allocated counter should be empty".
        disable_counters(counter_mask(idx, flags));
        let state = &pmu.counters[idx as usize];
        let serial = state.serial.load(Ordering::Relaxed).wrapping_add(1);
        state.config.store(config.config_base, Ordering::Relaxed);
        state.count.store(0, Ordering::Relaxed);
        state.user_base.store(0, Ordering::Relaxed);
        state.serial.store(serial, Ordering::Release);
        state.flags.store(flags, Ordering::Release);
        if config.user_read {
            pmu.users.fetch_add(1, Ordering::AcqRel);
        }
        Ok(Counter {
            cpu: cpu as u16,
            idx,
            serial,
        })
    })
}

/// `armpmu_start` of a counter of the current CPU, for an event that is where
/// `period` says. A counting event has a period too, half of what the counter
/// holds: "That way, the new counter value is far less likely to overtake the
/// previous one".
pub fn start(counter: &Counter, period: SamplePeriod) -> Result<(), PmuError> {
    without_interrupts(|| {
        let (pmu, state) = counter.state().ok_or(PmuError::Stale)?;
        if current_cpu() != counter.cpu as usize {
            return Err(PmuError::Stale);
        }
        let flags = state.flags.fetch_and(!LEAVING, Ordering::AcqRel);
        let period = if period.period == 0 {
            SamplePeriod::new(max_period(flags) >> 1)
        } else {
            state.flags.fetch_or(SAMPLING, Ordering::AcqRel);
            SamplePeriod {
                period: valid_period(period.period),
                ..period
            }
        };
        state.left.store(period.left as u64, Ordering::Relaxed);
        state.period.store(period.period, Ordering::Release);
        state.last_period.store(period.last, Ordering::Relaxed);
        pmu.start(counter.idx);
        pmu.resume_all();
        Ok(())
    })
}

/// A period as `perf_event_open` accepts it: 1 up to 2^63 - 1.
fn valid_period(period: u64) -> u64 {
    period.clamp(1, i64::MAX as u64)
}

/// What [`run_op`] does with a counter.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Op {
    Update = 0,
    Stop = 1,
    /// `armpmu_del`.
    Release = 2,
    /// [`CpuPmu::settle`]; names no counter.
    Settle = 3,
}

/// Run `op` on the CPU and counter of `counter`. Interrupt context there, on
/// top of whatever that CPU was doing: no locks, no allocation.
fn run_op(arg: u64) -> u64 {
    let (op, idx, serial) = ((arg >> 40) as u8, (arg >> 32) as u8, arg as u32);
    let Some(pmu) = cpu_pmu(current_cpu()) else {
        return 0;
    };
    if op == Op::Settle as u8 {
        pmu.settle();
        return 1;
    }
    let Some(state) = pmu.owned(idx, serial) else {
        return 0;
    };
    if op == Op::Update as u8 {
        if state.flags.load(Ordering::Relaxed) & RUNNING != 0 {
            pmu.update(idx);
        }
    } else {
        pmu.stop(idx);
        state.flags.fetch_or(LEAVING, Ordering::AcqRel);
        if op == Op::Release as u8 {
            pmu.give_back(idx);
            pmu.settle();
        }
    }
    1
}

fn call(cpu: usize, op: Op, idx: u8, serial: u32) -> Result<(), PmuError> {
    let arg = ((op as u64) << 40) | (u64::from(idx) << 32) | u64::from(serial);
    // The CPU is stable while interrupts are masked. Not through
    // `call_on_cpu`, which wants the CPU marked online.
    let done = match without_interrupts(|| (current_cpu() == cpu).then(|| run_op(arg))) {
        Some(done) => done,
        None => narf_lib::smp_call::call_on_cpu(cpu as u32, run_op, arg)
            .map_err(|_| PmuError::Unreachable)?,
    };
    if done == 0 {
        Err(PmuError::Stale)
    } else {
        Ok(())
    }
}

/// `armpmu_read`: bring the count of the counter up to date.
pub fn update(counter: &Counter) -> Result<(), PmuError> {
    call(
        counter.cpu as usize,
        Op::Update,
        counter.idx,
        counter.serial,
    )
}

/// What the event counted since [`alloc`], as of the last [`update`], [`stop`]
/// or interrupt of the counter. 0 for a released counter.
pub fn count(counter: &Counter) -> u64 {
    counter
        .state()
        .map_or(0, |(_, state)| state.count.load(Ordering::Acquire))
}

/// [`count`] less what EL0 reads in the counter, sign-extended from the width
/// the event overflows at: the counter's part of `userpg->offset`.
pub fn user_base(counter: &Counter) -> u64 {
    counter
        .state()
        .map_or(0, |(_, state)| state.user_base.load(Ordering::Acquire))
}

/// Where the event of a stopped counter is in its period. `None` for a released
/// counter.
pub fn sampling_state(counter: &Counter) -> Option<SamplePeriod> {
    let (_, state) = counter.state()?;
    Some(SamplePeriod {
        period: state.period.load(Ordering::Acquire),
        left: state.left.load(Ordering::Acquire) as i64,
        last: state.last_period.load(Ordering::Acquire),
    })
}

/// `armpmu_stop` as part of `armpmu_del`: the counter keeps its count and its
/// period, for its event to take along. It stands still until [`start`].
pub fn stop(counter: &Counter) -> Result<(), PmuError> {
    let (_, state) = counter.state().ok_or(PmuError::Stale)?;
    if state.flags.load(Ordering::Acquire) & LEAVING != 0 {
        return Ok(());
    }
    call(counter.cpu as usize, Op::Stop, counter.idx, counter.serial)
}

/// `armpmu_del`: stop the counter and give it back, on its own CPU. When this
/// returns the counter is free there, the PMU of that CPU is off if it was the
/// last one in use, and EL0 has no access if it was the last one EL0 reads.
pub fn release(counter: Counter) {
    let released = call(
        counter.cpu as usize,
        Op::Release,
        counter.idx,
        counter.serial,
    );
    if released == Err(PmuError::Unreachable) {
        // The counter runs on without an owner, which the interrupt handler
        // ignores, until it is allocated again.
        without_interrupts(|| {
            if let Some((pmu, _)) = counter.state() {
                pmu.give_back(counter.idx);
            }
        });
    }
}

/// Turn the PMU of `cpu` off if no event has a counter there, and take EL0's
/// access away if it is to have none.
fn settle(cpu: usize) {
    let _ = call(cpu, Op::Settle, 0, 0);
}

/// What the PMU interrupt leaves to the perf core. The counters stand still
/// while either function runs.
pub trait OverflowClient {
    /// `perf_event_overflow`: the period `last_period` of the sampling event on
    /// the counter `slot` of this CPU ended, and the next one is programmed.
    fn overflow(&mut self, slot: usize, last_period: u64);
    /// The overflows of this interrupt have all been passed.
    fn deliver(&mut self);
}

/// `armv8pmu_handle_irq`: the PMU interrupt of this CPU. With the counters
/// stopped, "to prevent skews in group events", every counter that overflowed
/// is updated and programmed for its next period, and `client` gets those of
/// sampling events whose period ended. Whether a counter had overflowed
/// (`IRQ_HANDLED`).
///
/// The overflow of a counter nobody owns is acknowledged and otherwise
/// ignored: "Ignore if we don't have an event".
pub fn handle_irq(client: &mut impl OverflowClient) -> bool {
    if !available() {
        return false;
    }
    // armv8pmu_getreset_flags.
    // SAFETY: the CPU has a PMUv3 and this is its interrupt, at EL1.
    let overflowed = unsafe {
        let flags = sysreg::read_pmovsclr_el0();
        sysreg::write_pmovsclr_el0(flags);
        flags
    };
    if overflowed == 0 {
        return false;
    }
    let Some(pmu) = cpu_pmu(current_cpu()) else {
        return true;
    };
    pmu.stop_all();
    for (idx, state) in pmu.counters.iter().enumerate() {
        // The event may have been throttled with its group a moment ago, for
        // the overflow of another one: its own still counts.
        let flags = state.flags.load(Ordering::Acquire);
        if overflowed & (1u64 << idx) == 0 || flags & OWNED == 0 {
            continue;
        }
        pmu.update(idx as u8);
        let last_period = state.last_period.load(Ordering::Relaxed);
        let ended = pmu.set_period(idx as u8);
        pmu.programmed(flags);
        if ended && flags & SAMPLING != 0 {
            client.overflow(idx, last_period);
        }
    }
    client.deliver();
    if pmu.used.load(Ordering::Acquire) != 0 {
        pmu.resume_all();
    }
    true
}

/// Whether a counter of `cpu` that EL0 reads was programmed anew since
/// [`take_user_pages`], by the interrupt, the end of a throttle or a change of
/// its period.
pub fn user_pages_stale(cpu: usize) -> bool {
    cpu_pmu(cpu).is_some_and(|pmu| pmu.user_pages.load(Ordering::Acquire))
}

/// [`user_pages_stale`], for a caller that brings the pages of the events on
/// `cpu` up to date now.
pub fn take_user_pages(cpu: usize) -> bool {
    cpu_pmu(cpu).is_some_and(|pmu| pmu.user_pages.swap(false, Ordering::AcqRel))
}

/// The counters of `cpu` that events have (`used_mask`).
pub fn used_counters(cpu: usize) -> u64 {
    cpu_pmu(cpu).map_or(0, |pmu| pmu.used.load(Ordering::Acquire))
}

/// `cpu_pm_pmu_notify(CPU_PM_ENTER)`: this CPU is about to lose its registers.
/// No event may get a counter here until [`cpu_pm_exit`].
pub fn cpu_pm_enter() {
    without_interrupts(|| {
        let Some(pmu) = cpu_pmu(current_cpu()) else {
            return;
        };
        for (idx, state) in pmu.counters.iter().enumerate() {
            if state.flags.load(Ordering::Relaxed) & RUNNING != 0 {
                pmu.stop(idx as u8);
                state.flags.fetch_or(SUSPENDED, Ordering::AcqRel);
            }
        }
    });
}

/// `cpu_pm_pmu_notify(CPU_PM_EXIT)`: "Always reset the PMU registers on
/// power-up even if there are no events running", then go on with those that
/// were.
pub fn cpu_pm_exit() {
    without_interrupts(|| {
        reset_current_cpu();
        let Some(pmu) = cpu_pmu(current_cpu()) else {
            return;
        };
        for (idx, state) in pmu.counters.iter().enumerate() {
            let flags = state.flags.fetch_and(!SUSPENDED, Ordering::AcqRel);
            if flags & SUSPENDED != 0 {
                pmu.start(idx as u8);
                pmu.programmed(flags);
            }
        }
        if pmu.used.load(Ordering::Acquire) != 0 {
            pmu.resume_all();
        }
    });
}

/// `kernel.perf_user_access`.
pub fn user_access() -> bool {
    USER_ACCESS.load(Ordering::Acquire)
}

/// `armv8pmu_proc_user_access_handler`: an event gives access from the next
/// time it is scheduled in; taking it away is at once, on every CPU.
pub fn set_user_access(enabled: bool) {
    USER_ACCESS.store(enabled, Ordering::Release);
    if !enabled {
        // on_each_cpu: also where no access shows, because a CPU may be giving
        // it at this moment.
        for cpu in narf_lib::smp::online_bitmap().iter() {
            settle(cpu);
        }
    }
}
