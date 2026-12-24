// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Sampling counters: their periods, stopping and starting them, and the
//! overflow interrupt.
//!
//! Each counter of a CPU has here what Linux keeps in `struct hw_perf_event`
//! (`sample_period`, `period_left`, `last_period`, `prev_count`) and the count
//! it adds to `event->count`, as atomics indexed by
//! [`PmuCounter::sample_slot`]. Everything runs on the counter's own CPU: with
//! interrupts masked, or in the overflow interrupt, which is an NMI. So
//! nothing the interrupt calls takes a lock, and code that the interrupt can
//! land in either has the counter inactive meanwhile or uses a
//! read-modify-write.
//!
//! What happens to an overflow is up to the perf core ([`PmiClient`]): it
//! counts the event's interrupts, throttles it with [`stop_slot`], moves its
//! period with [`set_slot_period`] and records the sample. The counters stand
//! still while it does ([`handle_overflow_interrupt`]).
//!
//! # Linux references (GPL-2.0-or-later)
//!
//! - `arch/x86/events/core.c` — `x86_perf_event_set_period`,
//!   `x86_perf_event_update`, `x86_pmu_stop`, `x86_pmu_start`,
//!   `x86_pmu_handle_irq`.
//! - `arch/x86/events/intel/core.c` — `intel_pmu_handle_irq`,
//!   `handle_pmi_common`, `intel_pmu_reset`, the `limit_period` hooks.
//! - `arch/x86/events/amd/core.c` — `amd_pmu_v2_handle_irq`,
//!   `amd_pmu_handle_irq`, `amd_pmu_wait_on_overflow`.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use narf_lib::percpu::{current_cpu, MAX_CPUS};

use super::super::pmu_events::{PmuModel, INTEL_ARCH_EVENT_MASK, INTEL_PMC_IDX_FIXED};
use super::super::pmu_hybrid::{CorePmu, HwEvent};
use super::super::pmu_ibs::{self, IbsUnit};
use super::super::pmu_lbr;
use super::super::probe::nested_register_access;
use super::super::tsc;
use super::{
    amd_ctl_msr, amd_ctr_msr, amd_perfmon_v2, apply_privilege_filter, clear_slot_overflow_status,
    current_inventory, detect, event_to_evtsel, fixed_ring_bits, intel_max_period,
    intel_overflow_ack, program_counter, rdmsr_or_gp, update_fixed_ctrl, width_delta, write_pmc,
    wrmsr_or_gp, CounterKind, PmuCounter, PmuError, PmuVendor, CORE_SAMPLE_SLOTS, CPU_PMU_STATE,
    FIXED_SAMPLE_SLOT_BASE, GLOBAL_STATUS_PERF_METRICS_OVF, INTEL_FIXED_0_ENABLE_PMI,
    INTEL_FIXED_0_KERNEL, INTEL_FIXED_0_USER, INTEL_FIXED_BITS_MASK, MAX_FIXED_COUNTERS,
    MAX_GP_COUNTERS, METRIC_ALLOC_MASK, MSR_AMD64_PERF_CNTR_GLOBAL_CTL,
    MSR_AMD64_PERF_CNTR_GLOBAL_STATUS, MSR_AMD64_PERF_CNTR_GLOBAL_STATUS_CLR,
    MSR_IA32_PERFEVTSEL_BASE, MSR_IA32_PERF_GLOBAL_CTRL, MSR_IA32_PERF_GLOBAL_OVF_CTRL,
    MSR_IA32_PERF_GLOBAL_STATUS, MSR_IA32_PMC_BASE, MSR_PERF_FIXED_CTR_BASE,
    MSR_PERF_FIXED_CTR_CTRL,
};

/// `ARCH_PERFMON_EVENTSEL_ENABLE`.
const EVENTSEL_ENABLE: u64 = 1 << 22;
/// The IA32_FIXED_CTR_CTRL bits that make a fixed counter count and
/// interrupt.
const FIXED_ENABLE_BITS: u64 = INTEL_FIXED_0_KERNEL | INTEL_FIXED_0_USER | INTEL_FIXED_0_ENABLE_PMI;
/// `GLOBAL_STATUS_COND_CHG | GLOBAL_STATUS_ASIF | GLOBAL_STATUS_LBRS_FROZEN`:
/// status bits that are no overflow.
const GLOBAL_STATUS_NO_OVERFLOW: u64 = (1 << 63) | (1 << 60) | (1 << 58);
/// `intel_pmu_handle_irq` resets the PMU when it finds new overflows more
/// often than this in one interrupt.
const MAX_STATUS_LOOPS: u32 = 100;
/// `OVERFLOW_WAIT_COUNT`, of a microsecond each.
const OVERFLOW_WAIT_US: u64 = 50;

/// `hwc->sample_period`, `hwc->period_left` and `hwc->last_period`: how far
/// apart a counter's overflows are, how many events are left to the next (not
/// above 0 when that one is due), and the period that is running.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SamplePeriod {
    pub period: u64,
    pub left: i64,
    pub last: u64,
}

impl SamplePeriod {
    /// An event that has not run yet (`perf_event_alloc`).
    pub const fn new(period: u64) -> Self {
        Self {
            period,
            left: period as i64,
            last: period,
        }
    }
}

/// [`PeriodLimit::raw`] of a branch stack without a depth.
const BRANCH_STACK_LIMIT: u32 = 0x100;

/// The `x86_pmu.limit_period` hook of the CPU models that have one, for one
/// event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PeriodLimit {
    None,
    /// `nhm_limit_period`, `hsw_limit_period`: at least 32.
    Min32,
    /// `hsw_limit_period` with `erratum_hsw11`: at least 128.
    Min128,
    /// `bdw_limit_period` with `erratum_hsw11`: at least 128, and a multiple
    /// of 64.
    Broadwell,
    /// `amd_pmu_limit_period` for an event with a branch stack of this depth:
    /// so much earlier, "to get the last N taken branches".
    BranchStack(u8),
}

impl PeriodLimit {
    /// The hook of `model` for the event select `evtsel` without a branch stack.
    /// `glc_limit_period` is for precise events only, which NARF's counters have
    /// none of.
    fn of(model: PmuModel, evtsel: u64) -> Self {
        if model.amd || model.family != 6 {
            return Self::None;
        }
        let erratum_hsw11 = evtsel & INTEL_ARCH_EVENT_MASK == 0x01c0;
        match model.model {
            // INTEL_NEHALEM, _EP, _EX
            0x1e | 0x1a | 0x2e => Self::Min32,
            // INTEL_HASWELL, _X, _L, _G
            0x3c | 0x3f | 0x45 | 0x46 => {
                if erratum_hsw11 {
                    Self::Min128
                } else {
                    Self::Min32
                }
            }
            // INTEL_BROADWELL, _G, _X, _D
            0x3d | 0x47 | 0x4f | 0x56 if erratum_hsw11 => Self::Broadwell,
            _ => Self::None,
        }
    }

    const fn apply(self, left: u64) -> u64 {
        match self {
            Self::Min32 if left < 32 => 32,
            Self::Min128 | Self::Broadwell if left < 128 => 128,
            Self::Broadwell => left & !0x3f,
            Self::BranchStack(depth) if left > depth as u64 => left - depth as u64,
            Self::None | Self::Min32 | Self::Min128 | Self::BranchStack(_) => left,
        }
    }

    const fn from_raw(raw: u32) -> Self {
        match raw {
            1 => Self::Min32,
            2 => Self::Min128,
            3 => Self::Broadwell,
            BRANCH_STACK_LIMIT.. => Self::BranchStack((raw - BRANCH_STACK_LIMIT) as u8),
            _ => Self::None,
        }
    }

    const fn raw(self) -> u32 {
        match self {
            Self::None => 0,
            Self::Min32 => 1,
            Self::Min128 => 2,
            Self::Broadwell => 3,
            Self::BranchStack(depth) => BRANCH_STACK_LIMIT + depth as u32,
        }
    }
}

/// `x86_perf_event_set_period`: the counter's next stretch. Moves on to the
/// next period when the running one is over, and returns with the new state how
/// many events to load the counter for and whether a period did end. A period
/// longer than the counter can hold (`max`) is loaded in parts, and only the
/// last of them ends it.
const fn next_stretch(
    state: SamplePeriod,
    max: u64,
    limit: PeriodLimit,
) -> (SamplePeriod, u64, bool) {
    let period = state.period as i64;
    let mut next = state;
    let mut ended = false;
    // "If we are way outside a reasonable range then just skip forward".
    if next.left <= -period {
        next.left = period;
        next.last = state.period;
        ended = true;
    }
    if next.left <= 0 {
        next.left += period;
        next.last = state.period;
        ended = true;
    }
    // "Quirk: certain CPUs dont like it if just 1 hw_event is left".
    let mut load = if next.left < 2 { 2 } else { next.left as u64 };
    if load > max {
        load = max;
    }
    (next, limit.apply(load), ended)
}

/// When the overflow interrupt clears the mask bit that the APIC set in LVT-PC
/// (`intel_pmu_handle_irq`: `late_ack`, `mid_ack`, neither).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LvtAck {
    /// First of all.
    Early,
    /// Right before the counters go on.
    Middle,
    /// After the counters go on: "This avoids spurious NMIs on Haswell CPUs".
    Late,
}

impl LvtAck {
    /// `x86_pmu.late_ack` and `mid_ack`, by the model table of
    /// `intel_pmu_init` and, on a hybrid part, by the kind of core.
    fn of(model: PmuModel, pmu: CorePmu) -> Self {
        if model.amd {
            return Self::Early;
        }
        match pmu {
            CorePmu::Core => return Self::Late,
            CorePmu::Atom => return Self::Middle,
            CorePmu::Cpu => {}
        }
        if model.family != 6 {
            return Self::Early;
        }
        match model.model {
            // Haswell and Broadwell; Skylake to Comet Lake; Ice Lake to Rocket
            // Lake; Sapphire, Emerald and Granite Rapids; Tremont.
            0x3c | 0x3f | 0x45 | 0x46 | 0x3d | 0x47 | 0x4f | 0x56 | 0x4e | 0x5e | 0x55 | 0x8e
            | 0x9e | 0xa5 | 0xa6 | 0x6a | 0x6c | 0x7d | 0x7e | 0x8c | 0x8d | 0xa7 | 0x8f | 0xcf
            | 0xad | 0xae | 0x86 | 0x96 | 0x9c
            // The big cores of a hybrid part whose small ones are off.
            | 0x97 | 0x9a | 0xb7 | 0xba | 0xbf | 0xac | 0xaa | 0xb5 | 0xc5 | 0xc6 | 0xbd | 0xcc
            | 0xe5 => Self::Late,
            // Gracemont, Crestmont, Darkmont.
            0xbe | 0xaf | 0xb6 | 0xdd => Self::Middle,
            _ => Self::Early,
        }
    }
}

/// How the overflow interrupt learns which counters overflowed, and stops the
/// counters meanwhile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OverflowSource {
    /// IA32_PERF_GLOBAL_STATUS and _CTRL (`intel_pmu_handle_irq`).
    IntelStatus,
    /// The PerfMonV2 global registers (`amd_pmu_v2_handle_irq`).
    AmdStatus,
    /// The sign bit of each counter (`x86_pmu_handle_irq`): AMD before
    /// PerfMonV2 and Intel architectural perfmon version 1. There is no global
    /// control, so the counters go on, as they do in Linux.
    SignBit,
}

/// What the interrupt has to know of its CPU's PMU, read once: the interrupt
/// then executes no `CPUID`, which a hypervisor would have to serve.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Backend {
    vendor: PmuVendor,
    source: OverflowSource,
    ack: LvtAck,
    width: u8,
    full_width_write: bool,
    counters: u8,
}

impl Backend {
    const VALID: u32 = 1 << 31;

    fn detect() -> Option<Self> {
        let backend = detect()?;
        let amd = backend.vendor == PmuVendor::Amd;
        let inventory = if amd { None } else { current_inventory() };
        let source = match inventory {
            _ if amd && amd_perfmon_v2() => OverflowSource::AmdStatus,
            Some(inventory) if inventory.version >= 2 => OverflowSource::IntelStatus,
            _ => OverflowSource::SignBit,
        };
        Some(Self {
            vendor: backend.vendor,
            source,
            ack: LvtAck::of(
                PmuModel::current(),
                inventory.map_or(CorePmu::Cpu, |inventory| inventory.pmu),
            ),
            width: backend.counter_width,
            full_width_write: inventory.is_some_and(|inventory| inventory.full_width_write),
            counters: backend.n_counters.min(MAX_GP_COUNTERS),
        })
    }

    const fn pack(self) -> u32 {
        let source = match self.source {
            OverflowSource::IntelStatus => 0,
            OverflowSource::AmdStatus => 1,
            OverflowSource::SignBit => 2,
        };
        let ack = match self.ack {
            LvtAck::Early => 0,
            LvtAck::Middle => 1,
            LvtAck::Late => 2,
        };
        let amd = matches!(self.vendor, PmuVendor::Amd);
        Self::VALID
            | self.width as u32
            | (self.counters as u32) << 8
            | source << 16
            | ack << 18
            | (amd as u32) << 20
            | (self.full_width_write as u32) << 21
    }

    const fn unpack(raw: u32) -> Option<Self> {
        if raw & Self::VALID == 0 {
            return None;
        }
        Some(Self {
            vendor: if raw & (1 << 20) != 0 {
                PmuVendor::Amd
            } else {
                PmuVendor::Intel
            },
            source: match (raw >> 16) & 3 {
                0 => OverflowSource::IntelStatus,
                1 => OverflowSource::AmdStatus,
                _ => OverflowSource::SignBit,
            },
            ack: match (raw >> 18) & 3 {
                0 => LvtAck::Early,
                1 => LvtAck::Middle,
                _ => LvtAck::Late,
            },
            width: raw as u8,
            full_width_write: raw & (1 << 21) != 0,
            counters: (raw >> 8) as u8,
        })
    }

    /// `x86_pmu.max_period`: AMD's is `(1ULL << 47) - 1`.
    const fn max_period(&self) -> u64 {
        match self.vendor {
            PmuVendor::Intel => intel_max_period(self.width, self.full_width_write),
            PmuVendor::Amd => (1 << (self.width - 1)) - 1,
        }
    }

    /// `x86_pmu.cntval_mask`.
    const fn value_mask(&self) -> u64 {
        if self.width >= 64 {
            u64::MAX
        } else {
            (1 << self.width) - 1
        }
    }

    /// Whether a sampling counter that reads `raw` has passed zero since it was
    /// loaded (`amd_pmu_test_overflow_topbit`): what it is loaded with has the
    /// top bit set.
    const fn passed_zero(&self, raw: u64) -> bool {
        raw & (1 << (self.width - 1)) == 0
    }
}

/// Each CPU's [`Backend`], packed; 0 until a counter there first samples.
static BACKEND: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(0) }; MAX_CPUS];

fn backend(cpu: usize) -> Option<Backend> {
    Backend::unpack(BACKEND.get(cpu)?.load(Ordering::Acquire))
}

/// The backend of the current CPU `cpu`, detected on first use. Not for the
/// interrupt.
fn backend_or_detect(cpu: usize) -> Option<Backend> {
    if let Some(backend) = backend(cpu) {
        return Some(backend);
    }
    let detected = Backend::detect()?;
    BACKEND.get(cpu)?.store(detected.pack(), Ordering::Release);
    Some(detected)
}

/// One counter's [`SamplePeriod`], `hwc->prev_count` and count.
struct CounterState {
    period: AtomicU64,
    /// `period_left`, an `i64`.
    left: AtomicU64,
    last: AtomicU64,
    prev: AtomicU64,
    /// What the counter has added to `event->count` since it was allocated.
    count: AtomicU64,
    /// The control bits [`stop_slot`] took off the counter: its event select,
    /// or its nibble of IA32_FIXED_CTR_CTRL.
    control: AtomicU64,
    /// [`PeriodLimit::raw`].
    limit: AtomicU32,
}

impl CounterState {
    const fn new() -> Self {
        Self {
            period: AtomicU64::new(0),
            left: AtomicU64::new(0),
            last: AtomicU64::new(0),
            prev: AtomicU64::new(0),
            count: AtomicU64::new(0),
            control: AtomicU64::new(0),
            limit: AtomicU32::new(0),
        }
    }

    fn sample_period(&self) -> SamplePeriod {
        SamplePeriod {
            period: self.period.load(Ordering::Relaxed),
            left: self.left.load(Ordering::Relaxed) as i64,
            last: self.last.load(Ordering::Relaxed),
        }
    }

    fn set_sample_period(&self, state: SamplePeriod) {
        self.period.store(state.period, Ordering::Relaxed);
        self.left.store(state.left as u64, Ordering::Relaxed);
        self.last.store(state.last, Ordering::Relaxed);
    }

    fn clear(&self) {
        self.set_sample_period(SamplePeriod {
            period: 0,
            left: 0,
            last: 0,
        });
        self.prev.store(0, Ordering::Relaxed);
        self.count.store(0, Ordering::Relaxed);
        self.limit.store(0, Ordering::Relaxed);
    }
}

static COUNTERS: [[CounterState; CORE_SAMPLE_SLOTS]; MAX_CPUS] =
    [const { [const { CounterState::new() }; CORE_SAMPLE_SLOTS] }; MAX_CPUS];
/// Bit N = the counter of slot N samples, stopped or not (`cpuc->events`).
static SAMPLING_MASK: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(0) }; MAX_CPUS];
/// Bit N = [`stop_slot`] stopped the counter of slot N (`PERF_HES_STOPPED`).
static STOPPED_MASK: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(0) }; MAX_CPUS];
/// The CPU is in [`handle_overflow_interrupt`].
static HANDLING: [AtomicBool; MAX_CPUS] = [const { AtomicBool::new(false) }; MAX_CPUS];
/// The interrupt found new overflows [`MAX_STATUS_LOOPS`] times over.
static LOOP_STUCK: AtomicBool = AtomicBool::new(false);

/// The IA32_FIXED_CTR_CTRL bits that [`stop_slot`] keeps clear on `cpu`: the
/// enables of the fixed counters it stopped. An update of that register leaves
/// them clear too, and starts over when the interrupt stopped one meanwhile.
pub(super) fn stopped_fixed_bits(cpu: usize) -> u64 {
    let mut stopped = STOPPED_MASK[cpu].load(Ordering::Acquire) >> FIXED_SAMPLE_SLOT_BASE;
    let mut bits = 0;
    while stopped != 0 {
        bits |= FIXED_ENABLE_BITS << (stopped.trailing_zeros() * 4);
        stopped &= stopped - 1;
    }
    bits
}

/// Read the counter of `slot` on this CPU.
fn read_slot(backend: &Backend, slot: usize) -> u64 {
    let msr = if slot >= FIXED_SAMPLE_SLOT_BASE {
        MSR_PERF_FIXED_CTR_BASE + (slot - FIXED_SAMPLE_SLOT_BASE) as u32
    } else {
        match backend.vendor {
            PmuVendor::Intel => MSR_IA32_PMC_BASE + slot as u32,
            PmuVendor::Amd => amd_ctr_msr(slot as u8),
        }
    };
    rdmsr_or_gp(msr).unwrap_or(0)
}

/// Load the counter of `slot` so that it overflows after `load` events.
fn write_slot(backend: &Backend, slot: usize, load: u64) {
    let value = 0u64.wrapping_sub(load) & backend.value_mask();
    if slot >= FIXED_SAMPLE_SLOT_BASE {
        let n = (slot - FIXED_SAMPLE_SLOT_BASE) as u32;
        let _ = wrmsr_or_gp(MSR_PERF_FIXED_CTR_BASE + n, value);
        return;
    }
    match backend.vendor {
        PmuVendor::Intel => write_pmc(slot as u8, value, backend.full_width_write),
        PmuVendor::Amd => {
            let _ = wrmsr_or_gp(amd_ctr_msr(slot as u8), value);
        }
    }
}

const fn event_select_msr(backend: &Backend, slot: usize) -> u32 {
    match backend.vendor {
        PmuVendor::Intel => MSR_IA32_PERFEVTSEL_BASE + slot as u32,
        PmuVendor::Amd => amd_ctl_msr(slot as u8),
    }
}

/// The control bits of the counter of `slot`, for [`counter_on`]: its event
/// select, or its enables in IA32_FIXED_CTR_CTRL.
fn control_of(backend: &Backend, slot: usize) -> u64 {
    if slot >= FIXED_SAMPLE_SLOT_BASE {
        let n = (slot - FIXED_SAMPLE_SLOT_BASE) as u32;
        let control = rdmsr_or_gp(MSR_PERF_FIXED_CTR_CTRL).unwrap_or(0);
        return (control >> (n * 4)) & FIXED_ENABLE_BITS;
    }
    rdmsr_or_gp(event_select_msr(backend, slot)).unwrap_or(0)
}

/// `x86_pmu.disable(event)`: the counter of `slot` stands still. NMI-safe.
fn counter_off(backend: &Backend, slot: usize) {
    if slot >= FIXED_SAMPLE_SLOT_BASE {
        update_fixed_ctrl((slot - FIXED_SAMPLE_SLOT_BASE) as u8, FIXED_ENABLE_BITS, 0);
        return;
    }
    let msr = event_select_msr(backend, slot);
    let select = rdmsr_or_gp(msr).unwrap_or(0);
    let _ = wrmsr_or_gp(msr, select & !EVENTSEL_ENABLE);
}

/// `x86_pmu.enable(event)`: the counter of `slot` goes on, with the control
/// bits of [`control_of`].
fn counter_on(backend: &Backend, slot: usize, control: u64) {
    if slot >= FIXED_SAMPLE_SLOT_BASE {
        update_fixed_ctrl((slot - FIXED_SAMPLE_SLOT_BASE) as u8, 0, control);
    } else {
        let _ = wrmsr_or_gp(event_select_msr(backend, slot), control | EVENTSEL_ENABLE);
    }
}

/// `amd_pmu_wait_on_overflow`: before the counter of `slot`, which is off, stops
/// sampling on this CPU, let the interrupt of an overflow that it already had
/// serve it. On AMD that interrupt can come late; it would find nothing then.
/// Does nothing in the interrupt itself.
fn wait_on_overflow(cpu: usize, backend: &Backend, slot: usize) {
    if backend.vendor != PmuVendor::Amd || HANDLING[cpu].load(Ordering::Relaxed) {
        return;
    }
    let pending = || {
        active_mask(cpu) & (1 << slot) != 0
            && if backend.source == OverflowSource::AmdStatus {
                rdmsr_or_gp(MSR_AMD64_PERF_CNTR_GLOBAL_STATUS).unwrap_or(0) & (1 << slot) != 0
            } else {
                backend.passed_zero(read_slot(backend, slot))
            }
    };
    let limit = tsc::frequency_hz() / 1_000_000 * OVERFLOW_WAIT_US;
    let start = tsc::rdtsc();
    while pending() && tsc::rdtsc().wrapping_sub(start) < limit {
        core::hint::spin_loop();
    }
}

/// `x86_perf_event_update`: add what the counter counted since the last look
/// to its count and take it off `period_left`. Returns the raw value.
fn update(backend: &Backend, state: &CounterState, slot: usize) -> u64 {
    loop {
        let prev = state.prev.load(Ordering::Relaxed);
        let raw = read_slot(backend, slot);
        // "Careful: an NMI might modify the previous event value."
        if state
            .prev
            .compare_exchange(prev, raw, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
        {
            let delta = width_delta(backend.width, prev, raw);
            state.count.fetch_add(delta, Ordering::Relaxed);
            state.left.fetch_sub(delta, Ordering::Relaxed);
            return raw;
        }
    }
}

/// `x86_perf_event_set_period` for the counter of `slot`. Returns whether a
/// period ended.
fn load_next(backend: &Backend, state: &CounterState, slot: usize) -> bool {
    let limit = PeriodLimit::from_raw(state.limit.load(Ordering::Relaxed));
    let (next, load, ended) = next_stretch(state.sample_period(), backend.max_period(), limit);
    state.left.store(next.left as u64, Ordering::Relaxed);
    state.last.store(next.last, Ordering::Relaxed);
    // "The hw event starts counting from this event offset".
    state.prev.store(0u64.wrapping_sub(load), Ordering::Relaxed);
    write_slot(backend, slot, load);
    ended
}

/// The slot of `counter`, if it is a counter of the current CPU.
fn local_slot(counter: &PmuCounter) -> Result<(usize, usize), PmuError> {
    let cpu = current_cpu();
    if counter.cpu as usize != cpu || cpu >= MAX_CPUS {
        return Err(PmuError::UnsupportedEvent);
    }
    let slot = counter.sample_slot().ok_or(PmuError::UnsupportedEvent)?;
    Ok((cpu, slot))
}

/// `x86_pmu_stop(PERF_EF_UPDATE)`: the counter stands still, the interrupt
/// does not look at it any more, and its count is up to date.
fn stop_sampling(cpu: usize, slot: usize) {
    let bit = 1u32 << slot;
    let Some(backend) = backend(cpu) else {
        return;
    };
    if SAMPLING_MASK[cpu].load(Ordering::Acquire) & bit != 0 {
        if STOPPED_MASK[cpu].load(Ordering::Acquire) & bit == 0 {
            counter_off(&backend, slot);
            wait_on_overflow(cpu, &backend, slot);
        }
        SAMPLING_MASK[cpu].fetch_and(!bit, Ordering::AcqRel);
        let _ = update(&backend, &COUNTERS[cpu][slot], slot);
        pmu_lbr::remove(cpu, slot);
    }
    STOPPED_MASK[cpu].fetch_and(!bit, Ordering::AcqRel);
}

/// Whether `event` can sample every `period` events: `x86_pmu_hw_config` and
/// `x86_pmu_check_period` refuse a period that the CPU's `limit_period` hook
/// would lengthen.
pub fn check_sample_period(event: &HwEvent, period: u64) -> Result<(), PmuError> {
    let limit = PeriodLimit::of(PmuModel::current(), event.evtsel);
    if limit.apply(period) > period {
        return Err(PmuError::UnsupportedEvent);
    }
    Ok(())
}

/// [`arm_sampling_with_reload`] for an event that has not run yet.
///
/// # Safety
/// CPL=0 and `counter` is a live allocation on the current CPU.
pub unsafe fn arm_sampling(counter: &PmuCounter, period: u64) -> Result<(), PmuError> {
    // SAFETY: forwarded caller contract.
    unsafe { arm_sampling_with_reload(counter, SamplePeriod::new(period)) }
}

/// `x86_pmu_start(PERF_EF_RELOAD)`: have a live counter interrupt when what
/// `state` has left of its period is over, and every period after that.
///
/// The caller must route LVT-PC first. A metric event cannot sample, nor a
/// slots event while metric events read through it (`intel_pmu_hw_config`).
///
/// # Safety
/// CPL=0 with interrupts masked, and `counter` is a live allocation on the
/// current CPU.
pub unsafe fn arm_sampling_with_reload(
    counter: &PmuCounter,
    state: SamplePeriod,
) -> Result<(), PmuError> {
    if let Some(unit) = counter.ibs_unit() {
        pmu_ibs::arm(unit, state);
        return Ok(());
    }
    let (cpu, slot) = local_slot(counter)?;
    let backend = backend_or_detect(cpu).ok_or(PmuError::NoPmu)?;
    if counter.kind == CounterKind::Slots && METRIC_ALLOC_MASK[cpu].load(Ordering::Acquire) != 0 {
        return Err(PmuError::UnsupportedEvent);
    }
    if state.period == 0 || state.period > i64::MAX as u64 {
        return Err(PmuError::UnsupportedEvent);
    }
    // Resolve the event select before anything changes, so that an error
    // leaves the counter as it was.
    let mut select = apply_privilege_filter(
        event_to_evtsel(counter.event, counter.vendor)?,
        counter.os,
        counter.usr,
    );
    select.apic_int = true;
    stop_sampling(cpu, slot);
    // A counter counts from its allocation on. It must not reach its overflow
    // before the status bit is cleared below, which would take that along.
    counter_off(&backend, slot);
    let sampler = &COUNTERS[cpu][slot];
    sampler.set_sample_period(state);
    let limit = match counter.branches {
        Some(_) => PeriodLimit::BranchStack(pmu_lbr::depth() as u8),
        None => PeriodLimit::of(PmuModel::current(), select.encode()),
    };
    sampler.limit.store(limit.raw(), Ordering::Relaxed);
    let _ = load_next(&backend, sampler, slot);
    // A status bit left from before would interrupt as soon as the counter
    // may; one that comes from here on is this event's.
    clear_slot_overflow_status(counter, slot);
    if let Some(filter) = &counter.branches {
        pmu_lbr::add(cpu, slot, filter);
    }
    SAMPLING_MASK[cpu].fetch_or(1 << slot, Ordering::AcqRel);
    let control = if let Some(n) = counter.fixed_index() {
        let control = fixed_ring_bits(counter.os, counter.usr) | INTEL_FIXED_0_ENABLE_PMI;
        let _state = CPU_PMU_STATE[cpu].lock();
        update_fixed_ctrl(n, FIXED_ENABLE_BITS, control);
        control
    } else {
        // SAFETY: the caller owns this live counter of the current CPU.
        unsafe { program_counter(counter.idx, select, counter.vendor) };
        control_of(&backend, slot)
    };
    settle(cpu, &backend, sampler, slot, control);
    Ok(())
}

/// The counter of `slot` was turned on with `control`. If the interrupt stopped
/// it before it was on, it stays off, and [`start_slot`] gets the bits that the
/// interrupt could not read.
fn settle(cpu: usize, backend: &Backend, state: &CounterState, slot: usize, control: u64) {
    if STOPPED_MASK[cpu].load(Ordering::Acquire) & (1 << slot) != 0 {
        state.control.store(control, Ordering::Relaxed);
        counter_off(backend, slot);
    }
}

/// Stop a sampling counter while its event keeps it (`x86_pmu_stop`). It
/// stands still from here on; [`sampling_count`] and [`sampling_state`] say
/// where.
///
/// # Safety
/// CPL=0 with interrupts masked, and `counter` is a live allocation on the
/// current CPU.
pub unsafe fn pause_sampling(counter: &PmuCounter) -> Result<(), PmuError> {
    if counter.kind == CounterKind::Metric {
        return Ok(());
    }
    if let Some(unit) = counter.ibs_unit() {
        pmu_ibs::stop(unit);
        return Ok(());
    }
    let (cpu, slot) = local_slot(counter)?;
    stop_sampling(cpu, slot);
    clear_slot_overflow_status(counter, slot);
    Ok(())
}

/// Forget what a counter sampled, before it is released.
pub fn disarm_sampling(counter: &PmuCounter) {
    if let Some(unit) = counter.ibs_unit() {
        pmu_ibs::stop(unit);
        return;
    }
    let Ok((cpu, slot)) = local_slot(counter) else {
        return;
    };
    stop_sampling(cpu, slot);
    // Drop any latched overflow with it, so the counter does not hand a stale
    // status bit to the next event.
    clear_slot_overflow_status(counter, slot);
    COUNTERS[cpu][slot].clear();
}

/// Everything a sampling counter has counted since it was allocated
/// (`event->count` after `x86_perf_event_update`).
///
/// # Safety
/// CPL=0 with interrupts masked, and `counter` is a live allocation on the
/// current CPU.
pub unsafe fn sampling_count(counter: &PmuCounter) -> Result<u64, PmuError> {
    let (cpu, slot) = local_slot(counter)?;
    Ok(slot_count(cpu, slot))
}

/// Where a sampling counter is in its period, for
/// [`arm_sampling_with_reload`] to go on from.
///
/// # Safety
/// As for [`sampling_count`].
pub unsafe fn sampling_state(counter: &PmuCounter) -> Result<SamplePeriod, PmuError> {
    let (cpu, slot) = local_slot(counter)?;
    if let Some(unit) = counter.ibs_unit() {
        return Ok(pmu_ibs::sampling_state(unit));
    }
    let _ = slot_count(cpu, slot);
    Ok(COUNTERS[cpu][slot].sample_period())
}

/// [`sampling_count`] for the counter of `slot` on the current CPU `cpu`.
pub fn slot_count(cpu: usize, slot: usize) -> u64 {
    if let Some(unit) = IbsUnit::of_slot(slot) {
        return pmu_ibs::count_on(cpu, unit);
    }
    let (Some(state), Some(backend)) = (
        COUNTERS.get(cpu).and_then(|slots| slots.get(slot)),
        backend(cpu),
    ) else {
        return 0;
    };
    if cpu == current_cpu() && SAMPLING_MASK[cpu].load(Ordering::Acquire) & (1 << slot) != 0 {
        let _ = update(&backend, state, slot);
    }
    state.count.load(Ordering::Relaxed)
}

/// `hwc->sample_period` of `slot` on `cpu`.
pub fn slot_period(cpu: usize, slot: usize) -> u64 {
    if let Some(unit) = IbsUnit::of_slot(slot) {
        return pmu_ibs::period_on(cpu, unit);
    }
    COUNTERS
        .get(cpu)
        .and_then(|slots| slots.get(slot))
        .map_or(0, |state| state.period.load(Ordering::Relaxed))
}

/// `hwc->last_period` of `slot` on `cpu`: the period that is running.
pub fn slot_last_period(cpu: usize, slot: usize) -> u64 {
    if let Some(unit) = IbsUnit::of_slot(slot) {
        return pmu_ibs::last_period_on(cpu, unit);
    }
    COUNTERS
        .get(cpu)
        .and_then(|slots| slots.get(slot))
        .map_or(0, |state| state.last.load(Ordering::Relaxed))
}

/// The end of `perf_adjust_period`: `slot` of this CPU samples every `period`
/// events from its next overflow on, or from now on when what is left to that
/// one is more than eight times as long. A counter that passed zero without an
/// interrupt for it is loaded again, as the tick does with `PERF_EF_RELOAD`.
/// For the overflow interrupt, or with interrupts masked right after
/// [`slot_count`].
pub fn set_slot_period(slot: usize, period: u64) {
    if let Some(unit) = IbsUnit::of_slot(slot) {
        pmu_ibs::set_period(unit, period);
        return;
    }
    let cpu = current_cpu();
    let (Some(state), Some(backend)) = (
        COUNTERS.get(cpu).and_then(|slots| slots.get(slot)),
        backend(cpu),
    ) else {
        return;
    };
    state.period.store(period, Ordering::Relaxed);
    let far = i64::try_from(period).map_or(i64::MAX, |period| period.saturating_mul(8));
    if state.left.load(Ordering::Relaxed) as i64 > far
        || SAMPLING_MASK[cpu].load(Ordering::Acquire) & (1 << slot) != 0
            && backend.passed_zero(state.prev.load(Ordering::Relaxed))
    {
        restart(cpu, &backend, state, slot, Some(far));
    }
}

/// `__perf_event_period` for the counter of `slot` on this CPU: the running
/// period is off and the next starts now, `period` events long if given. A
/// counter that [`stop_slot`] stopped goes on. Returns false when the slot
/// does not sample. Interrupts masked.
pub fn restart_slot(slot: usize, period: Option<u64>) -> bool {
    if let Some(unit) = IbsUnit::of_slot(slot) {
        return pmu_ibs::restart(unit, period);
    }
    let cpu = current_cpu();
    let (Some(state), Some(backend)) = (
        COUNTERS.get(cpu).and_then(|slots| slots.get(slot)),
        backend(cpu),
    ) else {
        return false;
    };
    if SAMPLING_MASK[cpu].load(Ordering::Acquire) & (1 << slot) == 0 {
        return false;
    }
    if let Some(period) = period {
        state.period.store(period, Ordering::Relaxed);
    }
    restart(cpu, &backend, state, slot, None);
    start_slot(slot);
    true
}

/// Load the counter of `slot` anew, standing still meanwhile. What is left of
/// its period is dropped if that is more than `keep`.
fn restart(cpu: usize, backend: &Backend, state: &CounterState, slot: usize, keep: Option<i64>) {
    // Read first: the interrupt may stop the counter at any time, and then
    // these are not its control bits any more.
    let control = control_of(backend, slot);
    let runs = active_mask(cpu) & (1 << slot) != 0;
    if runs {
        counter_off(backend, slot);
        wait_on_overflow(cpu, backend, slot);
    }
    let _ = update(backend, state, slot);
    if keep.is_none_or(|keep| state.left.load(Ordering::Relaxed) as i64 > keep) {
        state.left.store(0, Ordering::Relaxed);
    }
    let _ = load_next(backend, state, slot);
    if runs {
        counter_on(backend, slot, control);
        settle(cpu, backend, state, slot, control);
    }
}

/// `pmu->stop(event, 0)` for whatever event the counter of `slot` on this CPU
/// counts, sampling or not: it stands still until [`start_slot`]. For the
/// overflow interrupt, or with interrupts masked. NMI-safe.
pub fn stop_slot(slot: usize) {
    if let Some(unit) = IbsUnit::of_slot(slot) {
        pmu_ibs::stop(unit);
        return;
    }
    let cpu = current_cpu();
    let (Some(state), Some(backend)) = (
        COUNTERS.get(cpu).and_then(|slots| slots.get(slot)),
        backend(cpu),
    ) else {
        return;
    };
    let bit = 1u32 << slot;
    // Read before the bit is set: from then on every update of the fixed
    // counters' control leaves this counter's enables clear.
    let control = control_of(&backend, slot);
    if backend.vendor == PmuVendor::Amd && active_mask(cpu) & bit != 0 {
        counter_off(&backend, slot);
        wait_on_overflow(cpu, &backend, slot);
    }
    if STOPPED_MASK[cpu].fetch_or(bit, Ordering::AcqRel) & bit != 0 {
        return;
    }
    state.control.store(control, Ordering::Relaxed);
    counter_off(&backend, slot);
}

/// `perf_adjust_freq_unthr_events` for a unit whose count is only known, and
/// whose period only changes, while it stands still ("stop the event and update
/// event->count"): stop the one of `slot`. Whether it ran, and [`start_slot`] is
/// due. The core PMU's counters go on. Interrupts masked.
pub fn hold_slot(slot: usize) -> bool {
    IbsUnit::of_slot(slot).is_some_and(pmu_ibs::hold)
}

/// `pmu->start(event, 0)` after [`stop_slot`], with interrupts masked.
pub fn start_slot(slot: usize) {
    if let Some(unit) = IbsUnit::of_slot(slot) {
        pmu_ibs::start(unit);
        return;
    }
    let cpu = current_cpu();
    let (Some(state), Some(backend)) = (
        COUNTERS.get(cpu).and_then(|slots| slots.get(slot)),
        backend(cpu),
    ) else {
        return;
    };
    let bit = 1u32 << slot;
    if STOPPED_MASK[cpu].load(Ordering::Acquire) & bit == 0 {
        return;
    }
    // All this while the slot is still stopped, so that the interrupt leaves it
    // alone: it may stop it again as soon as the bit is clear.
    let control = state.control.load(Ordering::Relaxed);
    if SAMPLING_MASK[cpu].load(Ordering::Acquire) & bit != 0
        && backend.passed_zero(update(&backend, state, slot))
    {
        // It overflowed as it was stopped, and the interrupt does not serve a
        // stopped counter.
        let _ = load_next(&backend, state, slot);
    }
    STOPPED_MASK[cpu].fetch_and(!bit, Ordering::AcqRel);
    counter_on(&backend, slot, control);
    settle(cpu, &backend, state, slot, control);
}

/// `perf_pmu_disable`: every counter of this CPU stands still until
/// [`enable_all`] gets the returned value. Interrupts masked. A PMU without a
/// global control goes on.
pub fn disable_all() -> u64 {
    let cpu = current_cpu();
    let Some(backend) = backend(cpu) else {
        return 0;
    };
    let msr = match backend.source {
        OverflowSource::IntelStatus => Some(MSR_IA32_PERF_GLOBAL_CTRL),
        OverflowSource::AmdStatus => Some(MSR_AMD64_PERF_CNTR_GLOBAL_CTL),
        OverflowSource::SignBit => None,
    };
    let control = msr.map_or(0, |msr| {
        let control = rdmsr_or_gp(msr).unwrap_or(0);
        let _ = wrmsr_or_gp(msr, 0);
        control
    });
    // amd_pmu_check_overflow
    if backend.vendor == PmuVendor::Amd {
        let mut active = active_mask(cpu);
        while active != 0 {
            wait_on_overflow(cpu, &backend, active.trailing_zeros() as usize);
            active &= active - 1;
        }
    }
    control
}

/// `perf_pmu_enable`: undo [`disable_all`]. Inside another one, whose value
/// was 0, the counters stay off.
pub fn enable_all(control: u64) {
    if control == 0 {
        return;
    }
    let msr = match backend(current_cpu()).map(|backend| backend.source) {
        Some(OverflowSource::IntelStatus) => MSR_IA32_PERF_GLOBAL_CTRL,
        Some(OverflowSource::AmdStatus) => MSR_AMD64_PERF_CNTR_GLOBAL_CTL,
        Some(OverflowSource::SignBit) | None => return,
    };
    let _ = wrmsr_or_gp(msr, control);
}

/// Run `f`, which writes counter registers, in an interrupt handler. Those
/// writes go through the per-CPU exception probe, which the interrupted code
/// may have armed; it is saved and restored around `f`.
pub fn in_interrupt<T>(f: impl FnOnce() -> T) -> T {
    nested_register_access(f)
}

/// What the overflow interrupt leaves to the perf core.
pub trait PmiClient {
    /// Clear the mask bit in LVT-PC (`apic_write(APIC_LVTPC, APIC_DM_NMI)`).
    /// Called once for each interrupt.
    fn unmask(&mut self);
    /// Overflows are due, and the counters stand still: what is to be read
    /// before anything else runs, the branch records, is to be read now
    /// (`amd_pmu_lbr_read` in `amd_pmu_v2_handle_irq`).
    fn begin(&mut self);
    /// `perf_event_overflow`: the period `last_period` of the event on the
    /// counter of `slot` ended, and the next one is loaded.
    fn overflow(&mut self, slot: usize, last_period: u64);
    /// The overflows found so far have all been passed.
    fn deliver(&mut self);
}

/// What an overflow interrupt was about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PmiOutcome {
    /// The overflows it handled.
    pub handled: u32,
    /// The PMU is one whose interrupts can come after another has handled
    /// their overflow (`amd_pmu_adjust_nmi_window`).
    pub late_nmis: bool,
}

/// Serve the overflow interrupt of this CPU (`x86_pmu.handle_irq`).
///
/// With global control registers the counters stand still from the first to the
/// last step, so what the handler does is not counted and cannot overflow a
/// counter; they go on when it returns, unless it interrupted code that had
/// them off.
///
/// # Safety
/// CPL=0, called from the current CPU's handler for its LVT-PC.
pub unsafe fn handle_overflow_interrupt(client: &mut impl PmiClient) -> PmiOutcome {
    in_interrupt(|| {
        let cpu = current_cpu();
        let Some(backend) = backend(cpu) else {
            client.unmask();
            return PmiOutcome {
                handled: 0,
                late_nmis: false,
            };
        };
        if backend.ack == LvtAck::Early {
            client.unmask();
        }
        HANDLING[cpu].store(true, Ordering::Relaxed);
        let control = disable_all();
        let handled = match backend.source {
            OverflowSource::IntelStatus => handle_intel_status(cpu, &backend, client),
            OverflowSource::AmdStatus => handle_amd_status(cpu, &backend, client),
            OverflowSource::SignBit => handle_sign_bits(cpu, &backend, client),
        };
        if backend.ack == LvtAck::Middle {
            client.unmask();
        }
        enable_all(control);
        HANDLING[cpu].store(false, Ordering::Relaxed);
        if backend.ack == LvtAck::Late {
            client.unmask();
        }
        PmiOutcome {
            handled,
            late_nmis: backend.vendor == PmuVendor::Amd,
        }
    })
}

/// The sampling counters of `cpu` that count (`cpuc->active_mask`).
fn active_mask(cpu: usize) -> u32 {
    SAMPLING_MASK[cpu].load(Ordering::Acquire) & !STOPPED_MASK[cpu].load(Ordering::Acquire)
}

/// One overflowed counter: bring it up to date, load its next stretch, and
/// pass the overflow on if its period ended.
fn handle_slot(cpu: usize, backend: &Backend, slot: usize, client: &mut impl PmiClient) {
    let state = &COUNTERS[cpu][slot];
    let last_period = state.last.load(Ordering::Relaxed);
    let _ = update(backend, state, slot);
    if load_next(backend, state, slot) {
        client.overflow(slot, last_period);
    }
}

/// The loop of `intel_pmu_handle_irq`, with `handle_pmi_common`.
fn handle_intel_status(cpu: usize, backend: &Backend, client: &mut impl PmiClient) -> u32 {
    let gp_slots = (1u32 << MAX_GP_COUNTERS) - 1;
    let read_status = || rdmsr_or_gp(MSR_IA32_PERF_GLOBAL_STATUS).unwrap_or(0);
    let mut handled = 0;
    let mut loops = 0;
    let mut status = read_status();
    while status != 0 {
        // intel_pmu_ack_status: every bit that was read, a counter's that
        // nothing samples on included. One left set would interrupt again at
        // once.
        if wrmsr_or_gp(MSR_IA32_PERF_GLOBAL_OVF_CTRL, status).is_err() {
            let _ = wrmsr_or_gp(
                MSR_IA32_PERF_GLOBAL_OVF_CTRL,
                intel_overflow_ack(status, gp_slots),
            );
        }
        loops += 1;
        if loops > MAX_STATUS_LOOPS {
            LOOP_STUCK.store(true, Ordering::Release);
            intel_pmu_reset(backend);
            break;
        }
        status &= !GLOBAL_STATUS_NO_OVERFLOW;
        if status & GLOBAL_STATUS_PERF_METRICS_OVF != 0 {
            handled += 1;
        }
        let mut slots = status_slots(status);
        while slots != 0 {
            let slot = slots.trailing_zeros() as usize;
            slots &= slots - 1;
            handled += 1;
            if active_mask(cpu) & (1 << slot) != 0 {
                handle_slot(cpu, backend, slot, client);
            }
        }
        client.deliver();
        status = read_status();
    }
    handled
}

/// The sampling slots of the counter bits in an IA32_PERF_GLOBAL_STATUS value.
const fn status_slots(status: u64) -> u32 {
    let gp = status as u32 & ((1 << MAX_GP_COUNTERS) - 1);
    let fixed = (status >> INTEL_PMC_IDX_FIXED) as u32 & ((1 << MAX_FIXED_COUNTERS) - 1);
    gp | (fixed << FIXED_SAMPLE_SLOT_BASE)
}

/// `intel_pmu_reset`: every counter off and at zero. Fixed counter 0 belongs to
/// the scheduler's instruction clock and keeps counting.
fn intel_pmu_reset(backend: &Backend) {
    for idx in 0..backend.counters {
        let _ = wrmsr_or_gp(MSR_IA32_PERFEVTSEL_BASE + u32::from(idx), 0);
        write_pmc(idx, 0, backend.full_width_write);
    }
    let clock = rdmsr_or_gp(MSR_PERF_FIXED_CTR_CTRL).unwrap_or(0) & INTEL_FIXED_BITS_MASK;
    let _ = wrmsr_or_gp(MSR_PERF_FIXED_CTR_CTRL, clock);
    let status = rdmsr_or_gp(MSR_IA32_PERF_GLOBAL_STATUS).unwrap_or(0);
    let _ = wrmsr_or_gp(MSR_IA32_PERF_GLOBAL_OVF_CTRL, status);
}

/// The counters of `amd_pmu_v2_handle_irq`.
fn handle_amd_status(cpu: usize, backend: &Backend, client: &mut impl PmiClient) -> u32 {
    let status = rdmsr_or_gp(MSR_AMD64_PERF_CNTR_GLOBAL_STATUS).unwrap_or(0);
    if status == 0 {
        return 0;
    }
    client.begin();
    let mut handled = 0;
    for slot in 0..usize::from(backend.counters) {
        if active_mask(cpu) & (1 << slot) != 0 && status & (1 << slot) != 0 {
            handled += 1;
            handle_slot(cpu, backend, slot, client);
        }
    }
    client.deliver();
    // Every bit that was read, a counter's that nothing samples on included:
    // one left set would interrupt again at once. Linux leaves such bits, and
    // warns, because it expects none.
    if wrmsr_or_gp(MSR_AMD64_PERF_CNTR_GLOBAL_STATUS_CLR, status).is_err() {
        let counters = (1u64 << backend.counters) - 1;
        let _ = wrmsr_or_gp(MSR_AMD64_PERF_CNTR_GLOBAL_STATUS_CLR, status & counters);
    }
    handled
}

/// `x86_pmu_handle_irq`: a counter whose top bit is clear has passed zero.
fn handle_sign_bits(cpu: usize, backend: &Backend, client: &mut impl PmiClient) -> u32 {
    let mut handled = 0;
    let counters = COUNTERS[cpu]
        .iter()
        .enumerate()
        .take(usize::from(backend.counters));
    for (slot, state) in counters {
        if active_mask(cpu) & (1 << slot) == 0 {
            continue;
        }
        let last_period = state.last.load(Ordering::Relaxed);
        if !backend.passed_zero(update(backend, state, slot)) {
            continue;
        }
        handled += 1;
        if load_next(backend, state, slot) {
            client.overflow(slot, last_period);
        }
    }
    if handled != 0 {
        client.deliver();
    }
    handled
}

/// Whether the interrupt had to reset the PMU since the last call ("perfevents:
/// irq loop stuck!"), for the caller to report outside of it.
pub fn take_loop_stuck() -> bool {
    LOOP_STUCK.load(Ordering::Relaxed) && LOOP_STUCK.swap(false, Ordering::Acquire)
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::super::{PmuEvent, SAMPLE_SLOTS};
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    const AMD: Backend = Backend {
        vendor: PmuVendor::Amd,
        source: OverflowSource::AmdStatus,
        ack: LvtAck::Early,
        width: 48,
        full_width_write: false,
        counters: 6,
    };
    const INTEL: Backend = Backend {
        vendor: PmuVendor::Intel,
        source: OverflowSource::IntelStatus,
        ack: LvtAck::Late,
        width: 48,
        full_width_write: true,
        counters: 8,
    };

    fn state(period: u64, left: i64, last: u64) -> SamplePeriod {
        SamplePeriod { period, left, last }
    }

    /// x86_perf_event_set_period: when a period ends, what is loaded, and how
    /// a period longer than the counter is counted in parts.
    fn next_stretch_follows_set_period() -> TestResult {
        let max = AMD.max_period();
        let next = |p, l, last| next_stretch(state(p, l, last), max, PeriodLimit::None);
        let ok = max == (1 << 47) - 1
            // A fresh event loads its first period, which ends nothing.
            && next(1_000, 1_000, 1_000) == (state(1_000, 1_000, 1_000), 1_000, false)
            // The overflow came 30 events late: the next period is shorter.
            && next(1_000, -30, 1_000) == (state(1_000, 970, 1_000), 970, true)
            // A new period length counts from the end of the running one.
            && next(500, 0, 1_000) == (state(500, 500, 500), 500, true)
            // Later than a whole period: start afresh.
            && next(1_000, -1_000, 1_000) == (state(1_000, 1_000, 1_000), 1_000, true)
            && next(1_000, -50_000, 1_000) == (state(1_000, 1_000, 1_000), 1_000, true)
            // Never less than 2 events.
            && next(1, 1, 1) == (state(1, 1, 1), 2, false)
            && next(1, -1, 1) == (state(1, 1, 1), 2, true);
        if !ok {
            return TestResult::Fail("the next stretch is not x86_perf_event_set_period's");
        }
        // A period past the counter's range is loaded in parts.
        let long = (1u64 << 48) + 5;
        let (first, load, ended) = next(long, long as i64, long);
        if ended || load != max || first.left != long as i64 {
            return TestResult::Fail("a period past the counter's range was cut or not loaded");
        }
        let (second, load, ended) = next(long, first.left - load as i64, long);
        if ended || load != max || second.left != long as i64 - max as i64 {
            return TestResult::Fail("the second part of a long period is wrong");
        }
        let (_, load, ended) = next(long, second.left - load as i64, long);
        if ended || load != long - 2 * max {
            return TestResult::Fail("the last part of a long period is wrong");
        }
        // What is loaded has the top bit set, and counting past zero clears it.
        let loaded = |load: u64| 0u64.wrapping_sub(load) & AMD.value_mask();
        if AMD.passed_zero(loaded(2))
            || AMD.passed_zero(loaded(max))
            || !AMD.passed_zero(0)
            || !AMD.passed_zero(30)
        {
            return TestResult::Fail("the top bit does not say whether a counter passed zero");
        }
        // Without full-width writes an Intel counter holds 31 bits.
        let legacy = Backend {
            full_width_write: false,
            ..INTEL
        };
        if INTEL.max_period() != (1 << 47) - 1 || legacy.max_period() != (1 << 31) - 1 {
            return TestResult::Fail("x86_pmu.max_period");
        }
        TestResult::Pass
    }
    kernel_test_in!("arch/x86_64/pmu", next_stretch_follows_set_period);

    /// The limit_period hooks, by model.
    fn period_limits_follow_the_model() -> TestResult {
        let model = |model| PmuModel {
            amd: false,
            family: 6,
            model,
            version: 4,
            events_maskl: 0,
            perf_metrics: false,
        };
        let amd = PmuModel {
            amd: true,
            family: 0x19,
            model: 0x74,
            version: 0,
            events_maskl: 0,
            perf_metrics: false,
        };
        let ok = PeriodLimit::of(model(0x1e), 0x00c0) == PeriodLimit::Min32
            && PeriodLimit::of(model(0x3c), 0x00c0) == PeriodLimit::Min32
            && PeriodLimit::of(model(0x3c), 0x01c0) == PeriodLimit::Min128
            && PeriodLimit::of(model(0x3d), 0x01c0) == PeriodLimit::Broadwell
            && PeriodLimit::of(model(0x3d), 0x003c) == PeriodLimit::None
            && PeriodLimit::of(model(0x9e), 0x01c0) == PeriodLimit::None
            && PeriodLimit::of(amd, 0x01c0) == PeriodLimit::None
            && PeriodLimit::Min32.apply(2) == 32
            && PeriodLimit::Min32.apply(33) == 33
            && PeriodLimit::Min128.apply(2) == 128
            && PeriodLimit::Broadwell.apply(100) == 128
            && PeriodLimit::Broadwell.apply(200) == 192
            && PeriodLimit::None.apply(2) == 2
            && PeriodLimit::BranchStack(16).apply(100) == 84
            && PeriodLimit::BranchStack(16).apply(16) == 16
            && [
                PeriodLimit::None,
                PeriodLimit::Min32,
                PeriodLimit::Min128,
                PeriodLimit::Broadwell,
                PeriodLimit::BranchStack(16),
            ]
            .into_iter()
            .all(|limit| PeriodLimit::from_raw(limit.raw()) == limit);
        if !ok {
            return TestResult::Fail("limit_period");
        }
        let acks = LvtAck::of(amd, CorePmu::Cpu) == LvtAck::Early
            && LvtAck::of(model(0x2a), CorePmu::Cpu) == LvtAck::Early
            && LvtAck::of(model(0x9e), CorePmu::Cpu) == LvtAck::Late
            && LvtAck::of(model(0xbe), CorePmu::Cpu) == LvtAck::Middle
            && LvtAck::of(model(0x9a), CorePmu::Core) == LvtAck::Late
            && LvtAck::of(model(0x9a), CorePmu::Atom) == LvtAck::Middle;
        if !acks {
            return TestResult::Fail("late_ack / mid_ack");
        }
        TestResult::Pass
    }
    kernel_test_in!("arch/x86_64/pmu", period_limits_follow_the_model);

    fn backend_survives_packing() -> TestResult {
        let legacy_amd = Backend {
            source: OverflowSource::SignBit,
            counters: 4,
            ..AMD
        };
        let atom = Backend {
            ack: LvtAck::Middle,
            full_width_write: false,
            ..INTEL
        };
        for backend in [AMD, INTEL, legacy_amd, atom] {
            if Backend::unpack(backend.pack()) != Some(backend) {
                return TestResult::Fail("a packed PMU description came back different");
            }
        }
        if Backend::unpack(0).is_some() {
            return TestResult::Fail("a CPU without a PMU description has one");
        }
        TestResult::Pass
    }
    kernel_test_in!("arch/x86_64/pmu", backend_survives_packing);

    /// IA32_PERF_GLOBAL_STATUS: GP counters in bits 0-7, fixed ones from bit 32.
    fn status_bits_map_to_slots() -> TestResult {
        let status = (1u64 << 2) | (1 << 33) | GLOBAL_STATUS_PERF_METRICS_OVF | (1 << 63);
        if status_slots(status) != (1 << 2) | (1 << (FIXED_SAMPLE_SLOT_BASE + 1)) {
            return TestResult::Fail("GLOBAL_STATUS bits went to the wrong sampling slots");
        }
        TestResult::Pass
    }
    kernel_test_in!("arch/x86_64/pmu", status_bits_map_to_slots);

    /// Without a PMU nothing samples: every entry point refuses or does
    /// nothing, and a CPU id past the tables is not indexed.
    fn slots_without_a_sampling_counter_are_inert() -> TestResult {
        let counter = PmuCounter {
            idx: 3,
            event: PmuEvent::Cycles,
            os: true,
            usr: true,
            vendor: PmuVendor::Intel,
            cpu: u16::MAX,
            kind: CounterKind::Gp,
            width: 48,
            fw: false,
            er: None,
            branches: None,
        };
        // SAFETY: the counter names no CPU that exists, so each call refuses
        // it before it touches a register.
        let refused = unsafe {
            arm_sampling(&counter, 1_000).is_err()
                && pause_sampling(&counter).is_err()
                && sampling_count(&counter).is_err()
                && sampling_state(&counter).is_err()
        };
        disarm_sampling(&counter);
        if !refused
            || restart_slot(SAMPLE_SLOTS, Some(1_000))
            || slot_count(usize::MAX, 0) != 0
            || slot_period(0, SAMPLE_SLOTS) != 0
        {
            return TestResult::Fail("a counter of no CPU or a slot past the table was used");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "arch/x86_64/pmu",
        slots_without_a_sampling_counter_are_inert
    );
}
