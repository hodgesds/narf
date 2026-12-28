// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// SPDX-FileCopyrightText: Linux kernel contributors
//
// Linux sources for portions of this file:
// - drivers/thermal/intel/therm_throt.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/drivers/thermal/intel/therm_throt.c
//   Original authors: Dmitriy Zavin
// Linux kernel credits: see LICENSES.md.
// Modified for NARF, 2026-12-28. Each CPU's state is under a lock instead of being
// the CPU's own, the register accesses go through a trait, and what Linux does on
// the CPU that comes or goes is a call to that CPU.

//! The thermal interrupt of Intel's CPUs: how often and how long a CPU is
//! throttled because it is too hot, or because of its power limit.
//!
//! A CPU that reaches its highest temperature (PROCHOT) slows itself down. It
//! interrupts when that begins and when it ends, for itself and for its package,
//! through the thermal entry of its local APIC. The handler counts and measures, for
//! `/sys/devices/system/cpu/cpu<N>/thermal_throttle/`. While the CPU is hot, a work
//! on it looks at the temperature once a second. It logs when the temperature still
//! rises, at most every five minutes, and when it is normal again.
//!
//! The same interrupt says that the CPU's HWP capabilities have changed
//! (`hwp_notify.rs`), and that it has crossed a temperature threshold, for whoever
//! has set one ([`set_threshold_hooks`]).
//!
//! Firmware may take these events in SMIs. Then they stay its own. `int_pln_enable`
//! on the command line has the CPUs interrupt for their power limit as well.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use core::fmt::{self, Write as _};
use core::sync::atomic::{AtomicBool, Ordering};

use narf_arch::x86_64::cpuid::cpuid;
use narf_arch::x86_64::msr::{
    rdmsr_or_gp_nested, rdmsr_safe_on_cpu, wrmsr_or_gp_nested, wrmsr_safe_on_cpu,
};
use narf_console::PriorityWriter;
use narf_filesystem::sysfs::{get_or_create_child, get_root, kobject_add_attr, Kobject};
use narf_interrupts::x86_64::apic;
use narf_interrupts::{dispatch, IrqStatus, VECTOR_THERMAL};
use narf_lib::smp_call::call_on_cpu;
use narf_lib::sync::{IrqSafeSpinLock, OnceLock};
use narf_lib::tcb_arena::TcbVec;
use narf_scheduler::affinity::CpuId;
use narf_scheduler::cpu_hotplug::{register_step, Step};
use narf_scheduler::workqueue::{
    cancel_delayed_work, queue_delayed_work_on, system_wq, DelayedWork, WorkFn, WorkRef,
};
use narf_time::timer::{jiffies, jiffies_to_ns, HZ};

use crate::system_pm::{register_async_system_pm, AsyncSystemPm, SystemPmFuture, SystemSleepState};

const MSR_IA32_THERM_INTERRUPT: u32 = 0x19b;
const MSR_IA32_THERM_STATUS: u32 = 0x19c;
const MSR_IA32_MISC_ENABLE: u32 = 0x1a0;
const MSR_IA32_PACKAGE_THERM_STATUS: u32 = 0x1b1;
const MSR_IA32_PACKAGE_THERM_INTERRUPT: u32 = 0x1b2;

// Both status registers, and both interrupt registers, have these bits in the
// same place.
/// `THERM_STATUS_PROCHOT`: throttled now, and `THERM_STATUS_PROCHOT_LOG`: or
/// since the bit was cleared.
const STATUS_PROCHOT: u64 = 1 << 0;
const STATUS_PROCHOT_LOG: u64 = 1 << 1;
/// `THERM_LOG_THRESHOLD0` and `THERM_LOG_THRESHOLD1`.
const LOG_THRESHOLDS: [u64; 2] = [1 << 7, 1 << 9];
/// `THERM_STATUS_POWER_LIMIT`.
const STATUS_POWER_LIMIT: u64 = 1 << 10;
/// `THERM_INT_HIGH_ENABLE` and `THERM_INT_LOW_ENABLE`: PROCHOT begins, and ends.
const INT_PROCHOT: u64 = 0b11;
/// `THERM_INT_PLN_ENABLE`.
const INT_POWER_LIMIT: u64 = 1 << 24;
/// `MSR_IA32_MISC_ENABLE_TM1` and `MSR_IA32_MISC_ENABLE_TM2`.
const MISC_ENABLE_TM1: u64 = 1 << 3;
const MISC_ENABLE_TM2: u64 = 1 << 13;

/// `CHECK_INTERVAL`: the least time between two messages, in jiffies.
const CHECK_INTERVAL: u64 = 300 * HZ;
/// `THERM_THROT_POLL_INTERVAL`.
const POLL_INTERVAL: u64 = HZ;
/// The CPU is close to PROCHOT up to this many degrees below it. One that has
/// more at the interrupt had a short spike, which is only counted.
const CLOSE: u8 = 10;

/// `int_pln_enable`.
static POWER_LIMIT_EVENTS: AtomicBool = AtomicBool::new(false);
static HOOKS: IrqSafeSpinLock<ThresholdHooks> = IrqSafeSpinLock::new(ThresholdHooks {
    core: None,
    package: None,
    package_rate_control: None,
});
/// `thermal_state` of each CPU. Empty on a machine without thermal monitoring.
static CPUS: OnceLock<TcbVec<Cpu>> = OnceLock::new();

/// Whoever sets a CPU's temperature thresholds hears here that they were crossed,
/// in interrupt context on that CPU, with its thermal status register.
#[derive(Clone, Copy, Debug, Default)]
pub struct ThresholdHooks {
    /// `platform_thermal_notify`.
    pub core: Option<fn(u64)>,
    /// `platform_thermal_package_notify`.
    pub package: Option<fn(u64)>,
    /// `platform_thermal_package_rate_control`: `package` limits its own rate.
    /// Without it, each threshold is told at most every five minutes.
    pub package_rate_control: Option<fn() -> bool>,
}

/// Set the hooks for the thresholds. The default has none.
pub fn set_threshold_hooks(hooks: ThresholdHooks) {
    *HOOKS.lock() = hooks;
}

/// `CORE_LEVEL` and `PACKAGE_LEVEL`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Level {
    Core,
    Package,
}

impl Level {
    const ALL: [Self; 2] = [Self::Core, Self::Package];

    const fn status_msr(self) -> u32 {
        match self {
            Self::Core => MSR_IA32_THERM_STATUS,
            Self::Package => MSR_IA32_PACKAGE_THERM_STATUS,
        }
    }
}

/// What a CPU can tell of its temperature.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Features {
    /// `intel_thermal_supported`: `X86_FEATURE_APIC`, `X86_FEATURE_ACPI` and
    /// `X86_FEATURE_ACC`, on an Intel CPU.
    supported: bool,
    /// `X86_FEATURE_TM2`.
    tm2: bool,
    /// `X86_FEATURE_PLN`.
    power_limit: bool,
    /// `X86_FEATURE_PTS`.
    package: bool,
    /// `X86_FEATURE_HWP`.
    hwp: bool,
    /// `X86_FEATURE_HFI`.
    hfi: bool,
}

impl Features {
    /// From ECX and EDX of CPUID leaf 1, and EAX of leaf 6.
    const fn decode(intel: bool, ecx: u32, edx: u32, power: u32) -> Self {
        const NEEDED: u32 = (1 << 9) | (1 << 22) | (1 << 29);
        Self {
            supported: intel && edx & NEEDED == NEEDED,
            tm2: ecx & (1 << 8) != 0,
            power_limit: power & (1 << 4) != 0,
            package: power & (1 << 6) != 0,
            hwp: power & (1 << 7) != 0,
            hfi: power & (1 << 19) != 0,
        }
    }

    /// Of the running CPU.
    fn probe() -> Self {
        // SAFETY: leaves 0 and 1 exist on every x86_64 CPU.
        let ((max, ..), (_, _, ecx, edx)) = unsafe { (cpuid(0, 0), cpuid(1, 0)) };
        let power = match max {
            0..=5 => 0,
            // SAFETY: the CPU has leaf 6.
            _ => unsafe { cpuid(6, 0) }.0,
        };
        Self::decode(crate::hwp::vendor_intel(), ecx, edx, power)
    }

    /// `therm_intr_core_clear_mask` and `therm_intr_pkg_clear_mask`: the log bits
    /// that a status register has. A 0 clears one and a 1 leaves it. A bit that the
    /// CPU does not have only takes a 0.
    const fn log_bits(&self, level: Level) -> u64 {
        const BASE: u64 = (1 << 1) | (1 << 3) | (1 << 5);
        const THRESHOLDS: u64 = LOG_THRESHOLDS[0] | LOG_THRESHOLDS[1];
        const POWER_LIMIT: u64 = 1 << 11;
        let mut bits = 0;
        match level {
            Level::Core => {
                bits |= BASE;
                if self.tm2 {
                    bits |= THRESHOLDS;
                }
                if self.power_limit {
                    bits |= POWER_LIMIT;
                }
                if self.hwp {
                    // Current limit and cross domain limit.
                    bits |= (1 << 13) | (1 << 15);
                }
            }
            Level::Package => {
                if self.package {
                    bits |= BASE | THRESHOLDS | POWER_LIMIT;
                }
                if self.hfi {
                    bits |= 1 << 26;
                }
            }
        }
        bits
    }
}

/// The registers of one CPU.
trait Msrs {
    fn read(&self, msr: u32) -> Option<u64>;
    fn write(&self, msr: u32, value: u64);
}

/// Of the running CPU, in interrupt context.
struct Own;

impl Msrs for Own {
    fn read(&self, msr: u32) -> Option<u64> {
        rdmsr_or_gp_nested(msr).ok()
    }

    fn write(&self, msr: u32, value: u64) {
        let _ = wrmsr_or_gp_nested(msr, value);
    }
}

/// Of the CPU with this number, in a task.
struct Of(u32);

impl Msrs for Of {
    fn read(&self, msr: u32) -> Option<u64> {
        rdmsr_safe_on_cpu(self.0, msr).ok()
    }

    fn write(&self, msr: u32, value: u64) {
        let _ = wrmsr_safe_on_cpu(self.0, msr, value);
    }
}

/// `thermal_clear_package_intr_status`: clear the log bits `bits` and no other.
fn clear_log(msrs: &impl Msrs, features: &Features, level: Level, bits: u64) {
    msrs.write(level.status_msr(), features.log_bits(level) & !bits);
}

/// `intel_init_thermal`, from `MSR_IA32_THERM_INTERRUPT` on. Returns whether the
/// CPU slows down by TM2, that is by its frequency and voltage.
fn enable_events(msrs: &impl Msrs, features: &Features, power_limits: bool) -> bool {
    let enable = |msr: u32| {
        let mut events = msrs.read(msr).unwrap_or(0) | INT_PROCHOT;
        if features.power_limit {
            events = match power_limits {
                true => events | INT_POWER_LIMIT,
                false => events & !INT_POWER_LIMIT,
            };
        }
        msrs.write(msr, events);
    };
    enable(MSR_IA32_THERM_INTERRUPT);
    if features.package {
        enable(MSR_IA32_PACKAGE_THERM_INTERRUPT);
    }
    let misc = msrs.read(MSR_IA32_MISC_ENABLE).unwrap_or(0);
    msrs.write(MSR_IA32_MISC_ENABLE, misc | MISC_ENABLE_TM1);
    features.tm2 && misc & MISC_ENABLE_TM2 != 0
}

/// How many degrees a status register says that the CPU is below its limit.
const fn below_limit(status: u64) -> u8 {
    (status >> 16) as u8 & 0x7f
}

/// What follows from a look at the temperature. `tell`: log it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Next {
    /// The temperature is normal.
    Stop { tell: bool },
    /// Look again. With `tell` it still rises.
    Again { tell: bool },
}

/// `_thermal_state`, of the core or of the package.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Throttle {
    next_check: u64,
    /// `last_interrupt_time`: when the CPU began to be throttled.
    since: Option<u64>,
    count: u64,
    last_count: u64,
    max_time_ms: u64,
    total_time_ms: u64,
    /// A message says that the CPU is throttled.
    rate_control_active: bool,
    /// `new_event`: whether PROCHOT was on at the last interrupt.
    hot: bool,
    sample_index: u8,
    sample_count: u8,
    average: u8,
    baseline_temp: u8,
    temp_samples: [u8; 3],
}

impl Throttle {
    /// `therm_throt_process` for `THERMAL_THROTTLING_EVENT`: an interrupt at `now`
    /// found `status`. Returns whether to look at the temperature from here on.
    fn event(&mut self, status: u64, now: u64) -> bool {
        let hot = status & STATUS_PROCHOT != 0;
        let was_hot = core::mem::replace(&mut self.hot, hot);
        self.count += u64::from(hot);
        match self.since {
            None if hot && below_limit(status) <= CLOSE => {
                self.baseline_temp = below_limit(status);
                self.since = Some(now);
                true
            }
            Some(since) if was_hot => {
                let time_ms = jiffies_to_ns(now.saturating_sub(since)) / 1_000_000;
                self.max_time_ms = self.max_time_ms.max(time_ms);
                self.total_time_ms += time_ms;
                self.since = None;
                false
            }
            _ => false,
        }
    }

    /// `throttle_active_work`: the CPU is or was throttled, and has `status` at
    /// `now`.
    fn look(&mut self, status: u64, now: u64) -> Next {
        const SAMPLES: usize = 3;
        let temp = below_limit(status);
        if status & STATUS_PROCHOT_LOG == 0 && temp > self.baseline_temp {
            return Next::Stop {
                tell: core::mem::take(&mut self.rate_control_active),
            };
        }
        if now < self.next_check && self.rate_control_active {
            return Next::Again { tell: false };
        }
        self.next_check = now + CHECK_INTERVAL;
        if self.count != self.last_count {
            // "There was one new thermal interrupt".
            self.last_count = self.count;
            self.average = 0;
            self.sample_count = 0;
            self.sample_index = 0;
        }
        self.temp_samples[usize::from(self.sample_index)] = temp;
        self.sample_count = self.sample_count.wrapping_add(1);
        self.sample_index = (self.sample_index + 1) % SAMPLES as u8;
        if usize::from(self.sample_count) < SAMPLES {
            return Next::Again { tell: false };
        }
        let sum: u16 = self.temp_samples.iter().copied().map(u16::from).sum();
        let average = (sum / SAMPLES as u16) as u8;
        // Less below the limit than before is hotter.
        let hotter = self.average > average;
        self.rate_control_active |= hotter;
        self.average = average;
        Next::Again { tell: hotter }
    }
}

/// `thermal_state`. An array has the core first, and the package second.
#[derive(Clone, Copy, Debug, Default)]
struct State {
    features: Features,
    /// Between `thermal_throttle_online` and `thermal_throttle_offline`.
    online: bool,
    throttle: [Throttle; 2],
    /// `core_power_limit.count` and `package_power_limit.count`.
    power_limits: [u64; 2],
    /// `core_thresh0.next_check` and so on.
    next_threshold: [[u64; 2]; 2],
}

impl State {
    /// `thresh_event_valid`.
    fn threshold_due(&mut self, level: Level, threshold: usize, now: u64) -> bool {
        let next = &mut self.next_threshold[level as usize][threshold];
        let due = now >= *next;
        if due {
            *next = now + CHECK_INTERVAL;
        }
        due
    }
}

/// `therm_work`, and whose it is.
#[repr(C)]
struct Watch {
    /// First, so that a work of [`watch_work`] is a [`Watch`].
    work: DelayedWork,
    cpu: u32,
    level: Level,
}

impl Watch {
    fn new(cpu: u32, level: Level) -> Self {
        Self {
            work: DelayedWork::new(WorkFn::Sync(watch_work), false),
            cpu,
            level,
        }
    }
}

struct Cpu {
    number: u32,
    /// Not while a call to another CPU is waited for.
    state: IrqSafeSpinLock<State>,
    watches: [Watch; 2],
}

impl Cpu {
    fn new(number: u32) -> Self {
        Self {
            number,
            state: IrqSafeSpinLock::new(State::default()),
            watches: Level::ALL.map(|level| Watch::new(number, level)),
        }
    }

    /// `intel_thermal_interrupt`, but for HWP. Returns of the core and the package
    /// whether to look at their temperature from here on.
    fn interrupt(
        &self,
        msrs: &impl Msrs,
        now: u64,
        power_limits: bool,
        hooks: &ThresholdHooks,
    ) -> [bool; 2] {
        let features = self.state.lock().features;
        Level::ALL.map(|level| {
            if level == Level::Package && !features.package {
                return false;
            }
            let Some(status) = msrs.read(level.status_msr()) else {
                return false;
            };
            self.tell_thresholds(level, status, now, hooks);
            let mut state = self.state.lock();
            let look = state.throttle[level as usize].event(status, now);
            if features.power_limit && power_limits && status & STATUS_POWER_LIMIT != 0 {
                state.power_limits[level as usize] += 1;
            }
            look
        })
    }

    /// `notify_thresholds` and `notify_package_thresholds`.
    fn tell_thresholds(&self, level: Level, status: u64, now: u64, hooks: &ThresholdHooks) {
        let (tell, rate_control) = match level {
            Level::Core => (hooks.core, None),
            Level::Package => (hooks.package, hooks.package_rate_control),
        };
        let reached = LOG_THRESHOLDS.map(|bit| status & bit != 0);
        let Some(tell) = tell.filter(|_| reached.contains(&true)) else {
            return;
        };
        if rate_control.is_some_and(|limits| limits()) {
            tell(status);
            return;
        }
        for (threshold, reached) in reached.into_iter().enumerate() {
            let due = reached && self.state.lock().threshold_due(level, threshold, now);
            if due {
                tell(status);
            }
        }
    }

    /// `throttle_active_work`. Returns the number of events as well. `None`: the
    /// CPU has gone offline.
    fn look(&self, msrs: &impl Msrs, level: Level, now: u64) -> Option<(Next, u64)> {
        let status = msrs.read(level.status_msr())?;
        let (next, count, features) = {
            let mut state = self.state.lock();
            let features = state.features;
            let throttle = &mut state.throttle[level as usize];
            (throttle.look(status, now), throttle.count, features)
        };
        if matches!(next, Next::Again { .. }) {
            clear_log(msrs, &features, level, STATUS_PROCHOT_LOG);
        }
        Some((next, count))
    }

    /// `schedule_delayed_work_on(this_cpu, &state->therm_work,
    /// THERM_THROT_POLL_INTERVAL)`, unless the CPU goes offline.
    fn look_soon(&'static self, level: Level) {
        let state = self.state.lock();
        if state.online {
            let work = &self.watches[level as usize].work;
            // SAFETY: `self` is a static.
            unsafe {
                queue_delayed_work_on(self.number as usize, system_wq(), work, POLL_INTERVAL)
            };
        }
    }

    /// `cancel_delayed_work_sync` for both works. One that runs is not waited
    /// for: it does not start again.
    fn stop(&self) {
        self.state.lock().online = false;
        for watch in &self.watches {
            let _ = cancel_delayed_work(&watch.work);
        }
        for throttle in &mut self.state.lock().throttle {
            throttle.rate_control_active = false;
        }
    }
}

/// What the kernel knows of `cpu`, on a machine with thermal monitoring.
fn cpu_data(cpu: usize) -> Option<&'static Cpu> {
    CPUS.get()?.get(cpu)
}

/// `smp_thermal_vector`.
fn interrupt(_cookie: u64) -> IrqStatus {
    crate::hwp_notify::interrupt();
    let Some(cpu) = cpu_data(narf_lib::percpu::current_cpu()) else {
        return IrqStatus::Handled;
    };
    let hooks = *HOOKS.lock();
    let power_limits = POWER_LIMIT_EVENTS.load(Ordering::Relaxed);
    let look = cpu.interrupt(&Own, jiffies(), power_limits, &hooks);
    for (level, look) in Level::ALL.into_iter().zip(look) {
        if look {
            cpu.look_soon(level);
        }
    }
    IrqStatus::Handled
}

/// What the log says of a throttled CPU.
struct Message {
    cpu: u32,
    level: Level,
    throttled: bool,
    count: u64,
}

impl fmt::Display for Message {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let level = match self.level {
            Level::Core => "Core",
            Level::Package => "Package",
        };
        let what = match self.throttled {
            true => "temperature is above threshold, cpu clock is throttled",
            false => "temperature/speed normal",
        };
        write!(
            f,
            "CPU{}: {level} {what} (total events = {})",
            self.cpu, self.count
        )
    }
}

/// `throttle_active_work`, on the CPU itself.
fn watch_work(work: WorkRef) {
    // SAFETY: only a `Watch` has this function. Its work is its first field, and
    // both are `repr(C)`. It is in `CPUS`, which stays.
    let watch = unsafe { &*work.as_ptr().cast::<Watch>() };
    let (number, level) = (watch.cpu, watch.level);
    let Some(cpu) = cpu_data(number as usize) else {
        return;
    };
    let Some((next, count)) = cpu.look(&Of(number), level, jiffies()) else {
        return;
    };
    let message = |throttled: bool| Message {
        cpu: number,
        level,
        throttled,
        count,
    };
    match next {
        Next::Stop { tell } => {
            if tell {
                let _ = writeln!(PriorityWriter::<6>, "{}", message(false));
            }
        }
        Next::Again { tell } => {
            if tell {
                let _ = writeln!(PriorityWriter::<4>, "{}", message(true));
            }
            cpu.look_soon(level);
        }
    }
}

/// Whose the thermal events of a CPU are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Owner {
    /// The CPU has no thermal monitoring, or did not answer.
    Nobody,
    /// Firmware takes them in SMIs.
    Firmware,
    Kernel {
        tm2: bool,
    },
}

/// The answer of a CPU that is told to begin.
struct Begun {
    power_limits: bool,
    features: Features,
    owner: Owner,
}

/// `intel_init_thermal`, on the CPU itself. The interrupt is still masked.
fn begin_here(begun: u64) -> u64 {
    // SAFETY: the address of the caller's own `Begun`, for which it waits.
    let begun = unsafe { &mut *(begun as *mut Begun) };
    begun.features = Features::probe();
    if begun.features.supported {
        // SAFETY: an Intel CPU that runs tasks, with interrupts masked.
        begun.owner = match unsafe { apic::take_thermal_lvt() } {
            true => Owner::Kernel {
                tm2: enable_events(&Own, &begun.features, begun.power_limits),
            },
            false => Owner::Firmware,
        };
    }
    0
}

/// Mask or unmask the interrupt of the running CPU.
fn mask_here(masked: u64) -> u64 {
    // SAFETY: `begin_here` took the entry on this CPU, and `init` installed the
    // handler first. Interrupts are masked.
    unsafe { apic::mask_thermal_lvt(masked != 0) };
    0
}

/// `/sys/devices/system/cpu/cpu<N>`.
fn cpu_device(cpu: usize) -> Arc<Kobject> {
    let devices = get_or_create_child(&get_root(), "devices");
    let system = get_or_create_child(&devices, "system");
    let cpus = get_or_create_child(&system, "cpu");
    get_or_create_child(&cpus, &format!("cpu{cpu}"))
}

/// The directory of [`add_files`].
const GROUP: &str = "thermal_throttle";

/// `therm_throt_device_show_*`: nothing for a CPU that is offline.
fn show(cpu: &Cpu, value: fn(&State) -> u64) -> String {
    match narf_lib::smp::is_online(cpu.number) {
        true => format!("{}\n", value(&cpu.state.lock())),
        false => String::new(),
    }
}

/// `thermal_throttle_add_dev`.
fn add_files(device: &Arc<Kobject>, cpu: &'static Cpu, power_limits: bool) {
    const CORE: usize = Level::Core as usize;
    const PACKAGE: usize = Level::Package as usize;
    let group = get_or_create_child(device, GROUP);
    let add = |name: &'static str, value: fn(&State) -> u64| {
        kobject_add_attr(&group, name, move || show(cpu, value));
    };
    let features = cpu.state.lock().features;
    let power_limits = features.power_limit && power_limits;
    add("core_throttle_count", |state| state.throttle[CORE].count);
    add("core_throttle_max_time_ms", |state| {
        state.throttle[CORE].max_time_ms
    });
    add("core_throttle_total_time_ms", |state| {
        state.throttle[CORE].total_time_ms
    });
    if power_limits {
        add("core_power_limit_count", |state| state.power_limits[CORE]);
    }
    if features.package {
        add("package_throttle_count", |state| {
            state.throttle[PACKAGE].count
        });
        add("package_throttle_max_time_ms", |state| {
            state.throttle[PACKAGE].max_time_ms
        });
        add("package_throttle_total_time_ms", |state| {
            state.throttle[PACKAGE].total_time_ms
        });
        if power_limits {
            add("package_power_limit_count", |state| {
                state.power_limits[PACKAGE]
            });
        }
    }
}

/// `intel_init_thermal` and `thermal_throttle_online`: `cpu` runs tasks, and may
/// have lost its registers.
fn cpu_online(cpu: usize) -> Owner {
    let Some(data) = cpu_data(cpu) else {
        return Owner::Nobody;
    };
    let power_limits = POWER_LIMIT_EVENTS.load(Ordering::Relaxed);
    let mut begun = Begun {
        power_limits,
        features: Features::default(),
        owner: Owner::Nobody,
    };
    let number = cpu as u32;
    if call_on_cpu(number, begin_here, core::ptr::addr_of_mut!(begun) as u64).is_err() {
        return Owner::Nobody;
    }
    if let Owner::Kernel { .. } = begun.owner {
        {
            let mut state = data.state.lock();
            state.features = begun.features;
            state.online = true;
        }
        let _ = call_on_cpu(number, mask_here, 0);
        add_files(&cpu_device(cpu), data, power_limits);
    }
    begun.owner
}

/// `thermal_throttle_offline`: `cpu` is about to go offline.
fn cpu_offline(cpu: usize) {
    let Some(data) = cpu_data(cpu).filter(|data| data.state.lock().online) else {
        return;
    };
    let _ = call_on_cpu(cpu as u32, mask_here, 1);
    data.stop();
    cpu_device(cpu).remove_child(GROUP);
}

/// A sleep of the machine. For all but suspend-to-idle Linux takes every CPU
/// offline but the boot CPU. In suspend-to-idle what a CPU counts and measures goes
/// on, but here its local APIC may have been reset.
#[derive(Debug)]
struct SystemSleep;

impl AsyncSystemPm for SystemSleep {
    fn prepare_suspend<'a>(&'a self) -> SystemPmFuture<'a> {
        Box::pin(async {
            let boot = CpuId::BOOT.0 as usize;
            for cpu in narf_lib::smp::online_bitmap().without(boot).iter() {
                cpu_offline(cpu);
            }
            Ok(())
        })
    }

    fn prepare_suspend_target<'a>(&'a self, target: SystemSleepState) -> SystemPmFuture<'a> {
        match target {
            SystemSleepState::S0Idle => Box::pin(async { Ok(()) }),
            _ => self.prepare_suspend(),
        }
    }

    /// The boot CPU too may have lost its registers.
    fn resume_from_suspend<'a>(&'a self) -> SystemPmFuture<'a> {
        Box::pin(async {
            for cpu in narf_lib::smp::online_bitmap().iter() {
                let _ = cpu_online(cpu);
            }
            Ok(())
        })
    }
}

/// `int_pln_enable_setup`.
fn wants_power_limits(cmdline: &str) -> bool {
    cmdline
        .split_ascii_whitespace()
        .any(|word| word == "int_pln_enable")
}

/// `intel_init_thermal` on every CPU that is online, and
/// `thermal_throttle_init_device`. In a task. Returns whether this machine has
/// thermal monitoring.
pub fn init() -> bool {
    if CPUS.get().is_some() {
        return true;
    }
    if !Features::probe().supported {
        return false;
    }
    let power_limits = wants_power_limits(narf_boot::cmdline());
    POWER_LIMIT_EVENTS.store(power_limits, Ordering::Relaxed);
    let cpus = 0..narf_lib::smp::cpu_id_bound();
    let _ = CPUS.set(cpus.map(|cpu| Cpu::new(cpu as u32)).collect());
    dispatch::install_handler_named(VECTOR_THERMAL, "thermal", 0, interrupt);
    register_step(Step {
        online: |cpu| {
            let _ = cpu_online(cpu.0 as usize);
        },
        offline: |cpu| cpu_offline(cpu.0 as usize),
        dead: |_| {},
    });
    register_async_system_pm("thermal_throttle", Arc::new(SystemSleep));
    let mut told = false;
    for cpu in narf_lib::smp::online_bitmap().iter() {
        match cpu_online(cpu) {
            Owner::Kernel { tm2 } if !told => {
                told = true;
                let _ = writeln!(
                    PriorityWriter::<6>,
                    "CPU0: Thermal monitoring enabled ({})",
                    if tm2 { "TM2" } else { "TM1" }
                );
            }
            Owner::Firmware => {
                narf_console::pr_debug!("CPU{}: Thermal monitoring handled by SMI", cpu);
            }
            Owner::Kernel { .. } | Owner::Nobody => {}
        }
    }
    true
}

#[cfg(feature = "kernel-test")]
#[path = "therm_throt_tests.rs"]
mod tests;
