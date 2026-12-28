// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// (C) Copyright 2014, 2015 Linaro Ltd.
// Linux sources for portions of this file:
// - drivers/cpufreq/cppc_cpufreq.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4/drivers/cpufreq/cppc_cpufreq.c
//   Original author: Ashwin Chaugule
// - drivers/base/arch_topology.c (GPL-2.0), topology_init_cpu_capacity_cppc
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4/drivers/base/arch_topology.c
// Linux kernel credits: see LICENSES.md.
// Modified for NARF, 2026-12-28.

//! `cppc_cpufreq`: the cpufreq driver of Arm machines with ACPI.
//!
//! A CPU is asked for a performance on a scale of the firmware, not for a
//! frequency. The two belong together as a line ([`CppcCpu`]), so the driver takes
//! any frequency and has no table. The registers are in [`crate::cppc_acpi`].
//! Where all of them are in memory the scheduler sets them itself, in a PCC
//! subspace the task of the policy does. The limits of the policy go to the CPU with
//! each change, for one that chooses its performance itself (`auto_select`).
//!
//! The counters of the CPPC tell how fast a CPU ran, which is what the load
//! averages need ([`crate::freq_scale`]). CPUs with activity monitors use those.
//! Counters in a PCC subspace are read by a task, and only if
//! `cppc_cpufreq.fie_disabled=0` asks for that, for it takes a command every tick.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicU64, Ordering};

use narf_filesystem::FsError;
use narf_lib::cpumask::{AtomicCpuMask, CpuMask};
use narf_lib::percpu::MAX_CPUS;
use narf_lib::sync::{IrqSafeSpinLock, OnceLock};
use narf_scheduler::cpu_capacity::{cpu_capacity, SCHED_CAPACITY_SCALE};

use crate::acpi_cpc::{CppcError, PerfCaps};
use crate::cppc_acpi::{
    self, shared_cpus, Controls, CpuCpc, Feedback, Psd, Shared, LIMITED_BELOW_DESIRED,
};
use crate::cpufreq_common::{kstrtobool, kstrtoul, Worker};
use crate::cpufreq_policy::{
    self, cpu_list, Attribute, CpuFreqError, CpuPolicy, Driver, Flags, Frequency, PolicyOps, Setup,
};
use crate::energy_model::cppc::{
    dmi_max_khz, register as register_model, squeeze_classes, CppcCpu,
};
use crate::freq_scale::{self, Source};

type Cpus = Arc<[Option<Arc<CpuCpc>>]>;

fn of(cpus: &[Option<Arc<CpuCpc>>], cpu: usize) -> Option<&CpuCpc> {
    cpus.get(cpu)?.as_deref()
}

fn khz(value: u64) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

// ── The driver ─────────────────────────────────────────────────────

/// `cppc_cpufreq_driver`.
pub struct CppcDriver {
    cpus: Cpus,
    /// `efficiency_class` of every CPU. `None` if they are all of one class: there
    /// are no energy models then.
    classes: Option<Vec<u32>>,
    dmi_max_khz: u64,
    /// The least time between two changes on this kind of CPU, if that is known.
    delay_us: Option<u32>,
    /// The counters tell how fast the CPUs ran (not `fie_disabled`).
    counters: bool,
}

impl core::fmt::Debug for CppcDriver {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CppcDriver").finish_non_exhaustive()
    }
}

impl CppcDriver {
    /// For the CPUs with these registers, by their numbers. The maximum speed in the
    /// DMI table counts where the firmware gives no frequencies.
    pub fn new(cpus: Cpus, dmi_max_khz: u64, delay_us: Option<u32>, counters: bool) -> Self {
        // `populate_efficiency_class`.
        let class = |cpu: &Option<Arc<CpuCpc>>| cpu.as_ref().map(|cpu| cpu.class());
        let classes: Option<Vec<u8>> = cpus.iter().map(class).collect();
        Self {
            cpus,
            classes: classes.and_then(|classes| squeeze_classes(&classes)),
            dmi_max_khz,
            delay_us,
            counters,
        }
    }
}

impl Driver for CppcDriver {
    fn name(&self) -> &'static str {
        "cppc_cpufreq"
    }

    fn flags(&self) -> Flags {
        Flags {
            need_update_limits: true,
            ..Flags::default()
        }
    }

    /// `cppc_cpufreq_cpu_init`.
    fn init(&self, cpu: u32) -> Result<Setup, CpuFreqError> {
        let at = cpu as usize;
        // `cppc_cpufreq_get_cpu_data`.
        let known = || {
            let regs = of(&self.cpus, at)?;
            let psd = |cpu: &Option<Arc<CpuCpc>>| {
                let psd = cpu.as_ref().map(|cpu| cpu.psd());
                psd.unwrap_or_default()
            };
            let psds: Vec<Psd> = self.cpus.iter().map(psd).collect();
            Some((regs, shared_cpus(at, &psds)?, regs.caps().ok()?))
        };
        let Some((regs, (together, shared), caps)) = known() else {
            let _ = writeln!(
                narf_console::Writer,
                "  cppc_cpufreq: Error in acquiring _CPC/_PSD data for CPU{cpu}."
            );
            return Err(CpuFreqError::NoSuchCpu);
        };
        let cpus = match shared {
            // Every CPU gets a policy.
            Shared::Hardware | Shared::None => CpuMask::single(at),
            Shared::Any => together,
            Shared::All => return Err(CpuFreqError::Unsupported),
        };
        let line = CppcCpu {
            caps,
            dmi_max_khz: self.dmi_max_khz,
            capacity: u64::from(SCHED_CAPACITY_SCALE),
            class: 0,
        };
        // `cppc_cpufreq_get_transition_delay_us`.
        let delay_us = self.delay_us.unwrap_or_else(|| {
            regs.transition_latency_ns()
                .unwrap_or(cpufreq_policy::DEFAULT_TRANSITION_LATENCY_NS)
                / 1000
        });
        // `cppc_allow_fast_switch`.
        let direct = |cpu| of(&self.cpus, cpu).is_some_and(|regs| regs.allows_fast_switch());
        let fast_switch = cpus.iter().all(direct);
        let ops = Arc::new(CppcPolicy {
            cpus: self.cpus.clone(),
            together,
            governed: cpus,
            line,
            class: self.classes.as_ref().map(|classes| classes[at]),
            counters: self.counters,
            controls: IrqSafeSpinLock::new(Controls::default()),
            policy: OnceLock::new(),
        });
        // The highest performance for now. The governors adjust it later.
        ops.online(cpu)?;
        Ok(Setup {
            cpus,
            table: Vec::new(),
            range: (
                khz(line.perf_to_khz(caps.lowest_perf)),
                khz(line.perf_to_khz(caps.nominal_perf)),
            ),
            transition_latency_ns: 0,
            transition_delay_us: delay_us,
            any_cpu: true,
            fast_switch,
            suspend_khz: 0,
            boost: caps.highest_perf > caps.nominal_perf,
            ops: Box::new(ops),
        })
    }
}

/// `struct cppc_cpudata`. The files of the policy have it too.
struct CppcPolicy {
    cpus: Cpus,
    /// `shared_cpu_map`.
    together: CpuMask,
    /// The CPUs of the policy.
    governed: CpuMask,
    /// `perf_caps`, and how performance and frequency belong together.
    line: CppcCpu,
    class: Option<u32>,
    counters: bool,
    /// `perf_ctrls`: what the CPUs were asked for last.
    controls: IrqSafeSpinLock<Controls>,
    /// The policy, once it is there.
    policy: OnceLock<Weak<CpuPolicy>>,
}

impl CppcPolicy {
    /// Ask the CPUs for `perf`. In any context where they allow fast switches.
    fn set(&self, cpu: u32, perf: u64) -> Result<(), CpuFreqError> {
        let regs = of(&self.cpus, cpu as usize).ok_or(CpuFreqError::NoSuchCpu)?;
        let limits = self.limits();
        let wanted = {
            let mut controls = self.controls.lock();
            controls.desired = perf;
            if let Some((min, max)) = limits {
                (controls.min, controls.max) = (Some(min), Some(max));
            }
            *controls
        };
        regs.set_controls(&wanted).map_err(|_| CpuFreqError::Io)
    }

    /// `cppc_cpufreq_get_perf_limits`: the limits of the policy as performance. `None`
    /// before there is one: the CPU keeps those that the firmware gave it.
    fn limits(&self) -> Option<(u64, u64)> {
        let (min, max) = self.policy.get()?.upgrade()?.limits();
        let caps = &self.line.caps;
        let perf = |khz: u32| {
            let perf = self.line.khz_to_perf(u64::from(khz));
            perf.clamp(caps.lowest_perf, caps.highest_perf)
        };
        Some((perf(min), perf(max)))
    }

    /// `store_auto_select`: the CPU chooses its performance itself from now on, within
    /// the limits of the policy, or does not.
    fn set_autonomous(&self, regs: &CpuCpc, on: bool) -> Result<(), CppcError> {
        regs.set_autonomous(on)?;
        let limits = self.limits();
        let (before, wanted) = {
            let mut controls = self.controls.lock();
            let before = *controls;
            controls.autonomous = on;
            if let Some((min, max)) = limits.filter(|_| on) {
                (controls.min, controls.max) = (Some(min), Some(max));
            }
            (before, *controls)
        };
        if !on {
            return Ok(());
        }
        regs.set_controls(&wanted).inspect_err(|_| {
            let _ = regs.set_autonomous(before.autonomous);
            let mut controls = self.controls.lock();
            (controls.min, controls.max) = (before.min, before.max);
            controls.autonomous = before.autonomous;
        })
    }

    /// `cppc_get_perf_limited_filtered`: a CPU that chooses its performance itself is
    /// asked for none, so that it cannot be below that.
    fn limited(&self, regs: &CpuCpc) -> Result<u64, CppcError> {
        let bits = regs.limited()?;
        Ok(match self.controls.lock().autonomous {
            true => bits & !LIMITED_BELOW_DESIRED,
            false => bits,
        })
    }

    /// `cppc_get_perf_ctrs_sample` and what `cppc_cpufreq_get_rate` makes of it. A
    /// CPU that sleeps does not count. Then what it is asked for tells the
    /// frequency.
    fn delivered(&self, regs: &CpuCpc) -> Result<u64, CppcError> {
        let known = regs.feedback().and_then(|first| {
            let pause = narf_time::Deadline::after_us(2);
            while !pause.expired() {
                core::hint::spin_loop();
            }
            let reference = self.line.caps.reference_perf;
            Ok(delivered_perf(reference, &first, &regs.feedback()?))
        });
        match known {
            Ok(Some(perf)) => Ok(perf),
            // Some platforms put what it really is there.
            Ok(None) | Err(CppcError::Invalid) => {
                let told = regs.desired().ok().filter(|&perf| perf != 0);
                Ok(told.unwrap_or_else(|| self.controls.lock().desired))
            }
            Err(error) => Err(error),
        }
    }
}

impl PolicyOps for Arc<CppcPolicy> {
    /// `cppc_cpufreq_get_rate`.
    fn get(&self, cpu: u32) -> u32 {
        let perf = of(&self.cpus, cpu as usize).map(|regs| self.delivered(regs));
        match perf {
            Some(Ok(perf)) => khz(self.line.perf_to_khz(perf)),
            _ => 0,
        }
    }

    /// `cppc_cpufreq_set_target`.
    fn target(&self, cpu: u32, to: Frequency) -> Result<(), CpuFreqError> {
        self.set(cpu, self.line.khz_to_perf(u64::from(to.khz)))
    }

    /// `cppc_cpufreq_fast_switch`.
    fn fast_switch(&self, cpu: u32, khz: u32) -> Option<u32> {
        let set = self.set(cpu, self.line.khz_to_perf(u64::from(khz)));
        set.ok().map(|()| khz)
    }

    /// `cppc_cpufreq_set_boost`.
    fn highest(&self, boost: bool) -> Option<u32> {
        let caps = &self.line.caps;
        let perf = if boost {
            caps.highest_perf
        } else {
            caps.nominal_perf
        };
        Some(khz(self.line.perf_to_khz(perf)))
    }

    /// The lowest performance that is still efficient. The user may go below it.
    fn first_min(&self) -> u32 {
        khz(self.line.perf_to_khz(self.line.caps.lowest_nonlinear_perf))
    }

    fn created(&self, policy: &Arc<CpuPolicy>) {
        let _ = self.policy.set(Arc::downgrade(policy));
    }

    /// The part of `cppc_cpufreq_cpu_init` that talks to the CPU.
    fn online(&self, cpu: u32) -> Result<(), CpuFreqError> {
        let regs = of(&self.cpus, cpu as usize).ok_or(CpuFreqError::NoSuchCpu)?;
        let given = regs.controls().map_err(|_| CpuFreqError::Io)?;
        match regs.enable(true) {
            // Not every CPU has the register.
            Ok(()) | Err(CppcError::Unsupported) => {}
            Err(error) => {
                let _ = writeln!(
                    narf_console::Writer,
                    "  cppc_cpufreq: Failed to enable CPPC for CPU{cpu} ({error:?})"
                );
                return Err(CpuFreqError::Io);
            }
        }
        let caps = &self.line.caps;
        let wanted = Controls {
            desired: caps.highest_perf,
            ..given
        };
        *self.controls.lock() = wanted;
        if regs.set_controls(&wanted).is_err() {
            let _ = regs.enable(false);
            return Err(CpuFreqError::Io);
        }
        if self.counters {
            start_counting(&self.cpus, &self.governed, caps);
        }
        Ok(())
    }

    /// `cppc_cpufreq_cpu_exit`.
    fn offline(&self, cpu: u32) {
        if self.counters {
            freq_scale::clear_source(Source::Cppc, &self.governed);
        }
        let _ = self.set(cpu, self.line.caps.lowest_perf);
    }

    /// `cppc_cpufreq_register_em`.
    fn register_energy_model(&self, policy: &CpuPolicy) {
        let Some(class) = self.class else {
            return;
        };
        let cpu = policy.cpu();
        let facts = CppcCpu {
            capacity: u64::from(cpu_capacity(cpu)),
            class,
            ..self.line
        };
        // Without a model energy aware scheduling stays off.
        let _ = register_model(cpu, &self.together, &facts);
    }

    /// `cppc_cpufreq_attr`.
    fn attributes(&self, policy: &Arc<CpuPolicy>) -> Vec<Attribute> {
        let together = self.together;
        let file = |name, get: Get, set: Set| {
            let (ops, of_policy) = (self.clone(), policy.clone());
            let show = move || match get(&ops, managed(&ops, &of_policy)?) {
                Err(CppcError::Unsupported) => Ok(String::from("<unsupported>\n")),
                value => value
                    .map(|value| alloc::format!("{value}\n"))
                    .map_err(CppcError::errno),
            };
            let (ops, of_policy) = (self.clone(), policy.clone());
            let store = move |data: &[u8]| set(&ops, managed(&ops, &of_policy)?, data);
            Attribute {
                name,
                show: Arc::new(show),
                store: Some(Arc::new(store)),
            }
        };
        alloc::vec![
            Attribute {
                name: "freqdomain_cpus",
                show: Arc::new(move || Ok(cpu_list(&together))),
                store: None,
            },
            file(
                "auto_select",
                |_, regs| regs.autonomous().map(u64::from),
                |ops, regs, data| {
                    let on = kstrtobool(data)?;
                    ops.set_autonomous(regs, on).map_err(CppcError::errno)
                },
            ),
            file(
                "auto_act_window",
                |_, regs| regs.activity_window(),
                |_, regs, data| store_number(data, |us| regs.set_activity_window(us)),
            ),
            file(
                "energy_performance_preference_val",
                |_, regs| regs.energy_preference(),
                |_, regs, data| store_number(data, |value| regs.set_energy_preference(value)),
            ),
            file("perf_limited", CppcPolicy::limited, |_, regs, data| {
                store_number(data, |bits| regs.clear_limited(bits))
            }),
        ]
    }
}

/// The registers of the CPU that manages `policy`.
fn managed<'a>(ops: &'a CppcPolicy, policy: &CpuPolicy) -> Result<&'a CpuCpc, FsError> {
    of(&ops.cpus, policy.cpu() as usize).ok_or(FsError::NoDevice)
}

type Get = fn(&CppcPolicy, &CpuCpc) -> Result<u64, CppcError>;
type Set = fn(&CppcPolicy, &CpuCpc, &[u8]) -> Result<(), FsError>;

/// `cppc_cpufreq_sysfs_store_u64`. A number that is out of range is `-EINVAL`.
fn store_number(
    data: &[u8],
    set: impl FnOnce(u64) -> Result<(), CppcError>,
) -> Result<(), FsError> {
    set(kstrtoul(data)?).map_err(|error| match error {
        CppcError::Invalid => FsError::InvalidData,
        error => error.errno(),
    })
}

// ── How fast the CPUs ran ──────────────────────────────────────────

/// `get_delta`: a counter of 32 bits can wrap.
fn difference(now: u64, before: u64) -> u64 {
    if now > before || before > u64::from(u32::MAX) {
        return now.wrapping_sub(before);
    }
    u64::from((now as u32).wrapping_sub(before as u32))
}

/// `cppc_perf_from_fbctrs`: the average performance between two readings, of a CPU
/// whose counters run equally fast at the performance `reference_perf`. `None` if a
/// counter did not move.
pub fn delivered_perf(reference_perf: u64, before: &Feedback, now: &Feedback) -> Option<u64> {
    let reference = difference(now.reference, before.reference);
    let delivered = difference(now.delivered, before.delivered);
    if reference == 0 || delivered == 0 {
        return None;
    }
    let perf = u128::from(reference_perf) * u128::from(delivered) / u128::from(reference);
    // Less than 1 counts as nothing.
    Some(u64::try_from(perf).unwrap_or(u64::MAX)).filter(|&perf| perf != 0)
}

/// `__cppc_scale_freq_tick` between two readings: the scale of a CPU with the reference
/// performance and the highest performance `perfs`.
pub fn scale_between(before: &Feedback, now: &Feedback, perfs: (u64, u64)) -> Option<u32> {
    let perf = delivered_perf(perfs.0, before, now)?;
    let full = u64::from(SCHED_CAPACITY_SCALE);
    let scale = perf.saturating_mul(full).checked_div(perfs.1)?;
    // More comes of a counter that wrapped.
    Some(scale.min(full) as u32)
}

/// `cppc_freq_inv`: the last reading of a CPU. Written by its tick, or by the task
/// ([`later`]) for a CPU whose counters are in a PCC subspace.
struct Counted {
    /// 0 before the first reading.
    reference: AtomicU64,
    delivered: AtomicU64,
    /// The two of `perf_caps` that count here.
    reference_perf: AtomicU64,
    highest_perf: AtomicU64,
}

static COUNTED: [Counted; MAX_CPUS] = [const {
    Counted {
        reference: AtomicU64::new(0),
        delivered: AtomicU64::new(0),
        reference_perf: AtomicU64::new(0),
        highest_perf: AtomicU64::new(0),
    }
}; MAX_CPUS];

impl Counted {
    fn keep(&self, reading: &Feedback) {
        self.reference.store(reading.reference, Ordering::Relaxed);
        self.delivered.store(reading.delivered, Ordering::Relaxed);
    }

    /// The scale since the last time.
    fn advance(&self, now: &Feedback) -> Option<u32> {
        let of = |value: &AtomicU64| value.load(Ordering::Relaxed);
        let before = Feedback {
            reference: of(&self.reference),
            delivered: of(&self.delivered),
            wraparound_time: 0,
        };
        if before.reference == 0 {
            // The CPU was offline as the policy came.
            self.keep(now);
            return None;
        }
        let perfs = (of(&self.reference_perf), of(&self.highest_perf));
        let scale = scale_between(&before, now, perfs)?;
        self.keep(now);
        Some(scale)
    }
}

/// `cppc_cpufreq_cpu_fie_init`: the counters of `governed` tell their scale, if all
/// of them that are online count. One that comes later starts with its first tick.
fn start_counting(cpus: &Cpus, governed: &CpuMask, caps: &PerfCaps) {
    for cpu in governed.iter() {
        let counted = &COUNTED[cpu];
        counted
            .reference_perf
            .store(caps.reference_perf, Ordering::Relaxed);
        counted
            .highest_perf
            .store(caps.highest_perf, Ordering::Relaxed);
        match of(cpus, cpu).map(|regs| regs.feedback()) {
            Some(Ok(reading)) => counted.keep(&reading),
            _ if narf_lib::smp::is_online(cpu as u32) => return,
            _ => counted.keep(&Feedback::default()),
        }
    }
    freq_scale::set_source(Source::Cppc, governed);
}

/// `cppc_scale_freq_tick` and `cppc_scale_freq_tick_pcc`, in the tick of `cpu`.
fn tick(cpu: usize) -> Option<u32> {
    let regs = of(cppc_acpi::machine()?, cpu)?;
    if regs.feedback_is_in_pcc() {
        // That may sleep.
        LATER.set(cpu, Ordering::Release);
        COUNTER.kick();
        return None;
    }
    COUNTED.get(cpu)?.advance(&regs.feedback().ok()?)
}

/// The CPUs whose tick waits for `kworker_fie`, and that task.
static LATER: AtomicCpuMask = AtomicCpuMask::new();
static COUNTER: Worker = Worker::new();

/// `cppc_scale_freq_workfn`.
async fn later() {
    loop {
        COUNTER.wait().await;
        let cpus = LATER.load(Ordering::Acquire);
        LATER.fetch_and_not(&cpus, Ordering::AcqRel);
        for cpu in cpus.iter() {
            let regs = cppc_acpi::machine().and_then(|cpus| of(cpus, cpu));
            let reading = regs.and_then(|regs| regs.feedback().ok());
            if let Some(scale) = reading.and_then(|now| COUNTED[cpu].advance(&now)) {
                freq_scale::set_measured(cpu, scale);
            }
        }
    }
}

/// `cppc_freq_invariance_init`: whether the counters are to be used.
fn prepare_counters(cpus: &Cpus) -> bool {
    let in_pcc = cpus.iter().flatten().any(|cpu| cpu.feedback_is_in_pcc());
    let disabled = match cpufreq_policy::parameter("cppc_cpufreq.fie_disabled=") {
        Some("0") => false,
        Some(value) if value != "-1" => true,
        _ => {
            if in_pcc {
                let _ = writeln!(
                    narf_console::Writer,
                    "  cppc_cpufreq: FIE not enabled on systems with registers in PCC"
                );
            }
            in_pcc
        }
    };
    if disabled {
        return false;
    }
    if in_pcc {
        // `cppc_fie_kworker_init`.
        let spec = narf_scheduler::TaskSpec {
            class: narf_scheduler::SchedClass::Interactive,
            ..narf_scheduler::TaskSpec::unthrottled()
        };
        narf_scheduler::spawn_stackful_with_spec(
            async {
                narf_scheduler::uclamp::exempt_current();
                later().await;
            },
            spec,
            narf_scheduler::StackfulOptions::default(),
        );
    }
    freq_scale::set_cppc_tick(tick);
    true
}

// ── This machine ───────────────────────────────────────────────────

/// `topology_init_cpu_capacity_cppc`: a CPU has a capacity in proportion to its
/// highest performance, at the frequency of that. Without effect on a machine
/// whose CPUs have no `_CPC` ([`cppc_acpi::valid`]).
pub fn init_capacities() {
    use narf_scheduler::cpu_capacity::{rebuild_sched_domains, set_cpu_capacity};
    let Some(cpus) = cppc_acpi::machine().filter(|_| cppc_acpi::valid()) else {
        return;
    };
    let dmi_max_khz = dmi_max_khz();
    let mut known = Vec::with_capacity(cpus.len());
    for (cpu, regs) in cpus.iter().enumerate() {
        let caps = regs.as_ref().and_then(|regs| regs.caps().ok());
        let caps = caps.filter(|caps| caps.highest_perf >= caps.nominal_perf);
        let Some(caps) = caps else {
            let _ = writeln!(
                narf_console::Writer,
                "  cpu_capacity: CPU{cpu} missing/invalid highest performance.\n  \
                 cpu_capacity: partial information: fallback to 1024 for all CPUs"
            );
            return;
        };
        let line = CppcCpu {
            caps,
            dmi_max_khz,
            capacity: u64::from(SCHED_CAPACITY_SCALE),
            class: 0,
        };
        let highest = caps.highest_perf;
        known.push((highest, khz(line.perf_to_khz(highest))));
    }
    let most = known.iter().map(|&(highest, _)| highest).max();
    for (cpu, &(highest, khz)) in known.iter().enumerate() {
        set_cpu_capacity(cpu as u32, highest, most.unwrap_or(1));
        freq_scale::set_freq_ref(cpu, khz);
    }
    rebuild_sched_domains();
}

/// `cppc_cpufreq_get_transition_delay_us` for the CPUs that need longer than the
/// PCC subspace says: Qualcomm's Falkor.
fn known_delay_us() -> Option<u32> {
    #[cfg(target_arch = "aarch64")]
    {
        use narf_arch::aarch64::cpu_facts::{midr_model, MIDR_CPU_MODEL_MASK};
        /// `QCOM_CPU_PART_FALKOR_V1` and `QCOM_CPU_PART_FALKOR`.
        const FALKOR: [u32; 2] = [midr_model(0x51, 0x800), midr_model(0x51, 0xc00)];
        let model = narf_arch::aarch64::amu::midr() & MIDR_CPU_MODEL_MASK;
        FALKOR.contains(&model).then_some(10_000)
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        None
    }
}

/// `cppc_cpufreq_init`: register the driver if every CPU has a `_CPC`. Not if
/// another driver is there.
pub fn register() {
    let Some(cpus) = cppc_acpi::machine().filter(|_| cppc_acpi::valid()) else {
        return;
    };
    if cpufreq_policy::driver_name().is_some() {
        return;
    }
    let cpus: Cpus = cpus.into();
    let counters = prepare_counters(&cpus);
    let driver = CppcDriver::new(cpus, dmi_max_khz(), known_delay_us(), counters);
    // Another driver, or `cpufreq.off=1`.
    let _ = cpufreq_policy::register_driver(Arc::new(driver));
}

#[cfg(feature = "kernel-test")]
#[path = "cppc_cpufreq_tests.rs"]
pub(crate) mod tests;
