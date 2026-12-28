// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 2018-2021, Arm ltd.
// Linux sources for portions of this file:
// - kernel/power/energy_model.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.0/kernel/power/energy_model.c
//   Original authors: Quentin Perret, Lukasz Luba
// Linux kernel credits: see LICENSES.md.
// Modified for NARF, 2026-12-28. The checks and calculations are adapted from
// that file. The domains are one list under one lock, and a change replaces the
// copy that the scheduler reads.

//! The energy model of the CPUs: what a unit of work costs at each performance
//! state (Linux `kernel/power/energy_model.c`).
//!
//! A cpufreq driver, or whoever knows its CPUs, registers a performance domain
//! ([`register_perf_domain`]): the CPUs whose frequency changes together, and a
//! [`Source`] that gives the frequency and power of every state. The model works
//! out the performance of each state from the capacity of the CPUs, its cost
//! from that and the power, and marks the states that a faster one beats. The
//! sources are:
//!
//! - the devicetree's operating points ([`opp`]),
//! - ACPI's CPPC with the efficiency classes of the MADT ([`cppc`]),
//! - SCMI's performance domains ([`crate::cpufreq_scmi_admission`], from
//!   `drivers/platform/src/scmi_perf.rs`),
//! - Intel's hybrid processors (`hybrid_capacity`).
//!
//! A source without power figures gives the cost itself (an artificial model).
//! A table can change later: when the capacity of the CPUs does
//! ([`adjust_cpu_capacity`]), when the voltages do ([`update_chip_binning`]), or
//! as a driver likes ([`update_perf_domain`]).
//!
//! Every change goes to the scheduler, which places tasks by it
//! ([`narf_scheduler::energy`]), and to listeners of the generic netlink family
//! `dev-energymodel` ([`netlink`]). `/sys/kernel/debug/energy_model` shows the
//! tables.
//!
//! Only CPUs have a model here. In Linux a devfreq device can have one too, for
//! its cooling; NARF drives no such device.

mod debugfs;
pub mod netlink;

pub mod cppc;
pub mod opp;

#[cfg(feature = "kernel-test")]
mod tests;

use core::fmt::Write as _;

use narf_lib::cpumask::CpuMask;
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbVec;

pub use narf_scheduler::energy::{PerfDomain, PerfState};

/// `EM_MAX_NUM_CPUS`: the energy of so many CPUs does not overflow.
pub const EM_MAX_NUM_CPUS: usize = 4096;
/// `EM_MAX_POWER`: 64 W, in microwatts.
pub const EM_MAX_POWER: u64 = 64_000_000;

/// `EM_PERF_DOMAIN_MICROWATTS`: the power is in microwatts.
pub const EM_PERF_DOMAIN_MICROWATTS: u64 = 1 << 0;
/// `EM_PERF_DOMAIN_SKIP_INEFFICIENCIES`: cpufreq does not use the inefficient
/// states, so the model does not either.
pub const EM_PERF_DOMAIN_SKIP_INEFFICIENCIES: u64 = 1 << 1;
/// `EM_PERF_DOMAIN_ARTIFICIAL`: the source gives costs, not power.
pub const EM_PERF_DOMAIN_ARTIFICIAL: u64 = 1 << 2;

/// `cpufreq_table_set_inefficient`: the policy of `cpu` is to skip the
/// frequency (kHz). False if it cannot.
pub type SetInefficient = fn(cpu: u32, khz: u64) -> bool;

/// A state as a source gives it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActivePower {
    /// Of one CPU, in microwatts, or in no unit if the model is artificial.
    pub power: u64,
    /// In kHz.
    pub frequency: u64,
}

/// What a performance domain is registered with (`struct em_data_callback` and
/// the arguments beside it).
#[derive(Clone, Copy)]
pub struct Source<'a> {
    pub nr_states: usize,
    /// `active_power`: the lowest state of at least this many kHz.
    pub active_power: &'a dyn Fn(u64) -> Option<ActivePower>,
    /// `get_cost`: what a state costs, by its frequency. Used only without
    /// `microwatts`.
    pub get_cost: Option<&'a dyn Fn(u64) -> Option<u64>>,
    /// The power is in microwatts.
    pub microwatts: bool,
    /// How to tell a cpufreq driver that has a table of frequencies.
    pub set_inefficient: Option<SetInefficient>,
}

impl core::fmt::Debug for Source<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Source")
            .field("nr_states", &self.nr_states)
            .field("microwatts", &self.microwatts)
            .finish_non_exhaustive()
    }
}

/// Why a model is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EmError {
    /// `-EINVAL`: no states, no CPUs, or no such domain.
    Invalid,
    /// `-EEXIST`: the CPU has a model.
    Exists,
    /// `-EEXIST`: another CPU of the domain has one.
    ExistsFor(u32),
    /// The CPUs have unequal capacities.
    CapacitiesDiffer,
    TooManyCpus,
    /// Neither microwatts nor costs.
    NotMicrowatts,
    /// The source has fewer states than it said.
    NoState,
    /// The frequency (kHz) is not above that of the state before.
    Frequency(u64),
    /// 0, or more than [`EM_MAX_POWER`].
    Power(u64),
    /// 0, or more than [`EM_MAX_POWER`].
    Cost(u64),
}

/// A registered domain (`struct em_perf_domain`).
#[derive(Clone, Debug)]
struct Domain {
    /// The CPU that it was registered for, whose name it has.
    cpu: u32,
    id: u32,
    /// `EM_PERF_DOMAIN_*`.
    flags: u64,
    set_inefficient: Option<SetInefficient>,
    /// What the scheduler gets.
    model: PerfDomain,
}

/// `em_pd_list`, in the order of registration, and `em_pd_mutex`. The scheduler
/// is told under it, so that it has the last state.
static DOMAINS: IrqSafeSpinLock<TcbVec<Domain>> = IrqSafeSpinLock::new(TcbVec::new());

/// `em_cpu_get`, by position.
fn position(domains: &[Domain], cpu: u32) -> Option<usize> {
    domains
        .iter()
        .position(|domain| domain.model.cpus.contains(cpu as usize))
}

/// `arch_scale_cpu_capacity`.
fn capacity(cpu: usize) -> u64 {
    u64::from(narf_scheduler::cpu_capacity::cpu_capacity(cpu as u32))
}

/// Give the scheduler every domain.
fn publish(domains: &[Domain]) {
    let mut models = TcbVec::new();
    models.reserve(domains.len());
    for domain in domains {
        models.push(domain.model.clone());
    }
    narf_scheduler::energy::set_perf_domains(models);
}

impl Domain {
    /// `em_is_artificial`.
    fn artificial(&self) -> bool {
        self.flags & EM_PERF_DOMAIN_ARTIFICIAL != 0
    }

    /// `em_cpufreq_update_efficiencies`. A driver without a table of
    /// frequencies has none to skip.
    fn update_efficiencies(&mut self) {
        let online = |cpu: &usize| narf_lib::smp::is_online(*cpu as u32);
        let cpu = self.model.cpus.iter().find(online);
        let (Some(set), Some(cpu)) = (self.set_inefficient, cpu) else {
            return;
        };
        let mut found = false;
        for state in self.model.states.iter().filter(|state| state.inefficient) {
            found |= set(cpu as u32, state.frequency);
        }
        if found {
            self.flags |= EM_PERF_DOMAIN_SKIP_INEFFICIENCIES;
            self.model.skip_inefficient = true;
        }
    }

    /// `em_recalc_and_update`, of a table whose performance or power has
    /// changed.
    fn recalculate(&mut self) -> Result<(), EmError> {
        if !self.artificial() {
            compute_costs(&mut self.model.states, None)?;
        }
        self.update_efficiencies();
        Ok(())
    }
}

/// `em_init_performance`: linear in the frequency.
fn init_performance(states: &mut [PerfState], capacity: u64) {
    let highest = states.last().map_or(1, |state| state.frequency.max(1));
    for state in states {
        state.performance = capacity * state.frequency / highest;
    }
}

/// `em_compute_costs`, from the highest state down. As in Linux a state that was
/// once inefficient stays so.
fn compute_costs(
    states: &mut [PerfState],
    get_cost: Option<&dyn Fn(u64) -> Option<u64>>,
) -> Result<(), EmError> {
    let mut lowest = u64::MAX;
    for state in states.iter_mut().rev() {
        state.cost = match get_cost {
            Some(get_cost) => match get_cost(state.frequency) {
                Some(cost) if (1..=EM_MAX_POWER).contains(&cost) => cost,
                cost => return Err(EmError::Cost(cost.unwrap_or(0))),
            },
            // Ten times, for more precision. A state of a small CPU can round
            // to no performance at all.
            None => (state.power * 10)
                .checked_div(state.performance)
                .unwrap_or(u64::MAX),
        };
        if state.cost >= lowest {
            state.inefficient = true;
        } else {
            lowest = state.cost;
        }
    }
    Ok(())
}

/// `em_dev_compute_costs`: work out the costs and the inefficient states of a
/// table for [`update_perf_domain`].
pub fn compute_perf_domain_costs(states: &mut [PerfState]) -> Result<(), EmError> {
    compute_costs(states, None)
}

/// The first part of `em_create_perf_table`: ask the source for every state.
fn read_states(source: &Source<'_>) -> Result<TcbVec<PerfState>, EmError> {
    let mut states = TcbVec::new();
    states.reserve(source.nr_states);
    let mut last = 0;
    for at in 0..source.nr_states {
        let from = if at == 0 { 0 } else { last + 1 };
        let state = (source.active_power)(from).ok_or(EmError::NoState)?;
        if state.frequency <= last {
            return Err(EmError::Frequency(state.frequency));
        }
        if !(1..=EM_MAX_POWER).contains(&state.power) {
            return Err(EmError::Power(state.power));
        }
        last = state.frequency;
        states.push(PerfState {
            frequency: state.frequency,
            power: state.power,
            ..PerfState::default()
        });
    }
    Ok(states)
}

/// `em_dev_register_pd_no_update` without the messages.
fn insert(cpu: u32, cpus: &CpuMask, source: &Source<'_>) -> Result<Domain, EmError> {
    let first = cpus.first().ok_or(EmError::Invalid)?;
    if source.nr_states == 0 {
        return Err(EmError::Invalid);
    }
    let mut domains = DOMAINS.lock();
    if position(&domains, cpu).is_some() {
        return Err(EmError::Exists);
    }
    let of_all = capacity(first);
    for at in cpus.iter() {
        if position(&domains, at as u32).is_some() {
            return Err(EmError::ExistsFor(at as u32));
        }
        // They share one table.
        if capacity(at) != of_all {
            return Err(EmError::CapacitiesDiffer);
        }
    }
    let flags = match (source.microwatts, source.get_cost) {
        (true, _) => EM_PERF_DOMAIN_MICROWATTS,
        (false, Some(_)) => EM_PERF_DOMAIN_ARTIFICIAL,
        (false, None) => return Err(EmError::NotMicrowatts),
    };
    if cpus.count() > EM_MAX_NUM_CPUS {
        return Err(EmError::TooManyCpus);
    }
    let mut states = read_states(source)?;
    init_performance(&mut states, of_all);
    compute_costs(&mut states, source.get_cost.filter(|_| !source.microwatts))?;
    let mut domain = Domain {
        cpu,
        id: domains.len() as u32,
        flags,
        set_inefficient: source.set_inefficient,
        model: PerfDomain {
            cpus: *cpus,
            states,
            min_state: 0,
            max_state: source.nr_states - 1,
            skip_inefficient: false,
        },
    };
    domain.update_efficiencies();
    domains.push(domain.clone());
    publish(&domains);
    Ok(domain)
}

/// What Linux says when it refuses a model (`dev_err`).
fn report(cpu: u32, cpus: &CpuMask, error: EmError) {
    let mut out = narf_console::Writer;
    let _ = match error {
        EmError::Invalid | EmError::Exists => Ok(()),
        EmError::ExistsFor(other) => {
            writeln!(out, "  cpu cpu{cpu}: EM: exists for CPU{other}")
        }
        EmError::CapacitiesDiffer => writeln!(
            out,
            "  cpu cpu{cpu}: EM: CPUs of {} must have the same capacity",
            cpus.list()
        ),
        EmError::TooManyCpus => {
            writeln!(out, "  cpu cpu{cpu}: EM: too many CPUs, overflow possible")
        }
        EmError::NotMicrowatts => {
            writeln!(out, "  cpu cpu{cpu}: EM: only supports uW power values")
        }
        EmError::NoState => writeln!(out, "  cpu cpu{cpu}: EM: invalid perf. state: -22"),
        EmError::Frequency(khz) => {
            writeln!(out, "  cpu cpu{cpu}: EM: non-increasing freq: {khz}")
        }
        EmError::Power(power) => writeln!(out, "  cpu cpu{cpu}: EM: invalid power: {power}"),
        EmError::Cost(cost) => writeln!(out, "  cpu cpu{cpu}: EM: invalid cost {cost} 0"),
    };
}

/// `em_dev_register_perf_domain`: `cpus`, `cpu` among them, are a performance
/// domain. The first registration of a CPU stays. Not with interrupts masked:
/// it allocates, and makes files.
pub fn register_perf_domain(cpu: u32, cpus: &CpuMask, source: &Source<'_>) -> Result<(), EmError> {
    let registered = register_perf_domain_no_update(cpu, cpus, source);
    check_capacity_update();
    registered
}

/// `em_dev_register_pd_no_update`: [`register_perf_domain`] by one that keeps
/// the performance of its domains up to date itself ([`adjust_cpu_capacity`]).
pub fn register_perf_domain_no_update(
    cpu: u32,
    cpus: &CpuMask,
    source: &Source<'_>,
) -> Result<(), EmError> {
    let domain = insert(cpu, cpus, source).inspect_err(|&error| report(cpu, cpus, error))?;
    debugfs::create_domain(&domain);
    let _ = writeln!(
        narf_console::Writer,
        "  cpu cpu{cpu}: EM: created perf domain"
    );
    netlink::notify(netlink::DEV_ENERGYMODEL_CMD_PERF_DOMAIN_CREATED, &domain);
    Ok(())
}

/// Change the domain of `cpu` and tell the scheduler, if `change` says that it
/// did anything. A change that fails has no effect.
fn modify(
    cpu: u32,
    change: impl FnOnce(&mut Domain) -> Result<bool, EmError>,
) -> Result<Option<Domain>, EmError> {
    let mut domains = DOMAINS.lock();
    let at = position(&domains, cpu).ok_or(EmError::Invalid)?;
    let mut domain = domains[at].clone();
    if !change(&mut domain)? {
        return Ok(None);
    }
    domains[at] = domain.clone();
    publish(&domains);
    Ok(Some(domain))
}

/// [`modify`] the table, and tell listeners (`em_notify_pd_updated`).
fn modify_table(
    cpu: u32,
    change: impl FnOnce(&mut Domain) -> Result<bool, EmError>,
) -> Result<(), EmError> {
    if let Some(domain) = modify(cpu, change)? {
        netlink::notify(netlink::DEV_ENERGYMODEL_CMD_PERF_DOMAIN_UPDATED, &domain);
    }
    Ok(())
}

/// `em_dev_update_perf_domain`: give the domain of `cpu` a new table, with the
/// costs worked out ([`compute_perf_domain_costs`]). It has as many states as
/// the old one.
pub fn update_perf_domain(cpu: u32, states: TcbVec<PerfState>) -> Result<(), EmError> {
    modify_table(cpu, |domain| {
        if states.len() != domain.model.states.len() {
            return Err(EmError::Invalid);
        }
        domain.model.states = states;
        domain.update_efficiencies();
        Ok(true)
    })
}

/// `em_adjust_cpu_capacity`: the capacity of `cpu`, and in the same way that of
/// every CPU of its domain, has changed. Nothing to do without a model.
pub fn adjust_cpu_capacity(cpu: u32) {
    let _ = modify_table(cpu, |domain| {
        let new = capacity(cpu as usize);
        let known = domain.model.states.last().map(|state| state.performance);
        if known == Some(new) {
            return Ok(false);
        }
        init_performance(&mut domain.model.states, new);
        domain.recalculate()?;
        Ok(true)
    });
}

/// `em_check_capacity_update`: [`adjust_cpu_capacity`] for every domain whose
/// costs come from its power. Linux looks again a second later while a CPU has
/// no cpufreq policy, for its capacities are not final before that; NARF's are
/// when they are set, and who sets them later calls this.
pub fn check_capacity_update() {
    let mut cpus = TcbVec::new();
    for domain in DOMAINS.lock().iter().filter(|domain| !domain.artificial()) {
        cpus.extend(domain.model.cpus.first());
    }
    for &cpu in cpus.iter() {
        adjust_cpu_capacity(cpu as u32);
    }
}

/// `em_dev_update_chip_binning`: the voltages of the operating points of `cpu`
/// have been adjusted to the chip. `power_of` gives the power of a frequency
/// ([`opp::calc_power`]).
pub fn update_chip_binning(
    cpu: u32,
    power_of: &dyn Fn(u64) -> Option<ActivePower>,
) -> Result<(), EmError> {
    modify_table(cpu, |domain| {
        for state in domain.model.states.iter_mut() {
            state.power = power_of(state.frequency).ok_or(EmError::Invalid)?.power;
        }
        domain.recalculate()?;
        Ok(true)
    })
}

/// `em_update_performance_limits`: the domain of `cpu` runs from `min_khz` to
/// `max_khz` only, both frequencies of its table.
pub fn update_performance_limits(cpu: u32, min_khz: u64, max_khz: u64) -> Result<(), EmError> {
    modify(cpu, |domain| {
        let states = &domain.model.states;
        let at = |khz: u64| states.iter().position(|state| state.frequency == khz);
        let (Some(min), Some(max)) = (at(min_khz), at(max_khz)) else {
            return Err(EmError::Invalid);
        };
        if max < min {
            return Err(EmError::Invalid);
        }
        (domain.model.min_state, domain.model.max_state) = (min, max);
        Ok(true)
    })
    .map(drop)
}

/// Whether `cpu` has a model (`em_cpu_get`).
pub fn registered(cpu: u32) -> bool {
    position(&DOMAINS.lock(), cpu).is_some()
}

/// The domain of `cpu`, as it is now (`em_cpu_get`).
pub fn perf_domain(cpu: u32) -> Option<PerfDomain> {
    let domains = DOMAINS.lock();
    position(&domains, cpu).map(|at| domains[at].model.clone())
}

/// `em_debug_init` and `em_netlink_init`: the directory and the netlink family
/// are there without any model too.
pub(crate) fn init() {
    debugfs::init();
    netlink::register();
}

/// Models of the CPUs as the firmware of an Arm machine describes them: ACPI's,
/// or else the devicetree's. In Linux their cpufreq driver does this. CPUs that
/// SCMI gave a model keep it: those only follow the capacities, which came
/// later.
#[cfg(target_arch = "aarch64")]
pub(crate) fn register_firmware() {
    check_capacity_update();
    if narf_acpi::madt_gic::discovered().is_some_and(|madt| cppc::register_acpi(&madt)) {
        return;
    }
    let Some(blob) = narf_bus::of_cpu::boot_blob() else {
        return;
    };
    let count = narf_lib::smp::cpu_count();
    let affinity = narf_arch::aarch64::cpu::mpidr_aff_of;
    let logical = |aff: u32| (0..count).find(|&cpu| affinity(cpu) == Some(aff));
    opp::register_devicetree(blob, &logical);
}
