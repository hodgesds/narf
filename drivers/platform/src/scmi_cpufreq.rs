// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2018-2021 ARM Ltd.
// Linux sources for portions of this file:
// - drivers/cpufreq/scmi-cpufreq.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4/drivers/cpufreq/scmi-cpufreq.c
//   Original authors: Sudeep Holla
// Linux kernel credits: see LICENSES.md.
// Modified for NARF, 2026-12-28.

//! scmi-cpufreq: the frequencies of CPUs whose performance domains belong to SCMI
//! firmware.
//!
//! The CPUs of a domain share a policy. An operating point table in the devicetree,
//! which can be empty, may say that other CPUs share the levels: with firmware that
//! has a domain for each CPU, the energy model is for all of them.

use alloc::boxed::Box;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::fmt::Write as _;

use narf_firmware::scmi::{protocol, ScmiError};
use narf_firmware::scmi_perf::perf_event;
use narf_lib::cpumask::CpuMask;
use narf_lib::sync::IrqSafeSpinLock;
use narf_power::cpufreq_policy::{
    self, CpuFreqError, CpuPolicy, Driver, Flags, Frequency, PolicyOps, Setup,
    DEFAULT_TRANSITION_LATENCY_NS,
};

use super::notify::{Notification, Receiver};
use super::perf::{PerfCpu, PerfDomain, PerfNode, Performance};

/// What all policies have in common.
#[derive(Debug)]
struct Firmware {
    performance: Performance,
    /// The CPUs in one of its domains, ascending.
    cpus: Vec<(u32, PerfCpu)>,
    /// CPUs whose operating points are known (`dev_pm_opp_get_opp_count`).
    described: IrqSafeSpinLock<CpuMask>,
    /// The policy of a domain, for the notifications.
    policies: IrqSafeSpinLock<Vec<(u32, Weak<CpuPolicy>)>>,
}

impl Firmware {
    fn those(&self, wanted: impl Fn(&PerfCpu) -> bool) -> CpuMask {
        let of = self.cpus.iter().filter(|(_, other)| wanted(other));
        of.map(|(cpu, _)| *cpu as usize).collect()
    }

    /// The CPUs that share the operating points with `cpu`, whose policy has the CPUs
    /// `own`. `None` if they have got them already.
    fn describe(&self, cpu: u32, of: &PerfCpu, own: CpuMask) -> Option<CpuMask> {
        // `dev_pm_opp_of_get_sharing_cpus`.
        let sharing = match of.table {
            Some((_, true)) => self.those(|other| other.table == of.table),
            Some((_, false)) => CpuMask::single(cpu as usize),
            None => own,
        };
        let mut described = self.described.lock();
        if described.contains(cpu as usize) {
            return None;
        }
        *described |= sharing;
        Some(sharing)
    }

    /// `scmi_limit_notify_cb`: the domain `id` gets no more than `khz`.
    fn limit(&self, id: u32, khz: u32) {
        let policy = {
            let policies = self.policies.lock();
            let found = policies.iter().find(|(of, _)| *of == id);
            found.and_then(|(_, policy)| policy.upgrade())
        };
        if let Some(policy) = policy {
            policy.set_driver_max(khz);
        }
    }

    /// `scmi_perf_fill_custom_report` for `SCMI_EVENT_PERFORMANCE_LIMITS_CHANGED`. In
    /// the interrupt of the mailbox.
    fn heard(&self, notification: &Notification) {
        // The agent that changed them, the domain, and the highest level.
        let [_, id, highest, _] = notification.words;
        if notification.protocol != protocol::PERFORMANCE
            || notification.message != perf_event::LIMITS_CHANGED
            || notification.len != 16
        {
            return;
        }
        let domain = self.performance.domain(id);
        if let Some(khz) = domain.and_then(|domain| domain.highest_khz(highest)) {
            self.limit(id, khz);
        }
    }
}

/// `scmi_cpufreq_driver`.
#[derive(Debug)]
pub struct ScmiCpufreq(Arc<Firmware>);

impl ScmiCpufreq {
    /// The driver for the CPUs of `node`. `logical` gives the CPU of an affinity.
    /// `None` if it has none.
    pub fn new(
        performance: Performance,
        node: &PerfNode,
        logical: &dyn Fn(u32) -> Option<u32>,
    ) -> Option<Self> {
        let cpus = node.cpus.iter();
        let mut cpus: Vec<(u32, PerfCpu)> = cpus
            .filter_map(|cpu| Some((logical(cpu.affinity)?, *cpu)))
            .collect();
        cpus.sort_unstable_by_key(|(cpu, _)| *cpu);
        (!cpus.is_empty()).then(|| {
            Self(Arc::new(Firmware {
                performance,
                cpus,
                described: IrqSafeSpinLock::new(CpuMask::new()),
                policies: IrqSafeSpinLock::new(Vec::new()),
            }))
        })
    }

    /// Have the policies follow the limits that the firmware sets by itself.
    pub fn listen(&self, receiver: Receiver) -> Result<(), ScmiError> {
        let firmware = self.0.clone();
        receiver.listen(move |notification| firmware.heard(notification))
    }
}

/// `scmi_get_rate_limit`, in microseconds.
fn rate_limit_us(domain: &PerfDomain) -> u32 {
    // Fast channels are used whenever there are some, so theirs counts.
    match domain.channels.sets_level() {
        true if domain.channels.rate_limit_us() != 0 => domain.channels.rate_limit_us(),
        _ => domain.attributes.rate_limit_us,
    }
}

impl Driver for ScmiCpufreq {
    fn name(&self) -> &'static str {
        "scmi"
    }

    fn flags(&self) -> Flags {
        Flags {
            governor_per_policy: true,
            initial_check: true,
            ..Flags::default()
        }
    }

    /// `scmi_cpufreq_init`.
    fn init(&self, cpu: u32) -> Result<Setup, CpuFreqError> {
        let firmware = &self.0;
        let of = firmware
            .cpus
            .iter()
            .find(|(other, _)| *other == cpu)
            .map(|(_, of)| *of)
            .ok_or(CpuFreqError::NoSuchCpu)?;
        let domain = firmware
            .performance
            .domain(of.domain_id)
            .ok_or(CpuFreqError::NoBackend)?;
        let frequencies = domain.frequencies();
        if frequencies.is_empty() {
            return Err(CpuFreqError::InvalidCapabilities);
        }
        let latency_us = domain.levels.last().map_or(0, |level| level.latency_us);
        // `scmi_get_sharing_cpus`.
        let cpus = firmware.those(|other| other.domain_id == of.domain_id);
        Ok(Setup {
            cpus,
            table: frequencies.clone(),
            range: (0, 0),
            transition_latency_ns: match latency_us {
                0 => DEFAULT_TRANSITION_LATENCY_NS,
                latency => latency * 1000,
            },
            transition_delay_us: rate_limit_us(domain),
            // The firmware takes a request for a domain from any CPU.
            any_cpu: true,
            fast_switch: domain.channels.sets_level(),
            suspend_khz: 0,
            boost: false,
            ops: Box::new(Ops {
                sharing: firmware.describe(cpu, &of, cpus),
                firmware: firmware.clone(),
                id: of.domain_id,
                frequencies,
            }),
        })
    }
}

/// `struct scmi_data`.
struct Ops {
    firmware: Arc<Firmware>,
    id: u32,
    /// What a message calls a frequency, ascending by it.
    frequencies: Vec<Frequency>,
    /// The CPUs that this policy gives an energy model. `None` if an earlier one did
    /// (`nr_opp`).
    sharing: Option<CpuMask>,
}

impl Ops {
    fn domain(&self) -> Option<&PerfDomain> {
        self.firmware.performance.domain(self.id)
    }

    /// `event_notifier_register` for the limits.
    fn follow_limits(&self) {
        let performance = &self.firmware.performance;
        let Some(domain) = self.domain() else {
            return;
        };
        if performance.notify_limits(domain, true).is_err() {
            let _ = writeln!(
                narf_console::Writer,
                "  scmi-cpufreq: failed to register for limits change notifier for domain {}",
                self.id
            );
        }
    }
}

impl PolicyOps for Ops {
    /// `scmi_cpufreq_get_rate`.
    fn get(&self, _cpu: u32) -> u32 {
        let of = |domain| self.firmware.performance.frequency(domain).ok();
        self.domain().and_then(of).unwrap_or(0)
    }

    /// `scmi_cpufreq_set_target`. The hardware follows later.
    fn target(&self, _cpu: u32, to: Frequency) -> Result<(), CpuFreqError> {
        let domain = self.domain().ok_or(CpuFreqError::NoBackend)?;
        let set = self.firmware.performance.set_level(domain, to.data);
        set.map_err(|_| CpuFreqError::Io)
    }

    /// `scmi_cpufreq_fast_switch`, with a fast channel.
    fn fast_switch(&self, _cpu: u32, khz: u32) -> Option<u32> {
        let domain = self.domain()?;
        // The lowest at or above it, which is itself unless a limit lies between two.
        let above = self
            .frequencies
            .partition_point(|frequency| frequency.khz < khz);
        let to = self
            .frequencies
            .get(above)
            .or_else(|| self.frequencies.last())?;
        let set = self.firmware.performance.set_level(domain, to.data);
        set.ok().map(|()| to.khz)
    }

    /// `scmi_cpufreq_init` asks for the notifications again, and for no limit.
    fn online(&self, _cpu: u32) -> Result<(), CpuFreqError> {
        self.firmware.limit(self.id, u32::MAX);
        self.follow_limits();
        Ok(())
    }

    /// `scmi_cpufreq_exit`.
    fn offline(&self, _cpu: u32) {
        if let Some(domain) = self.domain() {
            let _ = self.firmware.performance.notify_limits(domain, false);
        }
        if let Some(sharing) = &self.sharing {
            let mut described = self.firmware.described.lock();
            *described = described.and_not(sharing);
        }
    }

    /// `scmi_cpufreq_register_em`: only once for CPUs that share their operating
    /// points, be they in one policy or not.
    fn register_energy_model(&self, policy: &CpuPolicy) {
        let Some((domain, sharing)) = self.domain().zip(self.sharing.as_ref()) else {
            return;
        };
        let scale = self.firmware.performance.power_scale;
        if let Some(points) = domain.admit(policy.related().count()) {
            // Whether there is a model is up to the firmware.
            let _ = points.register_energy_model(policy.cpu(), sharing, scale);
        }
    }

    fn created(&self, policy: &Arc<CpuPolicy>) {
        {
            let mut policies = self.firmware.policies.lock();
            policies.retain(|(id, _)| *id != self.id);
            policies.push((self.id, Arc::downgrade(policy)));
        }
        self.follow_limits();
    }
}

/// `scmi_cpufreq_probe`: the CPUs of `node` run as `performance` offers it. The
/// firmware may change the limits through `receiver`.
pub(super) fn register(performance: Performance, node: &PerfNode, receiver: Option<Receiver>) {
    let Some(driver) = ScmiCpufreq::new(performance, node, &super::perf::logical_cpu) else {
        return;
    };
    if let Some(receiver) = receiver {
        // Without it the limits only show in what the CPUs do.
        let _ = driver.listen(receiver);
    }
    if let Err(error) = cpufreq_policy::register_driver(Arc::new(driver)) {
        let _ = writeln!(
            narf_console::Writer,
            "  scmi-cpufreq: registering cpufreq failed, err: {error:?}"
        );
    }
}
