// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2001 Russell King
//           (C) 2002 - 2003 Dominik Brodowski <linux@brodo.de>
//           (C) 2013 Viresh Kumar <viresh.kumar@linaro.org>
// Linux sources for portions of this file:
// - drivers/cpufreq/cpufreq.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4/drivers/cpufreq/cpufreq.c
// - drivers/cpufreq/cpufreq_userspace.c, cpufreq_performance.c,
//   cpufreq_powersave.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4/drivers/cpufreq/cpufreq_userspace.c
// Linux kernel credits: see LICENSES.md.
// Modified for NARF, 2026-12-28. A policy is an object that lives as long as its
// driver, and a change of its limits takes effect before the call returns.

//! cpufreq for drivers that are told a frequency (`target`, `target_index` and
//! `fast_switch` in Linux): a policy for the CPUs whose frequency changes
//! together, its limits, governors and files.
//!
//! The drivers are `scmi`, `cpufreq-dt` (both in `drivers/platform`) and
//! [`crate::cppc_cpufreq`]. x86's drivers choose a performance by themselves and
//! are in `cpufreq`. What the two have in common is in `cpufreq_common`.
//!
//! A driver registers ([`register_driver`]). The first one gets the CPUs. Once
//! all initcalls that can bring a driver are done ([`start`]), each CPU gets a
//! policy: the driver says which CPUs share it, which frequencies it has and how
//! long a change takes ([`Setup`]), and does the changes ([`PolicyOps`]).
//!
//! The limits of a policy are those of the user, further limited by the driver
//! ([`CpuPolicy::set_driver_max`]) and by cooling ([`set_thermal_limit_permille`]),
//! within what the driver can do. They count for the scheduler as less capacity
//! (`cpufreq_update_pressure`).
//!
//! `schedutil` is the default governor, as in Linux on Arm. It follows the
//! utilisation that the scheduler sees ([`schedutil`]). `ondemand` and
//! `conservative` measure for how long a CPU was busy ([`dbs`]).
//! `cpufreq.default_governor=` on the command line names another one, and
//! `cpufreq.off=1` leaves the machine without cpufreq.
//!
//! # Locks
//!
//! [`CpuPolicy::state`] is Linux's `policy->rwsem`. Who has it may sleep, and
//! calls the driver under it. A governor that changes the frequency straight from
//! the scheduler (`fast_switch`) does that under a lock of its own instead, which
//! interrupts may take. The numbers that both read are atomic.

pub(crate) mod dbs;
mod follow;
pub(crate) mod schedutil;
mod stats;
mod sysfs;
mod table;

// What the feature `kernel-test` has too, for the drivers in other crates.
#[cfg(feature = "wake-test")]
#[doc(hidden)]
pub mod bench;
#[cfg(feature = "kernel-test")]
mod tests;

use alloc::boxed::Box;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, Ordering};

use narf_filesystem::sysfs::Kobject;
use narf_lib::cpumask::{AtomicCpuMask, CpuMask};
use narf_lib::mutex::{Mutex, MutexGuard};
use narf_lib::percpu::MAX_CPUS;
use narf_lib::sync::{OnceLock, SharedRegistryLock};
use narf_lib::tcb_arena::{TcbArc, TcbVec, TcbWeak};

use crate::cpufreq_common::{policy_from_linux_name, wait_for, Worker};
pub use crate::cpufreq_common::{CpuFreqError, Policy as Governor};
use crate::freq_scale;
pub(crate) use sysfs::cpu_list;
pub use sysfs::Attribute;
pub use table::{Frequency, Relation, Table};

/// `CPUFREQ_DEFAULT_TRANSITION_LATENCY_NS`, for a driver that does not know.
pub const DEFAULT_TRANSITION_LATENCY_NS: u32 = 1_000_000;

/// `FREQ_QOS_MIN_DEFAULT_VALUE` and `FREQ_QOS_MAX_DEFAULT_VALUE`.
const QOS_MIN_DEFAULT: i32 = 0;
const QOS_MAX_DEFAULT: i32 = i32::MAX;

/// `cpufreq_driver->flags`, and which optional calls it has.
#[derive(Clone, Copy, Debug, Default)]
pub struct Flags {
    /// `CPUFREQ_NEED_UPDATE_LIMITS`: it is told of new limits though the frequency
    /// stays.
    pub need_update_limits: bool,
    /// `CPUFREQ_NEED_INITIAL_FREQ_CHECK`: the firmware may have left a frequency
    /// that is not in the table.
    pub initial_check: bool,
    /// `CPUFREQ_HAVE_GOVERNOR_PER_POLICY`: each policy has its own governor
    /// tunables.
    pub governor_per_policy: bool,
    /// It has `->online` and `->offline`: a policy whose CPUs come back keeps the
    /// limits that it had.
    pub light_offline: bool,
}

/// `struct cpufreq_driver`.
pub trait Driver: Send + Sync {
    fn name(&self) -> &'static str;

    fn flags(&self) -> Flags;

    /// `->init`: the policy of `cpu`, which has none yet and is online.
    fn init(&self, cpu: u32) -> Result<Setup, CpuFreqError>;
}

/// What a driver says of a new policy.
pub struct Setup {
    /// The CPUs whose frequency changes together.
    pub cpus: CpuMask,
    /// `freq_table`. Empty if the driver takes any frequency.
    pub table: Vec<Frequency>,
    /// `cpuinfo.min_freq` and `max_freq` of a driver without a table.
    pub range: (u32, u32),
    /// `cpuinfo.transition_latency`.
    pub transition_latency_ns: u32,
    /// `transition_delay_us`: the least time between two changes. 0 to have it
    /// follow from the latency.
    pub transition_delay_us: u32,
    /// `dvfs_possible_from_any_cpu`: every CPU may change it, not only its own.
    pub any_cpu: bool,
    /// `fast_switch_possible`: [`PolicyOps::fast_switch`] works.
    pub fast_switch: bool,
    /// `suspend_freq`: where to go before the machine sleeps, or 0.
    pub suspend_khz: u32,
    /// `boost_supported`, for a driver without a table.
    pub boost: bool,
    pub ops: Box<dyn PolicyOps>,
}

impl core::fmt::Debug for Setup {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Setup")
            .field("cpus", &self.cpus)
            .field("table", &self.table)
            .field("range", &self.range)
            .finish_non_exhaustive()
    }
}

/// What a driver does for one policy. Every call but [`Self::fast_switch`] is made
/// in a task, one at a time, and may wait for the hardware.
pub trait PolicyOps: Send + Sync {
    /// `->get`: the frequency that the CPUs have, in kHz. 0 if that failed.
    /// `cpu` is an online one of them.
    fn get(&self, cpu: u32) -> u32;

    /// `->target_index`, or `->target` without a table: go to `to`. `cpu` is an
    /// online one of the policy.
    fn target(&self, cpu: u32, to: Frequency) -> Result<(), CpuFreqError>;

    /// `->fast_switch`: go to `khz` now. In any context, with interrupts masked.
    /// Returns the frequency that the CPUs then have, or `None` if nothing
    /// changed.
    fn fast_switch(&self, _cpu: u32, _khz: u32) -> Option<u32> {
        None
    }

    /// `->set_boost` of a driver without a table: the highest frequency with boost
    /// or without.
    fn highest(&self, _boost: bool) -> Option<u32> {
        None
    }

    /// `->online`, or `->init` again: the first of the CPUs is back.
    fn online(&self, _cpu: u32) -> Result<(), CpuFreqError> {
        Ok(())
    }

    /// `->offline` or `->exit`: the last of the CPUs goes. It is `cpu`, and still
    /// runs.
    fn offline(&self, _cpu: u32) {}

    /// `->register_em`: give the CPUs an energy model.
    fn register_energy_model(&self, _policy: &CpuPolicy) {}

    /// `policy->min` as `->init` sets it: the minimum that the user finds, in kHz.
    /// 0 for the lowest frequency.
    fn first_min(&self) -> u32 {
        0
    }

    /// The policy can be used. The driver keeps of it what it needs for later
    /// ([`CpuPolicy::set_driver_max`]). The governor has not started.
    fn created(&self, _policy: &Arc<CpuPolicy>) {}

    /// `->attr`: files of its own.
    fn attributes(&self, _policy: &Arc<CpuPolicy>) -> Vec<Attribute> {
        Vec::new()
    }
}

/// `struct cpufreq_policy`.
pub struct CpuPolicy {
    core: Arc<Core>,
    /// The number in `policy<N>`.
    number: u32,
    /// `related_cpus`.
    related: CpuMask,
    /// `cpus`: those that are online.
    online: AtomicCpuMask,
    /// The one that manages it (`policy->cpu`).
    cpu: AtomicU32,
    /// `cpuinfo.min_freq` and `max_freq`.
    lowest: AtomicU32,
    highest: AtomicU32,
    min: AtomicU32,
    max: AtomicU32,
    cur: AtomicU32,
    /// The driver is to be told of the next frequency though it stays the same
    /// (`force_target`).
    force_target: AtomicBool,
    transition_latency_ns: u32,
    transition_delay_us: u32,
    any_cpu: bool,
    fast_switch_possible: bool,
    fast_switch: AtomicBool,
    suspend_khz: u32,
    table: Table,
    boost_supported: bool,
    boost: AtomicBool,
    ops: Box<dyn PolicyOps>,
    stats: Option<stats::Stats>,
    worker: Worker,
    /// Look at the limits again (`policy->update`).
    refresh: AtomicBool,
    /// The most that the driver allows, in kHz.
    driver_max: AtomicU32,
    state: Mutex<State>,
    /// `policy<N>/`, whose files hold the policy.
    dir: OnceLock<TcbWeak<Kobject>>,
}

impl core::fmt::Debug for CpuPolicy {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CpuPolicy")
            .field("number", &self.number)
            .field("related", &self.related)
            .field("cur", &self.cur)
            .finish_non_exhaustive()
    }
}

/// What `policy->rwsem` protects.
struct State {
    /// `None` before the first one, while the CPUs are offline, and after a
    /// failure.
    governor: Option<Running>,
    /// The governor is started (Linux keeps that in each governor's data).
    started: bool,
    /// `last_governor`: the one before the CPUs went offline.
    last_governor: Option<Governor>,
    /// `min_freq_req` and `max_freq_req`: what the user wants.
    user: [i32; 2],
    /// `boost_freq_req`: the highest frequency as boost is now.
    boost_max: u32,
    /// The machine goes to sleep: the governor has stopped (`policy->suspended`).
    suspended: bool,
}

/// The places in [`State::user`].
const USER_MIN: usize = 0;
const USER_MAX: usize = 1;

/// The governor of a policy, and what it keeps (`governor_data`).
enum Running {
    Performance,
    Powersave,
    Userspace { speed: u32 },
    Dbs(Arc<dbs::Dbs>),
    Schedutil(Arc<schedutil::Sugov>),
}

impl Running {
    fn kind(&self) -> Governor {
        match self {
            Self::Performance => Governor::Performance,
            Self::Powersave => Governor::Powersave,
            Self::Userspace { .. } => Governor::Userspace,
            Self::Dbs(dbs) => dbs.kind(),
            Self::Schedutil(_) => Governor::Balanced,
        }
    }
}

// ── A frequency ────────────────────────────────────────────────────

impl CpuPolicy {
    /// `policy_is_inactive`.
    fn is_inactive(&self) -> bool {
        self.online.is_empty(Ordering::Acquire)
    }

    /// `related_cpus`.
    pub fn related(&self) -> &CpuMask {
        &self.related
    }

    /// `policy->cpu`: an online CPU of the policy.
    pub fn cpu(&self) -> u32 {
        self.cpu.load(Ordering::Acquire)
    }

    /// The frequencies of the driver.
    pub fn table(&self) -> &Table {
        &self.table
    }

    /// `policy->cur`, in kHz.
    pub fn current_khz(&self) -> u32 {
        self.cur.load(Ordering::Relaxed)
    }

    /// `policy->min` and `max`. A reader that comes between the two of a change
    /// keeps to the maximum, which may be against heat
    /// (`cpufreq_driver_resolve_freq`).
    pub fn limits(&self) -> (u32, u32) {
        let max = self.max.load(Ordering::Acquire);
        (self.min.load(Ordering::Acquire).min(max), max)
    }

    /// `cpuinfo.min_freq` and `max_freq`.
    pub fn range(&self) -> (u32, u32) {
        let of = |khz: &AtomicU32| khz.load(Ordering::Relaxed);
        (of(&self.lowest), of(&self.highest))
    }

    /// `__resolve_freq`.
    fn resolve_within(
        &self,
        khz: u32,
        limits: (u32, u32),
        relation: Relation,
        efficient: bool,
    ) -> Frequency {
        let at = self.table.target(khz, limits, relation, efficient);
        at.and_then(|at| self.table.get(at)).unwrap_or(Frequency {
            khz: khz.max(limits.0).min(limits.1),
            data: 0,
            boost: false,
        })
    }

    /// `cpufreq_driver_resolve_freq`: the lowest efficient frequency of the driver
    /// at or above `khz`, within the limits.
    fn resolve(&self, khz: u32) -> u32 {
        self.resolve_within(khz, self.limits(), Relation::Low, true)
            .khz
    }

    /// `cpufreq_policy_transition_delay_us`.
    fn transition_delay_us(&self) -> u32 {
        if self.transition_delay_us != 0 {
            return self.transition_delay_us;
        }
        match self.transition_latency_ns / 1000 {
            0 => 1000,
            // Half as much again to breathe.
            latency => latency + (latency >> 1),
        }
    }

    /// The CPUs run at `khz` now (`cpufreq_freq_transition_end`). In any context,
    /// by the one who changed it.
    fn changed(&self, khz: u32) {
        self.cur.store(khz, Ordering::Relaxed);
        if let Some(stats) = &self.stats {
            stats.record(khz);
        }
        let reference = freq_scale::freq_ref(self.cpu() as usize);
        freq_scale::set_freq_scale(&self.related, khz, reference);
        if narf_lib::tracepoint::enabled(narf_lib::tracepoint::Tp::CpuFrequency) {
            for cpu in self.online.load(Ordering::Relaxed).iter() {
                narf_lib::tracepoint::cpu_frequency(khz, cpu);
            }
        }
    }

    /// `__cpufreq_driver_target`: go to the frequency that stands for `khz`. With
    /// [`Self::state`] locked.
    fn target(&self, khz: u32, relation: Relation, efficient: bool) -> Result<(), CpuFreqError> {
        let to = self.resolve_within(khz, self.limits(), relation, efficient);
        let forced = self.force_target.swap(false, Ordering::Relaxed);
        if to.khz == self.current_khz() && !forced {
            return Ok(());
        }
        self.ops.target(self.cpu(), to)?;
        self.changed(to.khz);
        Ok(())
    }

    /// `cpufreq_driver_fast_switch`. In any context, by the governor that has
    /// [`Self::fast_switch`] enabled, one at a time.
    fn switch_fast(&self, khz: u32) {
        let (min, max) = self.limits();
        let khz = khz.max(min).min(max);
        if let Some(khz) = self.ops.fast_switch(self.cpu(), khz) {
            self.changed(khz);
        }
    }

    /// `cpufreq_verify_current_freq`: the frequency that the CPUs have. If it is
    /// not the one that was set, it counts from now on, and `update` has the
    /// limits applied again. 0 if the driver cannot tell.
    fn verify_current(&self, update: bool) -> u32 {
        /// `KHZ_PER_MHZ`: rounding, not another frequency.
        const CLOSE: u32 = 1000;
        let khz = self.ops.get(self.cpu());
        if khz == 0 || self.fast_switch.load(Ordering::Acquire) {
            return khz;
        }
        let known = self.current_khz();
        if khz == known {
            return khz;
        }
        if khz.abs_diff(known) < CLOSE {
            return known;
        }
        self.changed(khz);
        if update {
            self.look_again();
        }
        khz
    }

    /// `cpufreq_policy_apply_limits`.
    fn apply_limits(&self) {
        let ((min, max), current) = (self.limits(), self.current_khz());
        let _ = if max < current {
            self.target(max, Relation::High, true)
        } else if min > current {
            self.target(min, Relation::Low, true)
        } else {
            Ok(())
        };
    }
}

// ── The governors ──────────────────────────────────────────────────

impl CpuPolicy {
    /// `policy->rwsem`, in a task that may sleep.
    fn lock(&self) -> MutexGuard<'_, State> {
        wait_for(&self.state)
    }

    /// `cpufreq_init_governor`.
    fn init_governor(self: &Arc<Self>, kind: Governor) -> Result<Running, CpuFreqError> {
        Ok(match kind {
            Governor::Performance => Running::Performance,
            Governor::Powersave => Running::Powersave,
            Governor::Userspace => Running::Userspace { speed: 0 },
            Governor::Ondemand | Governor::Conservative => Running::Dbs(dbs::Dbs::new(self, kind)),
            Governor::Balanced => {
                // `cpufreq_enable_fast_switch`.
                self.fast_switch
                    .store(self.fast_switch_possible, Ordering::Release);
                let governor = schedutil::Sugov::new(self);
                self.tell_scheduler(true);
                Running::Schedutil(governor)
            }
        })
    }

    /// `sugov_is_governor`, for energy aware scheduling.
    fn tell_scheduler(&self, follows_load: bool) {
        for cpu in self.related.iter() {
            narf_scheduler::energy::set_frequency_follows_load(cpu as u32, follows_load);
        }
    }

    /// `cpufreq_exit_governor`.
    fn exit_governor(&self, state: &mut State) {
        match state.governor.take() {
            Some(Running::Dbs(governor)) => governor.exit(self),
            Some(Running::Schedutil(governor)) => {
                governor.exit(self);
                self.fast_switch.store(false, Ordering::Release);
                self.tell_scheduler(false);
            }
            _ => {}
        }
    }

    /// `cpufreq_start_governor`. Without effect while the machine goes to sleep.
    fn start_governor(self: &Arc<Self>, state: &mut State) -> Result<(), CpuFreqError> {
        if state.suspended || self.core.suspended.load(Ordering::Acquire) {
            return Ok(());
        }
        self.verify_current(false);
        let online = self.online.load(Ordering::Acquire);
        match state.governor.as_mut() {
            None => return Err(CpuFreqError::InvalidPolicy),
            Some(Running::Performance | Running::Powersave) => {}
            Some(Running::Userspace { speed }) => *speed = self.current_khz(),
            Some(Running::Dbs(governor)) => governor.start(self, &online)?,
            Some(Running::Schedutil(governor)) => governor.start(self, &online),
        }
        state.started = true;
        self.governor_limits(state);
        Ok(())
    }

    /// `cpufreq_stop_governor`.
    fn stop_governor(&self, state: &mut State) {
        if !core::mem::replace(&mut state.started, false) {
            return;
        }
        match state.governor.as_mut() {
            Some(Running::Userspace { speed }) => *speed = 0,
            Some(Running::Dbs(governor)) => governor.stop(self),
            Some(Running::Schedutil(governor)) => governor.stop(self),
            _ => {}
        }
    }

    /// `cpufreq_governor_limits`: the limits changed.
    fn governor_limits(&self, state: &mut State) {
        if !state.started {
            return;
        }
        let (min, max) = self.limits();
        // An error stays with the driver, as in Linux.
        let _ = match state.governor.as_ref() {
            None => Ok(()),
            // `cpufreq_gov_performance_limits` and `cpufreq_gov_powersave_limits`.
            Some(Running::Performance) => self.target(max, Relation::High, false),
            Some(Running::Powersave) => self.target(min, Relation::Low, false),
            // `cpufreq_userspace_policy_limits`.
            Some(&Running::Userspace { speed }) => {
                if max < speed {
                    self.target(max, Relation::High, false)
                } else {
                    self.target(speed.max(min), Relation::Low, false)
                }
            }
            Some(Running::Dbs(governor)) => {
                governor.limits(self);
                Ok(())
            }
            Some(Running::Schedutil(governor)) => {
                governor.limits(self);
                Ok(())
            }
        };
    }

    /// The governor changes: the part of `cpufreq_set_policy` after the limits. If
    /// the new one fails, the old one goes on.
    fn switch_governor(
        self: &Arc<Self>,
        state: &mut State,
        kind: Governor,
    ) -> Result<(), CpuFreqError> {
        let old = state.governor.as_ref().map(Running::kind);
        self.stop_governor(state);
        self.exit_governor(state);
        let failed = match self.begin_governor(state, kind) {
            Ok(()) => return Ok(()),
            Err(error) => error,
        };
        if let Some(old) = old {
            let _ = self.begin_governor(state, old);
        }
        Err(failed)
    }

    fn begin_governor(
        self: &Arc<Self>,
        state: &mut State,
        kind: Governor,
    ) -> Result<(), CpuFreqError> {
        state.governor = Some(self.init_governor(kind)?);
        self.start_governor(state)
            .inspect_err(|_| self.exit_governor(state))
    }

    /// `cpufreq_set`: the frequency that the `userspace` governor keeps.
    fn set_speed(&self, state: &mut State, khz: u32) -> Result<(), CpuFreqError> {
        let started = state.started;
        let Some(Running::Userspace { speed }) = state.governor.as_mut() else {
            return Err(CpuFreqError::InvalidPolicy);
        };
        if started {
            *speed = khz;
            // What becomes of it is in `scaling_cur_freq`.
            let _ = self.target(khz, Relation::Low, false);
        }
        Ok(())
    }

    /// What the scheduler's context left to do. In the policy's task.
    fn do_work(self: &Arc<Self>, state: &mut State) {
        if self.refresh.swap(false, Ordering::AcqRel) {
            self.refresh_limits(state);
        }
        if !state.started {
            return;
        }
        match state.governor.as_ref() {
            Some(Running::Dbs(governor)) => governor.work(self),
            Some(Running::Schedutil(governor)) => governor.work(self),
            _ => {}
        }
    }
}

/// The task of a policy (`sugov:<N>`).
async fn work(policy: Arc<CpuPolicy>) {
    // What this task asks for is not what the CPUs are wanted for.
    narf_scheduler::uclamp::exempt_current();
    loop {
        policy.worker.wait().await;
        let mut state = policy.state.lock().await;
        policy.do_work(&mut state);
    }
}

// ── The limits ─────────────────────────────────────────────────────

/// What passive cooling leaves of the highest frequency, in thousandths
/// (`thermal_req` of `drivers/acpi/processor_thermal.c`).
static THERMAL_PERMILLE: AtomicU16 = AtomicU16::new(1000);

impl CpuPolicy {
    /// The part of `cpufreq_set_policy` that sets the limits.
    fn set_limits(&self, state: &State) {
        let range = self.range();
        // `freq_qos_read_value` for both.
        let [min, max] = state.user.map(i32::unsigned_abs);
        let max = max.min(state.boost_max);
        let max = max.min(self.driver_max.load(Ordering::Acquire));
        let thermal = u64::from(THERMAL_PERMILLE.load(Ordering::Acquire));
        let cooled = match thermal {
            1000 => max,
            thermal => max.min((u64::from(range.1) * thermal / 1000) as u32),
        };
        // `->verify`.
        let new = match self.table.is_empty() {
            true => table::within(range, (min, cooled)),
            false => self.table.verify(range, (min, cooled)),
        };
        let max = self.resolve_within(new.1, new, Relation::High, false).khz;
        let min = self.resolve_within(new.0, new, Relation::Low, false).khz;
        let min = min.min(max);
        let changed = self.max.swap(max, Ordering::AcqRel) != max;
        let changed = self.min.swap(min, Ordering::AcqRel) != min || changed;
        if changed && self.core.flags.need_update_limits {
            self.force_target.store(true, Ordering::Relaxed);
        }
        self.update_pressure(max);
    }

    /// `cpufreq_update_pressure`: below the frequency that their capacity belongs
    /// to, the CPUs can do less.
    fn update_pressure(&self, max: u32) {
        let reference = self.related.first().map_or(0, freq_scale::freq_ref);
        let (reachable, highest) = match reference {
            0 => (1, 1),
            reference => (u64::from(max.min(reference)), u64::from(reference)),
        };
        for cpu in self.related.iter() {
            narf_scheduler::cpu_capacity::set_cpu_limit(cpu as u32, reachable, highest);
        }
    }

    /// `refresh_frequency_limits`.
    fn refresh_limits(&self, state: &mut State) {
        if !self.is_inactive() {
            self.set_limits(state);
            self.governor_limits(state);
        }
    }

    /// `freq_qos_update_request` of `scaling_min_freq` or `scaling_max_freq`. A
    /// value that is negative as an `s32` is refused.
    fn store_user_limit(
        &self,
        state: &mut State,
        which: usize,
        khz: u64,
    ) -> Result<(), CpuFreqError> {
        let khz = khz as u32 as i32;
        if khz < 0 {
            return Err(CpuFreqError::InvalidWindow);
        }
        if core::mem::replace(&mut state.user[which], khz) != khz {
            self.refresh_limits(state);
        }
        Ok(())
    }

    /// `freq_qos_update_request` of a driver whose firmware leaves the policy no more
    /// than `khz`. The policy's task has it take effect. For any context.
    pub fn set_driver_max(&self, khz: u32) {
        if self.driver_max.swap(khz, Ordering::AcqRel) != khz {
            self.look_again();
        }
    }

    /// `schedule_work(&policy->update)`.
    fn look_again(&self) {
        self.refresh.store(true, Ordering::Release);
        self.worker.kick();
    }

    /// `policy_set_boost`, and what the `->set_boost` of the drivers do
    /// (`cpufreq_boost_set_sw`, `cppc_cpufreq_set_boost`). What the user wants stays.
    ///
    /// Without boost the highest frequency counts that is not one for boost. Linux
    /// takes `cpuinfo.max_freq`, which a driver with a table never lowers again, so
    /// that its CPUs would go on with boost.
    fn set_boost(&self, state: &mut State, on: bool) -> Result<(), CpuFreqError> {
        if self.boost.swap(on, Ordering::AcqRel) == on {
            return Ok(());
        }
        let Some(max) = self.reset_range() else {
            self.boost.store(!on, Ordering::Release);
            return Err(CpuFreqError::Unsupported);
        };
        state.boost_max = max;
        self.refresh_limits(state);
        Ok(())
    }

    /// `cpufreq_frequency_table_cpuinfo`, and its like in a driver without a table:
    /// the lowest and the highest frequency as boost is now. Returns the highest.
    fn reset_range(&self) -> Option<u32> {
        let own = self.boost.load(Ordering::Acquire);
        if self.table.is_empty() {
            let max = self.ops.highest(own)?;
            self.highest.store(max, Ordering::Relaxed);
            return Some(max);
        }
        let boost = own && self.core.boost.load(Ordering::Acquire);
        let (min, max) = self.table.range(boost)?;
        self.lowest.store(min, Ordering::Relaxed);
        // One that boost has raised stays.
        self.highest.fetch_max(max, Ordering::Relaxed);
        Some(max)
    }
}

/// What passive cooling leaves now ([`set_thermal_limit_permille`]).
pub fn thermal_limit_permille() -> u16 {
    THERMAL_PERMILLE.load(Ordering::Acquire)
}

/// `cpufreq_set_cur_state`: passive cooling leaves the CPUs `permille` of their
/// highest frequency. The tasks of the policies have it take effect.
pub fn set_thermal_limit_permille(permille: u16) {
    let permille = permille.min(1000);
    if THERMAL_PERMILLE.swap(permille, Ordering::AcqRel) == permille {
        return;
    }
    let Some(core) = current() else {
        return;
    };
    for policy in core.all_policies() {
        policy.look_again();
    }
}

// ── The driver and its policies ────────────────────────────────────

/// A driver with its policies.
struct Core {
    driver: Arc<dyn Driver>,
    flags: Flags,
    /// `/sys/devices/system/cpu`.
    cpu_dir: TcbArc<Kobject>,
    /// `cpufreq_driver->boost_enabled`.
    boost: AtomicBool,
    /// `cpufreq_boost_mutex`.
    boost_change: Mutex<()>,
    /// `cpufreq_suspended`.
    suspended: AtomicBool,
    /// `cpufreq_policy_list`.
    policies: SharedRegistryLock<TcbVec<Arc<CpuPolicy>>>,
    /// The tunables that all policies share, unless each has its own.
    tunables: Mutex<sysfs::SharedTunables>,
    /// `cpu_online`.
    is_online: fn(u32) -> bool,
    /// Policies get a task. Tests do its work themselves.
    tasks: bool,
}

impl Core {
    fn new(
        driver: Arc<dyn Driver>,
        cpu_dir: TcbArc<Kobject>,
        is_online: fn(u32) -> bool,
        tasks: bool,
    ) -> Arc<Self> {
        let flags = driver.flags();
        Arc::new(Self {
            driver,
            flags,
            cpu_dir,
            boost: AtomicBool::new(false),
            boost_change: Mutex::new(()),
            suspended: AtomicBool::new(false),
            policies: SharedRegistryLock::new(TcbVec::new()),
            tunables: Mutex::new(sysfs::SharedTunables::new()),
            is_online,
            tasks,
        })
    }

    fn all_policies(&self) -> Vec<Arc<CpuPolicy>> {
        self.policies.lock().iter().cloned().collect()
    }

    /// `cpufreq_cpu_policy`.
    fn policy_of(&self, cpu: u32) -> Option<Arc<CpuPolicy>> {
        let policies = self.policies.lock();
        let found = policies
            .iter()
            .find(|policy| policy.related.contains(cpu as usize));
        found.cloned()
    }

    /// `cpufreq_policy_alloc`, `cpufreq_policy_init_qos` and what else `->init` leaves
    /// to the core.
    fn new_policy(self: &Arc<Self>, cpu: u32) -> Result<Arc<CpuPolicy>, CpuFreqError> {
        let setup = self.driver.init(cpu)?;
        let table = Table::new(setup.table)?;
        let range = match table.is_empty() {
            true => setup.range,
            false => table
                .range(false)
                .ok_or(CpuFreqError::InvalidCapabilities)?,
        };
        let related = setup.cpus.with(cpu as usize);
        let online = related.iter().filter(|&cpu| (self.is_online)(cpu as u32));
        let first_min = setup.ops.first_min();
        let boost_supported = setup.boost || table.has_boost();
        Ok(Arc::new(CpuPolicy {
            core: self.clone(),
            number: cpu,
            related,
            online: AtomicCpuMask::from_mask(online.collect()),
            cpu: AtomicU32::new(cpu),
            lowest: AtomicU32::new(range.0),
            highest: AtomicU32::new(range.1),
            min: AtomicU32::new(first_min.clamp(range.0, range.1.max(range.0))),
            max: AtomicU32::new(range.1),
            cur: AtomicU32::new(0),
            force_target: AtomicBool::new(false),
            transition_latency_ns: setup.transition_latency_ns,
            transition_delay_us: setup.transition_delay_us,
            any_cpu: setup.any_cpu,
            fast_switch_possible: setup.fast_switch,
            fast_switch: AtomicBool::new(false),
            suspend_khz: setup.suspend_khz,
            boost_supported,
            boost: AtomicBool::new(false),
            ops: setup.ops,
            stats: stats::Stats::new(&table),
            table,
            worker: Worker::new(),
            refresh: AtomicBool::new(false),
            driver_max: AtomicU32::new(u32::MAX),
            state: Mutex::new(State {
                governor: None,
                started: false,
                last_governor: None,
                user: [
                    i32::try_from(first_min).unwrap_or(QOS_MIN_DEFAULT),
                    QOS_MAX_DEFAULT,
                ],
                boost_max: if boost_supported { range.1 } else { u32::MAX },
                suspended: false,
            }),
            dir: OnceLock::new(),
        }))
    }

    /// `cpufreq_online` and `cpufreq_add_dev`: `cpu` runs.
    fn cpu_online(self: &Arc<Self>, cpu: u32) -> Result<(), CpuFreqError> {
        let Some(policy) = self.policy_of(cpu) else {
            return self.first_online(cpu);
        };
        freq_scale::cpu_online(
            cpu as usize,
            &policy.online.load(Ordering::Acquire),
            &policy.related,
        );
        let mut state = policy.lock();
        if policy.is_inactive() {
            policy.back_online(&mut state, cpu)
        } else if !policy.online.contains(cpu as usize, Ordering::Acquire) {
            // `cpufreq_add_policy_cpu`.
            policy.stop_governor(&mut state);
            policy.online.set(cpu as usize, Ordering::AcqRel);
            policy.start_governor(&mut state)
        } else {
            Ok(())
        }
    }

    /// `cpufreq_policy_online` for a new policy.
    fn first_online(self: &Arc<Self>, cpu: u32) -> Result<(), CpuFreqError> {
        let policy = self.new_policy(cpu)?;
        policy.set_capacity_reference();
        let current = policy.ops.get(cpu);
        if current == 0 {
            say(format_args!("cpufreq: ->get() failed"));
            policy.ops.offline(cpu);
            return Err(CpuFreqError::Io);
        }
        policy.cur.store(current, Ordering::Relaxed);
        policy
            .check_first_frequency(current)
            .inspect_err(|_| policy.ops.offline(cpu))?;
        sysfs::add_files(&policy);
        if let Some(stats) = &policy.stats {
            stats.start(policy.current_khz());
        }
        self.policies.lock().push(policy.clone());
        // Before the governor starts: energy aware scheduling needs both.
        policy.ops.register_energy_model(&policy);
        policy.ops.created(&policy);
        let mut state = policy.lock();
        let governor = default_governor();
        policy.set_limits(&state);
        if let Err(error) = policy.switch_governor(&mut state, governor) {
            say(format_args!(
                "cpufreq: Failed to initialize policy for cpu: {cpu} ({error:?})"
            ));
            drop(state);
            self.drop_policy(&policy);
            policy.ops.offline(cpu);
            return Err(error);
        }
        let boost = self.boost.load(Ordering::Acquire);
        if policy.boost_supported && policy.set_boost(&mut state, boost).is_err() {
            say(format_args!("cpufreq: CPU{cpu}: Cannot set BOOST"));
        }
        drop(state);
        if self.tasks {
            policy.spawn_task();
        }
        Ok(())
    }

    /// `cpufreq_offline`: `cpu` is about to stop, and still runs.
    fn cpu_offline(self: &Arc<Self>, cpu: u32) {
        let Some(policy) = self.policy_of(cpu) else {
            return;
        };
        if !policy.online.contains(cpu as usize, Ordering::Acquire) {
            return;
        }
        let mut state = policy.lock();
        policy.stop_governor(&mut state);
        policy.online.clear(cpu as usize, Ordering::AcqRel);
        if let Some(other) = policy.online.load(Ordering::Acquire).first() {
            if policy.cpu() == cpu {
                policy.cpu.store(other as u32, Ordering::Release);
            }
            if policy.start_governor(&mut state).is_err() {
                say(format_args!("cpufreq: Failed to start governor"));
            }
            return;
        }
        state.last_governor = state.governor.as_ref().map(Running::kind);
        policy.exit_governor(&mut state);
        policy.ops.offline(cpu);
    }

    /// A policy that did not come up goes.
    fn drop_policy(&self, policy: &Arc<CpuPolicy>) {
        sysfs::remove_files(policy);
        self.policies
            .lock()
            .retain(|other| !Arc::ptr_eq(other, policy));
    }

    /// `cpufreq_boost_trigger_state`: boost for every policy that has it, or for
    /// none.
    fn trigger_boost(&self, on: bool) -> Result<(), CpuFreqError> {
        let _one = wait_for(&self.boost_change);
        let before = self.boost.swap(on, Ordering::AcqRel);
        let mut result = Err(CpuFreqError::Unsupported);
        for policy in self.all_policies() {
            if policy.is_inactive() || !policy.boost_supported {
                continue;
            }
            result = policy.set_boost(&mut policy.lock(), on);
            if result.is_err() {
                break;
            }
        }
        if result.is_err() {
            self.boost.store(before, Ordering::Release);
            let verb = if on { "enable" } else { "disable" };
            say(format_args!("cpufreq: Cannot {verb} BOOST"));
        }
        result
    }

    /// `cpufreq_suspend`: no governor changes a frequency any more, for the devices
    /// that this takes go to sleep. A policy may have one for that time.
    async fn suspend(&self) {
        for policy in self.all_policies() {
            if policy.is_inactive() {
                continue;
            }
            // `cpufreq_suspend_policy`.
            let mut state = policy.state.lock().await;
            policy.stop_governor(&mut state);
            state.suspended = true;
            // `cpufreq_generic_suspend`.
            if policy.suspend_khz != 0 {
                let set = policy.target(policy.suspend_khz, Relation::High, false);
                if let Err(error) = set {
                    say(format_args!(
                        "cpufreq: unable to set suspend-freq: {}. err: {error:?}",
                        policy.suspend_khz
                    ));
                }
            }
        }
        self.suspended.store(true, Ordering::Release);
    }

    /// `cpufreq_resume`.
    async fn resume(&self) {
        if !self.suspended.swap(false, Ordering::AcqRel) {
            return;
        }
        for policy in self.all_policies() {
            // `cpufreq_resume_policy`. A policy whose CPUs have all gone meanwhile has
            // no governor any more, and one whose CPUs came back has a new one.
            let mut state = policy.state.lock().await;
            state.suspended = false;
            if policy.is_inactive() || state.started {
                continue;
            }
            if policy.start_governor(&mut state).is_err() {
                say(format_args!(
                    "cpufreq: Failed to start governor for CPU{}'s policy",
                    policy.cpu()
                ));
            }
        }
    }
}

impl CpuPolicy {
    /// `init_cpu_capacity_callback` and `init_amu_fie_callback` at
    /// `CPUFREQ_CREATE_POLICY`: the capacities of a machine with a devicetree belong
    /// to the highest frequency of the policy. ACPI has said that already.
    fn set_capacity_reference(&self) {
        let known = self
            .related
            .iter()
            .all(|cpu| freq_scale::freq_ref(cpu) != 0);
        if !known || !crate::cppc_acpi::valid() {
            let highest = self.range().1;
            for cpu in self.related.iter() {
                freq_scale::set_freq_ref(cpu, highest);
            }
            #[cfg(target_arch = "aarch64")]
            if self.core.tasks {
                narf_filesystem::sysfs::arch_topology::policy_created(&self.related, highest);
            }
        }
        if self.core.tasks {
            freq_scale::policy_created(&self.online.load(Ordering::Acquire));
        }
    }

    /// The part of `cpufreq_policy_online` for `CPUFREQ_NEED_INITIAL_FREQ_CHECK`.
    fn check_first_frequency(&self, current: u32) -> Result<(), CpuFreqError> {
        if !self.core.flags.initial_check || self.table.position(current).is_some() {
            return Ok(());
        }
        self.target(current.saturating_sub(1), Relation::Low, false)?;
        say(format_args!(
            "cpufreq: CPU{}: Running at unlisted initial frequency: {current} kHz, \
             changing to: {} kHz",
            self.cpu(),
            self.current_khz()
        ));
        Ok(())
    }

    /// `cpufreq_policy_online` for a policy whose CPUs were all offline.
    fn back_online(self: &Arc<Self>, state: &mut State, cpu: u32) -> Result<(), CpuFreqError> {
        self.cpu.store(cpu, Ordering::Release);
        self.ops.online(cpu)?;
        self.online.set(cpu as usize, Ordering::AcqRel);
        if !self.core.flags.light_offline {
            // What a new `->init` finds. The limits of the user stay.
            self.reset_range();
        }
        self.verify_current(false);
        let governor = state.last_governor.unwrap_or_else(default_governor);
        self.set_limits(state);
        self.switch_governor(state, governor)?;
        // It keeps its boost unless there is none any more.
        if self.boost_supported && !self.core.boost.load(Ordering::Acquire) {
            let _ = self.set_boost(state, false);
        }
        Ok(())
    }

    /// The task for what the scheduler's context cannot do, on the CPUs of the
    /// policy (`sugov_kthread_create`).
    fn spawn_task(self: &Arc<Self>) {
        let spec = narf_scheduler::TaskSpec {
            affinity: narf_scheduler::Affinity {
                allowed: narf_scheduler::affinity::CpuSet::from_mask(self.related),
                preferred: None,
            },
            // The tasks that it makes the CPU faster for do not delay it.
            class: narf_scheduler::SchedClass::Interactive,
            ..narf_scheduler::TaskSpec::kernel_any()
        };
        // On a stack of its own, for the drivers wait.
        narf_scheduler::spawn_stackful_with_spec(
            work(self.clone()),
            spec,
            narf_scheduler::StackfulOptions::default(),
        );
    }
}

/// `pr_err` and `pr_info`.
fn say(what: core::fmt::Arguments<'_>) {
    let _ = writeln!(narf_console::Writer, "  {what}");
}

/// `cpufreq_default_governor`: the one of the command line, or schedutil.
fn default_governor() -> Governor {
    parameter("cpufreq.default_governor=")
        .and_then(governor_from_name)
        .unwrap_or(Governor::Balanced)
}

/// `cpufreq_parse_governor`: the case of the letters does not matter.
fn governor_from_name(name: &str) -> Option<Governor> {
    policy_from_linux_name(&name.to_ascii_lowercase())
}

/// The value of the last `name=` on the command line. `name` ends with the `=`.
pub(crate) fn parameter(name: &str) -> Option<&'static str> {
    let words = narf_boot::cmdline().split_ascii_whitespace();
    words.rev().find_map(|word| word.strip_prefix(name))
}

// ── The driver of this machine ─────────────────────────────────────

/// `cpufreq_driver`.
static CORE: SharedRegistryLock<Option<Arc<Core>>> = SharedRegistryLock::new(None);
/// The CPUs may get their policies ([`start`]).
static READY: AtomicBool = AtomicBool::new(false);
/// The hooks and callbacks that stay are there.
static HOOKED: AtomicBool = AtomicBool::new(false);

fn current() -> Option<Arc<Core>> {
    CORE.lock().clone()
}

/// The policy of `cpu`, if it has one (`cpufreq_cpu_get`).
pub fn policy(cpu: u32) -> Option<Arc<CpuPolicy>> {
    current()?.policy_of(cpu)
}

/// `cpufreq_get_current_driver`.
pub fn driver_name() -> Option<&'static str> {
    current().map(|core| core.driver.name())
}

/// `cpufreq_table_set_inefficient` for the policy of `cpu`: a
/// [`crate::energy_model::SetInefficient`].
pub fn set_inefficient(cpu: u32, khz: u64) -> bool {
    let khz = u32::try_from(khz);
    policy(cpu)
        .zip(khz.ok())
        .is_some_and(|(policy, khz)| policy.table.set_inefficient(khz))
}

/// `cpufreq_register_driver`. The policies come at once, or with [`start`].
/// `Exists` if another driver was first, `NoBackend` if cpufreq is off or no CPU
/// got a policy.
pub fn register_driver(driver: Arc<dyn Driver>) -> Result<(), CpuFreqError> {
    if parameter("cpufreq.off=").is_some_and(|off| off != "0") {
        return Err(CpuFreqError::NoBackend);
    }
    let core = narf_lib::sync::with_shared_alloc(|| {
        let root = narf_filesystem::sysfs::get_root();
        let child = narf_filesystem::sysfs::get_or_create_child;
        let cpu_dir = child(&child(&child(&root, "devices"), "system"), "cpu");
        Core::new(driver, cpu_dir, narf_lib::smp::is_online, true)
    });
    {
        let mut current = CORE.lock();
        if current.is_some() {
            return Err(CpuFreqError::Exists);
        }
        *current = Some(core.clone());
    }
    match READY.load(Ordering::Acquire) {
        true => bring_up(&core),
        false => Ok(()),
    }
}

/// Every driver that comes with the kernel had its chance. The one that registered
/// gets the CPUs. False if there is none.
pub fn start() -> bool {
    READY.store(true, Ordering::Release);
    current().is_some_and(|core| bring_up(&core).is_ok())
}

/// The second half of `cpufreq_register_driver`.
fn bring_up(core: &Arc<Core>) -> Result<(), CpuFreqError> {
    if !HOOKED.swap(true, Ordering::AcqRel) {
        follow::install_hooks();
        register_hotplug();
        crate::system_pm::register_async_system_pm("cpufreq", TcbArc::new(SystemPm));
    }
    // The drivers of this module set the frequencies.
    freq_scale::set_by_cpufreq(true);
    sysfs::add_boost(core);
    let count = narf_lib::smp::cpu_count().min(MAX_CPUS as u32);
    for cpu in (0..count).filter(|&cpu| (core.is_online)(cpu)) {
        if let Err(error) = core.cpu_online(cpu) {
            say(format_args!("cpufreq: no policy for CPU{cpu}: {error:?}"));
        }
    }
    if core.policies.lock().is_empty() {
        sysfs::remove_boost(core);
        freq_scale::set_by_cpufreq(false);
        *CORE.lock() = None;
        return Err(CpuFreqError::NoBackend);
    }
    // The capacities are final only now that every CPU has its policy.
    crate::energy_model::check_capacity_update();
    Ok(())
}

/// `cpuhp_setup_state_nocalls_cpuslocked(CPUHP_AP_ONLINE_DYN, "cpufreq:online",
/// cpuhp_cpufreq_online, cpuhp_cpufreq_offline)`.
fn register_hotplug() {
    use narf_scheduler::cpu_hotplug::{register_step, Step};
    register_step(Step {
        online: |cpu| {
            if let Some(core) = current() {
                let _ = core.cpu_online(cpu.0);
            }
        },
        offline: |cpu| {
            if let Some(core) = current() {
                core.cpu_offline(cpu.0);
            }
        },
        dead: |_| {},
    });
}

/// `cpufreq_suspend` and `cpufreq_resume` in the sleep of the machine.
#[derive(Debug)]
struct SystemPm;

impl crate::system_pm::AsyncSystemPm for SystemPm {
    fn prepare_suspend<'a>(&'a self) -> crate::system_pm::SystemPmFuture<'a> {
        Box::pin(async {
            if let Some(core) = current() {
                core.suspend().await;
            }
            Ok(())
        })
    }

    fn resume_from_suspend<'a>(&'a self) -> crate::system_pm::SystemPmFuture<'a> {
        Box::pin(async {
            if let Some(core) = current() {
                core.resume().await;
            }
            Ok(())
        })
    }
}
