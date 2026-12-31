// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2016, Intel Corporation
// Linux sources for portions of this file:
// - kernel/sched/cpufreq_schedutil.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4/kernel/sched/cpufreq_schedutil.c
//   Original author: Rafael J. Wysocki
// Linux kernel credits: see LICENSES.md.
// Modified for NARF, 2026-12-28. A policy of one CPU takes its lock too, and the
// frequency that a scheduling policy asks for goes the same way as the one that
// the utilisation needs.

//! The governor that has the scheduler's own figures: the frequency follows from
//! how much of its capacity a CPU is used for, with a quarter in reserve.
//!
//! The scheduler calls it as the utilisation of a CPU may have changed
//! ([`Sugov::update`]). Not sooner than `rate_limit_us` after the last change it
//! works out the frequency that the most used CPU of the policy needs. A driver
//! that can change it there and then does so, otherwise the task of the policy has
//! the driver do it.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use narf_lib::cpumask::CpuMask;
use narf_lib::sync::IrqSafeSpinLock;
use narf_scheduler::cpu_capacity::{cpu_capacity, SCHED_CAPACITY_SCALE};
use narf_scheduler::cpufreq::{cpu_need, deadline_bandwidth, CpuNeed};
use narf_scheduler::FreqHint;

use super::follow::{self, Follow};
use super::table::Relation;
use super::{sysfs, CpuPolicy};
use crate::cpufreq_common::stored_hint;
use crate::freq_scale;

/// `IOWAIT_BOOST_MIN`.
const IO_BOOST_MIN: u32 = SCHED_CAPACITY_SCALE / 8;
/// `TICK_NSEC`.
const TICK_NS: u64 = 1_000_000_000 / narf_time::timer::HZ;

/// `struct sugov_tunables`.
#[derive(Debug)]
pub(crate) struct Tunables {
    /// The least time between two changes of the frequency.
    pub(super) rate_limit_us: AtomicU32,
}

/// `struct sugov_cpu`.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct SugovCpu {
    cpu: usize,
    /// The boost after waits for I/O, in 1/1024.
    pub(super) io_boost: u32,
    pub(super) io_boost_pending: bool,
    pub(super) last_update: u64,
    /// `bw_min`: what it needed at least.
    min: u64,
    saved_idle_calls: u32,
}

/// `struct sugov_policy`.
struct State {
    cpus: Vec<SugovCpu>,
    last_change: u64,
    next_khz: u32,
    cached_raw_khz: u32,
    work_in_progress: bool,
    need_update: bool,
}

/// The governor of a policy.
pub(crate) struct Sugov {
    policy: Arc<CpuPolicy>,
    tunables: Arc<Tunables>,
    limits_changed: AtomicBool,
    /// `update_lock`.
    state: IrqSafeSpinLock<State>,
}

/// What a CPU asks for in one round.
#[derive(Clone, Copy, Debug, Default)]
struct Asked {
    util: u64,
    /// A frequency that a scheduling policy named.
    khz: u32,
}

impl SugovCpu {
    /// `sugov_iowait_reset`: whether a tick has gone by since the last update, so
    /// that the boost starts anew, or ends.
    fn reset_io_boost(&mut self, now: u64, wanted: bool) -> bool {
        if now.saturating_sub(self.last_update) <= TICK_NS {
            return false;
        }
        self.io_boost = if wanted { IO_BOOST_MIN } else { 0 };
        self.io_boost_pending = wanted;
        true
    }

    /// `sugov_iowait_boost`: each wake after I/O doubles the boost.
    pub(super) fn note_io(&mut self, now: u64, io_wait: bool) {
        if self.io_boost != 0 && self.reset_io_boost(now, io_wait) {
            return;
        }
        if !io_wait || self.io_boost_pending {
            return;
        }
        self.io_boost_pending = true;
        self.io_boost = match self.io_boost {
            0 => IO_BOOST_MIN,
            boost => (boost << 1).min(SCHED_CAPACITY_SCALE),
        };
    }

    /// `sugov_iowait_apply`: the boost in units of `capacity`. It halves with every
    /// round in which no such wake came.
    pub(super) fn apply_io_boost(&mut self, now: u64, capacity: u64) -> u64 {
        if self.io_boost == 0 || self.reset_io_boost(now, false) {
            return 0;
        }
        if !self.io_boost_pending {
            self.io_boost >>= 1;
            if self.io_boost < IO_BOOST_MIN {
                self.io_boost = 0;
                return 0;
            }
        }
        self.io_boost_pending = false;
        (u64::from(self.io_boost) * capacity) >> 10
    }

    /// `sugov_hold_freq`: whether the CPU was not idle since the last round, so that
    /// a lower frequency would come too early. One that is capped, or whose
    /// frequency a scheduling policy names, goes down at once.
    fn holds(&mut self) -> bool {
        if stored_hint(self.cpu).is_some() || narf_scheduler::uclamp::rq_is_capped(self.cpu) {
            return false;
        }
        let calls = follow::idle_calls(self.cpu);
        core::mem::replace(&mut self.saved_idle_calls, calls) == calls
    }

    /// `sugov_get_util`, with a round of the boost.
    fn ask(&mut self, now: u64, capacity: u64) -> Asked {
        let boost = self.apply_io_boost(now, capacity);
        let hint = stored_hint(self.cpu);
        let target = match hint {
            Some(FreqHint::Util(permille)) => Some(u64::from(permille) * capacity / 1000),
            Some(FreqHint::TargetKhz(_)) => Some(0),
            _ => None,
        };
        let CpuNeed { perf, min } = cpu_need(self.cpu, target, boost);
        self.min = min;
        Asked {
            util: perf,
            khz: match hint {
                Some(FreqHint::TargetKhz(khz)) => u32::try_from(khz).unwrap_or(u32::MAX),
                _ => 0,
            },
        }
    }
}

/// `get_capacity_ref_freq`: the frequency that the capacity belongs to.
fn reference_khz(policy: &CpuPolicy) -> u32 {
    match freq_scale::freq_ref(policy.cpu() as usize) {
        0 if freq_scale::invariant() => policy.range().1,
        // The utilisation is that at the present frequency. A quarter more, so that
        // it goes up before the CPU is fully busy.
        0 => {
            let current = policy.current_khz();
            current + (current >> 2)
        }
        reference => reference,
    }
}

/// `map_util_freq`.
pub(super) fn raw_khz(util: u64, reference: u32, capacity: u64) -> u32 {
    let khz = u64::from(reference) * util / capacity.max(1);
    u32::try_from(khz).unwrap_or(u32::MAX)
}

impl State {
    /// `sugov_should_update_freq`.
    fn is_due(&mut self, governor: &Sugov, now: u64) -> bool {
        if !follow::this_cpu_can_update(&governor.policy) {
            return false;
        }
        // Before the limits are read (`sugov_limits` changes them first).
        if governor.limits_changed.load(Ordering::Relaxed)
            && governor.limits_changed.swap(false, Ordering::AcqRel)
        {
            self.need_update = true;
        }
        let delay = u64::from(governor.tunables.rate_limit_us.load(Ordering::Relaxed)) * 1000;
        self.need_update || now.saturating_sub(self.last_change) >= delay
    }

    /// `get_next_freq`.
    fn next_khz(&mut self, policy: &CpuPolicy, asked: Asked, capacity: u64) -> u32 {
        let raw = raw_khz(asked.util, reference_khz(policy), capacity).max(asked.khz);
        if raw == self.cached_raw_khz && !self.need_update {
            return self.next_khz;
        }
        self.cached_raw_khz = raw;
        policy.resolve(raw)
    }

    /// `sugov_update_next_freq`: whether the frequency has to be set.
    fn accept(&mut self, always: bool, now: u64, khz: u32) -> bool {
        let forced = core::mem::replace(&mut self.need_update, false) && always;
        if self.next_khz == khz && !forced {
            return false;
        }
        self.next_khz = khz;
        self.last_change = now;
        true
    }
}

impl Sugov {
    /// `sugov_init`.
    pub(super) fn new(policy: &Arc<CpuPolicy>) -> Arc<Self> {
        let tunables = sysfs::take_schedutil_tunables(policy, || Tunables {
            rate_limit_us: AtomicU32::new(policy.transition_delay_us()),
        });
        let of = |cpu| SugovCpu {
            cpu,
            ..SugovCpu::default()
        };
        Arc::new(Self {
            policy: policy.clone(),
            tunables,
            limits_changed: AtomicBool::new(false),
            state: IrqSafeSpinLock::new(State {
                cpus: policy.related.iter().map(of).collect(),
                last_change: 0,
                next_khz: 0,
                cached_raw_khz: 0,
                work_in_progress: false,
                need_update: false,
            }),
        })
    }

    /// `sugov_exit`.
    pub(super) fn exit(&self, policy: &CpuPolicy) {
        sysfs::put_schedutil_tunables(policy);
    }

    /// `sugov_start`.
    pub(super) fn start(self: &Arc<Self>, policy: &CpuPolicy, online: &CpuMask) {
        {
            let mut state = self.state.lock();
            state.last_change = 0;
            state.next_khz = 0;
            state.cached_raw_khz = 0;
            state.work_in_progress = false;
            state.need_update = policy.core.flags.need_update_limits;
            for of in state.cpus.iter_mut() {
                *of = SugovCpu {
                    cpu: of.cpu,
                    ..SugovCpu::default()
                };
            }
        }
        self.limits_changed.store(false, Ordering::Release);
        let follower: Arc<dyn Follow> = self.clone();
        follow::start(online, &follower);
    }

    /// `sugov_stop`. What the policy's task was to do is no longer wanted.
    pub(super) fn stop(&self, policy: &CpuPolicy) {
        follow::stop(&policy.related);
        self.state.lock().work_in_progress = false;
    }

    /// `sugov_limits`.
    pub(super) fn limits(&self, policy: &CpuPolicy) {
        if !policy.fast_switch.load(Ordering::Acquire) {
            policy.apply_limits();
        }
        self.limits_changed.store(true, Ordering::Release);
    }

    /// `sugov_work`, in the policy's task, which has the policy locked.
    pub(super) fn work(&self, policy: &CpuPolicy) {
        let khz = {
            let mut state = self.state.lock();
            if !core::mem::replace(&mut state.work_in_progress, false) {
                return;
            }
            state.next_khz
        };
        let _ = policy.target(khz, Relation::Low, false);
    }

    /// `sugov_next_freq_shared`, and the part of `sugov_update_single_freq` that
    /// works out the frequency.
    fn next(&self, state: &mut State, at: usize, now: u64) -> u32 {
        let policy = &*self.policy;
        let capacity = u64::from(cpu_capacity(state.cpus[at].cpu as u32));
        let online = policy.online.load(Ordering::Relaxed);
        if policy.related.count() > 1 {
            let mut most = Asked::default();
            for of in state.cpus.iter_mut() {
                if online.contains(of.cpu) {
                    let asked = of.ask(now, capacity);
                    most.util = most.util.max(asked.util);
                    most.khz = most.khz.max(asked.khz);
                }
            }
            return state.next_khz(policy, most, capacity);
        }
        let asked = state.cpus[at].ask(now, capacity);
        let cached = state.cached_raw_khz;
        let khz = state.next_khz(policy, asked, capacity);
        if state.cpus[at].holds() && khz < state.next_khz && !state.need_update {
            state.cached_raw_khz = cached;
            return state.next_khz;
        }
        khz
    }
}

impl Follow for Sugov {
    /// `sugov_update_shared` and `sugov_update_single_freq`.
    fn update(&self, cpu: usize, now: u64, io_wait: bool) {
        let mut state = self.state.lock();
        if state.work_in_progress {
            self.policy.worker.kick_again();
        }
        let Some(at) = state.cpus.iter().position(|of| of.cpu == cpu) else {
            return;
        };
        let of = &mut state.cpus[at];
        of.note_io(now, io_wait);
        of.last_update = now;
        // `ignore_dl_rate_limit`.
        if deadline_bandwidth(cpu) > of.min {
            state.need_update = true;
        }
        if !state.is_due(self, now) {
            return;
        }
        let khz = self.next(&mut state, at, now);
        let always = self.policy.core.flags.need_update_limits;
        if !state.accept(always, now, khz) {
            return;
        }
        if self.policy.fast_switch.load(Ordering::Relaxed) {
            self.policy.switch_fast(khz);
        } else if !core::mem::replace(&mut state.work_in_progress, true) {
            // `sugov_deferred_update`.
            self.policy.worker.kick();
        }
    }
}

impl core::fmt::Debug for Sugov {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Sugov")
            .field("tunables", &self.tunables)
            .finish_non_exhaustive()
    }
}
