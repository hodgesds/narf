// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2012 Dario Faggioli <raistlin@linux.it>,
//                    Juri Lelli <juri.lelli@gmail.com>,
//                    Michael Trimarchi <michael@amarulasolutions.com>,
//                    Fabio Checconi <fchecconi@gmail.com>
// Linux source for this file:
// - kernel/sched/deadline.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4/kernel/sched/deadline.c
// Linux kernel credits: see LICENSES.md.
// Modified for NARF, 2026-12-28. The timer is a field that says when it is to
// fire, which the owner of the entity carries over to a real one. Time is in
// cycles of the clock. What a task is lent (`pi_se`) is a copy of the parameters,
// not a pointer to another entity, and a loan that ends while the task waits for
// runtime starts its timer again. A server is stopped when its CPU becomes idle,
// so that idle time is not counted for it (`dl_defer_idle`).

//! A reservation of CPU time, `struct sched_dl_entity`: so much runtime in each
//! period, to be had by a deadline (EDF with a constant bandwidth server). It is
//! that of a task or that of a server ([`super::server`]).
//!
//! Nothing here reads a clock, takes a lock or starts a timer, so that every step
//! can be tested on made-up times.

/// `BW_SHIFT`: a bandwidth of 1 is a whole CPU.
pub(crate) const BW_SHIFT: u32 = 20;
pub(crate) const BW_UNIT: u64 = 1 << BW_SHIFT;

/// `to_ratio`: `runtime` in each `period`, of [`BW_UNIT`].
pub fn to_ratio(period: u64, runtime: u64) -> u64 {
    let ratio = (u128::from(runtime) << BW_SHIFT).checked_div(u128::from(period));
    ratio.map_or(0, |ratio| u64::try_from(ratio).unwrap_or(u64::MAX))
}

/// The parameters of a reservation, in cycles.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Params {
    pub runtime: u64,
    pub deadline: u64,
    pub period: u64,
}

/// Why an entity is enqueued (`ENQUEUE_*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Enqueue {
    /// It was asleep, or is new.
    Wakeup,
    /// It has become a deadline task, or one with other parameters, while it
    /// could run.
    Restore,
    /// Its timer has fired, or it was lent the parameters of another entity.
    Replenish,
}

/// `struct sched_dl_entity`.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Entity {
    /// Its own. All zero for a task of another policy that runs on
    /// [`Self::lent`].
    pub params: Params,
    /// `pi_se`, where that is another entity: the parameters that a waiter for a
    /// lock of the task lends it.
    pub lent: Option<Params>,
    /// `dl_bw` and `dl_density`: the runtime over the period and over the
    /// relative deadline.
    pub bandwidth: u64,
    pub density: u64,
    /// What is left. Below zero is what the entity ran too long.
    pub runtime: i64,
    /// The absolute deadline.
    pub deadline: u64,
    /// `on_dl_rq`: it can run now.
    pub queued: bool,
    /// `dl_throttled`: it waits for [`Self::timer`].
    pub throttled: bool,
    /// `dl_yielded`: the rest of the runtime was given up.
    pub yielded: bool,
    /// `SCHED_FLAG_DL_OVERRUN`, and that there is one to tell.
    pub tell_overrun: bool,
    pub overrun: bool,
    /// `SCHED_FLAG_RECLAIM`.
    pub reclaim: bool,
    /// `dl_server` and `dl_defer`. All servers here are deferred ones.
    pub server: bool,
    /// `dl_server_active`.
    pub active: bool,
    pub defer_armed: bool,
    pub defer_running: bool,
    /// When `dl_timer` fires, while it is queued.
    pub timer: Option<u64>,
}

impl Entity {
    /// `__setparam_dl`: the runtime and the deadline of the present instance
    /// stay.
    pub fn set_params(&mut self, params: Params) {
        self.params = params;
        self.bandwidth = to_ratio(params.period, params.runtime);
        self.density = to_ratio(params.deadline, params.runtime);
    }

    /// `__dl_clear_params`: it is that of a task of another policy now. The last
    /// deadline is still what others see of it.
    pub fn clear_params(&mut self) {
        *self = Self {
            runtime: self.runtime,
            deadline: self.deadline,
            ..Self::default()
        };
    }

    /// `is_dl_boosted`.
    pub fn is_boosted(&self) -> bool {
        self.lent.is_some()
    }

    /// `pi_of`: the parameters that count.
    pub fn in_force(&self) -> Params {
        self.lent.unwrap_or(self.params)
    }

    /// What `rt_mutex_setprio` does with `pi_se`: `lent` counts from now on, or
    /// the own parameters again. The caller enqueues the entity after that if it
    /// can run.
    pub fn lend(&mut self, lent: Option<Params>) {
        self.lent = lent;
        if lent.is_some() || !self.throttled {
            return;
        }
        if self.params.runtime == 0 {
            // "we need to clear the flag, otherwise the task may wake up as
            // throttled after being boosted again" (`enqueue_task_dl`).
            self.throttled = false;
        } else {
            // It has slept through all of the loan, and its timer may have fired
            // meanwhile and done nothing ([`Self::task_timer`]).
            self.timer = self.timer.or(Some(self.next_period()));
        }
    }

    /// `dl_is_implicit`.
    fn implicit(&self) -> bool {
        self.params.deadline == self.params.period
    }

    /// `dl_next_period`.
    fn next_period(&self) -> u64 {
        let rest = self.params.period.saturating_sub(self.params.deadline);
        self.deadline.saturating_add(rest)
    }

    /// The latest time at which a server can start and still be done by its
    /// deadline.
    fn zero_laxity(&self) -> u64 {
        self.deadline
            .saturating_sub(u64::try_from(self.runtime).unwrap_or(0))
    }

    /// `task_non_contending`: the "0-lag time". An entity that sleeps still
    /// takes its bandwidth until then.
    pub fn zero_lag(&self) -> u64 {
        let used = i128::from(self.runtime) * i128::from(self.params.period);
        let used = used / i128::from(self.params.runtime.max(1));
        let at = i128::from(self.deadline) - used;
        at.clamp(0, i128::from(u64::MAX)) as u64
    }

    /// `start_dl_timer`. `false` if the time has passed.
    pub fn start_timer(&mut self, now: u64) -> bool {
        let at = if self.defer_armed {
            self.zero_laxity()
        } else {
            self.next_period()
        };
        if at < now {
            return false;
        }
        // One that is queued already stays.
        self.timer = self.timer.or(Some(at));
        true
    }

    /// `replenish_dl_new_period`.
    fn new_period(&mut self, now: u64) {
        let params = self.in_force();
        self.deadline = now.saturating_add(params.deadline);
        self.runtime = i64::try_from(params.runtime).unwrap_or(i64::MAX);
        if self.server && !self.defer_running {
            self.throttled = true;
            self.defer_armed = true;
        }
    }

    /// `dl_entity_overflow`: with what is left of the runtime, the entity would
    /// get more than its share until the deadline.
    fn overflows(&self, now: u64) -> bool {
        let params = self.in_force();
        let left = i128::from(params.deadline) * i128::from(self.runtime);
        let right = (i128::from(self.deadline) - i128::from(now)) * i128::from(params.runtime);
        right < left
    }

    /// `replenish_dl_entity`.
    pub fn replenish(&mut self, now: u64) {
        let params = self.in_force();
        // "This could be the case for a !-dl task that is boosted. Just go with
        // full inherited parameters." A deadline task keeps its present deadline,
        // and the runtime that it has left.
        if self.params.deadline == 0 || (self.defer_armed && self.overflows(now)) {
            self.deadline = now.saturating_add(params.deadline);
            self.runtime = i64::try_from(params.runtime).unwrap_or(i64::MAX);
        }
        if self.yielded && self.runtime > 0 {
            self.runtime = 0;
        }
        if self.runtime <= 0 {
            // "We keep moving the deadline away until we get some available
            // runtime for the entity."
            let runtime = i128::from(params.runtime.max(1));
            let periods = -i128::from(self.runtime) / runtime + 1;
            let filled = i128::from(self.runtime) + periods * runtime;
            self.runtime = i64::try_from(filled).unwrap_or(i64::MAX);
            let periods = u64::try_from(periods).unwrap_or(u64::MAX);
            self.deadline = self
                .deadline
                .saturating_add(params.period.saturating_mul(periods));
        }
        if self.deadline < now {
            // It lags too much.
            self.new_period(now);
        }
        self.yielded = false;
        self.throttled = false;
        if self.defer_armed {
            self.defer_armed = false;
            return;
        }
        // "if the deferred server is not armed, and the deadline is in the
        // future, if it is not running already, throttle the server and arm the
        // defer timer."
        if self.server && !self.defer_running && now < self.zero_laxity() {
            self.defer_armed = true;
            self.throttled = true;
            self.start_timer(now);
        }
    }

    /// `update_dl_entity`: the wakeup rule. What was left counts only if that is
    /// no more than the entity's share of the time to the deadline.
    fn update(&mut self, now: u64) {
        if self.deadline < now || self.overflows(now) {
            let constrained = !self.implicit() || (self.server && self.defer_running);
            if constrained && self.deadline >= now && !self.is_boosted() {
                // `update_dl_revised_wakeup`.
                let laxity = u128::from(self.deadline - now);
                let runtime = (u128::from(self.density) * laxity) >> BW_SHIFT;
                self.runtime = i64::try_from(runtime).unwrap_or(i64::MAX);
                return;
            }
            self.defer_running = false;
            self.new_period(now);
        } else if self.server && !self.defer_running {
            self.defer_armed = true;
            self.throttled = true;
        }
    }

    /// `dl_check_constrained_dl`: a task with a deadline before the end of its
    /// period that wakes up between the two waits for the next period.
    fn check_constrained(&mut self, now: u64) {
        if self.deadline < now && now < self.next_period() {
            if self.is_boosted() || !self.start_timer(now) {
                return;
            }
            self.throttled = true;
            self.runtime = self.runtime.min(0);
        }
    }

    /// `enqueue_dl_entity`. Whether it can run is in [`Self::queued`] then.
    pub fn enqueue(&mut self, why: Enqueue, now: u64) {
        if self.is_boosted() {
            // "In this case, the boost overrides the throttle"
            // (`enqueue_task_dl`).
            self.timer = None;
            self.throttled = false;
        }
        if !self.throttled && !self.implicit() {
            self.check_constrained(now);
        }
        if !self.server && self.throttled && why != Enqueue::Replenish {
            return;
        }
        match why {
            Enqueue::Wakeup => self.update(now),
            // `setup_new_dl_entity`.
            Enqueue::Restore if self.deadline < now && !self.is_boosted() => self.new_period(now),
            Enqueue::Restore => {}
            Enqueue::Replenish => self.replenish(now),
        }
        if self.throttled && self.start_timer(now) {
            return;
        }
        if self.throttled {
            self.timer = None;
            self.defer_armed = false;
            self.throttled = false;
        }
        self.queued = true;
    }

    /// `update_curr_dl_se`: the entity ran for `ran`, already scaled. A server
    /// also counts what ordinary tasks run without it. A task that was lent
    /// parameters goes on in its next period at once.
    pub fn charge(&mut self, ran: u64, now: u64) {
        if ran == 0 && !self.yielded {
            return;
        }
        self.runtime = self
            .runtime
            .saturating_sub(i64::try_from(ran).unwrap_or(i64::MAX));
        if self.server && self.throttled && self.runtime <= 0 {
            // The tasks got their time without the server. It is not needed for
            // this period.
            self.defer_running = false;
            self.timer = None;
            self.new_period(now);
            self.start_timer(now);
            return;
        }
        if self.runtime > 0 && !self.yielded {
            return;
        }
        self.throttled = true;
        if self.runtime <= 0 && self.tell_overrun {
            self.overrun = true;
        }
        self.queued = false;
        if self.is_boosted() || !self.start_timer(now) {
            if self.server {
                self.new_period(now);
                self.start_timer(now);
            } else {
                self.enqueue(Enqueue::Replenish, now);
            }
        }
    }

    /// `dl_task_timer`, for a task. One that sleeps gets its runtime, and is
    /// enqueued when it wakes up. For one that was lent parameters there is
    /// nothing to do: it does not wait for this when it wakes up.
    pub fn task_timer(&mut self, awake: bool, now: u64) {
        self.timer = None;
        if self.is_boosted() || !self.throttled {
            return;
        }
        if awake {
            self.enqueue(Enqueue::Replenish, now);
        } else {
            self.replenish(now);
        }
    }

    /// `dl_server_start`, once the caller has found [`Self::active`] unset.
    pub fn server_start(&mut self, now: u64) {
        if self.active || self.params.runtime == 0 {
            return;
        }
        self.active = true;
        self.enqueue(Enqueue::Wakeup, now);
    }

    /// `dl_server_stop`.
    pub fn server_stop(&mut self) {
        self.queued = false;
        self.timer = None;
        self.defer_armed = false;
        self.throttled = false;
        self.active = false;
    }

    /// `dl_server_timer`, after the runtime was brought up to date. `resolution`
    /// is `dl_server_min_res`: less than that is not worth waiting for.
    pub fn server_timer(&mut self, now: u64, resolution: u64) {
        if !self.throttled || self.params.runtime == 0 {
            return;
        }
        if self.defer_armed {
            if now < self.zero_laxity().saturating_sub(resolution) {
                self.timer = Some(self.zero_laxity());
                return;
            }
            self.defer_running = true;
        }
        self.timer = None;
        self.enqueue(Enqueue::Replenish, now);
    }
}
