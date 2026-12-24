// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What can be tuned in the boost policy while it runs:
//! `/sys/kernel/debug/sched/boost/`, one file per [`BoostTunable`].
//!
//! Each has a range, and a value outside it is refused. The ranges keep the
//! properties that the policy needs for everyone to make progress, whatever the
//! combination: other runs never refill more credit than they took time, so
//! boosted runs get at most about half of a CPU that others want; the credit is
//! finite; a task that runs all the time loses its boost; and no slice is zero
//! or longer than the base slice. How far a boosted task may get ahead
//! ([`super::reach`]) is not tunable, because the bounds on lag rest on it.
//!
//! The values are read where they are used, with relaxed loads. A new one takes
//! effect at the next pick, charge, context switch or sample of the load.

use core::sync::atomic::{AtomicU32, Ordering};

const MS: u32 = 1_000_000;

/// One value of the boost policy that can be tuned.
#[derive(Debug)]
pub struct BoostTunable {
    name: &'static str,
    min: u32,
    max: u32,
    default: u32,
    value: AtomicU32,
}

impl BoostTunable {
    const fn new(name: &'static str, default: u32, min: u32, max: u32) -> Self {
        Self {
            name,
            min,
            max,
            default,
            value: AtomicU32::new(default),
        }
    }

    /// The name of its file.
    pub fn name(&self) -> &'static str {
        self.name
    }

    /// The smallest and the largest value it takes.
    pub fn range(&self) -> (u32, u32) {
        (self.min, self.max)
    }

    /// The value in effect.
    pub fn get(&self) -> u32 {
        match self.value.load(Ordering::Relaxed) {
            TWO_BASE_SLICES => {
                let ns = crate::tunables::base_slice_ns().saturating_mul(2);
                u32::try_from(ns).unwrap_or(u32::MAX).min(self.max)
            }
            value => value,
        }
    }

    /// Set it. Returns false, and changes nothing, if `value` is out of range.
    pub fn set(&self, value: u64) -> bool {
        let Ok(value) = u32::try_from(value) else {
            return false;
        };
        if !(self.min..=self.max).contains(&value) {
            return false;
        }
        self.value.store(value, Ordering::Relaxed);
        true
    }

    /// Put the default back.
    #[doc(hidden)]
    pub fn __reset(&self) {
        self.value.store(self.default, Ordering::Relaxed);
    }
}

/// The default of [`CREDIT_NS`], which follows the base slice until it is
/// written. No value in a range.
const TWO_BASE_SLICES: u32 = u32::MAX;

/// Slices end at a tick, so none can be shorter, unless `hrtick` is on.
const SHORTEST_SLICE_NS: u32 = if cfg!(feature = "hrtick") {
    crate::tunables::MIN_SLICE_NS as u32
} else {
    narf_time::TICK_NSEC as u32
};

/// Half-life of the average that a boost is lost on.
pub(super) static FAST_HALF_LIFE_NS: BoostTunable =
    BoostTunable::new("fast_half_life_ns", 8 * MS, MS, 1000 * MS);
/// Half-life of the average that a boost is earned on.
pub(super) static SLOW_HALF_LIFE_NS: BoostTunable =
    BoostTunable::new("slow_half_life_ns", 128 * MS, MS, 1000 * MS);
/// The share of a CPU, in percent, that a task has to stay below for level 1.
/// Levels 2 and 3 take a half and a quarter of that, and a boost ends at twice
/// as much. The maximum leaves that end at 80%, which a hog passes.
pub(super) static LIGHT_PCT: BoostTunable = BoostTunable::new("light_pct", 25, 1, 40);
/// Each level divides what a boosted run costs by two to the power of this. At
/// 0 a boost buys earlier turns and no more than the fair share.
pub(super) static DISCOUNT_SHIFT: BoostTunable = BoostTunable::new("discount_shift", 2, 0, 3);
/// The most boosted time that a CPU can have saved up: two base slices until it
/// is written, up to the maximum. At 0 nothing is boosted, and the policy is
/// EEVDF with slices that follow the queue.
pub(super) static CREDIT_NS: BoostTunable =
    BoostTunable::new("credit_ns", TWO_BASE_SLICES, 0, 100 * MS);
/// How much of the time of other runs refills the credit, in percent. At 0 only
/// an idle CPU does.
pub(super) static REFILL_PCT: BoostTunable = BoostTunable::new("refill_pct", 100, 0, 100);
/// The same while the system is saturated.
pub(super) static SATURATED_REFILL_PCT: BoostTunable =
    BoostTunable::new("saturated_refill_pct", 25, 0, 100);
/// The time in which a CPU means to serve every runnable task once.
pub(super) static ROUND_NS: BoostTunable = BoostTunable::new("round_ns", 8 * MS, MS, 100 * MS);
/// The shortest slice that a queue brings about, before a level halves it.
/// Rounded up to whole ticks, unless `hrtick` is on.
pub(super) static MIN_SLICE_NS: BoostTunable = BoostTunable::new(
    "min_slice_ns",
    narf_time::TICK_NSEC as u32,
    SHORTEST_SLICE_NS,
    100 * MS,
);
/// Runnable tasks per 100 CPUs from which the system counts as saturated.
pub(super) static SATURATED_LOAD_PCT: BoostTunable =
    BoostTunable::new("saturated_load_pct", 300, 100, 10_000);
/// The share of that load, in percent, below which it no longer does. With 100,
/// a load near the limit flips the state all the time.
pub(super) static SATURATED_EXIT_PCT: BoostTunable =
    BoostTunable::new("saturated_exit_pct", 75, 1, 100);

/// All of them, in the order of their files.
pub static BOOST_TUNABLES: [&BoostTunable; 11] = [
    &FAST_HALF_LIFE_NS,
    &SLOW_HALF_LIFE_NS,
    &LIGHT_PCT,
    &DISCOUNT_SHIFT,
    &CREDIT_NS,
    &REFILL_PCT,
    &SATURATED_REFILL_PCT,
    &ROUND_NS,
    &MIN_SLICE_NS,
    &SATURATED_LOAD_PCT,
    &SATURATED_EXIT_PCT,
];
