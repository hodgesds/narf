// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The global load average — Linux `kernel/sched/loadavg.c`.
//!
//! `avenrun[]` holds the 1, 5 and 15 minute exponentially decaying averages
//! of the runnable task count, in `FIXED_1` (11-bit) fixed point. As in
//! Linux, they are sampled every [`LOAD_FREQ_NS`] (`5*HZ+1` jiffies), whatever
//! anyone reads: a hard-IRQ hrtimer takes the place of `calc_global_load()`
//! on the timekeeping CPU's tick. Readers ([`get_avenrun`]: `/proc/loadavg`,
//! `sysinfo(2)`) only read.
//!
//! The sample is [`crate::unparked_task_count`] — READY, in the wake inbox
//! or polling — NARF's `nr_running`; Linux's `calc_load_tasks` adds
//! `nr_uninterruptible`, which NARF does not track separately.
//!
//! A sampler that missed windows (its CPU took no timer interrupt, as on a
//! kernel-test CPU running with interrupts masked between executor rounds)
//! catches up in bulk with the current count when it next runs, as
//! `calc_global_nohz()` does after a tickless stretch.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use narf_time::hrtimer::{self, ClockId, HrTimer, HrtimerMode, HrtimerRestart};

/// Bits of fixed-point precision (`FSHIFT`).
pub const FSHIFT: u32 = 11;
/// 1.0 in fixed point (`FIXED_1`).
pub const FIXED_1: u64 = 1 << FSHIFT;
/// `1/exp(5sec/1min)` in fixed point (`EXP_1`).
pub const EXP_1: u64 = 1884;
/// `1/exp(5sec/5min)` (`EXP_5`).
pub const EXP_5: u64 = 2014;
/// `1/exp(5sec/15min)` (`EXP_15`).
pub const EXP_15: u64 = 2037;
/// `LOAD_FREQ` = `5*HZ+1` jiffies: one sample every five seconds and a tick.
pub const LOAD_FREQ_NS: u64 = 5 * 1_000_000_000 + 1_000_000_000 / narf_time::timer::HZ;
/// How late a sample may run so it can share a wakeup with another timer
/// instead of waking an idle CPU on its own. Linux samples from the tick, so
/// it never wakes a CPU for the load average at all.
const SAMPLE_SLACK_NS: u64 = 1_000_000_000;

/// `avenrun[3]`, `FIXED_1` units. Written only by the sampler.
static AVENRUN: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];

/// The sampler (`calc_global_load` from `do_timer`).
static SAMPLER: HrTimer = HrTimer::new(calc_global_load, ClockId::Monotonic, HrtimerMode::ABS);
static STARTED: AtomicBool = AtomicBool::new(false);

/// `calc_load`: one decay step. `active` is in `FIXED_1` units. A rising
/// average rounds up, so it reaches `active` instead of stopping a fraction
/// below it.
#[inline]
pub fn calc_load(load: u64, exp: u64, active: u64) -> u64 {
    let mut newload = load
        .saturating_mul(exp)
        .saturating_add(active.saturating_mul(FIXED_1 - exp));
    if active >= load {
        newload = newload.saturating_add(FIXED_1 - 1);
    }
    newload / FIXED_1
}

/// Fraction bits carried through the bulk exponentiation in
/// [`calc_load_n`]. The 11-bit `FSHIFT` quantum is too coarse once the
/// decay factor is raised to a power: each rounded product moves the
/// bulk result by whole `FIXED_1` units (18 of them over 12 windows at
/// `EXP_5`), where carrying 32 fraction bits keeps it within the
/// per-window rounding the stepped form accumulates.
const BULK_FRAC_BITS: u32 = 32;

/// `fixed_power_int`: `x^n` in fixed point with [`BULK_FRAC_BITS`]
/// fraction bits, rounding each product. `x` arrives in `FSHIFT` fixed
/// point and is widened exactly; products are `u128` so the widened
/// operands cannot overflow.
fn fixed_power_int(exp: u64, mut n: u64) -> u64 {
    let mut x = (exp.min(FIXED_1) as u128) << (BULK_FRAC_BITS - FSHIFT);
    let mut result: u128 = 1 << BULK_FRAC_BITS;
    let round: u128 = 1 << (BULK_FRAC_BITS - 1);
    if n != 0 {
        loop {
            if n & 1 != 0 {
                result = (result * x + round) >> BULK_FRAC_BITS;
            }
            n >>= 1;
            if n == 0 {
                break;
            }
            x = (x * x + round) >> BULK_FRAC_BITS;
        }
    }
    result as u64
}

/// `calc_load_n`: `n` decay steps at the same `active`, in one. The
/// decay factor is exponentiated at [`BULK_FRAC_BITS`] precision and
/// applied in `u128`, so the bulk form tracks `n` stepped
/// [`calc_load`] windows to their accumulated rounding instead of
/// straying by the 11-bit quantum. One window is `calc_load` itself
/// (the widened factor is exact and the rising-average round-up is
/// the same ceiling), and none changes nothing.
#[inline]
pub fn calc_load_n(load: u64, exp: u64, active: u64, n: u64) -> u64 {
    let decay = fixed_power_int(exp, n) as u128;
    let unit: u128 = 1 << BULK_FRAC_BITS;
    let mut newload = load as u128 * decay + active as u128 * (unit - decay);
    if active >= load {
        newload += unit - 1;
    }
    (newload / unit) as u64
}

/// The runnable count as `calc_global_load` samples it, `FIXED_1` units.
fn active() -> u64 {
    (crate::unparked_task_count() as u64).saturating_mul(FIXED_1)
}

/// Fold `windows` sample windows at the current count: one `calc_load`, as
/// `calc_global_load` does, then the rest in bulk, as `calc_global_nohz`
/// does.
fn fold(windows: u64) {
    if windows == 0 {
        return;
    }
    let active = active();
    for (avg, exp) in AVENRUN.iter().zip([EXP_1, EXP_5, EXP_15]) {
        let mut load = calc_load(avg.load(Ordering::Relaxed), exp, active);
        if windows > 1 {
            load = calc_load_n(load, exp, active, windows - 1);
        }
        avg.store(load, Ordering::Relaxed);
    }
}

/// `calc_global_load`: sample, and re-arm for the next window. Hard-IRQ
/// context: atomics only.
fn calc_global_load(timer: &HrTimer) -> HrtimerRestart {
    // Run early inside its slack, the sample is on time: forward from the
    // window's end, or `forward` would leave an expiry already due.
    let now = hrtimer::clock_now(ClockId::Monotonic).max(timer.expires());
    fold(timer.forward(now, LOAD_FREQ_NS));
    HrtimerRestart::Restart
}

/// Start sampling, the first sample one [`LOAD_FREQ_NS`] from now (Linux
/// `calc_load_update = jiffies + LOAD_FREQ` in `sched_init`). Idempotent.
/// Needs calibrated clocks and a context that may allocate (the CPU's
/// hrtimer base is created on first use).
pub fn start() {
    if STARTED.swap(true, Ordering::AcqRel) {
        return;
    }
    arm();
}

fn arm() {
    let first = hrtimer::clock_now(ClockId::Monotonic).saturating_add(LOAD_FREQ_NS);
    // SAFETY: SAMPLER is a static.
    unsafe { hrtimer::hrtimer_start_range_ns(&SAMPLER, first, SAMPLE_SLACK_NS, HrtimerMode::ABS) };
}

/// `get_avenrun`: the three averages plus `offset`, shifted left by
/// `shift`. `/proc/loadavg` adds `FIXED_1/200` so two decimals round to
/// nearest; `sysinfo(2)` shifts to `SI_LOAD_SHIFT`.
pub fn get_avenrun(offset: u64, shift: u32) -> [u64; 3] {
    core::array::from_fn(|i| AVENRUN[i].load(Ordering::Relaxed).saturating_add(offset) << shift)
}

/// Zero the averages and restart the sample windows from now (tests: the
/// averages are global to the kernel-test image).
#[doc(hidden)]
pub fn __test_reset() {
    let started = STARTED.load(Ordering::Acquire);
    if started {
        hrtimer::hrtimer_cancel(&SAMPLER);
    }
    for avg in &AVENRUN {
        avg.store(0, Ordering::Relaxed);
    }
    if started {
        arm();
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// The averages converge to the scaled count: from zero, 6 windows at
    /// n=10 land avg1 well above 1.00 and below 10.00 (issue #2384: the raw
    /// count made them converge to n/2048).
    fn smoke_loadavg_calc_load_converges_to_scaled_count() -> TestResult {
        let active = 10 * FIXED_1;
        let (mut a1, mut a5, mut a15) = (0, 0, 0);
        for _ in 0..6 {
            a1 = calc_load(a1, EXP_1, active);
            a5 = calc_load(a5, EXP_5, active);
            a15 = calc_load(a15, EXP_15, active);
        }
        if a1 <= FIXED_1 || a1 >= active {
            return TestResult::Fail("loadavg: avg1 out of band after 6 windows at n=10");
        }
        if a5 <= FIXED_1 / 2 || a5 >= active || a15 == 0 || a15 >= active {
            return TestResult::Fail("loadavg: avg5/avg15 out of band after 6 windows at n=10");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/loadavg",
        smoke_loadavg_calc_load_converges_to_scaled_count
    );

    /// Linux's `calc_load` rounds a rising average up, so a steady load of
    /// 1 reads exactly 1.00 once settled; rounding down stopped it at 0.99
    /// (2047 of 2048 never reaches 2048). A falling one settles exactly too.
    fn smoke_loadavg_calc_load_settles_exactly() -> TestResult {
        let mut load = 0;
        for _ in 0..1_000 {
            load = calc_load(load, EXP_1, FIXED_1);
        }
        if load != FIXED_1 {
            return TestResult::Fail("loadavg: a steady load of 1 did not settle at 1.00");
        }
        for _ in 0..1_000 {
            load = calc_load(load, EXP_1, 0);
        }
        if load != 0 {
            return TestResult::Fail("loadavg: an idle system did not settle at 0.00");
        }
        TestResult::Pass
    }
    kernel_test_in!("scheduler/loadavg", smoke_loadavg_calc_load_settles_exactly);

    /// `calc_load_n` is `n` windows in one: one window is `calc_load`
    /// itself, none changes nothing, and many from zero land within a
    /// rounding step of applying them one by one.
    fn smoke_loadavg_calc_load_n_matches_repeated_windows() -> TestResult {
        let active = 7 * FIXED_1;
        if calc_load_n(3 * FIXED_1, EXP_5, active, 1) != calc_load(3 * FIXED_1, EXP_5, active) {
            return TestResult::Fail("loadavg: calc_load_n(.., 1) differs from calc_load");
        }
        if calc_load_n(3 * FIXED_1, EXP_5, active, 0) != 3 * FIXED_1 {
            return TestResult::Fail("loadavg: calc_load_n(.., 0) moved the average");
        }
        for exp in [EXP_1, EXP_5, EXP_15] {
            let mut stepped = 0;
            for _ in 0..12 {
                stepped = calc_load(stepped, exp, active);
            }
            let bulk = calc_load_n(0, exp, active, 12);
            if bulk.abs_diff(stepped) > 12 {
                return TestResult::Fail("loadavg: calc_load_n(.., 12) strays from 12 windows");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/loadavg",
        smoke_loadavg_calc_load_n_matches_repeated_windows
    );
}
