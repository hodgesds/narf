// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Wakers with many partners (`record_wakee` and `wake_wide` in Linux
//! `kernel/sched/fair.c`).
//!
//! A synchronous wake brings the wakee to the waker's CPU
//! ([`crate::try_sync_wake_affine`]). That suits a pair of tasks. Tasks that
//! wake more partners than their last-level cache has CPUs would only crowd
//! one CPU, so each task counts how often it wakes another partner than the
//! last time, and wakes between two tasks that both do it often stay where they
//! are.
//!
//! Linux counts every wake. Here only synchronous wakes can bring a task to its
//! waker, so only they are counted.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use narf_lib::cpumask::CpuMask;

use crate::topology::SchedTopology;
use crate::{stackful, topology, WakeCell};

/// Linux `task_struct::{last_wakee, wakee_flips, wakee_flip_decay_ts}`. Only
/// the task itself writes it, so a wake costs no locked instruction.
pub(crate) struct WakeeFlips {
    last_wakee: AtomicU64,
    flips: AtomicU32,
    decayed_at: AtomicU64,
}

impl WakeeFlips {
    pub(crate) const fn new() -> Self {
        Self {
            last_wakee: AtomicU64::new(0),
            flips: AtomicU32::new(0),
            decayed_at: AtomicU64::new(0),
        }
    }

    /// Linux `record_wakee`: the task wakes `wakee` at cycle `now`. The count
    /// halves at most once a second, when a wake comes.
    fn record(&self, wakee: u64, now: u64) {
        let decayed_at = self.decayed_at.load(Ordering::Relaxed);
        if now.saturating_sub(decayed_at) > narf_time::ns_to_cycles(1_000_000_000) {
            let flips = self.flips.load(Ordering::Relaxed);
            self.flips.store(flips >> 1, Ordering::Relaxed);
            self.decayed_at.store(now, Ordering::Relaxed);
        }
        if self.last_wakee.load(Ordering::Relaxed) != wakee {
            self.last_wakee.store(wakee, Ordering::Relaxed);
            let flips = self.flips.load(Ordering::Relaxed);
            self.flips.store(flips.saturating_add(1), Ordering::Relaxed);
        }
    }

    fn flips(&self) -> u32 {
        self.flips.load(Ordering::Relaxed)
    }

    /// The task wakes only `wakee` and nothing is left to decay: a wake that
    /// needs no look at the clock.
    fn settled_on(&self, wakee: u64) -> bool {
        self.flips() == 0 && self.last_wakee.load(Ordering::Relaxed) == wakee
    }
}

/// Count the running task's wake of `wakee`. A wake of itself is none.
pub(crate) fn record_wakee(wakee: u64) {
    let _ = stackful::with_current_wake_cell(|waker| {
        if waker.task != wakee && !waker.wakee_flips.settled_on(wakee) {
            waker.wakee_flips.record(wakee, narf_time::now_cycles());
        }
    });
}

/// Linux `wake_wide`: whether the running task, on CPU `current`, and `wakee`
/// have too many partners for that CPU's last-level cache.
pub(crate) fn current_wakes_wide(current: usize, wakee: &WakeCell) -> bool {
    let wakee = wakee.wakee_flips.flips();
    if wakee == 0 {
        return false;
    }
    let waker = stackful::with_current_wake_cell(|waker| waker.wakee_flips.flips()).unwrap_or(0);
    let llc_size = llc_size(
        topology::current(),
        current,
        &narf_lib::smp::online_bitmap(),
    );
    wake_wide(waker, wakee, llc_size)
}

/// Linux `sd_llc_size` of `cpu`: the `online` CPUs of its last-level cache.
/// CPUs that report no cache share their node's, as in the domains Linux builds
/// for them (`cpu_coregroup_mask`).
fn llc_size(topology: &SchedTopology, cpu: usize, online: &CpuMask) -> u32 {
    (topology.llc_peers(cpu) & *online).count().max(1) as u32
}

/// The decision of [`current_wakes_wide`] on the two counts.
fn wake_wide(waker: u32, wakee: u32, llc_size: u32) -> bool {
    let master = waker.max(wakee);
    let slave = waker.min(wakee);
    slave >= llc_size && master >= slave.saturating_mul(llc_size)
}

#[cfg(feature = "kernel-test")]
mod tests {
    use narf_kernel_test::{kernel_test_in, TestResult};

    use narf_lib::cpumask::CpuMask;

    use super::{llc_size, wake_wide, WakeeFlips};
    use crate::topology::SchedTopology;

    /// `record_wakee`: another partner than last time counts, the same one does
    /// not, and the count halves once a second at most.
    fn smoke_wake_affine_counts_changed_partners() -> TestResult {
        let second = narf_time::ns_to_cycles(1_000_000_000);
        let start = second.saturating_mul(4);
        let task = WakeeFlips::new();
        for wake in 0..8 {
            task.record(1, start + wake);
        }
        let pair = task.flips();
        for wake in 0..7 {
            task.record(2 + wake % 2, start + wake);
        }
        let many = task.flips();
        let later = start + second.saturating_mul(2);
        task.record(2, later);
        let halved = task.flips();
        task.record(2, later + 1);
        let once = task.flips();
        if pair != 1 {
            return TestResult::Fail("waking one partner again counted as a change");
        }
        if many != 8 {
            return TestResult::Fail("changing partners was not counted each time");
        }
        if halved != 4 || once != 4 {
            return TestResult::Fail("the count did not halve once after a second");
        }
        TestResult::Pass
    }
    kernel_test_in!("scheduler/wake", smoke_wake_affine_counts_changed_partners);

    /// `wake_wide`: a pair is not wide, nor is one server whose clients wake
    /// only it; both sides must change partners more than the cache has CPUs.
    fn smoke_wake_affine_wide_needs_both_sides() -> TestResult {
        let cases = [
            ((1, 1, 4), false),
            ((1000, 1, 4), false),
            ((1, 1000, 4), false),
            ((15, 4, 4), false),
            ((16, 4, 4), true),
            ((4, 16, 4), true),
            ((u32::MAX, u32::MAX, 4), true),
            ((1, 1, 1), true),
            ((0, 0, 1), false),
        ];
        for ((waker, wakee, llc_size), wide) in cases {
            if wake_wide(waker, wakee, llc_size) != wide {
                return TestResult::Fail("wake_wide differs from Linux");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("scheduler/wake", smoke_wake_affine_wide_needs_both_sides);

    /// The size of the cache that `wake_wide` measures partners against: the
    /// online CPUs of it. CPUs that report none (every aarch64 machine) share
    /// their node's. They counted as one CPU each, so two partners already made
    /// a wake wide there.
    fn smoke_wake_affine_cache_size_without_a_cache_id() -> TestResult {
        let online = CpuMask::first_n(6);
        let known = SchedTopology::new_boxed();
        for cpu in 0..8usize {
            known.register(cpu, None, Some(cpu as u64 / 4));
        }
        let unknown = SchedTopology::new_boxed();
        for cpu in 0..8usize {
            unknown.register(cpu, None, None);
        }
        if llc_size(&known, 0, &online) != 4 || llc_size(&known, 4, &online) != 2 {
            return TestResult::Fail("the cache size is not its online CPUs");
        }
        if llc_size(&unknown, 0, &online) != 6 {
            return TestResult::Fail("CPUs without a cache identity count alone");
        }
        unknown.set_nodes(|cpu| (cpu < 8).then_some(cpu as u32 / 4));
        if llc_size(&unknown, 0, &online) != 4 || llc_size(&unknown, 7, &online) != 2 {
            return TestResult::Fail("CPUs without a cache identity do not share their node's");
        }
        if llc_size(&unknown, 0, &CpuMask::EMPTY) != 1 {
            return TestResult::Fail("a cache has no CPU");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/wake",
        smoke_wake_affine_cache_size_without_a_cache_id
    );
}
