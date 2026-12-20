// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Synchronous spin ceilings (issue #963).
//!
//! The async poll loops are one species; the synchronous
//! spins are worse — they block the executor thread, so a
//! modelled-clock deadline that never advances wedges
//! everything. Sync waits get an iteration ceiling derived
//! from their deadline and spin interval.

/// A synchronous spin wait site.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SyncWait {
    DmubVbios,
    JobFence,
    VramCompletion,
    SyncobjDispatch,
    Navi48Platform,
}

/// (deadline_ms, spin_interval_us) per site, from the census.
/// Intervals are the sites' actual per-iteration sleeps:
/// JobFence naps 100 us, VramCompletion sleeps 100 us,
/// SyncobjDispatch spins 50 us, the Navi48 clear fence
/// sleeps 50 us, DmubVbios udelays 1 us per poll.
pub fn site_timing(wait: SyncWait) -> (u64, u64) {
    use SyncWait::*;
    match wait {
        DmubVbios => (100, 1),
        JobFence => (1000, 100),
        VramCompletion => (1000, 100),
        SyncobjDispatch => (15_000, 50),
        Navi48Platform => (10_000, 50),
    }
}

/// Iteration ceiling for a synchronous wait with a caller
/// supplied `deadline_ms`, sleeping `interval_us` per
/// iteration: four times the nominal iteration count, so a
/// healthy wait (whose iterations each sleep at least the
/// interval, and whose deadline therefore trips first) is
/// never cut short, floored so short waits still retry. The
/// ceiling only fires when the clock does not advance as
/// modelled — exactly the executor-wedging case.
pub fn ceiling_for_ms(deadline_ms: u64, interval_us: u64) -> u64 {
    let nominal = deadline_ms
        .saturating_mul(1000)
        .checked_div(interval_us.max(1))
        .unwrap_or(u64::MAX);
    nominal.saturating_mul(4).max(1_000)
}

/// Iteration ceiling: deadline in spins, floored at 1_000 so a
/// healthy wait is never cut short, capped at 2_000_000 so the
/// executor thread is released in bounded host time even when
/// the modelled clock is frozen.
pub fn iteration_ceiling(wait: SyncWait) -> u64 {
    let (deadline_ms, interval_us) = site_timing(wait);
    let spins = deadline_ms
        .saturating_mul(1000)
        .checked_div(interval_us.max(1))
        .unwrap_or(u64::MAX);
    spins.clamp(1_000, 2_000_000)
}

/// Spin state: count iterations, report when the ceiling trips.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct SpinWait {
    pub iterations: u64,
}

impl SpinWait {
    /// One spin iteration. Returns true while the caller may
    /// keep spinning, false when the ceiling trips and the
    /// wait must fail instead of wedging the executor.
    pub fn tick(&mut self, wait: SyncWait) -> bool {
        self.iterations = self.iterations.saturating_add(1);
        self.iterations < iteration_ceiling(wait)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ceilings_from_timing() {
        // 100 ms at 1 us spins = 100k iterations.
        assert_eq!(iteration_ceiling(SyncWait::DmubVbios), 100_000);
        // 15 s at 50 us = 300k.
        assert_eq!(iteration_ceiling(SyncWait::SyncobjDispatch), 300_000);
        for wait in [
            SyncWait::DmubVbios,
            SyncWait::JobFence,
            SyncWait::VramCompletion,
            SyncWait::SyncobjDispatch,
            SyncWait::Navi48Platform,
        ] {
            let c = iteration_ceiling(wait);
            assert!((1_000..=2_000_000).contains(&c));
        }
    }

    #[test]
    fn ceiling_for_caller_deadlines() {
        // 1 s sleeping 100 us: 10k nominal, 40k ceiling.
        assert_eq!(ceiling_for_ms(1000, 100), 40_000);
        // Short waits keep the retry floor.
        assert_eq!(ceiling_for_ms(0, 100), 1_000);
        assert_eq!(ceiling_for_ms(1, 1000), 1_000);
    }

    #[test]
    fn spin_releases_executor() {
        let mut spin = SpinWait::default();
        let mut ticks = 0u64;
        while spin.tick(SyncWait::DmubVbios) {
            ticks += 1;
            assert!(ticks <= 100_000, "ceiling must trip");
        }
        assert_eq!(spin.iterations, 100_000);
    }
}
