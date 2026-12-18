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
pub fn site_timing(wait: SyncWait) -> (u64, u64) {
    use SyncWait::*;
    match wait {
        DmubVbios => (100, 1),
        JobFence => (1000, 10),
        VramCompletion => (1000, 10),
        SyncobjDispatch => (15_000, 100),
        Navi48Platform => (10_000, 100),
    }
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
        // 15 s at 100 us = 150k.
        assert_eq!(iteration_ceiling(SyncWait::SyncobjDispatch), 150_000);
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
