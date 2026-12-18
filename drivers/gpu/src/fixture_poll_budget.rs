// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Fixture poll budget (issue #879).
//!
//! The dcn401 family panicked on one arch and busy-hung on
//! the other: waits bounded only by a modelled-clock deadline
//! spin forever when TCG time does not advance as the fixture
//! expects. The fix shape is a dual bound — poll count and
//! deadline, whichever trips first. This is that decision.

/// Dual bound for one fixture wait.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PollBudget {
    /// Maximum poll iterations, regardless of clock.
    pub max_polls: u32,
    /// Deadline in the fixture's modelled milliseconds.
    pub deadline_ms: u64,
}

impl PollBudget {
    /// Budget for a wait whose production timeout is
    /// `timeout_ms`, polling every `poll_interval_us` of
    /// modelled time. The poll cap is the deadline expressed
    /// in polls, floored so short waits still get retries and
    /// capped so a long deadline cannot recreate the hang.
    pub fn for_timeout(timeout_ms: u64, poll_interval_us: u64) -> Self {
        let interval = poll_interval_us.max(1);
        let polls = timeout_ms
            .saturating_mul(1000)
            .checked_div(interval)
            .unwrap_or(u64::MAX);
        Self {
            max_polls: polls.clamp(16, 100_000) as u32,
            deadline_ms: timeout_ms,
        }
    }
}

/// State of one budgeted wait.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct PollWait {
    pub polls: u32,
    pub elapsed_ms: u64,
}

/// What the wait loop does next.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PollStep {
    /// Condition met: proceed.
    Ready,
    /// Keep polling.
    Continue,
    /// Poll cap tripped: the fixture clock is not advancing
    /// as modelled; fail the test, do not hang CI.
    PollCapTripped,
    /// Deadline tripped: genuine timeout.
    DeadlineTripped,
}

impl PollWait {
    /// Advance one poll. `ready` is the condition under test.
    pub fn step(&mut self, budget: PollBudget, ready: bool, now_ms: u64) -> PollStep {
        if ready {
            return PollStep::Ready;
        }
        self.polls = self.polls.saturating_add(1);
        self.elapsed_ms = now_ms;
        if self.polls >= budget.max_polls {
            PollStep::PollCapTripped
        } else if now_ms >= budget.deadline_ms {
            PollStep::DeadlineTripped
        } else {
            PollStep::Continue
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poll_cap_bounds_a_frozen_clock() {
        let budget = PollBudget::for_timeout(100, 100);
        assert_eq!(budget.max_polls, 1000);
        let mut wait = PollWait::default();
        // Clock never advances past 0: deadline alone would
        // spin forever, the poll cap must trip.
        let mut step = PollStep::Continue;
        for _ in 0..2000 {
            step = wait.step(budget, false, 0);
            if step != PollStep::Continue {
                break;
            }
        }
        assert_eq!(step, PollStep::PollCapTripped);
        assert_eq!(wait.polls, 1000);
    }

    #[test]
    fn deadline_and_ready_paths() {
        let budget = PollBudget::for_timeout(50, 10);
        let mut wait = PollWait::default();
        assert_eq!(wait.step(budget, false, 49), PollStep::Continue);
        assert_eq!(wait.step(budget, false, 50), PollStep::DeadlineTripped);
        assert_eq!(wait.step(budget, true, 999), PollStep::Ready);
    }

    #[test]
    fn budget_clamps() {
        assert_eq!(PollBudget::for_timeout(0, 1000).max_polls, 16);
        assert_eq!(PollBudget::for_timeout(60_000, 1).max_polls, 100_000);
    }
}
