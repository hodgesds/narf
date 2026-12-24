// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! iwlwifi per-queue NAPI budget fairness (Refs #2998).
//!
//! Splitting RX servicing per queue only helps if the poll
//! budgets are fair: a single aggregate budget lets one busy
//! queue starve the others (the ath11k defect shape), while
//! unbounded per-queue budgets let RX monopolise the CPU.
//! Linux gives each NAPI instance its own weight (64) and the
//! softirq round bounds the total; queues that exhaust their
//! budget reschedule, queues that drain re-arm interrupts.
//!
//! This module is the budget policy, pure: per-queue weights
//! by role, the poll outcome decision (re-arm vs reschedule),
//! and the round-level fairness accounting that detects a
//! starving queue. The servicing-split wiring slice polls
//! under this policy.

/// Default NAPI weight per queue (Linux NAPI_POLL_WEIGHT).
pub const NAPI_WEIGHT: u32 = 64;
/// Maximum queues tracked.
pub const MAX_BUDGET_QUEUES: usize = 16;

/// Queue role for weight assignment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BudgetRole {
    /// Default/control queue: smaller weight, latency first.
    Default,
    /// Data queue: full weight.
    Data,
    /// Monitor capture: half weight, capture must not starve
    /// data.
    Monitor,
}

impl BudgetRole {
    /// Poll weight for this role.
    pub const fn weight(self) -> u32 {
        match self {
            Self::Default => NAPI_WEIGHT / 2,
            Self::Data => NAPI_WEIGHT,
            Self::Monitor => NAPI_WEIGHT / 2,
        }
    }
}

/// What a finished poll means for the queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PollOutcome {
    /// Queue drained below budget: re-arm the IRQ.
    RearmIrq,
    /// Budget exhausted with work remaining: reschedule the
    /// poll, keep the IRQ masked.
    Reschedule,
}

/// Decide the poll outcome from work done vs weight.
///
/// The Linux rule: work == weight means the queue *may* have
/// more; reschedule without re-arming. Work < weight means
/// drained; re-arm. Work > weight is a caller bug, treated
/// as exhausted.
pub const fn poll_outcome(work_done: u32, weight: u32) -> PollOutcome {
    if work_done >= weight {
        PollOutcome::Reschedule
    } else {
        PollOutcome::RearmIrq
    }
}

/// Per-queue fairness accounting across poll rounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BudgetFairness {
    weights: [u32; MAX_BUDGET_QUEUES],
    served: [u64; MAX_BUDGET_QUEUES],
    reschedules: [u32; MAX_BUDGET_QUEUES],
    queue_count: usize,
}

impl BudgetFairness {
    /// New accounting for `roles` (one entry per queue).
    pub fn new(roles: &[BudgetRole]) -> Self {
        let mut fairness = Self {
            weights: [0; MAX_BUDGET_QUEUES],
            served: [0; MAX_BUDGET_QUEUES],
            reschedules: [0; MAX_BUDGET_QUEUES],
            queue_count: roles.len().min(MAX_BUDGET_QUEUES),
        };
        for (i, role) in roles.iter().take(MAX_BUDGET_QUEUES).enumerate() {
            fairness.weights[i] = role.weight();
        }
        fairness
    }

    /// Weight for queue `index`.
    pub fn weight(&self, index: usize) -> u32 {
        self.weights.get(index).copied().unwrap_or(NAPI_WEIGHT)
    }

    /// Record one poll of queue `index` that did `work_done`
    /// units; returns the outcome to act on.
    pub fn record_poll(&mut self, index: usize, work_done: u32) -> PollOutcome {
        let outcome = poll_outcome(work_done, self.weight(index));
        if index < MAX_BUDGET_QUEUES {
            self.served[index] += work_done as u64;
            if outcome == PollOutcome::Reschedule {
                self.reschedules[index] = self.reschedules[index].saturating_add(1);
            }
        }
        outcome
    }

    /// Total work served across queues.
    pub fn total_served(&self) -> u64 {
        self.served[..self.queue_count].iter().sum()
    }

    /// Whether queue `index` is starving: it reschedules
    /// repeatedly while its served share is below half its
    /// weight share — the signature of another queue eating
    /// the round. Diagnostic for the fairness log.
    pub fn is_starving(&self, index: usize) -> bool {
        if index >= self.queue_count || self.reschedules[index] < 4 {
            return false;
        }
        let total = self.total_served();
        if total == 0 {
            return false;
        }
        let weight_total: u32 = self.weights[..self.queue_count].iter().sum();
        if weight_total == 0 {
            return false;
        }
        // served_share < weight_share / 2, cross-multiplied.
        self.served[index] * (weight_total as u64) * 2 < total * (self.weights[index] as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn weights_by_role() {
        assert_eq!(BudgetRole::Data.weight(), 64);
        assert_eq!(BudgetRole::Default.weight(), 32);
        assert_eq!(BudgetRole::Monitor.weight(), 32);
    }

    #[test]
    fn poll_outcome_rule() {
        assert_eq!(poll_outcome(0, 64), PollOutcome::RearmIrq);
        assert_eq!(poll_outcome(63, 64), PollOutcome::RearmIrq);
        assert_eq!(poll_outcome(64, 64), PollOutcome::Reschedule);
        assert_eq!(poll_outcome(100, 64), PollOutcome::Reschedule);
    }

    #[test]
    fn record_poll_accounts_work_and_reschedules() {
        let mut fairness = BudgetFairness::new(&[BudgetRole::Default, BudgetRole::Data]);
        assert_eq!(fairness.weight(0), 32);
        assert_eq!(fairness.record_poll(1, 64), PollOutcome::Reschedule);
        assert_eq!(fairness.record_poll(1, 10), PollOutcome::RearmIrq);
        assert_eq!(fairness.total_served(), 74);
    }

    #[test]
    fn starving_queue_detected() {
        let mut fairness = BudgetFairness::new(&[BudgetRole::Data, BudgetRole::Data]);
        // Queue 0 hogs; queue 1 reschedules but serves little
        // per poll because the round ends first.
        for _ in 0..10 {
            fairness.record_poll(0, 64);
        }
        for _ in 0..4 {
            fairness.record_poll(1, 64);
        }
        // Shares: q1 served 256/896 ≈ 28% vs weight share 50%;
        // below half of weight share? 28% > 25%: not starving.
        assert!(!fairness.is_starving(1));
        for _ in 0..20 {
            fairness.record_poll(0, 64);
        }
        assert!(fairness.is_starving(1));
        assert!(!fairness.is_starving(0));
    }

    #[test]
    fn unknown_queue_gets_default_weight() {
        let fairness = BudgetFairness::new(&[BudgetRole::Data]);
        assert_eq!(fairness.weight(99), NAPI_WEIGHT);
        assert!(!fairness.is_starving(99));
    }
}
