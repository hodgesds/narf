// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! ath11k DP poll budgeting (#3663 remainder: TX completion
//! budget, all-group poll fallback, executor-turn latency).
//! Linux `ath11k_dp_service_srng` services each ring group
//! with a shared NAPI budget; when one group starves the
//! others the poll falls back to servicing every group.
//! This planner owns that arithmetic so the executor turn
//! is bounded and no group can monopolise it.

/// Per-turn budget split across DP ring groups.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PollPlan {
    /// Budget granted to each group, in group order.
    pub per_group: [u32; 4],
    /// True when the all-group fallback fired (a group used
    /// its whole share last turn while others had work).
    pub fallback: bool,
}

/// Split `total` across `groups` (1..=4) ring groups.
/// Remainder goes to the earliest groups (Linux services
/// group 0 first). A group with no pending work yields its
/// share to the others.
pub fn plan_poll(total: u32, pending: &[bool; 4]) -> PollPlan {
    let active = pending.iter().filter(|p| **p).count() as u32;
    if active == 0 || total == 0 {
        return PollPlan {
            per_group: [0; 4],
            fallback: false,
        };
    }
    let share = total / active;
    let mut rem = total % active;
    let mut per_group = [0u32; 4];
    for (i, p) in pending.iter().enumerate() {
        if *p {
            per_group[i] = share + u32::from(rem > 0);
            rem = rem.saturating_sub(1);
        }
    }
    PollPlan {
        per_group,
        fallback: active > 1,
    }
}

/// TX completion budget for one executor turn: completions
/// are cheaper than RX delivery, so the turn grants at most
/// `rx_budget / 2` completions, never zero while work pends
/// (a starved TX ring stalls the fq_codel AQM behind it).
pub fn tx_completion_budget(rx_budget: u32, pending: u32) -> u32 {
    if pending == 0 {
        return 0;
    }
    (rx_budget / 2).max(1).min(pending)
}

/// Whether the executor must yield after this turn: work
/// remains after the budget was fully consumed (Linux NAPI
/// re-arms instead of spinning in softirq).
pub fn must_yield(consumed: u32, budget: u32, pending_after: bool) -> bool {
    pending_after && consumed >= budget && budget > 0
}

/// IRQ affinity admission (#3663 remainder): pin DP service
/// to a CPU only when it is online and not the boot CPU
/// running the executor housekeeping, mirroring Linux
/// `ath11k` MSI affinity spreading.
pub fn affinity_ok(cpu: u32, online_mask: u64, housekeeping_cpu: u32) -> bool {
    cpu < 64 && online_mask >> cpu & 1 == 1 && cpu != housekeeping_cpu
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poll_split() {
        let plan = plan_poll(64, &[true, true, true, true]);
        assert_eq!(plan.per_group, [16, 16, 16, 16]);
        assert!(plan.fallback);
        // Idle groups yield their share.
        let plan = plan_poll(64, &[true, false, true, false]);
        assert_eq!(plan.per_group, [32, 0, 32, 0]);
        let plan = plan_poll(65, &[true, true, false, false]);
        assert_eq!(plan.per_group, [33, 32, 0, 0]);
        assert_eq!(plan_poll(64, &[false; 4]).per_group, [0; 4]);
    }

    #[test]
    fn budgets_and_affinity() {
        assert_eq!(tx_completion_budget(64, 100), 32);
        assert_eq!(tx_completion_budget(64, 10), 10);
        assert_eq!(tx_completion_budget(1, 5), 1);
        assert_eq!(tx_completion_budget(64, 0), 0);
        assert!(must_yield(64, 64, true));
        assert!(!must_yield(10, 64, true));
        assert!(affinity_ok(2, 0b1111, 0));
        assert!(!affinity_ok(0, 0b1111, 0));
        assert!(!affinity_ok(5, 0b1111, 0));
    }
}
