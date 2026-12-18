// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Bootstrap install transaction rollback (Refs #2543).
//!
//! Installing the bootstrap set at task creation is a
//! multi-step transaction against `install_bootstrap`: if
//! entry k fails (slot occupied by a racing transfer, rights
//! rejected), entries 0..k are already live in the table and
//! the task must not start with a half-populated bootstrap
//! set — a task with an SQ cap but no CQ cap is worse than a
//! task that failed to spawn. The install order is
//! deterministic (slot-ascending); rollback must unwind in
//! exact reverse and report whether the table returned to
//! empty, because a rollback that itself fails leaves the
//! table poisoned and the spawn must be aborted, not retried.
//!
//! This module is the transaction decision, pure: install
//! outcomes in, commit/rollback/abort decision out. The
//! installer wiring slice executes against `CapTable`.

/// Maximum bootstrap entries in one transaction.
pub const MAX_BOOTSTRAP_ENTRIES: usize = 16;

/// Outcome of installing one entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallOutcome {
    /// Entry installed into its slot.
    Installed,
    /// Slot already occupied.
    SlotOccupied,
    /// Rights rejected by the table.
    RightsRejected,
    /// Table full / allocation failure.
    OutOfMemory,
}

/// Transaction decision after an install sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransactionDecision {
    /// All entries installed: commit, task may start.
    Commit {
        /// Entries installed.
        installed: usize,
    },
    /// Entry `failed_at` failed: roll back the installed
    /// prefix in reverse order, then fail the spawn cleanly.
    Rollback {
        /// Index of the failed entry.
        failed_at: usize,
        /// Why it failed.
        reason: InstallOutcome,
        /// Slots to clear, in rollback (reverse) order.
        clear_slots: [Option<u16>; MAX_BOOTSTRAP_ENTRIES],
        /// Number of slots to clear.
        clear_count: usize,
    },
}

/// Decide a bootstrap install transaction.
///
/// `slots` is the plan's slot order; `outcomes` is what the
/// installer observed per entry, in the same order. The
/// first failure decides: everything before it rolls back,
/// everything after it must not have been attempted (the
/// installer stops at the first failure; outcomes beyond it
/// are ignored here and their presence is a caller bug the
/// decision does not reward).
pub fn decide_transaction(slots: &[u16], outcomes: &[InstallOutcome]) -> TransactionDecision {
    for (index, outcome) in outcomes.iter().enumerate() {
        if *outcome != InstallOutcome::Installed {
            let mut clear_slots = [None; MAX_BOOTSTRAP_ENTRIES];
            let mut clear_count = 0usize;
            for slot in slots[..index.min(slots.len())].iter().rev() {
                if clear_count < MAX_BOOTSTRAP_ENTRIES {
                    clear_slots[clear_count] = Some(*slot);
                    clear_count += 1;
                }
            }
            return TransactionDecision::Rollback {
                failed_at: index,
                reason: *outcome,
                clear_slots,
                clear_count,
            };
        }
    }
    TransactionDecision::Commit {
        installed: outcomes.len(),
    }
}

/// Post-rollback verdict: whether the spawn may be retried
/// with a fresh table or must abort.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RollbackVerdict {
    /// Table returned to empty: spawn failed cleanly, retry
    /// with a fresh table is safe.
    CleanFailure,
    /// Rollback itself failed to clear every slot: the table
    /// is poisoned; abort the spawn and retire the table,
    /// never reuse it.
    PoisonedTable {
        /// Slots that could not be cleared.
        stuck_slots: u32,
    },
}

/// Judge a completed rollback from per-slot clear outcomes
/// (`true` = cleared).
pub fn judge_rollback(clear_outcomes: &[bool]) -> RollbackVerdict {
    let stuck = clear_outcomes.iter().filter(|ok| !**ok).count() as u32;
    if stuck == 0 {
        RollbackVerdict::CleanFailure
    } else {
        RollbackVerdict::PoisonedTable { stuck_slots: stuck }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_installed_commits() {
        let decision = decide_transaction(
            &[0, 1, 2],
            &[
                InstallOutcome::Installed,
                InstallOutcome::Installed,
                InstallOutcome::Installed,
            ],
        );
        assert_eq!(decision, TransactionDecision::Commit { installed: 3 });
    }

    #[test]
    fn failure_rolls_back_prefix_in_reverse() {
        let decision = decide_transaction(
            &[0, 1, 2, 3],
            &[
                InstallOutcome::Installed,
                InstallOutcome::Installed,
                InstallOutcome::SlotOccupied,
            ],
        );
        match decision {
            TransactionDecision::Rollback {
                failed_at,
                reason,
                clear_slots,
                clear_count,
            } => {
                assert_eq!(failed_at, 2);
                assert_eq!(reason, InstallOutcome::SlotOccupied);
                assert_eq!(clear_count, 2);
                assert_eq!(clear_slots[0], Some(1));
                assert_eq!(clear_slots[1], Some(0));
            }
            other => panic!("expected rollback, got {other:?}"),
        }
    }

    #[test]
    fn first_entry_failure_clears_nothing() {
        let decision = decide_transaction(&[0], &[InstallOutcome::OutOfMemory]);
        match decision {
            TransactionDecision::Rollback { clear_count, .. } => {
                assert_eq!(clear_count, 0);
            }
            other => panic!("expected rollback, got {other:?}"),
        }
    }

    #[test]
    fn rollback_verdicts() {
        assert_eq!(judge_rollback(&[true, true]), RollbackVerdict::CleanFailure);
        assert_eq!(judge_rollback(&[]), RollbackVerdict::CleanFailure);
        assert_eq!(
            judge_rollback(&[true, false, false]),
            RollbackVerdict::PoisonedTable { stuck_slots: 2 }
        );
    }
}
