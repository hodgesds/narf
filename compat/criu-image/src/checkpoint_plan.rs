// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Checkpoint (dump) phase plan (#4054 whole-issue slice).
//!
//! The dump side mirrors restore: seize the tree, collect
//! inventory, dump memory, dump fd/socket state, then release.
//! The ordering constraint that matters is the freeze: nothing
//! may be read from a task that can still run, and the tree
//! must be released even when a dump phase fails. This module
//! is that plan as a checked sequence with failure unwinding.

use alloc::vec::Vec;

/// One dump phase.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DumpPhase {
    /// Seize/freeze the task tree.
    Seize,
    /// Collect /proc inventory (maps, fds, status).
    Inventory,
    /// Dump memory pages.
    Memory,
    /// Dump fd and socket state.
    FdState,
    /// Write image files.
    WriteImage,
    /// Release the tree (always runs).
    Release,
}

/// The canonical dump sequence.
pub const DUMP_SEQUENCE: [DumpPhase; 6] = [
    DumpPhase::Seize,
    DumpPhase::Inventory,
    DumpPhase::Memory,
    DumpPhase::FdState,
    DumpPhase::WriteImage,
    DumpPhase::Release,
];

/// Plan for one dump attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DumpPlan {
    /// Phases to run, in order.
    pub phases: Vec<DumpPhase>,
    /// Leave the tree stopped after dump (CRIU `--leave-stopped`
    /// inverse: default is to resume the original tree).
    pub leave_stopped: bool,
}

/// Build the plan. `leave_stopped` drops the release-resume
/// semantics but the release phase itself always runs so the
/// seize is never leaked.
pub fn plan(leave_stopped: bool) -> DumpPlan {
    DumpPlan {
        phases: DUMP_SEQUENCE.to_vec(),
        leave_stopped,
    }
}

/// Phases remaining after `failed` fails: only the release,
/// whatever failed, so a half-dumped tree is never left seized.
pub fn unwind_after(failed: DumpPhase) -> Vec<DumpPhase> {
    match failed {
        DumpPhase::Release => Vec::new(),
        _ => alloc::vec![DumpPhase::Release],
    }
}

/// Is a phase sequence safe: seize first, release last, memory
/// only read while seized?
pub fn safe_sequence(phases: &[DumpPhase]) -> bool {
    if phases.first() != Some(&DumpPhase::Seize) {
        return false;
    }
    if phases.last() != Some(&DumpPhase::Release) {
        return false;
    }
    let seize_at = 0;
    let release_at = phases.len() - 1;
    phases.iter().enumerate().all(|(i, p)| {
        *p == DumpPhase::Seize || *p == DumpPhase::Release || (i > seize_at && i < release_at)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_plan_is_safe() {
        let p = plan(false);
        assert!(safe_sequence(&p.phases));
        assert_eq!(p.phases[0], DumpPhase::Seize);
        assert_eq!(p.phases[5], DumpPhase::Release);
    }

    #[test]
    fn failure_always_releases() {
        for phase in DUMP_SEQUENCE {
            let unwind = unwind_after(phase);
            if phase == DumpPhase::Release {
                assert!(unwind.is_empty());
            } else {
                assert_eq!(unwind, [DumpPhase::Release]);
            }
        }
        assert!(!safe_sequence(&[DumpPhase::Memory, DumpPhase::Release]));
        assert!(!safe_sequence(&[DumpPhase::Seize, DumpPhase::Memory]));
    }
}
