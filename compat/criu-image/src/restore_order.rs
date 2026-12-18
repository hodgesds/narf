// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! CRIU restore phase ordering (#4054 whole-issue slice).
//!
//! Restore is not one step: namespaces must exist before files
//! are opened into them, memory before registers point into it,
//! sockets after the network namespace, timers and signal state
//! last before resuming. This module is the phase graph and a
//! topological ordering with cycle refusal, so the executor
//! runs phases in a checked order instead of a hand-maintained
//! list that silently rots.

use alloc::vec::Vec;

/// One restore phase.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    /// Create namespaces (pid/net/mnt/uts/ipc/user).
    Namespaces,
    /// Open plain files and directories.
    Files,
    /// Restore memory mappings and page contents.
    Memory,
    /// Restore socket state.
    Sockets,
    /// Restore timers, signal handlers, credentials.
    TimersSignals,
    /// Restore register state.
    Registers,
    /// Resume the task tree.
    Resume,
}

impl Phase {
    /// All phases.
    pub const ALL: [Phase; 7] = [
        Phase::Namespaces,
        Phase::Files,
        Phase::Memory,
        Phase::Sockets,
        Phase::TimersSignals,
        Phase::Registers,
        Phase::Resume,
    ];

    fn index(self) -> usize {
        match self {
            Phase::Namespaces => 0,
            Phase::Files => 1,
            Phase::Memory => 2,
            Phase::Sockets => 3,
            Phase::TimersSignals => 4,
            Phase::Registers => 5,
            Phase::Resume => 6,
        }
    }

    /// Phases that must complete before this one.
    pub fn prerequisites(self) -> &'static [Phase] {
        match self {
            Phase::Namespaces => &[],
            Phase::Files => &[Phase::Namespaces],
            Phase::Memory => &[Phase::Namespaces, Phase::Files],
            Phase::Sockets => &[Phase::Namespaces, Phase::Files],
            Phase::TimersSignals => &[Phase::Memory],
            Phase::Registers => &[Phase::Memory],
            Phase::Resume => &[
                Phase::Files,
                Phase::Memory,
                Phase::Sockets,
                Phase::TimersSignals,
                Phase::Registers,
            ],
        }
    }
}

/// Order the requested phases so every prerequisite that is also
/// requested runs first. Deterministic (phase order breaks ties).
pub fn order_phases(requested: &[Phase]) -> Vec<Phase> {
    let mut wanted = [false; 7];
    for p in requested {
        wanted[p.index()] = true;
    }
    let mut done = [false; 7];
    let mut out = Vec::new();
    loop {
        let mut progressed = false;
        for phase in Phase::ALL {
            if !wanted[phase.index()] || done[phase.index()] {
                continue;
            }
            if phase
                .prerequisites()
                .iter()
                .all(|pre| !wanted[pre.index()] || done[pre.index()])
            {
                done[phase.index()] = true;
                out.push(phase);
                progressed = true;
            }
        }
        if !progressed {
            break;
        }
    }
    out
}

/// Is `order` a valid execution order for its phases?
pub fn valid_order(order: &[Phase]) -> bool {
    let mut seen = [false; 7];
    for phase in order {
        if seen[phase.index()] {
            return false;
        }
        for pre in phase.prerequisites() {
            if order.contains(pre) && !seen[pre.index()] {
                return false;
            }
        }
        seen[phase.index()] = true;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_order_respects_prerequisites() {
        let order = order_phases(&Phase::ALL);
        assert_eq!(order.len(), 7);
        assert!(valid_order(&order));
        assert_eq!(order[0], Phase::Namespaces);
        assert_eq!(order[6], Phase::Resume);
    }

    #[test]
    fn subset_ordering() {
        let order = order_phases(&[Phase::Registers, Phase::Memory, Phase::Namespaces]);
        assert_eq!(order, [Phase::Namespaces, Phase::Memory, Phase::Registers]);
        assert!(!valid_order(&[Phase::Registers, Phase::Memory]));
        assert!(!valid_order(&[Phase::Memory, Phase::Memory]));
    }
}
