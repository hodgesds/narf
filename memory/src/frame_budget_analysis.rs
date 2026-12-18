// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Frame-budget worst-path + recursion analysis (#4035).
//!
//! The compiler stack-sizes gate reads per-function frames; the
//! ratchet remainder is recursion and worst-path reporting over
//! the direct-call graph. This module is that analysis: given
//! frame sizes and direct call edges, find self/mutual recursion
//! and the longest acyclic call path by summed frames (a floor
//! estimate — indirect calls and async poll chains are
//! invisible, as the issue notes), checked against the task and
//! IRQ stack budgets.

use alloc::vec::Vec;

/// Task stack budget bytes.
pub const TASK_STACK_BYTES: u32 = 64 * 1024;
/// IRQ stack budget bytes.
pub const IRQ_STACK_BYTES: u32 = 16 * 1024;

/// One function in the frame census.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameEntry {
    /// Function index (callers reference by index).
    pub id: u32,
    /// Frame size in bytes.
    pub frame_bytes: u32,
}

/// A direct call edge caller → callee (by index into entries).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CallEdge {
    /// Caller entry index.
    pub caller: usize,
    /// Callee entry index.
    pub callee: usize,
}

/// Analysis result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Analysis {
    /// Entry indices that call themselves directly.
    pub self_recursive: Vec<usize>,
    /// Entry indices on a mutual-recursion cycle.
    pub in_cycle: Vec<usize>,
    /// Longest acyclic path sum in bytes (cycle members counted
    /// once), and the path itself.
    pub worst_path_bytes: u32,
    /// Entry indices along the worst path, root first.
    pub worst_path: Vec<usize>,
}

/// Analyse the call graph. Worst path is computed by memoized
/// DFS; back-edges into the current stack are cut (and reported
/// as cycle membership) so recursion cannot inflate the sum.
pub fn analyse(entries: &[FrameEntry], edges: &[CallEdge]) -> Analysis {
    let n = entries.len();
    let mut callees: Vec<Vec<usize>> = alloc::vec![Vec::new(); n];
    let mut self_recursive = Vec::new();
    for e in edges {
        if e.caller < n && e.callee < n {
            if e.caller == e.callee && !self_recursive.contains(&e.caller) {
                self_recursive.push(e.caller);
            }
            callees[e.caller].push(e.callee);
        }
    }
    // state: 0 unvisited, 1 on stack, 2 done
    let mut state = alloc::vec![0u8; n];
    let mut memo: Vec<Option<(u32, Vec<usize>)>> = alloc::vec![None; n];
    let mut in_cycle: Vec<usize> = Vec::new();

    fn dfs(
        node: usize,
        entries: &[FrameEntry],
        callees: &[Vec<usize>],
        state: &mut [u8],
        memo: &mut [Option<(u32, Vec<usize>)>],
        in_cycle: &mut Vec<usize>,
    ) -> (u32, Vec<usize>) {
        if let Some(hit) = &memo[node] {
            return hit.clone();
        }
        state[node] = 1;
        let mut best: (u32, Vec<usize>) = (0, Vec::new());
        for &next in &callees[node] {
            if state[next] == 1 {
                if !in_cycle.contains(&next) {
                    in_cycle.push(next);
                }
                continue;
            }
            let sub = dfs(next, entries, callees, state, memo, in_cycle);
            if sub.0 > best.0 {
                best = sub;
            }
        }
        state[node] = 2;
        let total = entries[node].frame_bytes.saturating_add(best.0);
        let mut path = alloc::vec![node];
        path.extend_from_slice(&best.1);
        memo[node] = Some((total, path.clone()));
        (total, path)
    }

    let mut worst: (u32, Vec<usize>) = (0, Vec::new());
    for i in 0..n {
        if state[i] == 0 {
            let result = dfs(i, entries, &callees, &mut state, &mut memo, &mut in_cycle);
            if result.0 > worst.0 {
                worst = result;
            }
        }
    }
    Analysis {
        self_recursive,
        in_cycle,
        worst_path_bytes: worst.0,
        worst_path: worst.1,
    }
}

/// Budget verdict for a worst-path sum.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BudgetVerdict {
    /// Fits the IRQ stack budget.
    FitsIrq,
    /// Fits task stack only: must not run in IRQ context.
    FitsTaskOnly,
    /// Exceeds the task stack: must shrink.
    ExceedsTask,
}

/// Classify a worst-path sum against the stack budgets.
pub fn verdict(worst_path_bytes: u32) -> BudgetVerdict {
    if worst_path_bytes <= IRQ_STACK_BYTES {
        BudgetVerdict::FitsIrq
    } else if worst_path_bytes <= TASK_STACK_BYTES {
        BudgetVerdict::FitsTaskOnly
    } else {
        BudgetVerdict::ExceedsTask
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn entries(sizes: &[u32]) -> Vec<FrameEntry> {
        sizes
            .iter()
            .enumerate()
            .map(|(i, s)| FrameEntry {
                id: u32::try_from(i).expect("small"),
                frame_bytes: *s,
            })
            .collect()
    }

    #[test]
    fn worst_path_and_recursion() {
        // 0 -> 1 -> 2, 0 -> 3, 2 -> 2 (self recursion)
        let e = entries(&[100, 200, 300, 50]);
        let edges = [
            CallEdge {
                caller: 0,
                callee: 1,
            },
            CallEdge {
                caller: 1,
                callee: 2,
            },
            CallEdge {
                caller: 0,
                callee: 3,
            },
            CallEdge {
                caller: 2,
                callee: 2,
            },
        ];
        let a = analyse(&e, &edges);
        assert_eq!(a.worst_path_bytes, 600);
        assert_eq!(a.worst_path, [0, 1, 2]);
        assert_eq!(a.self_recursive, [2]);
    }

    #[test]
    fn mutual_recursion_cut() {
        let e = entries(&[10, 20]);
        let edges = [
            CallEdge {
                caller: 0,
                callee: 1,
            },
            CallEdge {
                caller: 1,
                callee: 0,
            },
        ];
        let a = analyse(&e, &edges);
        assert_eq!(a.worst_path_bytes, 30);
        assert!(!a.in_cycle.is_empty());
    }

    #[test]
    fn budget_verdicts() {
        assert_eq!(verdict(1024), BudgetVerdict::FitsIrq);
        assert_eq!(verdict(32 * 1024), BudgetVerdict::FitsTaskOnly);
        assert_eq!(verdict(128 * 1024), BudgetVerdict::ExceedsTask);
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_frame_budget_analysis() -> TestResult {
        let e = [
            FrameEntry {
                id: 0,
                frame_bytes: 100,
            },
            FrameEntry {
                id: 1,
                frame_bytes: 200,
            },
        ];
        let a = analyse(
            &e,
            &[CallEdge {
                caller: 0,
                callee: 1,
            }],
        );
        if a.worst_path_bytes != 300 {
            return TestResult::Fail("worst path wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/frame-budget", smoke_frame_budget_analysis);
}
