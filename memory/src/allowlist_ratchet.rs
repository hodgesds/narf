// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Frame-budget allowlist ratchet (#4035 whole-issue slice).
//!
//! The allowlist carries reasons, not sizes; entry removal is
//! gate-enforced when a function fits. This module is the
//! ratchet decision over a census: which allowlist entries are
//! now removable (frame fits the budget), which are stale
//! (function gone), which still need their reason, and which
//! over-budget functions are missing from the allowlist (gate
//! failures). aarch64 enforcement flips on the same decision
//! once its census exists.

use alloc::string::String;
use alloc::vec::Vec;

/// One allowlist entry: function name + reason it is allowed
/// over budget.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AllowEntry {
    /// Function name as in the census.
    pub name: String,
    /// Why it is allowed (boxing/shrink path).
    pub reason: String,
}

/// One census row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CensusRow {
    /// Function name.
    pub name: String,
    /// Frame size bytes.
    pub frame_bytes: u32,
}

/// Ratchet outcome over one census.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Ratchet {
    /// Allowlist entries whose function now fits: remove them.
    pub removable: Vec<String>,
    /// Allowlist entries with no census row: stale, remove.
    pub stale: Vec<String>,
    /// Over-budget functions not allowlisted: gate failures.
    pub unlisted_over: Vec<String>,
    /// Entries still needed.
    pub still_needed: Vec<String>,
}

impl Ratchet {
    /// Does the gate pass? No unlisted over-budget functions.
    pub fn gate_passes(&self) -> bool {
        self.unlisted_over.is_empty()
    }
}

/// Run the ratchet at `budget_bytes`.
pub fn ratchet(allowlist: &[AllowEntry], census: &[CensusRow], budget_bytes: u32) -> Ratchet {
    let mut out = Ratchet::default();
    for entry in allowlist {
        match census.iter().find(|r| r.name == entry.name) {
            None => out.stale.push(entry.name.clone()),
            Some(row) if row.frame_bytes <= budget_bytes => out.removable.push(entry.name.clone()),
            Some(_) => out.still_needed.push(entry.name.clone()),
        }
    }
    for row in census {
        if row.frame_bytes > budget_bytes && !allowlist.iter().any(|e| e.name == row.name) {
            out.unlisted_over.push(row.name.clone());
        }
    }
    out
}

/// Entries without a reason are not allowlist entries at all:
/// the gate rejects them so the list cannot become a rubber
/// stamp.
pub fn entries_missing_reason(allowlist: &[AllowEntry]) -> Vec<String> {
    allowlist
        .iter()
        .filter(|e| e.reason.trim().is_empty())
        .map(|e| e.name.clone())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn entry(name: &str) -> AllowEntry {
        AllowEntry {
            name: String::from(name),
            reason: String::from("box the future"),
        }
    }

    fn row(name: &str, bytes: u32) -> CensusRow {
        CensusRow {
            name: String::from(name),
            frame_bytes: bytes,
        }
    }

    #[test]
    fn ratchet_classification() {
        let allow = vec![entry("shrunk"), entry("gone"), entry("still_big")];
        let census = vec![
            row("shrunk", 512),
            row("still_big", 60_000),
            row("new_big", 70_000),
        ];
        let r = ratchet(&allow, &census, 4096);
        assert_eq!(r.removable, ["shrunk"]);
        assert_eq!(r.stale, ["gone"]);
        assert_eq!(r.still_needed, ["still_big"]);
        assert_eq!(r.unlisted_over, ["new_big"]);
        assert!(!r.gate_passes());
    }

    #[test]
    fn clean_gate_and_reasons() {
        let allow = vec![entry("big")];
        let census = vec![row("big", 60_000), row("small", 128)];
        assert!(ratchet(&allow, &census, 4096).gate_passes());
        let no_reason = vec![AllowEntry {
            name: String::from("x"),
            reason: String::new(),
        }];
        assert_eq!(entries_missing_reason(&no_reason), ["x"]);
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_allowlist_ratchet() -> TestResult {
        let allow = [AllowEntry {
            name: String::from("f"),
            reason: String::from("shrink"),
        }];
        let census = [CensusRow {
            name: String::from("f"),
            frame_bytes: 128,
        }];
        if ratchet(&allow, &census, 4096).removable.len() != 1 {
            return TestResult::Fail("ratchet wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/frame-budget", smoke_allowlist_ratchet);
}
