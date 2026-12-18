// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Embedded initcall census diff (issue #1062).
//!
//! The embedded preset, budgets, census pin, enforcement
//! verdict and headroom report landed. What review needs when
//! the census moves is a diff: which initcalls appeared or
//! vanished versus the pin. That comparison is here.

/// Census diff result counts.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct CensusDiff {
    pub added: usize,
    pub removed: usize,
    pub unchanged: usize,
}

impl CensusDiff {
    pub fn is_clean(&self) -> bool {
        self.added == 0 && self.removed == 0
    }
}

/// Diff measured initcalls against the pinned census. Both
/// lists are name slices; order does not matter. Added names
/// are written to `added_out`, removed to `removed_out`.
pub fn census_diff<'a>(
    pinned: &[&'a str],
    measured: &[&'a str],
    added_out: &mut [&'a str],
    removed_out: &mut [&'a str],
) -> CensusDiff {
    let mut diff = CensusDiff::default();
    for name in measured {
        if pinned.contains(name) {
            diff.unchanged += 1;
        } else {
            if diff.added < added_out.len() {
                added_out[diff.added] = name;
            }
            diff.added += 1;
        }
    }
    for name in pinned {
        if !measured.contains(name) {
            if diff.removed < removed_out.len() {
                removed_out[diff.removed] = name;
            }
            diff.removed += 1;
        }
    }
    diff
}

/// Whether a census change is acceptable without re-pinning:
/// removals (shrinking footprint) are fine, additions are
/// the drift the embedded budget exists to catch.
pub fn acceptable_without_repin(diff: CensusDiff) -> bool {
    diff.added == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diff_names_changes() {
        let pinned = ["pl011", "sdhci", "dwc3", "gpio"];
        let measured = ["pl011", "sdhci", "gpio", "watchdog"];
        let mut added = [""; 4];
        let mut removed = [""; 4];
        let diff = census_diff(&pinned, &measured, &mut added, &mut removed);
        assert_eq!(diff.added, 1);
        assert_eq!(diff.removed, 1);
        assert_eq!(diff.unchanged, 3);
        assert_eq!(added[0], "watchdog");
        assert_eq!(removed[0], "dwc3");
        assert!(!diff.is_clean());
        assert!(!acceptable_without_repin(diff));
    }

    #[test]
    fn clean_and_shrink() {
        let mut added = [""; 2];
        let mut removed = [""; 2];
        let diff = census_diff(&["a", "b"], &["b", "a"], &mut added, &mut removed);
        assert!(diff.is_clean());
        let shrink = census_diff(&["a", "b"], &["a"], &mut added, &mut removed);
        assert!(acceptable_without_repin(shrink));
    }
}
