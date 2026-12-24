// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Regulator supply resolution (issue #1053).
//!
//! The framework core and DT property parsing landed; probe
//! time must resolve a consumer's supply name to a registered
//! rail. Exact match wins, a unique suffix match is accepted
//! for board-variant naming, and ambiguity refuses rather
//! than powering a device from the wrong rail.

/// Resolution outcome.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SupplyResolution {
    /// Index into the registered rail list.
    Resolved(usize),
    NotFound,
    /// More than one rail matches: refusing is safer than
    /// guessing which rail powers the device.
    Ambiguous,
}

/// Resolve `supply` (the name before `-supply`) against
/// registered rail names.
pub fn resolve_supply(supply: &str, rails: &[&str]) -> SupplyResolution {
    if supply.is_empty() {
        return SupplyResolution::NotFound;
    }
    // Exact match first.
    let mut exact = None;
    for (i, rail) in rails.iter().enumerate() {
        if *rail == supply {
            if exact.is_some() {
                return SupplyResolution::Ambiguous;
            }
            exact = Some(i);
        }
    }
    if let Some(i) = exact {
        return SupplyResolution::Resolved(i);
    }
    // Unique suffix match: rail "pmic-vdd-io" for supply
    // "vdd-io" (board prefix on the provider side).
    let mut found = None;
    for (i, rail) in rails.iter().enumerate() {
        if rail.len() > supply.len()
            && rail.ends_with(supply)
            && rail.as_bytes()[rail.len() - supply.len() - 1] == b'-'
        {
            if found.is_some() {
                return SupplyResolution::Ambiguous;
            }
            found = Some(i);
        }
    }
    match found {
        Some(i) => SupplyResolution::Resolved(i),
        None => SupplyResolution::NotFound,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_beats_suffix() {
        let rails = ["pmic-vdd-io", "vdd-io", "vdd-core"];
        assert_eq!(
            resolve_supply("vdd-io", &rails),
            SupplyResolution::Resolved(1)
        );
        assert_eq!(
            resolve_supply("vdd-core", &rails),
            SupplyResolution::Resolved(2)
        );
    }

    #[test]
    fn suffix_and_ambiguity() {
        let rails = ["pmic-vdd-io", "vdd-core"];
        assert_eq!(
            resolve_supply("vdd-io", &rails),
            SupplyResolution::Resolved(0)
        );
        let ambiguous = ["a-vdd-io", "b-vdd-io"];
        assert_eq!(
            resolve_supply("vdd-io", &ambiguous),
            SupplyResolution::Ambiguous
        );
        assert_eq!(
            resolve_supply("vdd-mem", &rails),
            SupplyResolution::NotFound
        );
        assert_eq!(resolve_supply("", &rails), SupplyResolution::NotFound);
        // Suffix must be a whole component, not a substring.
        assert_eq!(resolve_supply("dd-io", &rails), SupplyResolution::NotFound);
    }
}
