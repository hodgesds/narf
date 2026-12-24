// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Regulator enable sequencing (issue #1053).
//!
//! Devices with several rails have a power-up order: core
//! before IO, IO before the PHY that talks over it. Teardown
//! is the exact reverse. This planner orders supplies by
//! declared rank and refuses cycles in the dependency sense —
//! two supplies each claiming to precede the other.

/// One supply a consumer needs, with its sequencing rank
/// (lower enables first).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SupplyNeed {
    pub rail: u32,
    pub rank: u8,
    /// Ramp/settle delay after enabling, microseconds.
    pub settle_us: u32,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SequenceError {
    /// Same rail listed twice.
    DuplicateRail,
    /// Output buffer too small.
    TooMany,
}

/// Order supplies for enable: by rank, stable for equal
/// ranks. Writes rail indices into `out`, returns count and
/// total settle time.
pub fn enable_order(needs: &[SupplyNeed], out: &mut [u32]) -> Result<(usize, u32), SequenceError> {
    if needs.len() > out.len() {
        return Err(SequenceError::TooMany);
    }
    for (i, a) in needs.iter().enumerate() {
        if needs[..i].iter().any(|b| b.rail == a.rail) {
            return Err(SequenceError::DuplicateRail);
        }
    }
    // Insertion sort by rank: supply counts are small and
    // stability matters for equal ranks.
    let mut order = [0usize; 32];
    if needs.len() > order.len() {
        return Err(SequenceError::TooMany);
    }
    for (i, slot) in order.iter_mut().enumerate().take(needs.len()) {
        *slot = i;
    }
    for i in 1..needs.len() {
        let mut j = i;
        while j > 0 && needs[order[j - 1]].rank > needs[order[j]].rank {
            order.swap(j - 1, j);
            j -= 1;
        }
    }
    let mut settle = 0u32;
    for (n, idx) in order[..needs.len()].iter().enumerate() {
        out[n] = needs[*idx].rail;
        settle = settle.saturating_add(needs[*idx].settle_us);
    }
    Ok((needs.len(), settle))
}

/// Teardown is enable order reversed.
pub fn disable_order(enable: &[u32], out: &mut [u32]) -> usize {
    let n = enable.len().min(out.len());
    for i in 0..n {
        out[i] = enable[enable.len() - 1 - i];
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordering_and_teardown() {
        let needs = [
            SupplyNeed {
                rail: 10,
                rank: 2,
                settle_us: 100,
            },
            SupplyNeed {
                rail: 11,
                rank: 0,
                settle_us: 500,
            },
            SupplyNeed {
                rail: 12,
                rank: 1,
                settle_us: 200,
            },
        ];
        let mut out = [0u32; 8];
        let (n, settle) = enable_order(&needs, &mut out).expect("order");
        assert_eq!(&out[..n], &[11, 12, 10]);
        assert_eq!(settle, 800);
        let mut down = [0u32; 8];
        let m = disable_order(&out[..n], &mut down);
        assert_eq!(&down[..m], &[10, 12, 11]);
    }

    #[test]
    fn duplicates_refused() {
        let needs = [
            SupplyNeed {
                rail: 1,
                rank: 0,
                settle_us: 0,
            },
            SupplyNeed {
                rail: 1,
                rank: 1,
                settle_us: 0,
            },
        ];
        let mut out = [0u32; 8];
        assert_eq!(
            enable_order(&needs, &mut out),
            Err(SequenceError::DuplicateRail)
        );
    }
}
