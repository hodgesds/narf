// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Embedded budget trend (issue #1062).
//!
//! A footprint under budget today can still be growing
//! toward it. The trend decision flags growth beyond a
//! threshold between measurements and names the tightest
//! budget margin, so the embedded config's headroom is
//! managed, not just checked.

/// One footprint measurement against the embedded budgets.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Footprint {
    pub image_compressed: u64,
    pub image_uncompressed: u64,
    pub idle_ram: u64,
}

/// Embedded budgets from the audit spec.
pub const BUDGET_COMPRESSED: u64 = 8 * 1024 * 1024;
pub const BUDGET_UNCOMPRESSED: u64 = 16 * 1024 * 1024;
pub const BUDGET_IDLE_RAM: u64 = 64 * 1024 * 1024;
/// Growth between measurements that flags review, permille.
pub const GROWTH_FLAG_PERMILLE: u32 = 50;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TrendDecision {
    WithinBudget,
    /// Under budget but growing faster than the flag threshold.
    GrowingFast {
        growth_permille: u32,
    },
    OverBudget,
}

fn growth_permille(before: u64, after: u64) -> u32 {
    if before == 0 || after <= before {
        return 0;
    }
    ((after - before).saturating_mul(1000) / before) as u32
}

pub fn trend(previous: Footprint, current: Footprint) -> TrendDecision {
    if current.image_compressed > BUDGET_COMPRESSED
        || current.image_uncompressed > BUDGET_UNCOMPRESSED
        || current.idle_ram > BUDGET_IDLE_RAM
    {
        return TrendDecision::OverBudget;
    }
    let growth = growth_permille(previous.image_compressed, current.image_compressed)
        .max(growth_permille(
            previous.image_uncompressed,
            current.image_uncompressed,
        ))
        .max(growth_permille(previous.idle_ram, current.idle_ram));
    if growth > GROWTH_FLAG_PERMILLE {
        TrendDecision::GrowingFast {
            growth_permille: growth,
        }
    } else {
        TrendDecision::WithinBudget
    }
}

/// Tightest budget margin in permille of its budget (smallest
/// headroom), the number that decides how much room is left.
pub fn tightest_margin_permille(current: Footprint) -> u32 {
    let margins = [
        (
            BUDGET_COMPRESSED.saturating_sub(current.image_compressed),
            BUDGET_COMPRESSED,
        ),
        (
            BUDGET_UNCOMPRESSED.saturating_sub(current.image_uncompressed),
            BUDGET_UNCOMPRESSED,
        ),
        (
            BUDGET_IDLE_RAM.saturating_sub(current.idle_ram),
            BUDGET_IDLE_RAM,
        ),
    ];
    margins
        .iter()
        .map(|(margin, budget)| (margin.saturating_mul(1000) / budget) as u32)
        .min()
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn footprint(compressed: u64) -> Footprint {
        Footprint {
            image_compressed: compressed,
            image_uncompressed: compressed * 2,
            idle_ram: 32 * 1024 * 1024,
        }
    }

    #[test]
    fn trend_decisions() {
        let base = footprint(4 * 1024 * 1024);
        assert_eq!(
            trend(base, footprint(4 * 1024 * 1024)),
            TrendDecision::WithinBudget
        );
        // +10% compressed growth flags.
        let grown = footprint(4 * 1024 * 1024 * 11 / 10);
        assert!(matches!(
            trend(base, grown),
            TrendDecision::GrowingFast { .. }
        ));
        assert_eq!(
            trend(base, footprint(9 * 1024 * 1024)),
            TrendDecision::OverBudget
        );
        // Shrinking never flags.
        assert_eq!(
            trend(base, footprint(3 * 1024 * 1024)),
            TrendDecision::WithinBudget
        );
    }

    #[test]
    fn tightest_margin() {
        // Compressed at half budget, uncompressed at half,
        // idle RAM at half: margin 500 permille.
        assert_eq!(tightest_margin_permille(footprint(4 * 1024 * 1024)), 500);
    }
}
