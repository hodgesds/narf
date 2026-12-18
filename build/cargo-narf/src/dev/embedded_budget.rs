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
//!
//! Reachable as `cargo narf ci embedded-budget`: the command
//! enforces the shared budget table in
//! [`super::configs::FootprintBudget`] (the one table, not a
//! restated copy), reports the trend/headroom, and diffs an
//! optional initcall census against its pin.

use anyhow::{bail, Result};

use super::configs::{FootprintBudget, FootprintMeasurement};
use super::embedded_census::{acceptable_without_repin, census_diff};

/// One footprint measurement against the embedded budgets.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Footprint {
    pub image_compressed: u64,
    pub image_uncompressed: u64,
    pub idle_ram: u64,
}

/// Embedded budgets from the audit spec, read from the shared
/// table in `configs` so the numbers exist exactly once.
pub const BUDGET_COMPRESSED: u64 = FootprintBudget::EMBEDDED.image_compressed_bytes;
pub const BUDGET_UNCOMPRESSED: u64 = FootprintBudget::EMBEDDED.image_uncompressed_bytes;
pub const BUDGET_IDLE_RAM: u64 = FootprintBudget::EMBEDDED.idle_ram_bytes;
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

fn measurement(current: Footprint) -> FootprintMeasurement {
    FootprintMeasurement {
        image_compressed_bytes: current.image_compressed,
        image_uncompressed_bytes: current.image_uncompressed,
        idle_ram_bytes: current.idle_ram,
    }
}

pub fn trend(previous: Footprint, current: Footprint) -> TrendDecision {
    if FootprintBudget::EMBEDDED
        .enforce(measurement(current))
        .is_err()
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
    let Some(rows) = FootprintBudget::EMBEDDED.headroom(measurement(current)) else {
        return 0;
    };
    rows.iter()
        .map(|row| {
            let ceiling = match row.budget {
                "image_compressed" => BUDGET_COMPRESSED,
                "image_uncompressed" => BUDGET_UNCOMPRESSED,
                _ => BUDGET_IDLE_RAM,
            };
            (row.headroom_bytes.saturating_mul(1000) / ceiling) as u32
        })
        .min()
        .unwrap_or(0)
}

/// `cargo narf ci embedded-budget` arguments: one measured
/// footprint, the previous measurement for the trend (each
/// field defaults to the current value, i.e. no growth), and
/// an optional initcall census to diff against its pin.
#[derive(clap::Args)]
pub struct Args {
    /// Measured compressed kernel image size, bytes.
    #[arg(long)]
    image_compressed_bytes: u64,
    /// Measured uncompressed kernel image size, bytes.
    #[arg(long)]
    image_uncompressed_bytes: u64,
    /// Measured idle RAM footprint, bytes.
    #[arg(long)]
    idle_ram_bytes: u64,
    /// Previous compressed size, bytes (trend baseline).
    #[arg(long)]
    previous_image_compressed_bytes: Option<u64>,
    /// Previous uncompressed size, bytes (trend baseline).
    #[arg(long)]
    previous_image_uncompressed_bytes: Option<u64>,
    /// Previous idle RAM footprint, bytes (trend baseline).
    #[arg(long)]
    previous_idle_ram_bytes: Option<u64>,
    /// Pinned initcall names (repeat or separate by comma).
    #[arg(long, value_delimiter = ',')]
    pinned_initcall: Vec<String>,
    /// Measured initcall names (repeat or separate by comma).
    #[arg(long, value_delimiter = ',')]
    measured_initcall: Vec<String>,
}

/// Enforce the embedded budgets on one measurement, report
/// trend/headroom, and diff the initcall census when given.
/// Over-budget measurements and census additions (drift that
/// needs a re-pin) fail the command.
pub fn run(args: &Args) -> Result<()> {
    let current = Footprint {
        image_compressed: args.image_compressed_bytes,
        image_uncompressed: args.image_uncompressed_bytes,
        idle_ram: args.idle_ram_bytes,
    };
    let previous = Footprint {
        image_compressed: args
            .previous_image_compressed_bytes
            .unwrap_or(current.image_compressed),
        image_uncompressed: args
            .previous_image_uncompressed_bytes
            .unwrap_or(current.image_uncompressed),
        idle_ram: args.previous_idle_ram_bytes.unwrap_or(current.idle_ram),
    };
    let budget = FootprintBudget::EMBEDDED;
    let measured = measurement(current);
    let violations = budget.violations(
        current.image_compressed,
        current.image_uncompressed,
        current.idle_ram,
    );
    let mut failed = false;
    match budget.enforce(measured) {
        Ok(()) => {
            println!(
                "embedded budget: within budget (tightest margin {} permille)",
                tightest_margin_permille(current)
            );
            if let Some(tightest) = budget.tightest(measured) {
                println!(
                    "embedded budget: tightest is {} with {} bytes headroom",
                    tightest.budget, tightest.headroom_bytes
                );
            }
        }
        Err(excess) => {
            failed = true;
            for row in &excess {
                println!(
                    "embedded budget: {} measured {} bytes over the {} byte ceiling by {} bytes",
                    row.budget,
                    row.measured_bytes,
                    row.ceiling_bytes,
                    row.overage_bytes()
                );
            }
        }
    }
    match trend(previous, current) {
        TrendDecision::WithinBudget => println!("embedded budget trend: within budget"),
        TrendDecision::GrowingFast { growth_permille } => println!(
            "embedded budget trend: growing fast ({growth_permille} permille, flag at \
             {GROWTH_FLAG_PERMILLE})"
        ),
        TrendDecision::OverBudget => println!("embedded budget trend: over budget"),
    }
    if !args.pinned_initcall.is_empty() || !args.measured_initcall.is_empty() {
        let pinned: Vec<&str> = args.pinned_initcall.iter().map(String::as_str).collect();
        let measured_names: Vec<&str> = args.measured_initcall.iter().map(String::as_str).collect();
        let mut added = vec![""; measured_names.len()];
        let mut removed = vec![""; pinned.len()];
        let diff = census_diff(&pinned, &measured_names, &mut added, &mut removed);
        println!(
            "embedded census: {} added, {} removed, {} unchanged",
            diff.added, diff.removed, diff.unchanged
        );
        for name in &added[..diff.added.min(added.len())] {
            println!("embedded census: added {name}");
        }
        for name in &removed[..diff.removed.min(removed.len())] {
            println!("embedded census: removed {name}");
        }
        if diff.is_clean() {
            println!("embedded census: clean");
        } else if !acceptable_without_repin(diff) {
            failed = true;
            println!("embedded census: additions require a re-pin");
        }
    }
    if failed {
        if violations.is_empty() {
            bail!("embedded census check failed: additions require a re-pin");
        }
        bail!(
            "embedded budget check failed (violations: {})",
            violations.join(", ")
        );
    }
    Ok(())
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
    fn run_enforces_and_diffs() {
        let fits = Args {
            image_compressed_bytes: 4 * 1024 * 1024,
            image_uncompressed_bytes: 8 * 1024 * 1024,
            idle_ram_bytes: 32 * 1024 * 1024,
            previous_image_compressed_bytes: None,
            previous_image_uncompressed_bytes: None,
            previous_idle_ram_bytes: None,
            pinned_initcall: vec!["pl011".to_string(), "dwc3".to_string()],
            measured_initcall: vec!["pl011".to_string()],
        };
        assert!(run(&fits).is_ok());
        let over = Args {
            image_compressed_bytes: BUDGET_COMPRESSED + 1,
            image_uncompressed_bytes: 0,
            idle_ram_bytes: 0,
            previous_image_compressed_bytes: None,
            previous_image_uncompressed_bytes: None,
            previous_idle_ram_bytes: None,
            pinned_initcall: Vec::new(),
            measured_initcall: Vec::new(),
        };
        assert!(run(&over).is_err());
    }

    #[test]
    fn tightest_margin() {
        // Compressed at half budget, uncompressed at half,
        // idle RAM at half: margin 500 permille.
        assert_eq!(tightest_margin_permille(footprint(4 * 1024 * 1024)), 500);
    }
}
