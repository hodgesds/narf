// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! CAN bit-timing solver (issue #1060).
//!
//! Every CAN controller needs the same arithmetic: from
//! clock, target baud and sample point to prescaler and
//! segments, with an honest refusal when the clock cannot
//! represent the rate. Linux solves this in the CAN core;
//! this is that decision.

/// Solved bit timing.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct BitTiming {
    pub prescaler: u32,
    pub tseg1: u32,
    pub tseg2: u32,
    pub sjw: u32,
    /// Actual baud rate achieved, Hz.
    pub actual_baud_hz: u32,
}

/// Segment limits for an M_CAN-class controller.
pub const TSEG1_MAX: u32 = 256;
pub const TSEG2_MAX: u32 = 128;
pub const PRESCALER_MAX: u32 = 512;
/// Baud error tolerance, permille (0.5%).
pub const BAUD_TOLERANCE_PERMILLE: u32 = 5;

/// Solve for `baud_hz` from `clock_hz` aiming at
/// `sample_point_permille` (typically 800-875). Searches
/// prescalers for the longest bit time (finest sample-point
/// resolution) whose baud error is within tolerance.
pub fn solve_bit_timing(
    clock_hz: u32,
    baud_hz: u32,
    sample_point_permille: u32,
) -> Option<BitTiming> {
    if clock_hz == 0 || baud_hz == 0 || sample_point_permille >= 1000 {
        return None;
    }
    // A bit needs at least 8 time quanta.
    if baud_hz > clock_hz / 8 {
        return None;
    }
    let mut best: Option<BitTiming> = None;
    for prescaler in 1..=PRESCALER_MAX {
        let tq_per_bit = clock_hz / (prescaler * baud_hz);
        if !(8..=1 + TSEG1_MAX + TSEG2_MAX).contains(&tq_per_bit) {
            continue;
        }
        let actual = clock_hz / (prescaler * tq_per_bit);
        let err_permille = actual.abs_diff(baud_hz) * 1000 / baud_hz;
        if err_permille > BAUD_TOLERANCE_PERMILLE {
            continue;
        }
        // Sample point splits TSEG1/TSEG2.
        let before_sample = (tq_per_bit * sample_point_permille / 1000).max(2);
        let tseg1 = before_sample - 1;
        let tseg2 = tq_per_bit - before_sample;
        if tseg1 == 0 || tseg1 > TSEG1_MAX || tseg2 == 0 || tseg2 > TSEG2_MAX {
            continue;
        }
        let candidate = BitTiming {
            prescaler,
            tseg1,
            tseg2,
            sjw: tseg2.min(4),
            actual_baud_hz: actual,
        };
        // Prefer the longest bit time (smallest prescaler).
        if best.is_none() {
            best = Some(candidate);
            break;
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_rates_solve_exactly() {
        // 80 MHz CAN clock, 500 kbit/s, 80% sample point.
        let t = solve_bit_timing(80_000_000, 500_000, 800).expect("500k");
        assert_eq!(t.actual_baud_hz, 500_000);
        assert_eq!(1 + t.tseg1 + t.tseg2, 160);
        let t = solve_bit_timing(80_000_000, 1_000_000, 875).expect("1M");
        assert_eq!(t.actual_baud_hz, 1_000_000);
        let t = solve_bit_timing(40_000_000, 125_000, 800).expect("125k");
        assert_eq!(t.actual_baud_hz, 125_000);
    }

    #[test]
    fn unrepresentable_rates_refuse() {
        assert_eq!(solve_bit_timing(0, 500_000, 800), None);
        assert_eq!(solve_bit_timing(80_000_000, 0, 800), None);
        // Faster than clock/8 cannot form a sane bit time.
        assert_eq!(solve_bit_timing(80_000_000, 20_000_000, 800), None);
    }
}
