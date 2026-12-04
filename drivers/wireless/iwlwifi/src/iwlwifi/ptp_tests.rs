// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

//! mld/ptp.c GP2 clock arithmetic.
use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

/// GP2 wraparound and stale reads (`iwl_mld_ptp_update_new_read`).
fn smoke_iwl_ptp_gp2_wrap_and_stale_read() -> TestResult {
    let mut clock = Clock::new();
    if clock.adj_time(1_000_000) != 1_000_000 {
        return TestResult::Fail("unit-rate GP2 not identity");
    }
    clock.update_new_read(u32::MAX - 10);
    // 4 µs back: an old read, not a wrap.
    clock.update_new_read(u32::MAX - 14);
    if clock.wrap_counter != 0 || clock.last_gp2 != u32::MAX - 10 {
        return TestResult::Fail("stale read counted as wrap");
    }
    let after = clock.adj_time(5_000);
    if clock.wrap_counter != 1 || after != GP2_WRAP * 1000 + 5_000 {
        return TestResult::Fail("wraparound not folded into the clock");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/ptp",
    smoke_iwl_ptp_gp2_wrap_and_stale_read
);

/// adjtime/adjfine (`iwl_mld_ptp_adjtime`, `iwl_mld_ptp_adjfine`):
/// continuity at the scale origin and the scaled rate afterwards.
fn smoke_iwl_ptp_adjtime_adjfine() -> TestResult {
    let mut clock = Clock::new();
    clock.adjtime(-500);
    if clock.adj_time(10_000_000) != 10_000_000 - 500 {
        return TestResult::Fail("adjtime delta not applied");
    }
    // +1 ppm (scaled_ppm 65536) from GP2 = 10_000 µs.
    clock.adjfine(10_000, 65_536);
    if clock.delta != 0 || clock.scale_update_adj_time_ns != 10_000_000 - 500 {
        return TestResult::Fail("adjfine did not fold the delta into its origin");
    }
    // A GP2 sample 1 µs before the scale origin (a stale read, not a
    // wrap) runs backwards from it.
    if clock.adj_time(9_999_000) != 10_000_000 - 500 - 1_000 {
        return TestResult::Fail("pre-origin GP2 not before the origin");
    }
    // One second later the clock has advanced 1 s + 1 µs.
    let later = clock.adj_time(1_010_000_000);
    if later != 10_000_000 - 500 + 1_000_000_000 + 1_000 {
        return TestResult::Fail("scaled frequency after adjfine");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/ptp",
    smoke_iwl_ptp_adjtime_adjfine
);
