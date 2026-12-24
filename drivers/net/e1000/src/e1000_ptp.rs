// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! e1000e PTP hardware clock codec (#4076 remainder).
//!
//! igb and ixgbe SYSTIM codecs landed; e1000 (82574/I219) is the
//! next family without a PHC. This module is the register-format
//! half from Linux `drivers/net/ethernet/intel/e1000e/ptp.c`:
//! SYSTIML/SYSTIMH readback composition, TIMINCA increment
//! programming for a given clock period, and TSAUXC enable bits.
//! Registering with `phc::register` and wiring TX/RX
//! timestamping remain the remainder. No hardware claim.

/// `SYSTIML` register offset (system time low, ns).
pub const REG_SYSTIML: u32 = 0x0b600;
/// `SYSTIMH` register offset (system time high, seconds).
pub const REG_SYSTIMH: u32 = 0x0b604;
/// `TIMINCA` register offset (time increment attributes).
pub const REG_TIMINCA: u32 = 0x0b608;
/// `TSAUXC` register offset (auxiliary timestamp control).
pub const REG_TSAUXC: u32 = 0x0b640;
/// `TSYNCRXCTL` register offset (RX timestamp control).
pub const REG_TSYNCRXCTL: u32 = 0x0b620;
/// `TSYNCTXCTL` register offset (TX timestamp control).
pub const REG_TSYNCTXCTL: u32 = 0x0b614;

/// `TSAUXC.EN_TT0`: enable target time 0.
pub const TSAUXC_EN_TT0: u32 = 1 << 0;
/// `TSAUXC.EN_TT1`: enable target time 1.
pub const TSAUXC_EN_TT1: u32 = 1 << 1;
/// `TSAUXC.STRTIM`: start system time.
pub const TSAUXC_STRTIM: u32 = 1 << 2;
/// `TSAUXC.AUTT0`: target time 0 auto-clear.
pub const TSAUXC_AUTT0: u32 = 1 << 4;
/// `TSAUXC.AUTT1`: target time 1 auto-clear.
pub const TSAUXC_AUTT1: u32 = 1 << 5;
/// `TSAUXC.EN_CLK`: enable the PTP clock (I219).
pub const TSAUXC_EN_CLK: u32 = 1 << 31;

/// Compose a SYSTIM readback: seconds in SYSTIMH, nanoseconds in
/// SYSTIML. A nanosecond field at/above 1e9 is a torn read and
/// refuses, so the caller re-reads instead of publishing it.
pub fn compose_systim(systiml: u32, systimh: u32) -> Option<u64> {
    if systiml >= 1_000_000_000 {
        return None;
    }
    Some(u64::from(systimh) * 1_000_000_000 + u64::from(systiml))
}

/// Split a nanosecond timestamp into SYSTIML/SYSTIMH writes.
pub fn split_systim(ns: u64) -> (u32, u32) {
    let secs = ns / 1_000_000_000;
    let nanos = ns % 1_000_000_000;
    (
        u32::try_from(nanos).unwrap_or(0),
        u32::try_from(secs).unwrap_or(u32::MAX),
    )
}

/// TIMINCA programming: the increment value (bits 23:0) and
/// period (bits 31:24) such that the clock advances
/// `increment / period` ns per tick. For the common 8 ns tick
/// (125 MHz), increment=8, period=1 gives real time; frequency
/// adjustment scales the increment. Returns the register value.
pub fn timinca(increment: u32, period: u32) -> Option<u32> {
    if increment == 0 || increment > 0x00ff_ffff || period == 0 || period > 0xff {
        return None;
    }
    Some((period << 24) | increment)
}

/// Adjusted increment for a frequency offset in parts per
/// billion: `base * (1 + ppb/1e9)`, rounded, clamped to the
/// 24-bit field. This is the `adjfine` math.
pub fn adjfine_increment(base: u32, ppb: i64) -> u32 {
    let scaled = i128::from(base) * (1_000_000_000i128 + i128::from(ppb));
    let rounded = (scaled + 500_000_000) / 1_000_000_000;
    u32::try_from(rounded.clamp(1, 0x00ff_ffff)).unwrap_or(0x00ff_ffff)
}

/// TSAUXC value to run the clock with target times disabled:
/// start time + clock enable, the probe-time state.
pub const fn tsauxc_running() -> u32 {
    TSAUXC_STRTIM | TSAUXC_EN_CLK
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn systim_compose_split() {
        assert_eq!(compose_systim(500, 10), Some(10_000_000_500));
        assert_eq!(compose_systim(1_000_000_000, 10), None, "torn read");
        assert_eq!(split_systim(10_000_000_500), (500, 10));
        let (l, h) = split_systim(0);
        assert_eq!(compose_systim(l, h), Some(0));
    }

    #[test]
    fn timinca_programming() {
        assert_eq!(timinca(8, 1), Some(0x0100_0008));
        assert_eq!(timinca(0, 1), None);
        assert_eq!(timinca(8, 0), None);
        assert_eq!(timinca(0x0100_0000, 1), None, "increment too wide");
    }

    #[test]
    fn adjfine_scaling() {
        assert_eq!(adjfine_increment(8_000_000, 0), 8_000_000);
        // +1000 ppb = +1 ppm: 8_000_000 * 1.000001 = 8_000_008.
        assert_eq!(adjfine_increment(8_000_000, 1000), 8_000_008);
        assert_eq!(adjfine_increment(8_000_000, -1000), 7_999_992);
        assert_eq!(tsauxc_running(), TSAUXC_STRTIM | TSAUXC_EN_CLK);
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_e1000_ptp() -> TestResult {
        if compose_systim(250, 3) != Some(3_000_000_250) || timinca(8, 1) != Some(0x0100_0008) {
            return TestResult::Fail("e1000e PTP codec wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/e1000", smoke_e1000_ptp);
}
