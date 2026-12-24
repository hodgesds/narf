// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/intel/i40e/. See LICENSES.md.

//! X710/XL710 PTP hardware clock (Linux `i40e_ptp.c`, #4076).
//!
//! The 700-series timesync block (`PRTTSYN_*`) holds a full
//! 64-bit nanosecond counter. Its update period depends on link
//! speed: 1.6 ns at 40 Gb/s (or no link), 3.2 ns at 10 Gb/s,
//! 32 ns at 1 Gb/s; 1588 is not supported at 100 Mb/s. The
//! increment values below are Linux's `I40E_PTP_*_INCVAL`.
//! Register offsets are the `PRTTSYN` block of
//! `i40e_register.h`; silicon validation is still owed (the
//! MS-03 X710 has not run this path yet).

use super::LinkSpeed;

/// `I40E_PRTTSYN_CTL0`: TX timestamp interrupt enable etc.
pub const REG_CTL0: u64 = 0x001e_4200;
/// `I40E_PRTTSYN_CTL1`: timesync enable + RX type selection.
pub const REG_CTL1: u64 = 0x001e_4204;
/// `I40E_PRTTSYN_STAT_0`: TX timestamp valid.
pub const REG_STAT0: u64 = 0x001e_4208;
/// `I40E_PRTTSYN_STAT_1`: RX timestamp valid bits.
pub const REG_STAT1: u64 = 0x001e_420c;
/// `I40E_PRTTSYN_INC_L` / `_INC_H`: clock increment value.
pub const REG_INC_L: u64 = 0x001e_4210;
pub const REG_INC_H: u64 = 0x001e_4214;
/// `I40E_PRTTSYN_TIME_L` / `_TIME_H`: 64-bit ns counter;
/// reading low latches high, writing high commits.
pub const REG_TIME_L: u64 = 0x001e_4220;
pub const REG_TIME_H: u64 = 0x001e_4224;
/// `I40E_PRTTSYN_TXTIME_L` / `_TXTIME_H`: captured TX stamp.
pub const REG_TXTIME_L: u64 = 0x001e_4228;
pub const REG_TXTIME_H: u64 = 0x001e_422c;
/// `I40E_PRTTSYN_RXTIME_L(i)`: captured RX stamp slot `i` (0..4).
pub const fn reg_rxtime_l(i: usize) -> u64 {
    0x001e_4230 + (i as u64) * 8
}
/// `I40E_PRTTSYN_RXTIME_H(i)`; reading clears the slot lock.
pub const fn reg_rxtime_h(i: usize) -> u64 {
    reg_rxtime_l(i) + 4
}

/// `PRTTSYN_CTL1.TSYNENA` (shift 31).
pub const CTL1_TSYNENA: u32 = 1 << 31;
/// `PRTTSYN_CTL1.TSYNTYPE` V2 (2 << 24): timestamp PTPv2.
pub const CTL1_TSYNTYPE_V2: u32 = 2 << 24;
/// `PRTTSYN_CTL1.UDP_ENA` (shift 26): L4/UDP PTP capture.
pub const CTL1_UDP_ENA: u32 = 0x3 << 26;
/// `PRTTSYN_STAT_0.TXTIME` valid mask bit.
pub const STAT0_TXTIME_VALID: u32 = 1 << 0;
/// `PRTTSYN_STAT_1.RXTIME` valid bits, one per slot.
pub const STAT1_RXTIME_VALID: u32 = 0xf;

/// Linux `I40E_PTP_40GB_INCVAL`.
pub const INCVAL_40GB: u64 = 0x01_9999_9999;
/// Linux `I40E_PTP_10GB_INCVAL`.
pub const INCVAL_10GB: u64 = 0x03_3333_3333;
/// Linux `I40E_PTP_1GB_INCVAL`.
pub const INCVAL_1GB: u64 = 0x20_0000_0000;
/// Largest |ppb| `adjfine` accepts here (Linux `max_adj` is
/// far larger; the stack's ppb contract is bounded by the
/// other Intel drivers' TIMINCA range).
pub const MAX_PPB: u32 = 62_499_999;

/// Base increment for a link speed (Linux
/// `i40e_ptp_set_incval`): 25/20 Gb/s take the 40 Gb value,
/// 5/2.5 Gb/s the 10 Gb value, 1 Gb/s its own; 100 Mb/s and
/// unknown keep the no-link (40 Gb) value so the clock still
/// runs for `/dev/ptpN` reads.
pub const fn incval(speed: LinkSpeed) -> u64 {
    match speed {
        LinkSpeed::Speed1Gb => INCVAL_1GB,
        LinkSpeed::Speed10Gb | LinkSpeed::Speed5Gb | LinkSpeed::Speed2_5Gb => INCVAL_10GB,
        _ => INCVAL_40GB,
    }
}

/// Increment adjusted by `ppb` from the base for `speed`
/// (Linux `i40e_ptp_adjfine`): `base * (1 + ppb/1e9)`.
/// `None` past [`MAX_PPB`].
pub fn adjfine_incval(speed: LinkSpeed, ppb: i32) -> Option<u64> {
    if ppb.unsigned_abs() > MAX_PPB {
        return None;
    }
    let base = incval(speed) as i128;
    let adj = base + base * i128::from(ppb) / 1_000_000_000;
    u64::try_from(adj).ok()
}

/// CTL1 word for an RX-capture config: timesync always enabled
/// once the PHC is registered (the counter must run); RX
/// capture adds the V2 type + UDP enable (Linux
/// `i40e_ptp_set_timestamp_mode`).
pub const fn ctl1_word(rx: bool) -> u32 {
    if rx {
        CTL1_TSYNENA | CTL1_TSYNTYPE_V2 | CTL1_UDP_ENA
    } else {
        CTL1_TSYNENA
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incval_by_speed_and_adjfine() {
        assert_eq!(incval(LinkSpeed::Speed40Gb), INCVAL_40GB);
        assert_eq!(incval(LinkSpeed::Speed10Gb), INCVAL_10GB);
        assert_eq!(incval(LinkSpeed::Speed1Gb), INCVAL_1GB);
        assert_eq!(incval(LinkSpeed::Unknown), INCVAL_40GB);
        assert_eq!(adjfine_incval(LinkSpeed::Speed10Gb, 0), Some(INCVAL_10GB));
        assert!(adjfine_incval(LinkSpeed::Speed10Gb, 1_000).unwrap() > INCVAL_10GB);
        assert!(adjfine_incval(LinkSpeed::Speed10Gb, -1_000).unwrap() < INCVAL_10GB);
        assert_eq!(adjfine_incval(LinkSpeed::Speed10Gb, 62_500_000), None);
        assert_eq!(ctl1_word(false), CTL1_TSYNENA);
        assert_eq!(reg_rxtime_h(3), reg_rxtime_l(0) + 28);
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_i40e_ptp() -> TestResult {
        if incval(LinkSpeed::Speed10Gb) != INCVAL_10GB
            || adjfine_incval(LinkSpeed::Speed1Gb, 62_500_000).is_some()
            || ctl1_word(true) & CTL1_TSYNENA == 0
        {
            return TestResult::Fail("i40e PTP codec wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/i40e", smoke_i40e_ptp);
}
