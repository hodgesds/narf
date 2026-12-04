// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

//! MSS egress control registers — Linux 7.4-rc5
//! `atlantic/macsec/MSS_Egress_registers.h`.
//!
//! The Linux structs are unions of an `unsigned int` bitfield struct and
//! the 16-bit MDIO word(s) they are moved as; here each is the word(s)
//! with one accessor per bitfield (gcc allocates the bitfields from bit 0
//! of the word on little-endian, so `word_0` holds `bits_0`'s low 16
//! bits).

#![allow(dead_code, non_camel_case_types)]

/// `MSS_EGRESS_CTL_REGISTER_ADDR`.
pub(crate) const MSS_EGRESS_CTL_REGISTER_ADDR: u16 = 0x5002;
/// `MSS_EGRESS_SA_EXPIRED_STATUS_REGISTER_ADDR`.
pub(crate) const MSS_EGRESS_SA_EXPIRED_STATUS_REGISTER_ADDR: u16 = 0x5060;
/// `MSS_EGRESS_SA_THRESHOLD_EXPIRED_STATUS_REGISTER_ADDR`.
pub(crate) const MSS_EGRESS_SA_THRESHOLD_EXPIRED_STATUS_REGISTER_ADDR: u16 = 0x5062;
/// `MSS_EGRESS_LUT_ADDR_CTL_REGISTER_ADDR`.
pub(crate) const MSS_EGRESS_LUT_ADDR_CTL_REGISTER_ADDR: u16 = 0x5080;
/// `MSS_EGRESS_LUT_CTL_REGISTER_ADDR`.
pub(crate) const MSS_EGRESS_LUT_CTL_REGISTER_ADDR: u16 = 0x5081;
/// `MSS_EGRESS_LUT_DATA_CTL_REGISTER_ADDR`.
pub(crate) const MSS_EGRESS_LUT_DATA_CTL_REGISTER_ADDR: u16 = 0x50A0;

/// `struct mss_egress_ctl_register`. `word_0` bits: `soft_reset` 0,
/// `drop_kay_packet` 1, `drop_egprc_lut_miss` 2, `gcm_start` 3,
/// `gcm_test_mode` 4, `unmatched_use_sc_0` 5,
/// `drop_invalid_sa_sc_packets` 6, `reserved0` 7,
/// `external_classification_enable` 8 (should always be 0),
/// `icv_lsb_8bytes_enable` 9, `high_prio` 10, `clear_counter` 11,
/// `clear_global_time` 12, `ethertype_explicit_sectag_lsb` 13..15.
/// `word_1` bits: `ethertype_explicit_sectag_msb` 0..12, `reserved0`
/// 13..15.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct mss_egress_ctl_register {
    pub(crate) word_0: u16,
    pub(crate) word_1: u16,
}

impl mss_egress_ctl_register {
    /// `bits_0.clear_counter` (bit 11).
    pub(crate) const CLEAR_COUNTER: u16 = 1 << 11;

    /// `ctl_reg.bits_0.clear_counter = v`.
    pub(crate) fn set_clear_counter(&mut self, v: bool) {
        if v {
            self.word_0 |= Self::CLEAR_COUNTER;
        } else {
            self.word_0 &= !Self::CLEAR_COUNTER;
        }
    }
}

/// `struct mss_egress_lut_addr_ctl_register`: `lut_addr` bits 0..8,
/// `reserved0` 9..11, `lut_select` 12..15 (0: egress MAC control filter
/// (CTLF) LUT, 1: egress classification LUT, 2: egress SC/SA LUT,
/// 3: egress SMIB).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct mss_egress_lut_addr_ctl_register {
    pub(crate) word_0: u16,
}

impl mss_egress_lut_addr_ctl_register {
    /// `bits_0.lut_select = table_id; bits_0.lut_addr = table_index`
    /// (each truncated to its bitfield width). Linux leaves `reserved0`
    /// uninitialised on the stack; it is 0 here.
    pub(crate) fn new(lut_select: u8, lut_addr: u16) -> Self {
        Self {
            word_0: (lut_addr & 0x1FF) | ((u16::from(lut_select) & 0xF) << 12),
        }
    }
}

/// `struct mss_egress_lut_ctl_register`: `reserved0` bits 0..13,
/// `lut_read` 14, `lut_write` 15.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct mss_egress_lut_ctl_register {
    pub(crate) word_0: u16,
}

impl mss_egress_lut_ctl_register {
    /// `bits_0.lut_read` / `bits_0.lut_write` (`reserved0` is 0 here,
    /// uninitialised in Linux).
    pub(crate) fn new(lut_read: bool, lut_write: bool) -> Self {
        Self {
            word_0: (u16::from(lut_read) << 14) | (u16::from(lut_write) << 15),
        }
    }
}
