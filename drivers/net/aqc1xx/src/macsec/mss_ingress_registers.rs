// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

//! MSS ingress control registers — Linux 7.4-rc5
//! `atlantic/macsec/MSS_Ingress_registers.h` (see
//! `mss_egress_registers.rs` for the bitfield representation).

#![allow(dead_code, non_camel_case_types)]

/// `MSS_INGRESS_CTL_REGISTER_ADDR`.
pub(crate) const MSS_INGRESS_CTL_REGISTER_ADDR: u16 = 0x800E;
/// `MSS_INGRESS_LUT_ADDR_CTL_REGISTER_ADDR`.
pub(crate) const MSS_INGRESS_LUT_ADDR_CTL_REGISTER_ADDR: u16 = 0x8080;
/// `MSS_INGRESS_LUT_CTL_REGISTER_ADDR`.
pub(crate) const MSS_INGRESS_LUT_CTL_REGISTER_ADDR: u16 = 0x8081;
/// `MSS_INGRESS_LUT_DATA_CTL_REGISTER_ADDR`.
pub(crate) const MSS_INGRESS_LUT_DATA_CTL_REGISTER_ADDR: u16 = 0x80A0;

/// `struct mss_ingress_ctl_register`. `word_0` bits: `soft_reset` 0,
/// `operation_point_to_point` 1, `create_sci` 2,
/// `mask_short_length_error` 3 (unused), `drop_kay_packet` 4,
/// `drop_igprc_miss` 5, `check_icv` 6 (unused), `clear_global_time` 7,
/// `clear_count` 8, `high_prio` 9, `remove_sectag` 10,
/// `global_validate_frames` 11..12, `icv_lsb_8bytes_enabled` 13,
/// `reserved0` 14..15. `word_1`: `reserved0` 0..15.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct mss_ingress_ctl_register {
    pub(crate) word_0: u16,
    pub(crate) word_1: u16,
}

impl mss_ingress_ctl_register {
    /// `bits_0.clear_count` (bit 8).
    pub(crate) const CLEAR_COUNT: u16 = 1 << 8;

    /// `ctl_reg.bits_0.clear_count = v`.
    pub(crate) fn set_clear_count(&mut self, v: bool) {
        if v {
            self.word_0 |= Self::CLEAR_COUNT;
        } else {
            self.word_0 &= !Self::CLEAR_COUNT;
        }
    }
}

/// `struct mss_ingress_lut_addr_ctl_register`: `lut_addr` bits 0..8,
/// `reserved0` 9..11, `lut_select` 12..15 (0: pre-security MAC control
/// filter (IGPRCTLF) LUT, 1: pre-security classification LUT (IGPRC),
/// 2: packet format (IGPFMT) SAKey LUT, 3: IGPFMT SC/SA LUT,
/// 4: post-security classification LUT (IGPOC), 5: post-security MAC
/// control filter (IGPOCTLF) LUT, 6: ingress MIB (IGMIB)).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct mss_ingress_lut_addr_ctl_register {
    pub(crate) word_0: u16,
}

impl mss_ingress_lut_addr_ctl_register {
    /// `bits_0.lut_select = table_id; bits_0.lut_addr = table_index`
    /// (each truncated to its bitfield width; `reserved0` 0 here,
    /// uninitialised in Linux).
    pub(crate) fn new(lut_select: u8, lut_addr: u16) -> Self {
        Self {
            word_0: (lut_addr & 0x1FF) | ((u16::from(lut_select) & 0xF) << 12),
        }
    }
}

/// `struct mss_ingress_lut_ctl_register`: `reserved0` bits 0..13,
/// `lut_read` 14, `lut_write` 15.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct mss_ingress_lut_ctl_register {
    pub(crate) word_0: u16,
}

impl mss_ingress_lut_ctl_register {
    /// `bits_0.lut_read` / `bits_0.lut_write`.
    pub(crate) fn new(lut_read: bool, lut_write: bool) -> Self {
        Self {
            word_0: (u16::from(lut_read) << 14) | (u16::from(lut_write) << 15),
        }
    }
}
