// SPDX-License-Identifier: GPL-2.0-or-later AND MIT
// Copyright 2019 Advanced Micro Devices, Inc.
// Copyright 2020 Advanced Micro Devices, Inc.
// Copyright (C) 2026 NARF contributors
// Linux sources for portions of this file:
// - drivers/gpu/drm/amd/pm/swsmu/smu11/sienna_cichlid_ppt.c (MIT):
//   sienna_cichlid_get_power_profile_mode, sienna_cichlid_set_power_profile_mode_coeff
// - drivers/gpu/drm/amd/pm/swsmu/inc/pmfw_if/smu11_driver_if_sienna_cichlid.h (MIT):
//   DpmActivityMonitorCoeffInt_t, DpmActivityMonitorCoeffIntExternal_t
// - drivers/gpu/drm/amd/pm/amdgpu_pm.c (MIT): amdgpu_set_pp_power_profile_mode
//   Derived work from Linux v7.1-rc5 (https://github.com/torvalds/linux/tree/v7.1-rc5).
//   Original authors: Advanced Micro Devices, Inc
// Modified for NARF 2026-12-14: the activity-monitor table codec, the
// `pp_power_profile_mode` text format and its write parser, hardware-free.
// License texts are in the repository LICENSES directory.

//! RX 6000 (Sienna Cichlid family) `pp_power_profile_mode`: the PMFW
//! activity-monitor table (`TABLE_ACTIVITY_MONITOR_COEFF`, one per
//! workload bit), Linux's text format for it, and the sysfs write parser.
//! The SMU owner (`amdgpu_smu_navi22`) moves the tables; this module only
//! encodes and decodes them.
//!
//! Deliberate divergences from Linux, both refusing input Linux mishandles:
//! * a CUSTOM write whose clock index is negative is refused (Linux checks
//!   only the upper bound and indexes `custom_profile_params` with it);
//! * profiles the Sienna Cichlid workload map lacks (WINDOW_3D, CAPPED,
//!   UNCAPPED) are refused; Linux accepts them and drops them from the
//!   firmware mask, which can leave PMFW an empty workload mask.
use crate::amdgpu_workload_profile::{PowerProfile, SIENNA_CICHLID_WORKLOAD_MAP};
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use narf_filesystem::FsError;

/// `TABLE_ACTIVITY_MONITOR_COEFF` (`smu11_driver_if_sienna_cichlid.h`).
pub const ACTIVITY_MONITOR_TABLE: u32 = 7;
/// `sizeof(DpmActivityMonitorCoeffIntExternal_t)`: 104 bytes of
/// coefficients and `MmHubPadding[8]`.
pub const ACTIVITY_MONITOR_BYTES: usize = 136;
/// `SIENNA_CICHLID_CUSTOM_PARAMS_COUNT`: a clock index or set flag, then
/// nine coefficients.
pub const CUSTOM_PARAMS: usize = 10;
/// `SIENNA_CICHLID_CUSTOM_PARAMS_CLOCK_COUNT`: GFXCLK, SOCCLK (the
/// `Fclk_*` block), MEMCLK.
pub const CUSTOM_CLOCKS: usize = 3;
/// Linux `smu->custom_profile_params`: per clock, a set flag and the nine
/// coefficients of the last CUSTOM write.
pub type CustomParams = [[i64; CUSTOM_PARAMS]; CUSTOM_CLOCKS];

/// The clock blocks of `DpmActivityMonitorCoeffInt_t` (`Gfx_*`, `Fclk_*`,
/// `Mem_*`), 32 bytes each, and the names Linux prints for them.
const BLOCKS: [(usize, &str); CUSTOM_CLOCKS] = [(0, "GFXCLK"), (32, "SOCCLK"), (64, "MEMCLK")];
/// Within a block, (offset, width) of the nine fields Linux prints and a
/// CUSTOM write sets, in order: FPS, MinFreqStep, MinActiveFreqType,
/// MinActiveFreq, BoosterFreqType, BoosterFreq, PD_Data_limit_c,
/// PD_Data_error_coeff, PD_Data_error_rate_coeff.
const FIELDS: [(usize, usize); CUSTOM_PARAMS - 1] = [
    (2, 1),  // *_FPS
    (5, 1),  // *_MinFreqStep
    (3, 1),  // *_MinActiveFreqType
    (6, 2),  // *_MinActiveFreq
    (4, 1),  // *_BoosterFreqType
    (8, 2),  // *_BoosterFreq
    (20, 4), // *_PD_Data_limit_c
    (24, 4), // *_PD_Data_error_coeff
    (28, 4), // *_PD_Data_error_rate_coeff
];

/// One `DpmActivityMonitorCoeffIntExternal_t`, little endian.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActivityMonitor(pub [u8; ACTIVITY_MONITOR_BYTES]);
impl ActivityMonitor {
    /// The nine printed fields of `clock` (0 GFXCLK, 1 SOCCLK, 2 MEMCLK).
    pub fn row(&self, clock: usize) -> [u32; CUSTOM_PARAMS - 1] {
        let base = BLOCKS[clock].0;
        FIELDS.map(|(offset, width)| {
            let mut bytes = [0; 4];
            bytes[..width].copy_from_slice(&self.0[base + offset..base + offset + width]);
            u32::from_le_bytes(bytes)
        })
    }
    /// `sienna_cichlid_set_power_profile_mode_coeff`: every clock whose set
    /// flag is non-zero takes its nine coefficients, each truncated to its
    /// field as the C assignment from `long` does.
    pub fn apply(&mut self, params: &CustomParams) {
        for ((base, _), input) in BLOCKS.iter().zip(params) {
            if input[0] == 0 {
                continue;
            }
            for ((offset, width), value) in FIELDS.iter().zip(&input[1..]) {
                let bytes = (*value as u32).to_le_bytes();
                self.0[base + offset..base + offset + width].copy_from_slice(&bytes[..*width]);
            }
        }
    }
}

/// The SMU message argument of a table transfer
/// (`smu_cmn_update_table`): the table id, and the workload bit above it.
pub const fn transfer_argument(workload_bit: u8) -> u32 {
    ACTIVITY_MONITOR_TABLE | (workload_bit as u32) << 16
}

/// The profiles `pp_power_profile_mode` lists (Linux prints
/// `0..=PP_SMC_POWER_PROFILE_CUSTOM`) with their workload bits.
pub fn listed_profiles() -> impl Iterator<Item = (PowerProfile, u8)> {
    (0..=PowerProfile::Custom as usize).filter_map(|index| {
        let profile = PowerProfile::from_index(index)?;
        Some((profile, SIENNA_CICHLID_WORKLOAD_MAP[index]?))
    })
}

/// `sienna_cichlid_get_power_profile_mode` for the tables of
/// [`listed_profiles`], in order, and the user's profile.
pub fn format(tables: &[ActivityMonitor], current: PowerProfile) -> String {
    const TITLE: [&str; 11] = [
        "PROFILE_INDEX(NAME)",
        "CLOCK_TYPE(NAME)",
        "FPS",
        "MinFreqType",
        "MinActiveFreqType",
        "MinActiveFreq",
        "BoosterFreqType",
        "BoosterFreq",
        "PD_Data_limit_c",
        "PD_Data_error_coeff",
        "PD_Data_error_rate_coeff",
    ];
    let mut out = String::new();
    let _ = write!(out, "{:>16}", TITLE[0]);
    for title in &TITLE[1..] {
        let _ = write!(out, " {title}");
    }
    out.push('\n');
    for ((profile, _), table) in listed_profiles().zip(tables) {
        let mark = if profile == current { "*" } else { " " };
        let _ = writeln!(out, "{:2} {:>14}{mark}:", profile as u8, profile.name());
        for (clock, (_, name)) in BLOCKS.iter().enumerate() {
            let _ = write!(out, "{:>19} {clock}({name:>13})", " ");
            // `%7d` of each field: the u32 coefficients print as int.
            for value in table.row(clock) {
                let _ = write!(out, " {:7}", value as i32);
            }
            out.push('\n');
        }
    }
    out
}

/// A parsed `pp_power_profile_mode` write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileWrite {
    pub profile: PowerProfile,
    /// A CUSTOM write's ten parameters (clock index, nine coefficients);
    /// empty to re-apply the stored ones.
    pub params: Vec<i64>,
}

/// `amdgpu_set_pp_power_profile_mode`: the first byte is the profile digit
/// and, for anything but CUSTOM, the rest is ignored. A CUSTOM write of 2
/// to 127 bytes carries integers (`kstrtol` base 0) separated by spaces or
/// newlines, each token's leading whitespace skipped;
/// `sienna_cichlid_set_power_profile_mode` then wants none or exactly ten,
/// the first a clock index below three.
pub fn parse(text: &str) -> Result<ProfileWrite, FsError> {
    let first = *text.as_bytes().first().ok_or(FsError::InvalidData)?;
    if !first.is_ascii_digit() {
        return Err(FsError::InvalidData);
    }
    let index = usize::from(first - b'0');
    let profile = PowerProfile::from_index(index).ok_or(FsError::InvalidData)?;
    if SIENNA_CICHLID_WORKLOAD_MAP[index].is_none() {
        return Err(FsError::InvalidData);
    }
    if profile != PowerProfile::Custom {
        return Ok(ProfileWrite {
            profile,
            params: Vec::new(),
        });
    }
    if !(2..=127).contains(&text.len()) {
        return Err(FsError::InvalidData);
    }
    let params = text[1..]
        .trim_start()
        .split([' ', '\n'])
        .map(str::trim_start)
        .filter(|token| !token.is_empty())
        .map(kstrtol)
        .collect::<Result<Vec<_>, _>>()?;
    if !params.is_empty()
        && (params.len() != CUSTOM_PARAMS || !(0..CUSTOM_CLOCKS as i64).contains(&params[0]))
    {
        return Err(FsError::InvalidData);
    }
    Ok(ProfileWrite { profile, params })
}

/// Linux `kstrtol(s, 0, ..)`: an optional sign, then `0x` hex, a leading
/// `0` octal, or decimal; the value must fit a `long`.
pub(crate) fn kstrtol(token: &str) -> Result<i64, FsError> {
    let (negative, digits) = match token.as_bytes().first() {
        Some(b'-') => (true, &token[1..]),
        Some(b'+') => (false, &token[1..]),
        _ => (false, token),
    };
    let (radix, digits) = if let Some(hex) = digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
    {
        (16, hex)
    } else if digits.len() > 1 && digits.starts_with('0') {
        (8, &digits[1..])
    } else {
        (10, digits)
    };
    if digits.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
        return Err(FsError::InvalidData);
    }
    let magnitude = u64::from_str_radix(digits, radix).map_err(|_| FsError::InvalidData)?;
    match (negative, i64::try_from(magnitude)) {
        (false, Ok(value)) => Ok(value),
        (true, Ok(value)) => Ok(-value),
        (true, Err(_)) if magnitude == i64::MIN.unsigned_abs() => Ok(i64::MIN),
        _ => Err(FsError::InvalidData),
    }
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_navi22_power_profile_tests.rs"]
mod tests;
