// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! PMIC rail descriptors (issue #1053).
//!
//! The PMIC provider itself is `narf_regulator::PmicRegulator`
//! over a `RegBus` (I2C adapter: [`super::regulator_i2c`]).
//! Their rail tables are data, and bad data (inverted ranges,
//! steps that do not divide the range, two rails sharing an
//! enable bit) should fail at registration, not at first
//! consumer enable. This is that validation.

/// One PMIC rail as the provider table describes it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PmicRail {
    pub min_uv: u32,
    pub max_uv: u32,
    /// Voltage step; 0 for a fixed rail.
    pub step_uv: u32,
    /// Enable register index and bit within it.
    pub enable_reg: u8,
    pub enable_bit: u8,
    /// Ramp rate, microvolts per microsecond; 0 = unspecified.
    pub ramp_uv_per_us: u32,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RailError {
    InvertedRange,
    StepDoesNotDivide,
    EnableBitOutOfRange,
    DuplicateEnableBit,
    ImplausibleRamp,
}

pub fn validate_rail(rail: PmicRail) -> Result<(), RailError> {
    if rail.min_uv == 0 || rail.min_uv > rail.max_uv {
        return Err(RailError::InvertedRange);
    }
    if rail.step_uv > 0 && (rail.max_uv - rail.min_uv) % rail.step_uv != 0 {
        return Err(RailError::StepDoesNotDivide);
    }
    if rail.enable_bit >= 8 {
        return Err(RailError::EnableBitOutOfRange);
    }
    // Faster than 10 mV/us is not a real PMIC ramp; it is a
    // units error in the table.
    if rail.ramp_uv_per_us > 10_000 {
        return Err(RailError::ImplausibleRamp);
    }
    Ok(())
}

/// Validate a whole table, including enable-bit uniqueness
/// across rails sharing a register.
pub fn validate_table(rails: &[PmicRail]) -> Result<(), RailError> {
    for (i, rail) in rails.iter().enumerate() {
        validate_rail(*rail)?;
        for other in &rails[..i] {
            if other.enable_reg == rail.enable_reg && other.enable_bit == rail.enable_bit {
                return Err(RailError::DuplicateEnableBit);
            }
        }
    }
    Ok(())
}

/// Ramp time for a voltage change, microseconds, rounded up.
/// `None` when the ramp rate is unspecified.
pub fn ramp_time_us(rail: PmicRail, from_uv: u32, to_uv: u32) -> Option<u32> {
    if rail.ramp_uv_per_us == 0 {
        return None;
    }
    let delta = from_uv.abs_diff(to_uv);
    Some(delta.div_ceil(rail.ramp_uv_per_us))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rail() -> PmicRail {
        PmicRail {
            min_uv: 700_000,
            max_uv: 1_100_000,
            step_uv: 25_000,
            enable_reg: 0x10,
            enable_bit: 0,
            ramp_uv_per_us: 100,
        }
    }

    #[test]
    fn table_validation() {
        assert_eq!(validate_table(&[rail()]), Ok(()));
        let mut dup = rail();
        dup.min_uv = 1_800_000;
        dup.max_uv = 1_800_000;
        dup.step_uv = 0;
        assert_eq!(
            validate_table(&[rail(), dup]),
            Err(RailError::DuplicateEnableBit)
        );
        dup.enable_bit = 1;
        assert_eq!(validate_table(&[rail(), dup]), Ok(()));
    }

    #[test]
    fn rail_validation_and_ramp() {
        let mut bad = rail();
        bad.step_uv = 30_000;
        assert_eq!(validate_rail(bad), Err(RailError::StepDoesNotDivide));
        bad = rail();
        bad.ramp_uv_per_us = 1_000_000;
        assert_eq!(validate_rail(bad), Err(RailError::ImplausibleRamp));
        assert_eq!(ramp_time_us(rail(), 700_000, 900_000), Some(2000));
        let mut fixed = rail();
        fixed.ramp_uv_per_us = 0;
        assert_eq!(ramp_time_us(fixed, 700_000, 900_000), None);
    }
}
