// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! ALPS resolution decode and coordinate scaling (Refs #2826).
//!
//! hw_init resolution execution remains: ALPS devices report
//! their X/Y resolution in the model table / OTP block in
//! counts-per-millimetre encodings that differ by protocol
//! version, and the absolute coordinate range the device
//! reports must be scaled to the evdev ABS range with the
//! resolution advertised alongside — otherwise libinput's
//! speed/palm heuristics work from wrong physical sizes and
//! the pad feels wrong even though positions are "correct".
//!
//! This module decodes the resolution encodings, derives the
//! evdev axis parameters, and scales raw absolute coordinates
//! into the advertised range. Pure integer arithmetic with
//! the rounding rules pinned in tests.

/// ALPS protocol version families.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AlpsProto {
    /// V1/V2: resolution from model table only.
    Legacy,
    /// V3: OTP resolution bytes, counts/mm direct.
    V3,
    /// V4+: OTP resolution, encoded as counts per inch / 10.
    V4Plus,
}

/// Decoded resolution in counts per millimetre.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlpsResolution {
    /// X resolution, counts/mm.
    pub x_per_mm: u32,
    /// Y resolution, counts/mm.
    pub y_per_mm: u32,
}

/// Fallback resolution when neither model table nor OTP
/// provides one (Linux uses a conservative default rather
/// than reporting zero, which breaks libinput heuristics).
pub const ALPS_DEFAULT_RESOLUTION_PER_MM: u32 = 40;

/// Decode resolution from OTP bytes per protocol version.
///
/// V3 stores counts/mm directly. V4+ stores counts-per-inch
/// divided by 10, so counts/mm = raw * 10 / 25.4, computed as
/// `raw * 100 / 254` to stay integral. Legacy devices have no
/// OTP resolution; the model-table value (or default) stands.
pub fn decode_resolution(
    proto: AlpsProto,
    otp_x: Option<u8>,
    otp_y: Option<u8>,
    model_table: Option<AlpsResolution>,
) -> AlpsResolution {
    let from_otp = match (proto, otp_x, otp_y) {
        (AlpsProto::V3, Some(x), Some(y)) if x > 0 && y > 0 => Some(AlpsResolution {
            x_per_mm: x as u32,
            y_per_mm: y as u32,
        }),
        (AlpsProto::V4Plus, Some(x), Some(y)) if x > 0 && y > 0 => Some(AlpsResolution {
            x_per_mm: (x as u32 * 100) / 254,
            y_per_mm: (y as u32 * 100) / 254,
        }),
        _ => None,
    };
    from_otp
        .filter(|r| r.x_per_mm > 0 && r.y_per_mm > 0)
        .or(model_table)
        .unwrap_or(AlpsResolution {
            x_per_mm: ALPS_DEFAULT_RESOLUTION_PER_MM,
            y_per_mm: ALPS_DEFAULT_RESOLUTION_PER_MM,
        })
}

/// evdev axis parameters for one axis.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlpsAxis {
    /// ABS minimum (always 0 for ALPS absolute mode).
    pub min: i32,
    /// ABS maximum in device counts.
    pub max: i32,
    /// Resolution, counts/mm.
    pub resolution: i32,
    /// Physical size in mm derived from range/resolution.
    pub size_mm: u32,
}

/// Derive axis parameters from the device coordinate maximum
/// and resolution.
pub const fn axis_params(max_counts: u32, per_mm: u32) -> AlpsAxis {
    AlpsAxis {
        min: 0,
        max: max_counts as i32,
        resolution: per_mm as i32,
        size_mm: if per_mm > 0 { max_counts / per_mm } else { 0 },
    }
}

/// Scale a raw coordinate from the device range into a target
/// range with rounding, clamped. Used when a consumer wants a
/// normalised space; identity when ranges match.
pub fn scale_coordinate(raw: i32, device_max: i32, target_max: i32) -> i32 {
    if device_max <= 0 || target_max <= 0 {
        return 0;
    }
    let clamped = raw.clamp(0, device_max) as i64;
    ((clamped * target_max as i64 + device_max as i64 / 2) / device_max as i64) as i32
}

/// Convert a physical distance in mm to device counts at this
/// resolution (for palm/threshold distances specified in mm).
pub const fn mm_to_counts(mm: u32, per_mm: u32) -> u32 {
    mm.saturating_mul(per_mm)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v3_resolution_is_direct_counts_per_mm() {
        let res = decode_resolution(AlpsProto::V3, Some(60), Some(60), None);
        assert_eq!(res.x_per_mm, 60);
        assert_eq!(res.y_per_mm, 60);
    }

    #[test]
    fn v4_resolution_converts_from_cpi_tenths() {
        // 254 raw = 2540 cpi = 100 counts/mm.
        let res = decode_resolution(AlpsProto::V4Plus, Some(254), Some(127), None);
        assert_eq!(res.x_per_mm, 100);
        assert_eq!(res.y_per_mm, 50);
    }

    #[test]
    fn legacy_and_missing_otp_fall_back() {
        let model = AlpsResolution {
            x_per_mm: 32,
            y_per_mm: 32,
        };
        assert_eq!(
            decode_resolution(AlpsProto::Legacy, Some(60), Some(60), Some(model)),
            model
        );
        assert_eq!(
            decode_resolution(AlpsProto::V3, None, None, Some(model)),
            model
        );
        let default = decode_resolution(AlpsProto::V3, Some(0), Some(0), None);
        assert_eq!(default.x_per_mm, ALPS_DEFAULT_RESOLUTION_PER_MM);
    }

    #[test]
    fn axis_params_derive_physical_size() {
        let axis = axis_params(6000, 60);
        assert_eq!(axis.min, 0);
        assert_eq!(axis.max, 6000);
        assert_eq!(axis.resolution, 60);
        assert_eq!(axis.size_mm, 100);
        assert_eq!(axis_params(6000, 0).size_mm, 0);
    }

    #[test]
    fn scaling_clamps_and_rounds() {
        assert_eq!(scale_coordinate(0, 6000, 1000), 0);
        assert_eq!(scale_coordinate(6000, 6000, 1000), 1000);
        assert_eq!(scale_coordinate(3000, 6000, 1000), 500);
        assert_eq!(scale_coordinate(-10, 6000, 1000), 0);
        assert_eq!(scale_coordinate(99999, 6000, 1000), 1000);
        assert_eq!(scale_coordinate(5, 0, 1000), 0);
    }

    #[test]
    fn mm_to_counts_saturates() {
        assert_eq!(mm_to_counts(10, 60), 600);
        assert_eq!(mm_to_counts(u32::MAX, 60), u32::MAX);
    }
}
