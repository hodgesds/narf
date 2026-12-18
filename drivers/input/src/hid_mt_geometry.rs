// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! HID multitouch geometry, inversion and scaling (Refs #2808).
//!
//! Reporting gaps include raw coordinates: no inversion for
//! panels mounted rotated/flipped, no scaling from device units
//! to the advertised ABS range, and no geometry (physical size
//! / resolution) reported with the axes. Linux hid-multitouch
//! applies class-driven inversion (`MT_QUIRK_INVERT_X/Y` style
//! transforms via `mt_touch_input_mapping` axis handling) and
//! reports ABS_MT_POSITION_X/Y with the logical min/max and
//! resolution from the descriptor's physical extents.
//!
//! This module is the transform, pure and total: a
//! [`MtGeometry`] built from descriptor facts (logical range,
//! physical size, inversion/swap flags) maps raw contact
//! coordinates into the advertised range with clamping, and
//! derives the evdev axis parameters (min, max, resolution in
//! units/mm). The report wiring slice applies it per contact;
//! the arithmetic — especially inversion around the range
//! rather than around zero — is pinned here.

/// Axis transform flags from the device class / platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AxisTransform {
    /// Mirror X within its range.
    pub invert_x: bool,
    /// Mirror Y within its range.
    pub invert_y: bool,
    /// Swap X and Y (90-degree rotated panel). Applied before
    /// inversion, matching the order a rotated+flipped panel
    /// needs.
    pub swap_xy: bool,
}

impl AxisTransform {
    /// Identity transform.
    pub const IDENTITY: Self = Self {
        invert_x: false,
        invert_y: false,
        swap_xy: false,
    };
}

/// Descriptor geometry for one MT device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MtGeometry {
    /// Logical minimum X from the descriptor.
    pub min_x: i32,
    /// Logical maximum X.
    pub max_x: i32,
    /// Logical minimum Y.
    pub min_y: i32,
    /// Logical maximum Y.
    pub max_y: i32,
    /// Physical width in millimetres, when reported.
    pub width_mm: Option<u32>,
    /// Physical height in millimetres, when reported.
    pub height_mm: Option<u32>,
    /// Axis transform to apply.
    pub transform: AxisTransform,
}

/// evdev axis parameters derived from the geometry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AxisParams {
    /// ABS minimum.
    pub min: i32,
    /// ABS maximum.
    pub max: i32,
    /// Resolution in units per millimetre; 0 when the physical
    /// size is unknown (evdev convention).
    pub resolution: i32,
}

impl MtGeometry {
    /// Whether the logical ranges are usable (max > min on
    /// both axes). A degenerate descriptor must fail probe,
    /// not divide by zero at report time.
    pub const fn is_valid(&self) -> bool {
        self.max_x > self.min_x && self.max_y > self.min_y
    }

    fn clamp(value: i32, min: i32, max: i32) -> i32 {
        value.clamp(min, max)
    }

    /// Map one raw contact into the advertised range.
    ///
    /// Order: swap (with ranges swapped to match), clamp to
    /// the axis range, then invert within the range
    /// (`min + max - value`). Clamping before inversion keeps
    /// out-of-range raw values on the correct edge after the
    /// mirror.
    pub fn map(&self, raw_x: i32, raw_y: i32) -> (i32, i32) {
        let (mut x, mut y, min_x, max_x, min_y, max_y) = if self.transform.swap_xy {
            (raw_y, raw_x, self.min_y, self.max_y, self.min_x, self.max_x)
        } else {
            (raw_x, raw_y, self.min_x, self.max_x, self.min_y, self.max_y)
        };
        x = Self::clamp(x, min_x, max_x);
        y = Self::clamp(y, min_y, max_y);
        if self.transform.invert_x {
            x = min_x + max_x - x;
        }
        if self.transform.invert_y {
            y = min_y + max_y - y;
        }
        (x, y)
    }

    /// Advertised X axis parameters (post-swap ranges).
    pub fn axis_x(&self) -> AxisParams {
        let (min, max, mm) = if self.transform.swap_xy {
            (self.min_y, self.max_y, self.height_mm)
        } else {
            (self.min_x, self.max_x, self.width_mm)
        };
        AxisParams {
            min,
            max,
            resolution: resolution(max - min, mm),
        }
    }

    /// Advertised Y axis parameters (post-swap ranges).
    pub fn axis_y(&self) -> AxisParams {
        let (min, max, mm) = if self.transform.swap_xy {
            (self.min_x, self.max_x, self.width_mm)
        } else {
            (self.min_y, self.max_y, self.height_mm)
        };
        AxisParams {
            min,
            max,
            resolution: resolution(max - min, mm),
        }
    }

    /// Scale a mapped coordinate into a target range (for
    /// consumers that want a normalised 0..=target space).
    /// Integer arithmetic with rounding; degenerate ranges
    /// return the target minimum.
    pub fn scale_to(value: i32, min: i32, max: i32, target_max: i32) -> i32 {
        if max <= min || target_max <= 0 {
            return 0;
        }
        let span = (max - min) as i64;
        let offset = (value.clamp(min, max) - min) as i64;
        ((offset * target_max as i64 + span / 2) / span) as i32
    }
}

fn resolution(span: i32, mm: Option<u32>) -> i32 {
    match mm {
        Some(mm) if mm > 0 && span > 0 => span / mm as i32,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn geometry(transform: AxisTransform) -> MtGeometry {
        MtGeometry {
            min_x: 0,
            max_x: 1000,
            min_y: 0,
            max_y: 500,
            width_mm: Some(100),
            height_mm: Some(50),
            transform,
        }
    }

    #[test]
    fn identity_map_clamps_to_range() {
        let g = geometry(AxisTransform::IDENTITY);
        assert!(g.is_valid());
        assert_eq!(g.map(250, 125), (250, 125));
        assert_eq!(g.map(-5, 9999), (0, 500));
    }

    #[test]
    fn inversion_mirrors_within_range() {
        let g = geometry(AxisTransform {
            invert_x: true,
            invert_y: true,
            swap_xy: false,
        });
        assert_eq!(g.map(0, 0), (1000, 500));
        assert_eq!(g.map(250, 125), (750, 375));
        // Out-of-range clamps first, then mirrors to the far edge.
        assert_eq!(g.map(-100, 0), (1000, 500));
    }

    #[test]
    fn inversion_with_nonzero_min() {
        let mut g = geometry(AxisTransform {
            invert_x: true,
            invert_y: false,
            swap_xy: false,
        });
        g.min_x = 100;
        g.max_x = 1100;
        assert_eq!(g.map(100, 0), (1100, 0));
        assert_eq!(g.map(600, 0), (600, 0));
    }

    #[test]
    fn swap_exchanges_axes_and_ranges() {
        let g = geometry(AxisTransform {
            invert_x: false,
            invert_y: false,
            swap_xy: true,
        });
        assert_eq!(g.map(250, 125), (125, 250));
        assert_eq!(g.axis_x().max, 500);
        assert_eq!(g.axis_y().max, 1000);
    }

    #[test]
    fn resolution_from_physical_size() {
        let g = geometry(AxisTransform::IDENTITY);
        assert_eq!(g.axis_x().resolution, 10);
        assert_eq!(g.axis_y().resolution, 10);
        let mut unknown = g;
        unknown.width_mm = None;
        assert_eq!(unknown.axis_x().resolution, 0);
        unknown.width_mm = Some(0);
        assert_eq!(unknown.axis_x().resolution, 0);
    }

    #[test]
    fn scale_to_normalises_with_rounding() {
        assert_eq!(MtGeometry::scale_to(0, 0, 1000, 100), 0);
        assert_eq!(MtGeometry::scale_to(1000, 0, 1000, 100), 100);
        assert_eq!(MtGeometry::scale_to(500, 0, 1000, 100), 50);
        assert_eq!(MtGeometry::scale_to(5, 0, 0, 100), 0);
        assert_eq!(MtGeometry::scale_to(99999, 0, 1000, 100), 100);
    }

    #[test]
    fn degenerate_geometry_is_invalid() {
        let mut g = geometry(AxisTransform::IDENTITY);
        g.max_x = g.min_x;
        assert!(!g.is_valid());
    }
}
