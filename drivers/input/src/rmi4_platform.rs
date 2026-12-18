// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Per-model / per-platform RMI4 configuration (issue #2780).
//!
//! Daniel's call (2026-12-11): DT/ACPI properties, not a static
//! product-ID table. The property names and semantics are Linux's
//! — the `syna,rmi4` devicetree binding
//! (`Documentation/devicetree/bindings/input/syna,rmi4.yaml`) plus
//! the generic touchscreen properties it references — read the
//! way Linux's rmi4 core reads them (`rmi_driver_of_probe`,
//! `rmi_f01_of_probe`, `rmi_2d_sensor_of_probe` in
//! `drivers/input/rmi4/`). Linux has no ACPI-specific rmi4
//! property set: on ACPI the same names arrive through the
//! unified device-property layer (`_DSD`, `drivers/base/property.c`),
//! so one reader serves both firmware kinds.
//!
//! Shape: a [`RmiPropertySource`] is one firmware node (the DT
//! device node, its `rmi4-f01@1` / `rmi4-f11@11` / `rmi4-f12@12`
//! children, or the ACPI device node carrying `_DSD`). The input
//! crate has no fwnode backend of its own yet, so the transports
//! that own a firmware node hand the reader in; until a transport
//! does, [`RmiDevicePlatformData::laptop_default`] is what every
//! bound device runs on — exactly the platform data Linux's
//! laptop transports synthesise (`hid-rmi`'s `rmi_hid_pdata`,
//! the PS/2 InterTouch companion in `synaptics.c`).
//!
//! What Linux does NOT expose as a property, and this module
//! therefore does not invent a name for: `kernel_tracking` /
//! `dmax`, `dribble`, `palm_detect`, `topbuttonpad`, and the
//! F$30 `gpio_data` (`buttonpad` / `trackstick_buttons` /
//! `disable`) exist only in `struct rmi_2d_sensor_platform_data`
//! / `struct rmi_gpio_data` (`include/linux/rmi.h`), set by
//! transport drivers in C. They are fields here too — the
//! surface exists and a transport can set them the way Linux's
//! transports do — but no firmware property drives them, in
//! Linux or here. Their consumers (kernel slot tracking, the
//! F$11/F$12 dribble and palm register deltas, top-button and
//! buttonpad button projection) are the named remainder of
//! #2780; see the PR body.

/// One firmware property value, as a node reader reports it.
///
/// DT booleans are valueless (presence is the value); ACPI
/// `_DSD` booleans are integers. Both shapes are accepted for
/// boolean properties (see [`read_bool`]); a boolean shape
/// where a `u32` is required is malformed, as is any value the
/// firmware reader could not decode ([`RmiProperty::Malformed`],
/// e.g. a DT property whose length is not a multiple of 4, or
/// an `_DSD` entry of the wrong type).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RmiProperty {
    /// Present with no value (DT) or an explicit boolean.
    Bool(bool),
    /// A single `u32` cell / integer.
    U32(u32),
    /// Present but undecodable as either shape.
    Malformed,
}

/// One firmware node's properties — Linux's `dev->of_node` /
/// fwnode handle, narrowed to what the rmi4 readers consume.
pub trait RmiPropertySource {
    /// Look up `name`: `None` when the node has no such
    /// property (Linux: the `rmi_of_property_read_u32` absent
    /// case, which leaves the platform-data default in place).
    fn lookup(&self, name: &str) -> Option<RmiProperty>;
}

/// A node with no properties — every lookup is absent. The
/// ACPI laptop case today: no `_DSD` reader is wired to the
/// RMI transports yet, so they bind on the laptop default.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct NoProperties;

impl RmiPropertySource for NoProperties {
    fn lookup(&self, _name: &str) -> Option<RmiProperty> {
        None
    }
}

/// A property table as a source: the shape a DT/`_DSD` reader
/// reduces to, and the fixture shape the tests drive.
impl RmiPropertySource for &[(&str, RmiProperty)] {
    fn lookup(&self, name: &str) -> Option<RmiProperty> {
        self.iter().find(|(n, _)| *n == name).map(|(_, v)| *v)
    }
}

/// Why a property set was rejected. Linux fails the function
/// probe on a malformed property (`rmi_2d_sensor_of_probe`
/// propagates the `rmi_of_property_read_u32` error); NARF
/// surfaces the same refusal to the caller instead of silently
/// binding on defaults the firmware tried to override.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RmiPlatformError {
    /// Present but not decodable in the required shape.
    Malformed(&'static str),
    /// Decodable but outside the binding's value range
    /// (`syna,sensor-type` enum, `syna,nosleep-mode` enum, or a
    /// value that does not fit the signed platform-data field).
    InvalidValue(&'static str),
}

fn read_bool(
    src: &dyn RmiPropertySource,
    name: &'static str,
) -> Result<Option<bool>, RmiPlatformError> {
    match src.lookup(name) {
        None => Ok(None),
        // DT: presence is true. An explicit false only arises
        // from a reader that decoded a value; honour it.
        Some(RmiProperty::Bool(b)) => Ok(Some(b)),
        // ACPI `_DSD` booleans are integers.
        Some(RmiProperty::U32(v)) => Ok(Some(v != 0)),
        Some(RmiProperty::Malformed) => Err(RmiPlatformError::Malformed(name)),
    }
}

fn read_u32(
    src: &dyn RmiPropertySource,
    name: &'static str,
) -> Result<Option<u32>, RmiPlatformError> {
    match src.lookup(name) {
        None => Ok(None),
        Some(RmiProperty::U32(v)) => Ok(Some(v)),
        Some(RmiProperty::Bool(_)) | Some(RmiProperty::Malformed) => {
            Err(RmiPlatformError::Malformed(name))
        }
    }
}

/// A `u32` property landing in a signed platform-data field
/// (Linux `struct rmi_2d_axis_alignment` uses `int`): a value
/// past `i32::MAX` is invalid, not wrapped.
fn read_i32(
    src: &dyn RmiPropertySource,
    name: &'static str,
) -> Result<Option<i32>, RmiPlatformError> {
    match read_u32(src, name)? {
        None => Ok(None),
        Some(v) => i32::try_from(v)
            .map(Some)
            .map_err(|_| RmiPlatformError::InvalidValue(name)),
    }
}

/// Axis alignment — Linux `struct rmi_2d_axis_alignment`
/// (`include/linux/rmi.h`), applied by
/// `rmi_2d_sensor_abs_process` (`rmi_2d_sensor.c`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct RmiAxisAlign {
    /// `touchscreen-swapped-x-y`.
    pub swap_axes: bool,
    /// `touchscreen-inverted-x`.
    pub flip_x: bool,
    /// `touchscreen-inverted-y`. The laptop transports set
    /// this in platform data (issue #2789); a DT node sets it
    /// with the property.
    pub flip_y: bool,
    /// `syna,clip-x-low` / `syna,clip-y-low`: minimum X/Y.
    pub clip_x_low: i32,
    pub clip_y_low: i32,
    /// `syna,clip-x-high` / `syna,clip-y-high`: maximum X/Y;
    /// 0 means no clip (Linux tests the value before applying).
    pub clip_x_high: i32,
    pub clip_y_high: i32,
    /// `syna,offset-x` / `syna,offset-y`: added after clipping.
    pub offset_x: i32,
    pub offset_y: i32,
    /// `syna,delta-x-threshold` / `syna,delta-y-threshold`:
    /// reduced-reporting interrupt thresholds. Carried for the
    /// F$11 control-register delta (remainder); no consumer yet.
    pub delta_x_threshold: i32,
    pub delta_y_threshold: i32,
}

impl RmiAxisAlign {
    /// Linux `rmi_2d_sensor_abs_process` order: flip against
    /// the sensor maxima, swap, clip low, clip high (when
    /// set), then offset.
    pub fn apply(&self, mut x: i32, mut y: i32, max_x: i32, max_y: i32) -> (i32, i32) {
        if self.flip_x {
            x = max_x - x;
        }
        if self.flip_y {
            y = max_y - y;
        }
        if self.swap_axes {
            core::mem::swap(&mut x, &mut y);
        }
        x = x.max(self.clip_x_low);
        y = y.max(self.clip_y_low);
        if self.clip_x_high != 0 {
            x = x.min(self.clip_x_high);
        }
        if self.clip_y_high != 0 {
            y = y.min(self.clip_y_high);
        }
        (x + self.offset_x, y + self.offset_y)
    }

    /// The axis ranges aligned coordinates land in, for the
    /// pump bounds: clip window (or the sensor maxima) shifted
    /// by the offsets, with the maxima swapped when the axes
    /// are. The all-default alignment yields `0..=max` — the
    /// pre-#2780 bounds.
    pub fn bounds(&self, max_x: i32, max_y: i32) -> (i32, i32, i32, i32) {
        let (max_x, max_y) = if self.swap_axes {
            (max_y, max_x)
        } else {
            (max_x, max_y)
        };
        let x_max = if self.clip_x_high != 0 {
            self.clip_x_high
        } else {
            max_x
        };
        let y_max = if self.clip_y_high != 0 {
            self.clip_y_high
        } else {
            max_y
        };
        (
            self.clip_x_low + self.offset_x,
            x_max + self.offset_x,
            self.clip_y_low + self.offset_y,
            y_max + self.offset_y,
        )
    }
}

/// Sensor type — Linux `enum rmi_sensor_type`, from
/// `syna,sensor-type` (binding enum: 1 touchscreen, 2
/// touchpad). Absent means `rmi_sensor_default`: determine
/// from the device.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum RmiSensorType {
    #[default]
    Default,
    Touchscreen,
    Touchpad,
}

/// Tri-state register override — Linux's `dribble` /
/// `palm_detect` platform-data `int`s (`RMI_REG_STATE_*`):
/// leave the firmware default, force on, or force off. No
/// firmware property drives these in Linux; transport-set only.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum RmiRegState {
    #[default]
    Default,
    On,
    Off,
}

/// `syna,disable-report-mask` bit: force absolute reporting
/// off even when the firmware supports it (Linux
/// `RMI_F11_DISABLE_ABS_REPORT`, `include/linux/rmi.h`).
pub const RMI_DISABLE_ABS_REPORT: u32 = 1 << 0;

/// Physical size of one axis in mm from electrode pitch
/// (micrometres) × receiver count (#2780), rounded to nearest.
/// `None` when either input is missing/zero or the result
/// rounds to zero — an unset size stays unset.
pub fn derive_physical_mm(pitch_um: Option<u32>, receivers: Option<u32>) -> Option<i32> {
    let pitch = u64::from(pitch_um?);
    let count = u64::from(receivers?);
    if pitch == 0 || count == 0 {
        return None;
    }
    let mm = (pitch * count + 500) / 1000;
    if mm == 0 || mm > i32::MAX as u64 {
        return None;
    }
    Some(mm as i32)
}

/// 2D-sensor platform data — Linux
/// `struct rmi_2d_sensor_platform_data`, filled by
/// `rmi_2d_sensor_of_probe` from the `rmi4-f11@11` /
/// `rmi4-f12@12` child node (or the ACPI `_DSD`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Rmi2dSensorPlatformData {
    pub axis_align: RmiAxisAlign,
    pub sensor_type: RmiSensorType,
    /// `touchscreen-x-mm` / `touchscreen-y-mm`: physical size;
    /// 0 when unset (Linux then derives it from the F$12 pitch
    /// / DPM resolution — see `with_derived_size`; decoding
    /// the pitch registers is remainder).
    pub x_mm: i32,
    pub y_mm: i32,
    /// `syna,disable-report-mask`.
    pub disable_report_mask: u32,
    /// `syna,rezero-wait-ms`: wait after a rezero command.
    /// `None` when unset (Linux `rezero_wait` 0).
    pub rezero_wait_ms: Option<u32>,
    // ── Platform-data-only in Linux (no property name) ──────
    /// Top-button pad (Lenovo 40-series). Transport-set only.
    pub topbuttonpad: bool,
    /// Kernel slot tracking (`input_mt_assign_slots`).
    /// Transport-set only; consumer is remainder.
    pub kernel_tracking: bool,
    /// Kernel-tracking match distance in sensor units
    /// (Linux default when tracking is on: 10 mm worth,
    /// computed in `rmi_2d_sensor_configure_input`).
    /// Transport-set only.
    pub dmax: i32,
    /// Dribble override. Transport-set only; the F$12
    /// control-20 delta is remainder.
    pub dribble: RmiRegState,
    /// Palm-detect override. Transport-set only; the F$11
    /// control delta is remainder.
    pub palm_detect: RmiRegState,
}

impl Rmi2dSensorPlatformData {
    /// Read the sensor child node's properties over `base`
    /// (absent properties keep the base value — Linux starts
    /// from the transport's platform data the same way).
    pub fn from_properties(
        src: &dyn RmiPropertySource,
        base: Self,
    ) -> Result<Self, RmiPlatformError> {
        let mut out = base;
        let a = &mut out.axis_align;
        if let Some(v) = read_bool(src, "touchscreen-swapped-x-y")? {
            a.swap_axes = v;
        }
        if let Some(v) = read_bool(src, "touchscreen-inverted-x")? {
            a.flip_x = v;
        }
        if let Some(v) = read_bool(src, "touchscreen-inverted-y")? {
            a.flip_y = v;
        }
        if let Some(v) = read_i32(src, "syna,clip-x-low")? {
            a.clip_x_low = v;
        }
        if let Some(v) = read_i32(src, "syna,clip-y-low")? {
            a.clip_y_low = v;
        }
        if let Some(v) = read_i32(src, "syna,clip-x-high")? {
            a.clip_x_high = v;
        }
        if let Some(v) = read_i32(src, "syna,clip-y-high")? {
            a.clip_y_high = v;
        }
        if let Some(v) = read_i32(src, "syna,offset-x")? {
            a.offset_x = v;
        }
        if let Some(v) = read_i32(src, "syna,offset-y")? {
            a.offset_y = v;
        }
        if let Some(v) = read_i32(src, "syna,delta-x-threshold")? {
            a.delta_x_threshold = v;
        }
        if let Some(v) = read_i32(src, "syna,delta-y-threshold")? {
            a.delta_y_threshold = v;
        }
        if let Some(v) = read_u32(src, "syna,sensor-type")? {
            out.sensor_type = match v {
                1 => RmiSensorType::Touchscreen,
                2 => RmiSensorType::Touchpad,
                _ => return Err(RmiPlatformError::InvalidValue("syna,sensor-type")),
            };
        }
        if let Some(v) = read_i32(src, "touchscreen-x-mm")? {
            out.x_mm = v;
        }
        if let Some(v) = read_i32(src, "touchscreen-y-mm")? {
            out.y_mm = v;
        }
        if let Some(v) = read_u32(src, "syna,disable-report-mask")? {
            out.disable_report_mask = v;
        }
        if let Some(v) = read_u32(src, "syna,rezero-wait-ms")? {
            out.rezero_wait_ms = Some(v);
        }
        Ok(out)
    }

    /// Absolute reporting is not forced off by the mask
    /// (Linux `rmi_f11_initialize`: `report_abs = has_abs &&
    /// !(disable_report_mask & RMI_F11_DISABLE_ABS_REPORT)`).
    pub fn report_abs_allowed(&self) -> bool {
        self.disable_report_mask & RMI_DISABLE_ABS_REPORT == 0
    }

    /// ABS resolution in units/mm per axis (Linux
    /// `rmi_2d_sensor_configure_input`: `max / mm`), `None`
    /// per axis when the physical size is unset. The evdev
    /// caps do not carry resolution yet (remainder); this is
    /// the value they will publish.
    pub fn resolution(&self, max_x: i32, max_y: i32) -> (Option<i32>, Option<i32>) {
        let res = |max: i32, mm: i32| (mm > 0).then(|| max / mm);
        (res(max_x, self.x_mm), res(max_y, self.y_mm))
    }

    /// Fill unset physical size from sensor geometry (#2780):
    /// Linux derives `x_mm`/`y_mm` from the F$12 pitch and
    /// receiver counts when firmware gives no
    /// `touchscreen-*-mm` (`rmi_f12.c`). Pitch units are not
    /// decoded in tree yet, so the caller supplies pitch in
    /// micrometres explicitly — the unit contract is in the
    /// parameter name, not invented from a register layout.
    /// Only unset (<= 0) axes are filled; a firmware-provided
    /// size always wins. Axes whose geometry is missing stay
    /// unset (`resolution` then reports `None`, never a
    /// fabricated size).
    pub fn with_derived_size(
        mut self,
        x_pitch_um: Option<u32>,
        x_receivers: Option<u32>,
        y_pitch_um: Option<u32>,
        y_receivers: Option<u32>,
    ) -> Self {
        if self.x_mm <= 0 {
            if let Some(mm) = derive_physical_mm(x_pitch_um, x_receivers) {
                self.x_mm = mm;
            }
        }
        if self.y_mm <= 0 {
            if let Some(mm) = derive_physical_mm(y_pitch_um, y_receivers) {
                self.y_mm = mm;
            }
        }
        self
    }

    /// Kernel-tracking match distance in sensor units
    /// (issue #2780): `None` when kernel tracking is off
    /// (the consumer must not slot-track at all), the
    /// explicit platform `dmax` when set, otherwise
    /// Linux's default of 10 mm worth of sensor units
    /// (`rmi_2d_sensor_configure_input`) from the X
    /// resolution. No physical size means no default —
    /// `None`, never an invented distance.
    pub fn kernel_tracking_dmax(&self, max_x: i32, max_y: i32) -> Option<i32> {
        if !self.kernel_tracking {
            return None;
        }
        if self.dmax > 0 {
            return Some(self.dmax);
        }
        self.resolution(max_x, max_y).0.map(|res_x| res_x * 10)
    }
}

/// F$01 platform data — the `rmi4-f01@1` child node's
/// properties (Linux `rmi_f01_of_probe`). The register deltas
/// these drive (doze interval / holdoff, wakeup threshold,
/// NOSLEEP) are remainder; the values are carried here so the
/// config path has them.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct RmiF01PlatformData {
    /// `syna,nosleep-mode`: 0 leave default, 1 allow sleep,
    /// 2 disable sleep (binding enum [0, 1, 2]).
    pub nosleep_mode: Option<u8>,
    /// `syna,wakeup-threshold`.
    pub wakeup_threshold: Option<u32>,
    /// `syna,doze-holdoff-ms`.
    pub doze_holdoff_ms: Option<u32>,
    /// `syna,doze-interval-ms`.
    pub doze_interval_ms: Option<u32>,
}

impl RmiF01PlatformData {
    pub fn from_properties(
        src: &dyn RmiPropertySource,
        base: Self,
    ) -> Result<Self, RmiPlatformError> {
        let mut out = base;
        if let Some(v) = read_u32(src, "syna,nosleep-mode")? {
            out.nosleep_mode = Some(match v {
                0..=2 => v as u8,
                _ => return Err(RmiPlatformError::InvalidValue("syna,nosleep-mode")),
            });
        }
        if let Some(v) = read_u32(src, "syna,wakeup-threshold")? {
            out.wakeup_threshold = Some(v);
        }
        if let Some(v) = read_u32(src, "syna,doze-holdoff-ms")? {
            out.doze_holdoff_ms = Some(v);
        }
        if let Some(v) = read_u32(src, "syna,doze-interval-ms")? {
            out.doze_interval_ms = Some(v);
        }
        Ok(out)
    }
}

/// F$30 GPIO platform data — Linux `struct rmi_gpio_data`.
/// Platform-data-only in Linux (no binding properties for the
/// F$30 child node); transport-set only, consumers remainder.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct RmiGpioPlatformData {
    /// Buttonpad: enable only the first actual button found.
    pub buttonpad: bool,
    /// Buttons belong to a trackstick, not the pad.
    pub trackstick_buttons: bool,
    /// Do not report F$30 buttons at all.
    pub disable: bool,
}

/// Whole-device platform data — Linux
/// `struct rmi_device_platform_data`: the device node's
/// properties plus the per-function child nodes'.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct RmiDevicePlatformData {
    /// `syna,reset-delay-ms` (device node): wait after reset.
    /// `None` keeps the core default
    /// (`RMI_DEFAULT_RESET_DELAY_MS`).
    pub reset_delay_ms: Option<u32>,
    /// `syna,startup-delay-ms` (device node): wait after
    /// power-on. No consumer yet (no power sequencing in the
    /// transports); carried for the config path.
    pub startup_delay_ms: Option<u32>,
    pub f01: RmiF01PlatformData,
    pub sensor: Rmi2dSensorPlatformData,
    pub gpio: RmiGpioPlatformData,
}

impl RmiDevicePlatformData {
    /// What Linux's laptop transports synthesise when there is
    /// no firmware description: `flip_y` set (`rmi_hid_pdata`,
    /// InterTouch), everything else default. This preserves
    /// the pre-#2780 behaviour of every bound device.
    pub fn laptop_default() -> Self {
        Self {
            sensor: Rmi2dSensorPlatformData {
                axis_align: RmiAxisAlign {
                    flip_y: true,
                    ..RmiAxisAlign::default()
                },
                ..Rmi2dSensorPlatformData::default()
            },
            ..Self::default()
        }
    }

    /// Read all three nodes over `base`: the device node
    /// (`syna,reset-delay-ms`, `syna,startup-delay-ms`), the
    /// F$01 child, and the F$11/F$12 sensor child — Linux's
    /// `rmi_driver_of_probe` + per-function `*_of_probe`
    /// split. A malformed or out-of-range property anywhere
    /// rejects the whole set (Linux fails that function
    /// probe; the caller decides whether to bind on `base`).
    pub fn from_properties(
        device: &dyn RmiPropertySource,
        f01: &dyn RmiPropertySource,
        sensor: &dyn RmiPropertySource,
        base: Self,
    ) -> Result<Self, RmiPlatformError> {
        let mut out = base;
        if let Some(v) = read_u32(device, "syna,reset-delay-ms")? {
            out.reset_delay_ms = Some(v);
        }
        if let Some(v) = read_u32(device, "syna,startup-delay-ms")? {
            out.startup_delay_ms = Some(v);
        }
        out.f01 = RmiF01PlatformData::from_properties(f01, out.f01)?;
        out.sensor = Rmi2dSensorPlatformData::from_properties(sensor, out.sensor)?;
        Ok(out)
    }

    /// The ACPI shape: one `_DSD` on the device node carries
    /// every property (Linux's unified property layer does not
    /// distinguish the child nodes there).
    pub fn from_single_source(
        src: &dyn RmiPropertySource,
        base: Self,
    ) -> Result<Self, RmiPlatformError> {
        Self::from_properties(src, src, src, base)
    }

    /// Reset wait the transport should use: the property when
    /// set, else `default_ms` (the core's
    /// `RMI_DEFAULT_RESET_DELAY_MS`).
    pub fn reset_delay_or(&self, default_ms: u64) -> u64 {
        self.reset_delay_ms.map(u64::from).unwrap_or(default_ms)
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod derived_size_tests {
    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::*;

    fn smoke_rmi_derived_physical_size() -> TestResult {
        // 4.5 mm pitch x 24 receivers = 108 mm.
        if derive_physical_mm(Some(4500), Some(24)) != Some(108) {
            return TestResult::Fail("pitch x receivers derivation drift");
        }
        // Missing/zero geometry stays unset.
        if derive_physical_mm(None, Some(24)).is_some()
            || derive_physical_mm(Some(4500), None).is_some()
            || derive_physical_mm(Some(0), Some(24)).is_some()
            || derive_physical_mm(Some(10), Some(1)).is_some()
        {
            return TestResult::Fail("missing geometry must stay unset");
        }
        // Firmware size wins; only unset axes fill.
        let data = Rmi2dSensorPlatformData {
            x_mm: 100,
            ..Default::default()
        }
        .with_derived_size(Some(4500), Some(24), Some(4500), Some(16));
        if data.x_mm != 100 || data.y_mm != 72 {
            return TestResult::Fail("derived size must fill unset axes only");
        }
        TestResult::Pass
    }
    kernel_test_in!("input/rmi4-platform", smoke_rmi_derived_physical_size);
}
