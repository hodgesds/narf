// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! HID sensor publication — the consumption surface for decoded HID
//! sensor readings (issue #773).
//!
//! ## The gap this closes
//!
//! The decode half of HID sensors is complete: `hid_sensor` decodes
//! reports from every live transport (Intel ISH, AMD SFH, and — with
//! this lane — HID-over-I2C hubs), but the decoded `SensorEvent`s
//! dead-ended in the crate-private event ring, whose only consumers
//! were tests. Nothing a user could read — no sysfs node, no in-kernel
//! API — exposed a single accelerometer, gyroscope, or ambient-light
//! reading.
//!
//! This module is the ONE publication path all producers feed:
//!
//! - **Producers** (`intel_ish`, `amd_sfh`, the I2C-HID pump in
//!   `i2c_hid_bind`) call [`register_sensor`] when a sensor collection
//!   is probed and [`publish`] for every decoded, unit-rescaled
//!   reading.
//! - **Userspace** reads `/sys/class/iio/iio:device<N>/` — an
//!   IIO-compatible layout (below).
//! - **In-kernel consumers** use [`sensors`] / [`latest`] /
//!   [`latest_of_kind`].
//! - The legacy `hid_sensor` event ring keeps being fed from
//!   [`publish`], so existing ring consumers are unaffected.
//!
//! ## Userspace layout (IIO-compatible)
//!
//! Linux exposes HID sensors through IIO (`drivers/iio/*/hid-sensor-*`):
//! one `iio:device<N>` per sensor with a `name` attribute and
//! per-channel `<channel>_raw` / `<channel>_scale` attributes, where
//! `SI value = raw × scale`. NARF's sysfs exposes classes under
//! `/sys/class/<class>/` (see the hwmon and backlight bridges), so the
//! devices live at `/sys/class/iio/iio:device<N>/`, with a symlink at
//! Linux's `/sys/bus/iio/devices/iio:device<N>` so iio-sensor-proxy
//! style consumers find them at the ABI path; the device names,
//! attribute names, and
//! scale semantics are the IIO ABI's
//! (`Documentation/ABI/testing/sysfs-bus-iio`). The class directory is
//! created lazily at the first registration: a machine with no sensor
//! hub has no `/sys/class/iio`, and no initcall is spent on it.
//!
//! Per-kind mapping (names and channel types from the Linux
//! `hid-sensor-*` IIO drivers; scales derived from the `SensorEvent`
//! unit contract in `hid_sensor`):
//!
//! | Kind            | `name`      | Channels (prefix)     | raw unit   | scale → SI unit        |
//! |-----------------|-------------|-----------------------|------------|------------------------|
//! | Accelerometer3D | `accel_3d`  | `in_accel_{x,y,z}`    | milli-g    | 0.00980665 → m/s²      |
//! | Gyrometer3D     | `gyro_3d`   | `in_anglvel_{x,y,z}`  | milli-dps  | π/180000 → rad/s       |
//! | Magnetometer3D  | `magn_3d`   | `in_magn_{x,y,z}`     | µT         | 0.01 → gauss           |
//! | AmbientLight    | `als`       | `in_illuminance`      | lux        | 1 → lux                |
//! | Proximity       | `prox`      | `in_proximity`        | mm         | 0.001 → m              |
//! | Inclinometer    | `incli_3d`  | `in_incli_{x,y,z}`    | milli-deg  | 0.001 → deg            |
//!
//! Gyro scale: 1 milli-dps = (π/180)/1000 rad/s =
//! 0.000017453292519943295 rad/s. Accel scale: 1 milli-g =
//! 9.80665/1000 m/s². Magnetometer: 1 µT = 0.01 gauss.
//!
//! A registered sensor that has not published yet shows its `name`
//! and `*_scale` attributes immediately (they exist from probe, as in
//! IIO), while its `*_raw` attributes read as the empty string until
//! the first reading lands — there is no fabricated zero sample.
//! Per-channel `*_input` attributes carry the processed SI value
//! (`(raw + offset) * scale`, offset 0) for consumers that do not
//! apply scale themselves; they follow the same empty-until-first-
//! reading rule.
//!
//! `sampling_frequency` (Hz) is writable on transports that can
//! programme the report interval (SFH, ISH): the store queues a
//! pending interval the producer pump drains into its existing
//! feature-report path (`take_pending_interval`); stores on other
//! transports refuse rather than claim an unprogrammed rate, and
//! the show side is empty until userspace sets a rate.
//!
//! Buffered capture: `scan_elements/in_<chan>_en` + `_index`/`_type`,
//! `buffer/enable`, `buffer/length` and `trigger/current_trigger`
//! are published per device (#4114), backed by the generic IIO
//! core registry (`crate::iio_core`); enabling requires a trigger
//! and a non-empty scan mask, as Linux requires. The proximity
//! `present` flag stays unpublished (IIO proximity channels carry
//! distance only).
//!
//! ## Consumption split
//!
//! Policy consumers — screen rotation, adaptive brightness — are
//! userspace policy on Linux too (iio-sensor-proxy → compositor), and
//! they are here: they read this sysfs surface. What the kernel owes
//! them is exactly this publication layer plus the typed in-kernel
//! read API above for future kernel-side consumers; no in-kernel
//! rotation/brightness policy is implemented, by the same split.
//!
//! ## Sources
//!
//! - **HID Sensor Usages**, USB-IF, 2017 — sensor kinds and units.
//! - **HID Usage Tables 1.4**, USB-IF, §17 (Sensors page 0x20).
//! - Linux **IIO ABI**, `Documentation/ABI/testing/sysfs-bus-iio`;
//!   `drivers/iio/accel/hid-sensor-accel-3d.c`,
//!   `drivers/iio/gyro/hid-sensor-gyro-3d.c`,
//!   `drivers/iio/magnetometer/hid-sensor-magn-3d.c`,
//!   `drivers/iio/light/hid-sensor-als.c`,
//!   `drivers/iio/proximity/hid-sensor-prox.c`,
//!   `drivers/iio/orientation/hid-sensor-incl-3d.c` — device names,
//!   channel types, and scale conventions.

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;

use core::sync::atomic::{AtomicBool, Ordering};

use narf_filesystem::sysfs::{
    class_device_register, class_register, get_or_create_child, get_root, kobject_add_attr,
    kobject_add_writable_attr,
};
use narf_lib::sync::{IrqSafeSpinLock, SharedRegistryLock};

use crate::hid_sensor::{self, HidSensorKind, SensorEvent};
use narf_lib::tcb_arena::TcbArc;

/// Which transport produced a published sensor.
///
/// Part of a sensor's registry identity: the same kind arriving over
/// two transports (a convertible's ISH accelerometer vs. an SFH one)
/// is two published devices, never an alias.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SensorSource {
    /// HID-over-I2C sensor hub (the `i2c_hid_bind` pump).
    I2cHid,
    /// Intel Integrated Sensor Hub (`intel_ish`).
    IntelIsh,
    /// AMD Sensor Fusion Hub / MP2 (`amd_sfh`).
    AmdSfh,
}

impl SensorSource {
    /// Short stable tag for the source transport.
    pub fn as_str(&self) -> &'static str {
        match self {
            SensorSource::I2cHid => "i2c-hid",
            SensorSource::IntelIsh => "intel-ish",
            SensorSource::AmdSfh => "amd-sfh",
        }
    }
}

/// Registry index of a published sensor.
///
/// Assigned in registration (probe) order and never reused within a
/// boot; the sysfs node is `iio:device<id>`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SensorId(pub u32);

/// Static identity of one published sensor, for in-kernel consumers.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SensorInfo {
    /// Registry id (and `iio:device<N>` index).
    pub id: SensorId,
    /// Producing transport.
    pub source: SensorSource,
    /// Producer-local device key (ISH HID device id, SFH sensor id,
    /// or the I2C-HID pump's per-device index).
    pub device_key: u32,
    /// Sensor kind.
    pub kind: HidSensorKind,
}

/// One registered sensor: identity plus its latest reading.
pub struct PublishedSensor {
    id: SensorId,
    source: SensorSource,
    device_key: u32,
    kind: HidSensorKind,
    latest: IrqSafeSpinLock<Option<SensorEvent>>,
    /// Whether the producing transport can programme the report
    /// interval (SFH `set_period`, ISH `set_report_interval`).
    /// Set at registration; a lazy `publish` registration starts
    /// incapable and a later capable registration upgrades it.
    /// `sampling_frequency` stores refuse while this is false, so a
    /// write never claims a rate the hardware was not told about.
    interval_capable: AtomicBool,
    /// Last interval (ms) userspace requested via
    /// `sampling_frequency`, once any. `None` shows empty: the
    /// transport default is not fabricated here.
    interval_ms: IrqSafeSpinLock<Option<u32>>,
    /// Requested interval not yet drained by the producer pump.
    pending_interval_ms: IrqSafeSpinLock<Option<u32>>,
}

impl fmt::Debug for PublishedSensor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublishedSensor")
            .field("id", &self.id)
            .field("source", &self.source)
            .field("device_key", &self.device_key)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

impl PublishedSensor {
    /// The sensor's registry identity.
    pub fn info(&self) -> SensorInfo {
        SensorInfo {
            id: self.id,
            source: self.source,
            device_key: self.device_key,
            kind: self.kind,
        }
    }

    /// The most recent published reading, if any.
    pub fn latest(&self) -> Option<SensorEvent> {
        *self.latest.lock()
    }

    fn store(&self, ev: SensorEvent) {
        *self.latest.lock() = Some(ev);
    }

    /// Last requested report interval in ms, if userspace set one.
    pub fn interval_ms(&self) -> Option<u32> {
        *self.interval_ms.lock()
    }

    fn request_interval(&self, interval_ms: u32) -> Result<(), narf_filesystem::FsError> {
        if !self.interval_capable.load(Ordering::Acquire) {
            return Err(narf_filesystem::FsError::OperationNotSupported);
        }
        *self.interval_ms.lock() = Some(interval_ms);
        *self.pending_interval_ms.lock() = Some(interval_ms);
        Ok(())
    }

    fn take_pending_interval(&self) -> Option<u32> {
        self.pending_interval_ms.lock().take()
    }
}

/// Parse an IIO `sampling_frequency` store: decimal Hz (`"10"`,
/// `"10.5"`, optional trailing newline) to a report interval in
/// ms, rounded to nearest. Rejects zero, non-numeric input, and
/// rates whose interval falls outside 1 ms..=60 s.
pub fn parse_sampling_frequency_hz(data: &[u8]) -> Option<u32> {
    let text = core::str::from_utf8(data).ok()?.trim();
    let (int_part, frac_part) = match text.split_once('.') {
        Some((i, f)) => (i, f),
        None => (text, ""),
    };
    if int_part.is_empty() && frac_part.is_empty() {
        return None;
    }
    if !int_part.bytes().all(|b| b.is_ascii_digit())
        || !frac_part.bytes().all(|b| b.is_ascii_digit())
        || frac_part.len() > 6
    {
        return None;
    }
    let int_hz: u64 = if int_part.is_empty() {
        0
    } else {
        int_part.parse().ok()?
    };
    let mut frac_micro: u64 = if frac_part.is_empty() {
        0
    } else {
        frac_part.parse().ok()?
    };
    for _ in frac_part.len()..6 {
        frac_micro *= 10;
    }
    // Micro-Hz; interval_ms = 1e9 / micro_hz, rounded.
    let micro_hz = int_hz.checked_mul(1_000_000)?.checked_add(frac_micro)?;
    if micro_hz == 0 {
        return None;
    }
    let interval_ms = (1_000_000_000u64 + micro_hz / 2) / micro_hz;
    if !(1..=60_000).contains(&interval_ms) {
        return None;
    }
    Some(interval_ms as u32)
}

/// Format a report interval as IIO `sampling_frequency` Hz with
/// six fractional digits (`80 ms` → `"12.500000"`).
pub fn format_sampling_frequency_hz(interval_ms: u32) -> String {
    if interval_ms == 0 {
        return String::new();
    }
    let micro_hz = 1_000_000_000u64 / interval_ms as u64;
    format!("{}.{:06}\n", micro_hz / 1_000_000, micro_hz % 1_000_000)
}

/// All published sensors, in registration order.
static REGISTRY: SharedRegistryLock<Vec<Arc<PublishedSensor>>> =
    SharedRegistryLock::new(Vec::new());

/// The IIO `name` for a sensor kind (Linux `hid-sensor-*` `indio_dev->name`).
fn iio_name(kind: HidSensorKind) -> &'static str {
    match kind {
        HidSensorKind::Accelerometer3D => "accel_3d",
        HidSensorKind::Gyrometer3D => "gyro_3d",
        HidSensorKind::Magnetometer3D => "magn_3d",
        HidSensorKind::AmbientLight => "als",
        HidSensorKind::Proximity => "prox",
        HidSensorKind::Inclinometer => "incli_3d",
    }
}

/// The `*_scale` attribute name for a kind (one scale shared by all
/// of the kind's channels, per the IIO ABI).
fn iio_scale_attr(kind: HidSensorKind) -> &'static str {
    match kind {
        HidSensorKind::Accelerometer3D => "in_accel_scale",
        HidSensorKind::Gyrometer3D => "in_anglvel_scale",
        HidSensorKind::Magnetometer3D => "in_magn_scale",
        HidSensorKind::AmbientLight => "in_illuminance_scale",
        HidSensorKind::Proximity => "in_proximity_scale",
        HidSensorKind::Inclinometer => "in_incli_scale",
    }
}

/// The scale string for a kind: `SI value = raw × scale`, with the
/// raw unit fixed by the `SensorEvent` contract (see module docs).
fn iio_scale(kind: HidSensorKind) -> &'static str {
    match kind {
        // milli-g → m/s²: 9.80665 / 1000.
        HidSensorKind::Accelerometer3D => "0.00980665",
        // milli-dps → rad/s: (π/180) / 1000.
        HidSensorKind::Gyrometer3D => "0.000017453292519943295",
        // µT → gauss: 1 µT = 0.01 G.
        HidSensorKind::Magnetometer3D => "0.01",
        // lux → lux.
        HidSensorKind::AmbientLight => "1",
        // mm → m.
        HidSensorKind::Proximity => "0.001",
        // milli-deg → deg.
        HidSensorKind::Inclinometer => "0.001",
    }
}

/// The per-channel `*_sampling_frequency` attribute name for a
/// kind (Linux `hid-sensor-hub` publishes the rate per channel
/// type, e.g. `in_accel_sampling_frequency`; iio-sensor-proxy
/// reads either shape).
fn iio_sampling_frequency_attr(kind: HidSensorKind) -> &'static str {
    match kind {
        HidSensorKind::Accelerometer3D => "in_accel_sampling_frequency",
        HidSensorKind::Gyrometer3D => "in_anglvel_sampling_frequency",
        HidSensorKind::Magnetometer3D => "in_magn_sampling_frequency",
        HidSensorKind::AmbientLight => "in_illuminance_sampling_frequency",
        HidSensorKind::Proximity => "in_proximity_sampling_frequency",
        HidSensorKind::Inclinometer => "in_incli_sampling_frequency",
    }
}

/// The per-channel `*_offset` attribute name for a kind. Raw
/// values are signed and already zero-centred, so the offset is
/// an honest 0 (Linux IIO: `SI = (raw + offset) * scale`).
fn iio_offset_attr(kind: HidSensorKind) -> &'static str {
    match kind {
        HidSensorKind::Accelerometer3D => "in_accel_offset",
        HidSensorKind::Gyrometer3D => "in_anglvel_offset",
        HidSensorKind::Magnetometer3D => "in_magn_offset",
        HidSensorKind::AmbientLight => "in_illuminance_offset",
        HidSensorKind::Proximity => "in_proximity_offset",
        HidSensorKind::Inclinometer => "in_incli_offset",
    }
}

/// The `*_raw` attribute names for a kind, in channel order
/// ([x, y, z] for 3-axis kinds, [value] for scalar kinds).
/// `scan_elements` attribute names per channel, in
/// [`iio_channel_attrs`] order: (`*_en`, `*_index`, `*_type`).
/// Static because sysfs attribute names are `&'static str`.
fn iio_scan_attrs(kind: HidSensorKind) -> &'static [(&'static str, &'static str, &'static str)] {
    match kind {
        HidSensorKind::Accelerometer3D => &[
            ("in_accel_x_en", "in_accel_x_index", "in_accel_x_type"),
            ("in_accel_y_en", "in_accel_y_index", "in_accel_y_type"),
            ("in_accel_z_en", "in_accel_z_index", "in_accel_z_type"),
        ],
        HidSensorKind::Gyrometer3D => &[
            ("in_anglvel_x_en", "in_anglvel_x_index", "in_anglvel_x_type"),
            ("in_anglvel_y_en", "in_anglvel_y_index", "in_anglvel_y_type"),
            ("in_anglvel_z_en", "in_anglvel_z_index", "in_anglvel_z_type"),
        ],
        HidSensorKind::Magnetometer3D => &[
            ("in_magn_x_en", "in_magn_x_index", "in_magn_x_type"),
            ("in_magn_y_en", "in_magn_y_index", "in_magn_y_type"),
            ("in_magn_z_en", "in_magn_z_index", "in_magn_z_type"),
        ],
        HidSensorKind::AmbientLight => &[(
            "in_illuminance_en",
            "in_illuminance_index",
            "in_illuminance_type",
        )],
        HidSensorKind::Proximity => {
            &[("in_proximity_en", "in_proximity_index", "in_proximity_type")]
        }
        HidSensorKind::Inclinometer => &[
            ("in_incli_x_en", "in_incli_x_index", "in_incli_x_type"),
            ("in_incli_y_en", "in_incli_y_index", "in_incli_y_type"),
            ("in_incli_z_en", "in_incli_z_index", "in_incli_z_type"),
        ],
    }
}

fn iio_channel_attrs(kind: HidSensorKind) -> &'static [&'static str] {
    match kind {
        HidSensorKind::Accelerometer3D => &["in_accel_x_raw", "in_accel_y_raw", "in_accel_z_raw"],
        HidSensorKind::Gyrometer3D => &["in_anglvel_x_raw", "in_anglvel_y_raw", "in_anglvel_z_raw"],
        HidSensorKind::Magnetometer3D => &["in_magn_x_raw", "in_magn_y_raw", "in_magn_z_raw"],
        HidSensorKind::AmbientLight => &["in_illuminance_raw"],
        HidSensorKind::Proximity => &["in_proximity_raw"],
        HidSensorKind::Inclinometer => &["in_incli_x_raw", "in_incli_y_raw", "in_incli_z_raw"],
    }
}

/// The `*_input` (processed SI) attribute names for a kind, in
/// the same channel order as [`iio_channel_attrs`].
fn iio_input_attrs(kind: HidSensorKind) -> &'static [&'static str] {
    match kind {
        HidSensorKind::Accelerometer3D => {
            &["in_accel_x_input", "in_accel_y_input", "in_accel_z_input"]
        }
        HidSensorKind::Gyrometer3D => &[
            "in_anglvel_x_input",
            "in_anglvel_y_input",
            "in_anglvel_z_input",
        ],
        HidSensorKind::Magnetometer3D => &["in_magn_x_input", "in_magn_y_input", "in_magn_z_input"],
        HidSensorKind::AmbientLight => &["in_illuminance_input"],
        HidSensorKind::Proximity => &["in_proximity_input"],
        HidSensorKind::Inclinometer => {
            &["in_incli_x_input", "in_incli_y_input", "in_incli_z_input"]
        }
    }
}

/// Format the processed SI value `raw * scale` (offset is 0) as
/// a fixed-point decimal string, exact integer arithmetic only
/// (no float in kernel). The scale rational matches
/// [`iio_scale`]; decimals keep every exact digit for the
/// rational scales and 12 places (rounded) for gyro.
fn format_processed(kind: HidSensorKind, raw: i32) -> String {
    let (num, den, decimals): (i128, i128, u32) = match kind {
        HidSensorKind::Accelerometer3D => (980_665, 100_000_000, 8),
        HidSensorKind::Gyrometer3D => (17_453_292_519_943_295, 1_000_000_000_000_000_000_000, 12),
        HidSensorKind::Magnetometer3D => (1, 100, 2),
        HidSensorKind::AmbientLight => (1, 1, 0),
        HidSensorKind::Proximity => (1, 1_000, 3),
        HidSensorKind::Inclinometer => (1, 1_000, 3),
    };
    let factor = 10i128.pow(decimals);
    // Round half away from zero at the last printed digit.
    let scaled_num = raw as i128 * num * factor;
    let scaled = if scaled_num >= 0 {
        (scaled_num + den / 2) / den
    } else {
        (scaled_num - den / 2) / den
    };
    if decimals == 0 {
        return format!("{scaled}\n");
    }
    let sign = if scaled < 0 { "-" } else { "" };
    let mag = scaled.unsigned_abs();
    format!(
        "{sign}{}.{:0width$}\n",
        mag / factor as u128,
        mag % factor as u128,
        width = decimals as usize
    )
}

/// Extract the channel values of an event as `[x, y, z]` (scalar
/// kinds use slot 0). `None` slots are channels the kind lacks.
fn event_channels(ev: &SensorEvent) -> [Option<i32>; 3] {
    match *ev {
        SensorEvent::Accel3d {
            x_milli_g,
            y_milli_g,
            z_milli_g,
            ..
        } => [Some(x_milli_g), Some(y_milli_g), Some(z_milli_g)],
        SensorEvent::Gyro3d {
            x_milli_dps,
            y_milli_dps,
            z_milli_dps,
            ..
        } => [Some(x_milli_dps), Some(y_milli_dps), Some(z_milli_dps)],
        SensorEvent::Magneto3d {
            x_micro_t,
            y_micro_t,
            z_micro_t,
            ..
        } => [Some(x_micro_t), Some(y_micro_t), Some(z_micro_t)],
        SensorEvent::Lux { lux, .. } => [Some(lux as i32), None, None],
        SensorEvent::Proximity { distance_mm, .. } => [Some(distance_mm as i32), None, None],
        SensorEvent::Inclination {
            x_milli_deg,
            y_milli_deg,
            z_milli_deg,
            ..
        } => [Some(x_milli_deg), Some(y_milli_deg), Some(z_milli_deg)],
        SensorEvent::FusedOrientation {
            yaw_milli_deg,
            pitch_milli_deg,
            roll_milli_deg,
            ..
        } => [
            Some(yaw_milli_deg),
            Some(pitch_milli_deg),
            Some(roll_milli_deg),
        ],
    }
}

/// The sensor kind an event belongs to, for the kind-match check in
/// [`publish`]. `FusedOrientation` is a computed product, not a
/// probed kind, and maps to `None`.
fn kind_of(ev: &SensorEvent) -> Option<HidSensorKind> {
    match ev {
        SensorEvent::Accel3d { .. } => Some(HidSensorKind::Accelerometer3D),
        SensorEvent::Gyro3d { .. } => Some(HidSensorKind::Gyrometer3D),
        SensorEvent::Magneto3d { .. } => Some(HidSensorKind::Magnetometer3D),
        SensorEvent::Lux { .. } => Some(HidSensorKind::AmbientLight),
        SensorEvent::Proximity { .. } => Some(HidSensorKind::Proximity),
        SensorEvent::Inclination { .. } => Some(HidSensorKind::Inclinometer),
        SensorEvent::FusedOrientation { .. } => None,
    }
}

/// Create the sysfs device for a freshly registered sensor:
/// `/sys/class/iio/iio:device<N>/` with its `name`, `*_scale`, and
/// `*_raw` attributes. The raw attributes read the sensor's live
/// latest-reading cell, so no republication step exists.
fn populate_sysfs(sensor: &Arc<PublishedSensor>) {
    let class = class_register("iio");
    let node_name = format!("iio:device{}", sensor.id.0);
    let kobj = class_device_register(class, &node_name);

    let name = iio_name(sensor.kind);
    kobject_add_attr(&kobj, "name", move || format!("{name}\n"));

    let scale = iio_scale(sensor.kind);
    kobject_add_attr(&kobj, iio_scale_attr(sensor.kind), move || {
        format!("{scale}\n")
    });

    for (axis, attr) in iio_channel_attrs(sensor.kind).iter().enumerate() {
        let s = sensor.clone();
        kobject_add_attr(&kobj, attr, move || match s.latest() {
            Some(ev) => match event_channels(&ev)[axis] {
                Some(v) => format!("{v}\n"),
                None => String::new(),
            },
            None => String::new(),
        });
    }
    for (axis, attr) in iio_input_attrs(sensor.kind).iter().enumerate() {
        let s = sensor.clone();
        let kind = sensor.kind;
        kobject_add_attr(&kobj, attr, move || match s.latest() {
            Some(ev) => match event_channels(&ev)[axis] {
                Some(v) => format_processed(kind, v),
                None => String::new(),
            },
            None => String::new(),
        });
    }

    // `sampling_frequency` (IIO ABI, Hz): show the last requested
    // rate (empty until userspace sets one — no fabricated
    // default), store parses Hz to a report interval and queues it
    // for the producer pump to programme through its existing
    // feature-report path. Stores refuse on transports that cannot
    // programme the interval.
    // Both the device-level `sampling_frequency` and the
    // per-channel `in_<chan>_sampling_frequency` (Linux
    // hid-sensor-hub shape) drive the same requested interval.
    for attr in [
        "sampling_frequency",
        iio_sampling_frequency_attr(sensor.kind),
    ] {
        let show_sensor = sensor.clone();
        let store_sensor = sensor.clone();
        kobject_add_writable_attr(
            &kobj,
            attr,
            move || match show_sensor.interval_ms() {
                Some(ms) => format_sampling_frequency_hz(ms),
                None => String::new(),
            },
            move |data| {
                let interval_ms = parse_sampling_frequency_hz(data)
                    .ok_or(narf_filesystem::FsError::InvalidData)?;
                store_sensor.request_interval(interval_ms)
            },
        );
    }
    kobject_add_attr(&kobj, iio_offset_attr(sensor.kind), || String::from("0\n"));

    // Buffered capture projection (#4114): scan_elements + buffer
    // + trigger attrs over the generic IIO core state for this
    // device. State lives in a per-device core registry entry
    // created here; stores go through its rules (no mask/trigger
    // change while enabled, enable needs trigger + mask).
    {
        let core = alloc::sync::Arc::new(narf_lib::sync::IrqSafeSpinLock::new(
            crate::iio_core::IioDevice::for_kind(sensor.kind),
        ));
        let scan = get_or_create_child(&kobj, "scan_elements");
        for (index, (en, idx_attr, type_attr)) in iio_scan_attrs(sensor.kind).iter().enumerate() {
            let show_core = core.clone();
            let store_core = core.clone();
            kobject_add_writable_attr(
                &scan,
                en,
                move || {
                    let dev = show_core.lock();
                    format!("{}\n", u8::from(dev.scan_enabled(index as u32)))
                },
                move |data| {
                    let on = match core::str::from_utf8(data).map(str::trim) {
                        Ok("1") => true,
                        Ok("0") => false,
                        _ => return Err(narf_filesystem::FsError::InvalidData),
                    };
                    store_core
                        .lock()
                        .set_scan_enabled(index as u32, on)
                        .map_err(|_| narf_filesystem::FsError::InvalidData)
                },
            );
            kobject_add_attr(&scan, idx_attr, move || format!("{index}\n"));
            kobject_add_attr(&scan, type_attr, || String::from("le:s32/32>>0\n"));
        }
        let buffer = get_or_create_child(&kobj, "buffer");
        {
            let show_core = core.clone();
            let store_core = core.clone();
            kobject_add_writable_attr(
                &buffer,
                "enable",
                move || format!("{}\n", u8::from(show_core.lock().buffer_enabled())),
                move |data| {
                    let on = match core::str::from_utf8(data).map(str::trim) {
                        Ok("1") => true,
                        Ok("0") => false,
                        _ => return Err(narf_filesystem::FsError::InvalidData),
                    };
                    store_core
                        .lock()
                        .set_buffer_enabled(on)
                        .map_err(|_| narf_filesystem::FsError::InvalidData)
                },
            );
            let len_core = core.clone();
            let len_store_core = core.clone();
            kobject_add_writable_attr(
                &buffer,
                "length",
                move || format!("{}\n", len_core.lock().buffer_length()),
                move |data| {
                    let n: usize = core::str::from_utf8(data)
                        .map(str::trim)
                        .ok()
                        .and_then(|t| t.parse().ok())
                        .ok_or(narf_filesystem::FsError::InvalidData)?;
                    len_store_core
                        .lock()
                        .set_buffer_length(n)
                        .map_err(|_| narf_filesystem::FsError::InvalidData)
                },
            );
        }
        let trigger = get_or_create_child(&kobj, "trigger");
        let show_core = core.clone();
        let store_core = core.clone();
        kobject_add_writable_attr(
            &trigger,
            "current_trigger",
            move || match show_core.lock().trigger() {
                Some(name) => format!("{name}\n"),
                None => String::new(),
            },
            move |data| {
                let name = core::str::from_utf8(data)
                    .map(str::trim)
                    .map_err(|_| narf_filesystem::FsError::InvalidData)?;
                store_core
                    .lock()
                    .set_trigger(if name.is_empty() { None } else { Some(name) })
                    .map_err(|_| narf_filesystem::FsError::InvalidData)
            },
        );
    }

    // Linux path: /sys/bus/iio/devices/iio:device<N> is where
    // iio-sensor-proxy-style consumers look. The device itself
    // lives under /sys/class/iio (NARF class layout); publish the
    // bus symlink Linux's bus_add_device would create.
    let root = get_root();
    let bus_iio = get_or_create_child(&get_or_create_child(&root, "bus"), "iio");
    let devices = get_or_create_child(&bus_iio, "devices");
    devices.add_symlink(node_name.clone(), format!("../../../class/iio/{node_name}"));
}

/// Find a registered sensor by identity, if any.
fn lookup(
    source: SensorSource,
    device_key: u32,
    kind: HidSensorKind,
) -> Option<Arc<PublishedSensor>> {
    REGISTRY
        .lock()
        .iter()
        .find(|s| s.source == source && s.device_key == device_key && s.kind == kind)
        .cloned()
}

/// Find the sensor for `(source, device_key, kind)`, registering it
/// (and creating its sysfs device) if this is its first appearance.
fn lookup_or_register(
    source: SensorSource,
    device_key: u32,
    kind: HidSensorKind,
    interval_capable: bool,
) -> Arc<PublishedSensor> {
    if let Some(existing) = lookup(source, device_key, kind) {
        if interval_capable {
            existing.interval_capable.store(true, Ordering::Release);
        }
        return existing;
    }
    let mut reg = REGISTRY.lock();
    // Re-check under the lock: a concurrent probe of the same sensor
    // must not mint a second device.
    if let Some(existing) = reg
        .iter()
        .find(|s| s.source == source && s.device_key == device_key && s.kind == kind)
    {
        if interval_capable {
            existing.interval_capable.store(true, Ordering::Release);
        }
        return existing.clone();
    }
    let sensor = Arc::new(PublishedSensor {
        id: SensorId(reg.len() as u32),
        source,
        device_key,
        kind,
        latest: IrqSafeSpinLock::new(None),
        interval_capable: AtomicBool::new(interval_capable),
        interval_ms: IrqSafeSpinLock::new(None),
        pending_interval_ms: IrqSafeSpinLock::new(None),
    });
    populate_sysfs(&sensor);
    reg.push(sensor.clone());
    sensor
}

/// Register a probed sensor collection for publication and create
/// its sysfs device. Called by each transport at probe/enumeration
/// time. Idempotent on `(source, device_key, kind)`: re-probing a
/// transport (hub session rebuild, rediscovery) returns the existing
/// id and keeps the existing sysfs device and latest reading.
pub fn register_sensor(source: SensorSource, device_key: u32, kind: HidSensorKind) -> SensorId {
    lookup_or_register(source, device_key, kind, false).id
}

/// [`register_sensor`] for a transport that can programme the
/// report interval and drains [`take_pending_interval`] from its
/// pump (SFH `set_period`, ISH `set_report_interval`): enables
/// `sampling_frequency` stores for this sensor.
pub fn register_sensor_interval_capable(
    source: SensorSource,
    device_key: u32,
    kind: HidSensorKind,
) -> SensorId {
    lookup_or_register(source, device_key, kind, true).id
}

/// Drain a pending `sampling_frequency` request for one sensor:
/// the producer pump calls this each iteration and programmes the
/// returned interval (ms) through its feature-report path. `None`
/// when userspace has not written since the last drain.
pub fn take_pending_interval(
    source: SensorSource,
    device_key: u32,
    kind: HidSensorKind,
) -> Option<u32> {
    lookup(source, device_key, kind).and_then(|s| s.take_pending_interval())
}

/// Publish one decoded, unit-rescaled reading.
///
/// Updates the sensor's latest-reading cell (and therefore its sysfs
/// `*_raw` attributes) and feeds the legacy `hid_sensor` event ring,
/// returning the ring's result (`false` when the ring is full or
/// uninitialised), exactly as a direct `push_sensor_event` would.
///
/// The sensor is registered lazily if the producer publishes without
/// having registered at probe time, so no reading is ever dropped for
/// want of a registration call. A reading whose event variant does
/// not match the registered kind still reaches the ring but does not
/// touch the published cell — a producer bug must not smear one
/// kind's values across another kind's channels.
pub fn publish(
    source: SensorSource,
    device_key: u32,
    kind: HidSensorKind,
    ev: SensorEvent,
) -> bool {
    let sensor = lookup_or_register(source, device_key, kind, false);
    if kind_of(&ev) == Some(kind) {
        sensor.store(ev);
    }
    hid_sensor::push_sensor_event(ev)
}

/// All published sensors' identities, in registration order.
/// Empty on a machine with no sensor hub — the no-producer case.
pub fn sensors() -> Vec<SensorInfo> {
    REGISTRY.lock().iter().map(|s| s.info()).collect()
}

/// The latest reading published for `id`, if it has published yet.
pub fn latest(id: SensorId) -> Option<SensorEvent> {
    REGISTRY
        .lock()
        .iter()
        .find(|s| s.id == id)
        .and_then(|s| s.latest())
}

/// The latest reading of a kind across all producers, with the
/// sensor it came from. `None` when no sensor of that kind is
/// registered or none has published yet.
pub fn latest_of_kind(kind: HidSensorKind) -> Option<(SensorId, SensorEvent)> {
    REGISTRY
        .lock()
        .iter()
        .filter(|s| s.kind == kind)
        .find_map(|s| s.latest().map(|ev| (s.id, ev)))
}

/// Test-only: drop every registration. Pair with
/// `narf_filesystem::sysfs::__reset_for_test` — the sysfs devices
/// created for the dropped sensors belong to the old tree.
pub fn __reset_for_test() {
    REGISTRY.lock().clear();
}

// ── Tests ────────────────────────────────────────────────────────

pub mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn reset_all() {
        __reset_for_test();
        narf_filesystem::sysfs::__reset_for_test();
        hid_sensor::init_sensor_ring();
        hid_sensor::__reset_sensor_ring_for_test();
    }

    fn device_kobj(id: SensorId) -> Option<TcbArc<narf_filesystem::sysfs::Kobject>> {
        let class = class_register("iio");
        class.get_child(&alloc::format!("iio:device{}", id.0))
    }

    fn show(id: SensorId, attr: &str) -> Option<String> {
        device_kobj(id).and_then(|k| k.attr_show(attr))
    }

    // Round trip for every kind: register → publish → the kernel API
    // and the sysfs device both report the reading, with the IIO
    // name/scale pinned per kind.
    /// (kind, event, IIO name, scale, expected sysfs attrs).
    type RoundTripCase = (
        HidSensorKind,
        SensorEvent,
        &'static str,
        &'static str,
        &'static [(&'static str, &'static str)],
    );

    fn smoke_sensor_pub_round_trip_all_kinds() -> TestResult {
        reset_all();
        let cases: [RoundTripCase; 6] = [
            (
                HidSensorKind::Accelerometer3D,
                SensorEvent::Accel3d {
                    x_milli_g: 123,
                    y_milli_g: -456,
                    z_milli_g: 1000,
                    timestamp_ns: 10,
                },
                "accel_3d",
                "0.00980665",
                &[
                    ("in_accel_x_raw", "123\n"),
                    ("in_accel_y_raw", "-456\n"),
                    ("in_accel_z_raw", "1000\n"),
                    ("in_accel_x_input", "1.20621795\n"),
                    ("in_accel_y_input", "-4.47183240\n"),
                    ("in_accel_z_input", "9.80665000\n"),
                ],
            ),
            (
                HidSensorKind::Gyrometer3D,
                SensorEvent::Gyro3d {
                    x_milli_dps: 1000,
                    y_milli_dps: -2000,
                    z_milli_dps: 45000,
                    timestamp_ns: 11,
                },
                "gyro_3d",
                "0.000017453292519943295",
                &[
                    ("in_anglvel_x_raw", "1000\n"),
                    ("in_anglvel_y_raw", "-2000\n"),
                    ("in_anglvel_z_raw", "45000\n"),
                    ("in_anglvel_x_input", "0.017453292520\n"),
                    ("in_anglvel_y_input", "-0.034906585040\n"),
                    ("in_anglvel_z_input", "0.785398163397\n"),
                ],
            ),
            (
                HidSensorKind::Magnetometer3D,
                SensorEvent::Magneto3d {
                    x_micro_t: 100,
                    y_micro_t: -200,
                    z_micro_t: 300,
                    timestamp_ns: 12,
                },
                "magn_3d",
                "0.01",
                &[
                    ("in_magn_x_raw", "100\n"),
                    ("in_magn_y_raw", "-200\n"),
                    ("in_magn_z_raw", "300\n"),
                    ("in_magn_x_input", "1.00\n"),
                    ("in_magn_y_input", "-2.00\n"),
                    ("in_magn_z_input", "3.00\n"),
                ],
            ),
            (
                HidSensorKind::AmbientLight,
                SensorEvent::Lux {
                    lux: 250,
                    timestamp_ns: 13,
                },
                "als",
                "1",
                &[
                    ("in_illuminance_raw", "250\n"),
                    ("in_illuminance_input", "250\n"),
                ],
            ),
            (
                HidSensorKind::Proximity,
                SensorEvent::Proximity {
                    distance_mm: 42,
                    present: true,
                    timestamp_ns: 14,
                },
                "prox",
                "0.001",
                &[
                    ("in_proximity_raw", "42\n"),
                    ("in_proximity_input", "0.042\n"),
                ],
            ),
            (
                HidSensorKind::Inclinometer,
                SensorEvent::Inclination {
                    x_milli_deg: 1000,
                    y_milli_deg: -2000,
                    z_milli_deg: 3000,
                    timestamp_ns: 15,
                },
                "incli_3d",
                "0.001",
                &[
                    ("in_incli_x_raw", "1000\n"),
                    ("in_incli_y_raw", "-2000\n"),
                    ("in_incli_z_raw", "3000\n"),
                    ("in_incli_x_input", "1.000\n"),
                    ("in_incli_y_input", "-2.000\n"),
                    ("in_incli_z_input", "3.000\n"),
                ],
            ),
        ];
        for (i, (kind, ev, name, scale, raws)) in cases.iter().enumerate() {
            let id = register_sensor(SensorSource::I2cHid, 100 + i as u32, *kind);
            if show(id, "name").as_deref() != Some(alloc::format!("{name}\n").as_str()) {
                return TestResult::Fail("IIO name attr wrong");
            }
            if show(id, iio_scale_attr(*kind)).as_deref()
                != Some(alloc::format!("{scale}\n").as_str())
            {
                return TestResult::Fail("IIO scale attr wrong");
            }
            if !publish(SensorSource::I2cHid, 100 + i as u32, *kind, *ev) {
                return TestResult::Fail("publish did not reach the ring");
            }
            if latest(id) != Some(*ev) {
                return TestResult::Fail("latest() lost the published reading");
            }
            if latest_of_kind(*kind) != Some((id, *ev)) {
                return TestResult::Fail("latest_of_kind lost the published reading");
            }
            for (attr, want) in *raws {
                if show(id, attr).as_deref() != Some(*want) {
                    return TestResult::Fail("raw attr does not round-trip the reading");
                }
            }
            // The legacy ring still receives every published event.
            if hid_sensor::pop_sensor_event() != Some(*ev) {
                return TestResult::Fail("legacy ring lost the published event");
            }
        }
        if sensors().len() != 6 {
            return TestResult::Fail("registry should hold all six kinds");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input", smoke_sensor_pub_round_trip_all_kinds);

    // Masking-defeating: two kinds on one hub device and the same
    // kind on two transports, published interleaved, must never
    // alias — each device keeps exactly its own channels and values.
    fn smoke_sensor_pub_no_aliasing() -> TestResult {
        reset_all();
        let ish_accel = register_sensor(SensorSource::IntelIsh, 1, HidSensorKind::Accelerometer3D);
        let ish_gyro = register_sensor(SensorSource::IntelIsh, 1, HidSensorKind::Gyrometer3D);
        let sfh_accel = register_sensor(SensorSource::AmdSfh, 3, HidSensorKind::Accelerometer3D);
        if ish_accel == ish_gyro || ish_accel == sfh_accel || ish_gyro == sfh_accel {
            return TestResult::Fail("distinct sensors minted the same id");
        }
        let a1 = SensorEvent::Accel3d {
            x_milli_g: 0,
            y_milli_g: 0,
            z_milli_g: 1000,
            timestamp_ns: 1,
        };
        let g1 = SensorEvent::Gyro3d {
            x_milli_dps: 0,
            y_milli_dps: 0,
            z_milli_dps: 45000,
            timestamp_ns: 2,
        };
        let a2 = SensorEvent::Accel3d {
            x_milli_g: -1000,
            y_milli_g: 0,
            z_milli_g: 0,
            timestamp_ns: 3,
        };
        publish(
            SensorSource::IntelIsh,
            1,
            HidSensorKind::Accelerometer3D,
            a1,
        );
        publish(SensorSource::IntelIsh, 1, HidSensorKind::Gyrometer3D, g1);
        publish(SensorSource::AmdSfh, 3, HidSensorKind::Accelerometer3D, a2);
        if latest(ish_accel) != Some(a1)
            || latest(ish_gyro) != Some(g1)
            || latest(sfh_accel) != Some(a2)
        {
            return TestResult::Fail("readings aliased across sensors");
        }
        if show(ish_accel, "in_accel_z_raw").as_deref() != Some("1000\n")
            || show(sfh_accel, "in_accel_x_raw").as_deref() != Some("-1000\n")
            || show(ish_gyro, "in_anglvel_z_raw").as_deref() != Some("45000\n")
        {
            return TestResult::Fail("sysfs readings aliased across sensors");
        }
        // Channel sets are per-kind: the gyro device has no accel
        // channels and the accel device has no gyro channels.
        if show(ish_gyro, "in_accel_x_raw").is_some()
            || show(ish_accel, "in_anglvel_x_raw").is_some()
        {
            return TestResult::Fail("channel sets leaked across kinds");
        }
        // Republishing one sensor leaves the others untouched.
        let a1b = SensorEvent::Accel3d {
            x_milli_g: 500,
            y_milli_g: 0,
            z_milli_g: 0,
            timestamp_ns: 4,
        };
        publish(
            SensorSource::IntelIsh,
            1,
            HidSensorKind::Accelerometer3D,
            a1b,
        );
        if latest(ish_accel) != Some(a1b)
            || latest(ish_gyro) != Some(g1)
            || latest(sfh_accel) != Some(a2)
        {
            return TestResult::Fail("republish disturbed a sibling sensor");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input", smoke_sensor_pub_no_aliasing);

    // Absence cases: no producer at all, a producer that has not
    // published yet, and publishing with no consumer anywhere.
    fn smoke_sensor_pub_absence_cases() -> TestResult {
        reset_all();
        // No producer: registry empty, lookups miss cleanly.
        if !sensors().is_empty() {
            return TestResult::Fail("registry not empty after reset");
        }
        if latest_of_kind(HidSensorKind::Accelerometer3D).is_some() {
            return TestResult::Fail("phantom reading with no producer");
        }
        if latest(SensorId(0)).is_some() {
            return TestResult::Fail("phantom reading for unknown id");
        }
        // Registered but never published: identity + scale are live,
        // raw reads as empty (no fabricated zero sample).
        let id = register_sensor(SensorSource::AmdSfh, 9, HidSensorKind::AmbientLight);
        if show(id, "name").as_deref() != Some("als\n") {
            return TestResult::Fail("unpublished sensor lost its name attr");
        }
        if show(id, "in_illuminance_scale").as_deref() != Some("1\n") {
            return TestResult::Fail("unpublished sensor lost its scale attr");
        }
        if show(id, "in_illuminance_raw").as_deref() != Some("") {
            return TestResult::Fail("unpublished sensor fabricated a sample");
        }
        if latest(id).is_some() {
            return TestResult::Fail("unpublished sensor has a latest reading");
        }
        // No consumer: nobody pops the ring or reads an attribute;
        // publishing still records the reading for a later consumer.
        let ev = SensorEvent::Lux {
            lux: 77,
            timestamp_ns: 5,
        };
        publish(SensorSource::AmdSfh, 9, HidSensorKind::AmbientLight, ev);
        publish(SensorSource::AmdSfh, 9, HidSensorKind::AmbientLight, ev);
        if latest(id) != Some(ev) {
            return TestResult::Fail("consumer-less publish lost the reading");
        }
        // A kind-mismatched publish reaches the ring but must not
        // overwrite the published cell.
        let wrong = SensorEvent::Accel3d {
            x_milli_g: 1,
            y_milli_g: 2,
            z_milli_g: 3,
            timestamp_ns: 6,
        };
        publish(SensorSource::AmdSfh, 9, HidSensorKind::AmbientLight, wrong);
        if latest(id) != Some(ev) {
            return TestResult::Fail("kind-mismatched publish smeared the cell");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input", smoke_sensor_pub_absence_cases);

    fn smoke_sensor_pub_sampling_frequency() -> TestResult {
        reset_all();
        // Pure parse/format round-trips and refusals.
        if parse_sampling_frequency_hz(b"10\n") != Some(100)
            || parse_sampling_frequency_hz(b"12.5") != Some(80)
            || parse_sampling_frequency_hz(b"0").is_some()
            || parse_sampling_frequency_hz(b"abc").is_some()
            || parse_sampling_frequency_hz(b"10000").is_some()
            || parse_sampling_frequency_hz(b"").is_some()
        {
            return TestResult::Fail("sampling_frequency parse wrong");
        }
        if format_sampling_frequency_hz(80) != "12.500000\n"
            || format_sampling_frequency_hz(100) != "10.000000\n"
        {
            return TestResult::Fail("sampling_frequency format wrong");
        }
        // Capable sensor: store queues a pending interval the pump
        // drains exactly once; show reports the requested rate.
        let id = register_sensor_interval_capable(
            SensorSource::AmdSfh,
            3,
            HidSensorKind::Accelerometer3D,
        );
        if show(id, "sampling_frequency").as_deref() != Some("") {
            return TestResult::Fail("sampling_frequency fabricated a default");
        }
        let kobj = match device_kobj(id) {
            Some(k) => k,
            None => return TestResult::Fail("sensor sysfs device missing"),
        };
        match kobj.attr_store("sampling_frequency", b"12.5\n") {
            Some(Ok(())) => {}
            _ => return TestResult::Fail("capable sampling_frequency store refused"),
        }
        if show(id, "sampling_frequency").as_deref() != Some("12.500000\n") {
            return TestResult::Fail("sampling_frequency show wrong after store");
        }
        if take_pending_interval(SensorSource::AmdSfh, 3, HidSensorKind::Accelerometer3D)
            != Some(80)
            || take_pending_interval(SensorSource::AmdSfh, 3, HidSensorKind::Accelerometer3D)
                .is_some()
        {
            return TestResult::Fail("pending interval drain wrong");
        }
        // Bus path symlink points at the class device.
        let root = get_root();
        let link = get_or_create_child(&get_or_create_child(&root, "bus"), "iio");
        let devices = get_or_create_child(&link, "devices");
        let want = alloc::format!("../../../class/iio/iio:device{}", id.0);
        if devices
            .get_symlink(&alloc::format!("iio:device{}", id.0))
            .as_deref()
            != Some(want.as_str())
        {
            return TestResult::Fail("/sys/bus/iio/devices symlink wrong");
        }
        // Incapable transport: store refuses, nothing is queued.
        let id2 = register_sensor(SensorSource::I2cHid, 4, HidSensorKind::AmbientLight);
        let kobj2 = match device_kobj(id2) {
            Some(k) => k,
            None => return TestResult::Fail("incapable sensor sysfs device missing"),
        };
        match kobj2.attr_store("sampling_frequency", b"10\n") {
            Some(Err(_)) => {}
            _ => return TestResult::Fail("incapable sampling_frequency store accepted"),
        }
        if take_pending_interval(SensorSource::I2cHid, 4, HidSensorKind::AmbientLight).is_some() {
            return TestResult::Fail("incapable store queued an interval");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input", smoke_sensor_pub_sampling_frequency);
}
