// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Generic IIO core model (#4114 slice 3 core).
//!
//! HID sensors publish at the Linux IIO sysfs shape with
//! `sampling_frequency` and `/sys/bus/iio/devices` links; what is
//! missing is the generic core a non-HID chip driver registers
//! with: channel descriptors, scan-mask selection, trigger
//! assignment, and buffered capture rules. This module is that
//! core registry with buffered capture, in Linux `drivers/iio/industrialio-*`
//! terms: a device has channels, the scan mask selects which
//! channels a buffered capture includes, the mask cannot change
//! while the buffer is enabled, and enabling the buffer requires
//! a trigger and a non-empty mask. The sysfs projection
//! (`scan_elements/`, `buffer/`, `trigger/`) is published by
//! `hid_sensor_pub`; the first I2C chip codec (LIS3DH) is below
//! (#4114).
//!
//! Scale/offset (`in_<chan>_scale` / `_offset`, #5732): a
//! channel's scale is present only when a driver supplies a
//! sourced value; unknown scale means the attribute is
//! absent and conversion refuses — raw + disclosed, never a
//! guessed conversion. [`IioRegistry`] is the non-HID
//! `iio:device<N>` allocation the AoC sensors lane (#5732)
//! named as a remainder: monotonic ids (never reused),
//! unique names, and the sysfs path projection wiring
//! publishes; the kobject publication itself stays with the
//! sysfs-owning layer (`hid_sensor_pub` pattern).

use alloc::string::String;
use alloc::vec::Vec;

/// Channel measurement type (Linux `enum iio_chan_type`, subset).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChanType {
    /// Accelerometer axis.
    Accel,
    /// Gyroscope axis.
    Anglvel,
    /// Magnetometer axis.
    Magn,
    /// Light intensity.
    Intensity,
    /// Proximity.
    Proximity,
    /// Temperature.
    Temp,
    /// Pressure.
    Pressure,
    /// Timestamp channel (always last in a scan).
    Timestamp,
}

impl ChanType {
    /// Sysfs channel prefix (`in_<prefix>_...`).
    pub const fn prefix(self) -> &'static str {
        match self {
            ChanType::Accel => "accel",
            ChanType::Anglvel => "anglvel",
            ChanType::Magn => "magn",
            ChanType::Intensity => "intensity",
            ChanType::Proximity => "proximity",
            ChanType::Temp => "temp",
            ChanType::Pressure => "pressure",
            ChanType::Timestamp => "timestamp",
        }
    }
}

/// One channel descriptor (Linux `struct iio_chan_spec`, subset).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Channel {
    /// Measurement type.
    pub kind: ChanType,
    /// Axis/modifier name (`x`, `y`, `z`, or empty).
    pub modifier: String,
    /// Scan index: position in a buffered capture record.
    pub scan_index: u32,
    /// Bits of precision in the raw value.
    pub real_bits: u8,
    /// Storage width in bits (multiple of 8, >= real_bits).
    pub storage_bits: u8,
}

impl Channel {
    /// Sysfs raw attribute name, e.g. `in_accel_x_raw`.
    pub fn raw_attr(&self) -> String {
        if self.modifier.is_empty() {
            alloc::format!("in_{}_raw", self.kind.prefix())
        } else {
            alloc::format!("in_{}_{}_raw", self.kind.prefix(), self.modifier)
        }
    }

    fn valid(&self) -> bool {
        self.real_bits > 0
            && self.storage_bits >= self.real_bits
            && self.storage_bits % 8 == 0
            && self.storage_bits <= 64
    }
}

/// Why a core operation was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IioError {
    /// Channel descriptor invalid (bits/scan index collision).
    BadChannel,
    /// Scan mask selects no channel, or an unknown scan index.
    BadScanMask,
    /// Buffer enable without an assigned trigger.
    NoTrigger,
    /// Scan mask or trigger change while the buffer is enabled.
    BufferEnabled,
    /// Sampling frequency outside the device's accepted range.
    BadFrequency,
    /// Conversion or scale attribute requested for a channel
    /// whose scale is not sourced: raw only, disclosed.
    ScaleUnknown,
    /// Registry name already taken by a live device.
    DuplicateName,
    /// Scale value invalid (zero), or conversion overflowed.
    BadScale,
}

/// One IIO device in the core registry.
#[derive(Clone, Debug)]
pub struct IioDevice {
    name: String,
    channels: Vec<Channel>,
    scan_mask: u64,
    trigger: Option<String>,
    buffer_enabled: bool,
    sampling_frequency_hz: Option<u32>,
    max_frequency_hz: u32,
    /// Buffered-capture records awaiting the chardev reader,
    /// each `record_bytes()` long under the enabling mask.
    capture: Vec<Vec<u8>>,
    capture_capacity: usize,
    /// Per-scan-index sourced scale (micro-units per raw
    /// count) and offset (raw counts), Linux
    /// `in_<chan>_scale`/`_offset`: value =
    /// (raw + offset) * scale. Absent = unsourced.
    scales: Vec<(u32, i64, i64)>,
}

impl IioDevice {
    /// A device with no channels yet. `max_frequency_hz` bounds
    /// `sampling_frequency` stores (0 = frequency not settable).
    pub fn new(name: &str, max_frequency_hz: u32) -> Self {
        Self {
            name: String::from(name),
            channels: Vec::new(),
            scan_mask: 0,
            trigger: None,
            buffer_enabled: false,
            sampling_frequency_hz: None,
            max_frequency_hz,
            capture: Vec::new(),
            capture_capacity: 1024,
            scales: Vec::new(),
        }
    }

    /// Device name (`iio:device<N>` is the registry's business).
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Register a channel. Scan indices must be unique and below
    /// 64 (the mask width); descriptors must be sane.
    pub fn add_channel(&mut self, channel: Channel) -> Result<(), IioError> {
        if !channel.valid()
            || channel.scan_index >= 64
            || self
                .channels
                .iter()
                .any(|c| c.scan_index == channel.scan_index)
        {
            return Err(IioError::BadChannel);
        }
        self.channels.push(channel);
        Ok(())
    }

    /// Channels in registration order.
    pub fn channels(&self) -> &[Channel] {
        &self.channels
    }

    /// Set the scan mask (bit per scan index). Refused while the
    /// buffer is enabled, and for bits with no channel.
    pub fn set_scan_mask(&mut self, mask: u64) -> Result<(), IioError> {
        if self.buffer_enabled {
            return Err(IioError::BufferEnabled);
        }
        let known: u64 = self
            .channels
            .iter()
            .fold(0u64, |acc, c| acc | (1u64 << c.scan_index));
        if mask & !known != 0 {
            return Err(IioError::BadScanMask);
        }
        self.scan_mask = mask;
        Ok(())
    }

    /// Current scan mask.
    pub const fn scan_mask(&self) -> u64 {
        self.scan_mask
    }

    /// Bytes per buffered record under the current mask: storage
    /// widths of selected channels, timestamp last and 8-aligned
    /// as Linux lays out scan records.
    pub fn record_bytes(&self) -> usize {
        let mut bytes = 0usize;
        let mut selected: Vec<&Channel> = self
            .channels
            .iter()
            .filter(|c| self.scan_mask & (1u64 << c.scan_index) != 0)
            .collect();
        selected.sort_by_key(|c| c.scan_index);
        for c in selected {
            let width = usize::from(c.storage_bits / 8);
            if c.kind == ChanType::Timestamp {
                bytes = bytes.div_ceil(8) * 8;
            }
            bytes += width;
        }
        bytes
    }

    /// Assign (or clear) the trigger by name.
    pub fn set_trigger(&mut self, trigger: Option<&str>) -> Result<(), IioError> {
        if self.buffer_enabled {
            return Err(IioError::BufferEnabled);
        }
        self.trigger = trigger.map(String::from);
        Ok(())
    }

    /// Enable/disable buffered capture. Enabling requires a
    /// trigger and a non-empty scan mask.
    pub fn set_buffer_enabled(&mut self, enabled: bool) -> Result<(), IioError> {
        if enabled {
            if self.trigger.is_none() {
                return Err(IioError::NoTrigger);
            }
            if self.scan_mask == 0 {
                return Err(IioError::BadScanMask);
            }
        }
        self.buffer_enabled = enabled;
        Ok(())
    }

    /// Is buffered capture running?
    pub const fn buffer_enabled(&self) -> bool {
        self.buffer_enabled
    }

    /// Store `sampling_frequency` (Hz).
    pub fn set_sampling_frequency(&mut self, hz: u32) -> Result<(), IioError> {
        if hz == 0 || hz > self.max_frequency_hz {
            return Err(IioError::BadFrequency);
        }
        self.sampling_frequency_hz = Some(hz);
        Ok(())
    }

    /// `scan_elements/` attribute names for every channel:
    /// `in_<chan>_en`, `_index`, `_type` (Linux IIO sysfs layout).
    pub fn scan_element_attrs(&self) -> Vec<String> {
        let mut out = Vec::new();
        for c in &self.channels {
            let base = if c.modifier.is_empty() {
                alloc::format!("in_{}", c.kind.prefix())
            } else {
                alloc::format!("in_{}_{}", c.kind.prefix(), c.modifier)
            };
            for suffix in ["en", "index", "type"] {
                out.push(alloc::format!("{base}_{suffix}"));
            }
        }
        out
    }

    /// Whether scan index `idx` is enabled in the mask
    /// (`scan_elements/in_<chan>_en` show).
    pub const fn scan_enabled(&self, idx: u32) -> bool {
        idx < 64 && self.scan_mask & (1u64 << idx) != 0
    }

    /// Push one triggered sample: `values` maps scan index to
    /// raw value; selected channels encode little-endian at
    /// their storage width, timestamp 8-aligned last — the
    /// record layout [`Self::record_bytes`] sizes. Refused
    /// while the buffer is disabled; bounded queue drops the
    /// oldest record rather than growing without limit.
    pub fn push_sample(&mut self, values: &[(u32, u64)]) -> Result<(), IioError> {
        if !self.buffer_enabled {
            return Err(IioError::NoTrigger);
        }
        let mut record = alloc::vec![0u8; self.record_bytes()];
        let mut selected: Vec<&Channel> = self
            .channels
            .iter()
            .filter(|c| self.scan_mask & (1u64 << c.scan_index) != 0)
            .collect();
        selected.sort_by_key(|c| c.scan_index);
        let mut off = 0usize;
        for c in selected {
            let width = usize::from(c.storage_bits / 8);
            if c.kind == ChanType::Timestamp {
                off = off.div_ceil(8) * 8;
            }
            let v = values
                .iter()
                .find(|(idx, _)| *idx == c.scan_index)
                .map_or(0, |(_, v)| *v);
            record[off..off + width].copy_from_slice(&v.to_le_bytes()[..width]);
            off += width;
        }
        if self.capture.len() >= self.capture_capacity {
            self.capture.remove(0);
        }
        self.capture.push(record);
        Ok(())
    }

    /// Drain up to `max` buffered records (chardev read side).
    pub fn drain_capture(&mut self, max: usize) -> Vec<Vec<u8>> {
        let n = max.min(self.capture.len());
        self.capture.drain(..n).collect()
    }

    /// Records awaiting a reader.
    pub fn capture_len(&self) -> usize {
        self.capture.len()
    }

    /// Current sampling frequency, once set.
    pub const fn sampling_frequency(&self) -> Option<u32> {
        self.sampling_frequency_hz
    }

    /// Record a sourced scale/offset for scan index `idx`
    /// (micro-units per raw count; offset in raw counts).
    /// `None` clears it back to unsourced. A zero scale is
    /// invalid: it would silently flatten every reading.
    pub fn set_channel_scale(
        &mut self,
        idx: u32,
        scale_micro: Option<i64>,
        offset: i64,
    ) -> Result<(), IioError> {
        if !self.channels.iter().any(|c| c.scan_index == idx) {
            return Err(IioError::BadChannel);
        }
        self.scales.retain(|(i, _, _)| *i != idx);
        if let Some(scale) = scale_micro {
            if scale == 0 {
                return Err(IioError::BadScale);
            }
            self.scales.push((idx, scale, offset));
        }
        Ok(())
    }

    /// Sourced (scale_micro, offset) for a scan index.
    pub fn channel_scale(&self, idx: u32) -> Option<(i64, i64)> {
        self.scales
            .iter()
            .find(|(i, _, _)| *i == idx)
            .map(|(_, scale, offset)| (*scale, *offset))
    }

    fn channel_base(&self, idx: u32) -> Option<String> {
        self.channels.iter().find(|c| c.scan_index == idx).map(|c| {
            if c.modifier.is_empty() {
                alloc::format!("in_{}", c.kind.prefix())
            } else {
                alloc::format!("in_{}_{}", c.kind.prefix(), c.modifier)
            }
        })
    }

    /// `in_<chan>_scale` attribute name, present only when
    /// the scale is sourced. Unsourced scale publishes no
    /// attribute rather than a guessed one.
    pub fn scale_attr(&self, idx: u32) -> Option<String> {
        self.channel_scale(idx)?;
        self.channel_base(idx)
            .map(|base| alloc::format!("{base}_scale"))
    }

    /// `in_<chan>_offset` attribute name, present only
    /// alongside a sourced scale.
    pub fn offset_attr(&self, idx: u32) -> Option<String> {
        self.channel_scale(idx)?;
        self.channel_base(idx)
            .map(|base| alloc::format!("{base}_offset"))
    }

    /// The `in_<chan>_scale` file content: Linux prints the
    /// scale as a decimal in SI units per raw count; here
    /// the sourced value is micro-units, so render exactly
    /// six fractional digits, sign included, no rounding.
    pub fn scale_text(&self, idx: u32) -> Option<String> {
        let (scale_micro, _) = self.channel_scale(idx)?;
        let sign = if scale_micro < 0 { "-" } else { "" };
        let abs = scale_micro.unsigned_abs();
        Some(alloc::format!(
            "{sign}{}.{:06}",
            abs / 1_000_000,
            abs % 1_000_000
        ))
    }

    /// Convert a raw reading to micro-units:
    /// `(raw + offset) * scale_micro`, checked. Refused
    /// when the scale is unsourced.
    pub fn convert_micro(&self, idx: u32, raw: i64) -> Result<i64, IioError> {
        let (scale, offset) = self.channel_scale(idx).ok_or(IioError::ScaleUnknown)?;
        raw.checked_add(offset)
            .and_then(|v| v.checked_mul(scale))
            .ok_or(IioError::BadScale)
    }

    /// A core device for a published HID sensor kind: channels in
    /// publication order, 32-bit storage, plus a timestamp
    /// channel last (Linux scan layout).
    pub fn for_kind(kind: crate::hid_sensor::HidSensorKind) -> Self {
        use crate::hid_sensor::HidSensorKind as K;
        let (name, chan, axes): (&str, ChanType, &[&str]) = match kind {
            K::Accelerometer3D => ("accel_3d", ChanType::Accel, &["x", "y", "z"]),
            K::Gyrometer3D => ("gyro_3d", ChanType::Anglvel, &["x", "y", "z"]),
            K::Magnetometer3D => ("magn_3d", ChanType::Magn, &["x", "y", "z"]),
            K::AmbientLight => ("als", ChanType::Intensity, &[""]),
            K::Proximity => ("prox", ChanType::Proximity, &[""]),
            K::Inclinometer => ("incli_3d", ChanType::Accel, &["x", "y", "z"]),
        };
        let mut dev = Self::new(name, 1000);
        for (i, axis) in axes.iter().enumerate() {
            let _ = dev.add_channel(Channel {
                kind: chan,
                modifier: String::from(*axis),
                scan_index: i as u32,
                real_bits: 32,
                storage_bits: 32,
            });
        }
        let _ = dev.add_channel(Channel {
            kind: ChanType::Timestamp,
            modifier: String::new(),
            scan_index: axes.len() as u32,
            real_bits: 64,
            storage_bits: 64,
        });
        dev
    }

    /// Toggle one scan channel (`scan_elements/in_<chan>_en`
    /// store), through the mask rules.
    pub fn set_scan_enabled(&mut self, idx: u32, on: bool) -> Result<(), IioError> {
        if idx >= 64 {
            return Err(IioError::BadScanMask);
        }
        let mask = if on {
            self.scan_mask | (1u64 << idx)
        } else {
            self.scan_mask & !(1u64 << idx)
        };
        self.set_scan_mask(mask)
    }

    /// Assigned trigger name, if any.
    pub fn trigger(&self) -> Option<&str> {
        self.trigger.as_deref()
    }

    /// `buffer/length`: capture queue capacity in records.
    pub fn buffer_length(&self) -> usize {
        self.capture_capacity
    }

    /// Set `buffer/length` (refused while enabled, as Linux).
    pub fn set_buffer_length(&mut self, n: usize) -> Result<(), IioError> {
        if self.buffer_enabled {
            return Err(IioError::BufferEnabled);
        }
        if n == 0 || n > 65536 {
            return Err(IioError::BadScanMask);
        }
        self.capture_capacity = n;
        Ok(())
    }
}

/// The non-HID IIO registry: `iio:device<N>` allocation for
/// devices that are not HID sensors (#5732 remainder; HID
/// publication stays in `hid_sensor_pub`). Ids are
/// monotonic and never reused, so a stale userspace path
/// can never silently name a different device; names are
/// unique among live devices. This layer owns allocation
/// and the sysfs path projection; kobject publication is
/// wiring's, following the `hid_sensor_pub` pattern.
#[derive(Clone, Debug, Default)]
pub struct IioRegistry {
    next_id: u32,
    live: Vec<(u32, String)>,
}

impl IioRegistry {
    /// An empty registry; first id is 0.
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a device by name; returns its
    /// `iio:device<N>` id. Duplicate live names refuse.
    pub fn register(&mut self, name: &str) -> Result<u32, IioError> {
        if name.is_empty() || self.live.iter().any(|(_, n)| n == name) {
            return Err(IioError::DuplicateName);
        }
        let id = self.next_id;
        self.next_id += 1;
        self.live.push((id, String::from(name)));
        Ok(id)
    }

    /// Withdraw a device. Its id is retired, never reused.
    pub fn unregister(&mut self, id: u32) -> bool {
        let before = self.live.len();
        self.live.retain(|(i, _)| *i != id);
        self.live.len() != before
    }

    /// Live (id, name) pairs in registration order.
    pub fn live(&self) -> &[(u32, String)] {
        &self.live
    }

    /// Id of a live device by name.
    pub fn id_of(&self, name: &str) -> Option<u32> {
        self.live.iter().find(|(_, n)| n == name).map(|(id, _)| *id)
    }

    /// Sysfs projection for one id: the class device, the
    /// bus symlink iio-sensor-proxy walks, and the `name`
    /// attribute path. Pure projection — publication is
    /// wiring's kobject work.
    pub fn sysfs_paths(id: u32) -> (String, String, String) {
        (
            alloc::format!("/sys/class/iio/iio:device{id}"),
            alloc::format!("/sys/bus/iio/devices/iio:device{id}"),
            alloc::format!("/sys/class/iio/iio:device{id}/name"),
        )
    }
}

/// LIS3DH accelerometer codec (Linux `drivers/iio/accel/st_accel`
/// LIS3DH): WHO_AM_I 0x0f reads 0x33, output registers
/// 0x28..0x2d little-endian signed 16-bit per axis, normal mode
/// 10-bit left-justified. First non-HID I2C chip over the core
/// (#4114); the I2C transfer itself is the bus driver's.
pub mod lis3dh {
    /// I2C addresses (SA0 low/high).
    pub const I2C_ADDRS: [u8; 2] = [0x18, 0x19];
    pub const REG_WHO_AM_I: u8 = 0x0f;
    pub const WHO_AM_I: u8 = 0x33;
    pub const REG_OUT_X_L: u8 = 0x28;
    /// CTRL_REG1: ODR + axis enables; 0x57 = 100 Hz, all axes.
    pub const REG_CTRL1: u8 = 0x20;
    pub const CTRL1_100HZ_XYZ: u8 = 0x57;

    /// Whether a WHO_AM_I read identifies a LIS3DH.
    pub const fn identified(who_am_i: u8) -> bool {
        who_am_i == WHO_AM_I
    }

    /// Decode OUT_X_L..OUT_Z_H into milli-g at +-2g full scale
    /// (1 mg/digit in normal mode, Linux st_accel scale).
    pub fn decode_milli_g(regs: [u8; 6]) -> [i32; 3] {
        let mut out = [0i32; 3];
        for axis in 0..3 {
            let raw = i16::from_le_bytes([regs[axis * 2], regs[axis * 2 + 1]]);
            out[axis] = i32::from(raw >> 6);
        }
        out
    }
}

#[cfg(test)]
mod lis3dh_tests {
    use super::lis3dh::{decode_milli_g, identified};

    #[test]
    fn lis3dh_decode() {
        assert!(identified(0x33));
        assert!(!identified(0xff));
        // 1g on Z: 1000 digits << 6.
        let z = (1000i16 << 6).to_le_bytes();
        assert_eq!(decode_milli_g([0, 0, 0, 0, z[0], z[1]]), [0, 0, 1000]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn accel() -> IioDevice {
        let mut d = IioDevice::new("lis3dh", 400);
        for (i, axis) in ["x", "y", "z"].iter().enumerate() {
            d.add_channel(Channel {
                kind: ChanType::Accel,
                modifier: String::from(*axis),
                scan_index: u32::try_from(i).expect("small"),
                real_bits: 12,
                storage_bits: 16,
            })
            .expect("channel");
        }
        d.add_channel(Channel {
            kind: ChanType::Timestamp,
            modifier: String::new(),
            scan_index: 3,
            real_bits: 64,
            storage_bits: 64,
        })
        .expect("timestamp");
        d
    }

    #[test]
    fn channel_attrs_and_validation() {
        let d = accel();
        assert_eq!(d.channels()[0].raw_attr(), "in_accel_x_raw");
        let mut d = accel();
        assert_eq!(
            d.add_channel(Channel {
                kind: ChanType::Temp,
                modifier: String::new(),
                scan_index: 0,
                real_bits: 12,
                storage_bits: 16,
            }),
            Err(IioError::BadChannel),
            "scan index collision"
        );
    }

    #[test]
    fn buffer_rules() {
        let mut d = accel();
        assert_eq!(d.set_buffer_enabled(true), Err(IioError::NoTrigger));
        d.set_trigger(Some("hrtimer0")).expect("trigger");
        assert_eq!(d.set_buffer_enabled(true), Err(IioError::BadScanMask));
        d.set_scan_mask(0b1111).expect("mask");
        assert_eq!(d.record_bytes(), 16, "3x2B + pad + 8B timestamp");
        d.set_buffer_enabled(true).expect("enable");
        assert_eq!(d.set_scan_mask(0b0111), Err(IioError::BufferEnabled));
        assert_eq!(d.set_trigger(None), Err(IioError::BufferEnabled));
        d.set_buffer_enabled(false).expect("disable");
        assert!(d.set_scan_mask(0b0111).is_ok());
        assert_eq!(d.set_scan_mask(1 << 9), Err(IioError::BadScanMask));
    }

    #[test]
    fn capture_records_and_scan_elements() {
        let mut d = accel();
        assert_eq!(d.push_sample(&[(0, 1)]), Err(IioError::NoTrigger));
        d.set_trigger(Some("hrtimer0")).expect("trigger");
        d.set_scan_mask(0b1111).expect("mask");
        d.set_buffer_enabled(true).expect("enable");
        d.push_sample(&[(0, 0x1234), (1, 2), (2, 3), (3, 99)])
            .expect("push");
        assert_eq!(d.capture_len(), 1);
        let recs = d.drain_capture(4);
        assert_eq!(recs[0].len(), 16);
        assert_eq!(&recs[0][0..2], &[0x34, 0x12]);
        assert_eq!(u64::from_le_bytes(recs[0][8..16].try_into().unwrap()), 99);
        assert!(d.scan_enabled(0) && !d.scan_enabled(9));
        assert!(d.scan_element_attrs().iter().any(|a| a == "in_accel_x_en"));
    }

    #[test]
    fn scale_offset_and_registry() {
        let mut d = accel();
        // Unsourced: no attribute, conversion refuses.
        assert_eq!(d.scale_attr(0), None);
        assert_eq!(d.convert_micro(0, 10), Err(IioError::ScaleUnknown));
        assert_eq!(d.set_channel_scale(0, Some(0), 0), Err(IioError::BadScale));
        assert_eq!(
            d.set_channel_scale(9, Some(1), 0),
            Err(IioError::BadChannel)
        );
        d.set_channel_scale(0, Some(9_806_650), -2).expect("scale");
        assert_eq!(d.scale_attr(0).as_deref(), Some("in_accel_x_scale"));
        assert_eq!(d.offset_attr(0).as_deref(), Some("in_accel_x_offset"));
        assert_eq!(d.scale_text(0).as_deref(), Some("9.806650"));
        assert_eq!(d.convert_micro(0, 3), Ok(9_806_650));
        // Clearing returns to unsourced.
        d.set_channel_scale(0, None, 0).expect("clear");
        assert_eq!(d.scale_attr(0), None);

        let mut reg = IioRegistry::new();
        let a = reg.register("aoc_accel").expect("register");
        let b = reg.register("aoc_als").expect("register");
        assert_eq!((a, b), (0, 1));
        assert_eq!(reg.register("aoc_accel"), Err(IioError::DuplicateName));
        assert!(reg.unregister(a));
        // Ids are never reused; the name may return.
        assert_eq!(reg.register("aoc_accel"), Ok(2));
        assert_eq!(reg.id_of("aoc_als"), Some(1));
        let (class, bus, name) = IioRegistry::sysfs_paths(2);
        assert_eq!(class, "/sys/class/iio/iio:device2");
        assert_eq!(bus, "/sys/bus/iio/devices/iio:device2");
        assert_eq!(name, "/sys/class/iio/iio:device2/name");
    }

    #[test]
    fn frequency_bounds() {
        let mut d = accel();
        assert!(d.set_sampling_frequency(100).is_ok());
        assert_eq!(d.sampling_frequency(), Some(100));
        assert_eq!(d.set_sampling_frequency(0), Err(IioError::BadFrequency));
        assert_eq!(d.set_sampling_frequency(401), Err(IioError::BadFrequency));
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
pub mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_iio_core() -> TestResult {
        let mut d = IioDevice::new("smoke", 100);
        let ch = Channel {
            kind: ChanType::Accel,
            modifier: String::from("x"),
            scan_index: 0,
            real_bits: 12,
            storage_bits: 16,
        };
        if d.add_channel(ch).is_err() || d.set_buffer_enabled(true) != Err(IioError::NoTrigger) {
            return TestResult::Fail("iio core rules wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input", smoke_iio_core);

    fn smoke_iio_scale_registry() -> TestResult {
        let mut d = IioDevice::new("aoc_accel", 0);
        let ch = Channel {
            kind: ChanType::Accel,
            modifier: String::from("x"),
            scan_index: 0,
            real_bits: 32,
            storage_bits: 32,
        };
        if d.add_channel(ch).is_err()
            || d.convert_micro(0, 1) != Err(IioError::ScaleUnknown)
            || d.set_channel_scale(0, Some(1_500_000), 0).is_err()
            || d.scale_text(0).as_deref() != Some("1.500000")
            || d.convert_micro(0, 2) != Ok(3_000_000)
        {
            return TestResult::Fail("iio scale/offset rules wrong");
        }
        let mut reg = IioRegistry::new();
        if reg.register("aoc_accel") != Ok(0)
            || reg.register("aoc_accel") != Err(IioError::DuplicateName)
            || !reg.unregister(0)
            || reg.register("aoc_accel") != Ok(1)
        {
            return TestResult::Fail("iio registry id rules wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input", smoke_iio_scale_registry);
}
