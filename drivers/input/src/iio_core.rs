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
//! core as a pure registry, in Linux `drivers/iio/industrialio-*`
//! terms: a device has channels, the scan mask selects which
//! channels a buffered capture includes, the mask cannot change
//! while the buffer is enabled, and enabling the buffer requires
//! a trigger and a non-empty mask. The chardev, sysfs projection
//! of this registry, and the first I2C chip driver remain the
//! #4114 remainder.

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

    /// Current sampling frequency, once set.
    pub const fn sampling_frequency(&self) -> Option<u32> {
        self.sampling_frequency_hz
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
}
