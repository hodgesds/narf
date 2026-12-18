// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Vendor-laptop hwmon publication model (#4119).
//!
//! ThinkPad EC temperatures/fan tach, HP WMI HDD temperature, and
//! friends all publish through the hwmon class with Linux's
//! conventions: temperatures in millidegrees Celsius, fan speed in
//! RPM, a `_label` per channel, and a fault indication instead of
//! a fabricated value when the firmware read fails. The per-family
//! register offsets need DSDT/EC grounding per model (the #4119
//! remainder, hardware-gated); this module is the shared
//! publication core those families feed: raw-reading conversion,
//! channel naming/numbering, duplicate-label refusal, and the
//! stale/fault presentation decision. No register offsets are
//! invented here.

use alloc::string::String;
use alloc::vec::Vec;

/// What a channel measures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SensorKind {
    /// Temperature, published as `temp<N>_input` (millidegree C).
    Temp,
    /// Fan tachometer, published as `fan<N>_input` (RPM).
    Fan,
    /// Fan PWM level, published as `pwm<N>` (0..=255).
    Pwm,
}

impl SensorKind {
    fn prefix(self) -> &'static str {
        match self {
            SensorKind::Temp => "temp",
            SensorKind::Fan => "fan",
            SensorKind::Pwm => "pwm",
        }
    }
}

/// One published channel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Channel {
    /// Measurement kind.
    pub kind: SensorKind,
    /// 1-based hwmon index within the kind.
    pub index: u32,
    /// `temp<N>_label` text (e.g. "CPU", "HDD").
    pub label: String,
}

impl Channel {
    /// The `_input` attribute name (`pwm<N>` has no `_input`).
    pub fn input_attr(&self) -> String {
        match self.kind {
            SensorKind::Pwm => alloc::format!("pwm{}", self.index),
            kind => alloc::format!("{}{}_input", kind.prefix(), self.index),
        }
    }

    /// The `_label` attribute name.
    pub fn label_attr(&self) -> String {
        alloc::format!("{}{}_label", self.kind.prefix(), self.index)
    }
}

/// A set of channels for one hwmon device, numbered per kind in
/// registration order like Linux hwmon channel registration.
#[derive(Clone, Debug, Default)]
pub struct Publication {
    channels: Vec<Channel>,
}

impl Publication {
    /// Empty publication.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a channel. Duplicate (kind, label) pairs are refused:
    /// two channels claiming to be "CPU" would make consumers
    /// read whichever the filesystem enumerates first.
    pub fn add(&mut self, kind: SensorKind, label: &str) -> Option<&Channel> {
        if label.is_empty()
            || self
                .channels
                .iter()
                .any(|c| c.kind == kind && c.label == label)
        {
            return None;
        }
        let index =
            u32::try_from(self.channels.iter().filter(|c| c.kind == kind).count()).ok()? + 1;
        self.channels.push(Channel {
            kind,
            index,
            label: String::from(label),
        });
        self.channels.last()
    }

    /// All channels, registration order.
    pub fn channels(&self) -> &[Channel] {
        &self.channels
    }
}

/// Convert a raw EC temperature byte to millidegrees. EC temp
/// registers report whole degrees, often with a model-specific
/// offset; `0x00`/`0xff` are the usual "no sensor" sentinels and
/// must fault, not publish as 0 °C / 255 °C.
pub fn ec_temp_millidegree(raw: u8, offset_c: i32) -> Option<i32> {
    if raw == 0x00 || raw == 0xff {
        return None;
    }
    Some((i32::from(raw) + offset_c) * 1000)
}

/// Convert a fan tachometer period count to RPM. Linux thinkpad
/// ACPI reports RPM directly; ECs that report a period use
/// `rpm = clock_hz * 60 / (period * pulses_per_rev)`. A zero
/// period is a stopped or absent fan: 0 RPM, not a fault.
pub fn tach_rpm(period: u32, clock_hz: u32, pulses_per_rev: u32) -> Option<u32> {
    if pulses_per_rev == 0 || clock_hz == 0 {
        return None;
    }
    if period == 0 {
        return Some(0);
    }
    let rpm = u64::from(clock_hz) * 60 / (u64::from(period) * u64::from(pulses_per_rev));
    u32::try_from(rpm).ok()
}

/// ThinkPad fan level (HFSP set-level, 0=auto, 1..=7,
/// 255=full) as hwmon `pwm1` (0..=255): auto publishes 0 with
/// `pwm1_enable=2` semantics left to the caller, levels scale
/// linearly, full-speed is 255. This is the set level, not a
/// tachometer reading — `fan1_input` stays unpublished until
/// an EC tach source is grounded per model (#4119).
pub fn thinkpad_level_pwm(level: u32) -> u32 {
    match level {
        0 => 0,
        1..=7 => level * 255 / 7,
        _ => 255,
    }
}

/// Inverse: a `pwm1` store to the nearest HFSP level.
pub fn thinkpad_pwm_level(pwm: u32) -> u32 {
    match pwm {
        0 => 0,
        255.. => 255,
        v => ((v * 7 + 127) / 255).clamp(1, 7),
    }
}

/// How a reading should be presented to sysfs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Presentation {
    /// Fresh value, publish it.
    Value(i64),
    /// Firmware read failed: hwmon `_fault` = 1 and the input
    /// read errors, rather than publishing a stale number as new.
    Fault,
}

/// Decide presentation from a conversion result. Kept separate so
/// every vendor family faults the same way.
pub fn present(converted: Option<i64>) -> Presentation {
    match converted {
        Some(v) => Presentation::Value(v),
        None => Presentation::Fault,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbering_and_attr_names() {
        let mut p = Publication::new();
        let cpu = p.add(SensorKind::Temp, "CPU").expect("cpu").clone();
        let hdd = p.add(SensorKind::Temp, "HDD").expect("hdd").clone();
        let fan = p.add(SensorKind::Fan, "Fan").expect("fan").clone();
        assert_eq!(cpu.input_attr(), "temp1_input");
        assert_eq!(hdd.input_attr(), "temp2_input");
        assert_eq!(hdd.label_attr(), "temp2_label");
        assert_eq!(fan.input_attr(), "fan1_input");
        assert!(p.add(SensorKind::Temp, "CPU").is_none(), "duplicate label");
        assert!(p.add(SensorKind::Temp, "").is_none(), "empty label");
    }

    #[test]
    fn ec_temp_conversion_and_sentinels() {
        assert_eq!(ec_temp_millidegree(55, 0), Some(55_000));
        assert_eq!(ec_temp_millidegree(55, -5), Some(50_000));
        assert_eq!(ec_temp_millidegree(0x00, 0), None);
        assert_eq!(ec_temp_millidegree(0xff, 0), None);
    }

    #[test]
    fn tach_conversion() {
        // 32768 Hz clock, 2 pulses/rev, period 512 -> 1920 RPM.
        assert_eq!(tach_rpm(512, 32_768, 2), Some(1920));
        assert_eq!(tach_rpm(0, 32_768, 2), Some(0));
        assert_eq!(tach_rpm(512, 0, 2), None);
        assert_eq!(tach_rpm(512, 32_768, 0), None);
    }

    #[test]
    fn thinkpad_pwm_mapping() {
        assert_eq!(thinkpad_level_pwm(0), 0);
        assert_eq!(thinkpad_level_pwm(7), 255);
        assert_eq!(thinkpad_level_pwm(255), 255);
        for level in 1..=7 {
            assert_eq!(thinkpad_pwm_level(thinkpad_level_pwm(level)), level);
        }
        assert_eq!(thinkpad_pwm_level(0), 0);
        assert_eq!(thinkpad_pwm_level(255), 255);
    }

    #[test]
    fn fault_presentation() {
        assert_eq!(present(Some(42)), Presentation::Value(42));
        assert_eq!(present(None), Presentation::Fault);
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_vendor_hwmon() -> TestResult {
        let mut p = Publication::new();
        if p.add(SensorKind::Temp, "CPU").map(|c| c.index) != Some(1) {
            return TestResult::Fail("hwmon numbering wrong");
        }
        if ec_temp_millidegree(0xff, 0).is_some() {
            return TestResult::Fail("sentinel published as temperature");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/platform", smoke_vendor_hwmon);
}
