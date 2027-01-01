// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! AoC sensors + auto-rotate for panther (Pixel 7 D4, #5732).
//!
//! Evidence [image, via #5732 design]: panther has no
//! AP-visible accel/gyro/compass/baro/light/prox nodes; the
//! sensors are AoC/CHRE-hosted (`chre-supported` on
//! `google,aoc`, aoc2ap-irq gpa8-7). There is no bus driver to
//! write: this lane is a channel client on the AoC IPC
//! (#5731) plus an exposure ABI. The USF wire protocol is
//! [unknown] from DT, so payloads stay opaque and decode is
//! refused until sourced vectors exist — nothing here invents
//! message formats, units, or scales.
//!
//! iio_core audit (the #5732 design's first step, main
//! `9b0f07d93d`): `crate::iio_core` is real, not a stub —
//! `ChanType` covers accel/anglvel/magn/intensity/proximity/
//! pressure/timestamp, and `IioDevice` implements channel
//! registration with scan-index collision refusal, scan-mask
//! rules (no change while the buffer is enabled), trigger
//! assignment, buffered capture with Linux record layout
//! (timestamp 8-aligned last), sampling-frequency bounds, and
//! `scan_elements/` attribute naming. Verdict: IIO-first per
//! the design lean; this module builds `IioDevice`s over it.
//! Audit gaps named then — no `in_<chan>_scale`/`_offset`
//! in the core, no global `iio:device<N>` registry for
//! non-HID devices — are closed by the #5732 follow-up
//! slice: scale/offset + [`crate::iio_core::IioRegistry`]
//! live in the core, this client registers each published
//! kind there (ids retire on AoC reset, never reused),
//! calibration loads only through a digest-checked
//! extraction gate, and [`CompositorSeam`] is the
//! orientation/brightness hand-off. Unknown scale still
//! stays raw + disclosed, never a guessed conversion.
//!
//! Policy leans from the design, applied: accel (auto-rotate)
//! and light (brightness) gate the desktop, the rest ride if
//! the protocol gives them; streams are off by default with
//! per-client subscription and rate caps; CHRE always-on
//! context and hotword stay off; absent factory calibration
//! means every sample is flagged uncalibrated, auto-rotate
//! still works (direction-only), compass heading is refused.

use alloc::string::String;
use alloc::vec::Vec;

use crate::iio_core::{ChanType, Channel, IioDevice, IioRegistry};

/// One AoC-hosted sensor kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SensorKind {
    /// Accelerometer (auto-rotate gate).
    Accel,
    /// Gyroscope.
    Gyro,
    /// Magnetometer / compass.
    Compass,
    /// Barometer.
    Baro,
    /// Ambient light (brightness gate).
    Light,
    /// Proximity.
    Prox,
}

impl SensorKind {
    /// All kinds, gating kinds first.
    pub const ALL: [SensorKind; 6] = [
        SensorKind::Accel,
        SensorKind::Light,
        SensorKind::Gyro,
        SensorKind::Compass,
        SensorKind::Baro,
        SensorKind::Prox,
    ];

    /// Whether this kind gates the desktop (design lean:
    /// accel + light only).
    pub const fn gates_desktop(self) -> bool {
        matches!(self, SensorKind::Accel | SensorKind::Light)
    }

    /// IIO channel type for exposure.
    pub const fn chan_type(self) -> ChanType {
        match self {
            SensorKind::Accel => ChanType::Accel,
            SensorKind::Gyro => ChanType::Anglvel,
            SensorKind::Compass => ChanType::Magn,
            SensorKind::Baro => ChanType::Pressure,
            SensorKind::Light => ChanType::Intensity,
            SensorKind::Prox => ChanType::Proximity,
        }
    }

    /// Axis modifiers: x/y/z for vector sensors, one unnamed
    /// channel for scalar sensors.
    pub const fn axes(self) -> &'static [&'static str] {
        match self {
            SensorKind::Accel | SensorKind::Gyro | SensorKind::Compass => &["x", "y", "z"],
            SensorKind::Baro | SensorKind::Light | SensorKind::Prox => &[""],
        }
    }

    /// IIO device name for this kind.
    pub const fn iio_name(self) -> &'static str {
        match self {
            SensorKind::Accel => "aoc_accel",
            SensorKind::Gyro => "aoc_gyro",
            SensorKind::Compass => "aoc_magn",
            SensorKind::Baro => "aoc_pressure",
            SensorKind::Light => "aoc_als",
            SensorKind::Prox => "aoc_prox",
        }
    }
}

/// AoC channel evidence presented by wiring (#5731 slice).
/// Sensors ride the AoC; they never boot standalone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AocGate {
    /// AoC not booted (or firmware/GSA gate not passed).
    NotBooted,
    /// AoC running at this generation.
    Running {
        /// AoC generation stamp (#5731 reset count).
        generation: u64,
    },
}

/// Why a sensor operation was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SensorError {
    /// AoC channel not running; no standalone sensor path.
    AocNotRunning,
    /// USF payload decode without sourced protocol evidence.
    ProtocolUnsourced,
    /// Requested rate exceeds the subscription cap, or is 0.
    RateRefused,
    /// Unknown subscription id.
    UnknownSubscription,
    /// Sample stamped with a pre-reset AoC generation.
    StaleGeneration,
    /// Conversion requested with unknown scale: raw only.
    ScaleUnknown,
    /// Compass heading without factory calibration.
    UncalibratedCompass,
    /// Malformed sourced payload (truncated/oversized axes).
    MalformedPayload,
    /// Sample timestamp older than the last published sample
    /// for its kind: out-of-order delivery refuses.
    OutOfOrderSample,
}

/// One raw sample. Values are unscaled protocol units until a
/// sourced scale exists; `scale_micro` is `None` exactly then,
/// and conversion refuses rather than guessing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SensorSample {
    /// Which sensor.
    pub kind: SensorKind,
    /// Raw axis values (1 or 3, per [`SensorKind::axes`]).
    pub raw: Vec<i64>,
    /// Sample timestamp, ms.
    pub timestamp_ms: u64,
    /// AoC generation the sample arrived under.
    pub generation: u64,
    /// Factory calibration/registry was loaded.
    pub calibrated: bool,
    /// Sourced scale in micro-units per raw count, if known.
    pub scale_micro: Option<i64>,
}

impl SensorSample {
    /// Convert one axis to micro-units. Refused when the
    /// scale is unknown: raw + disclosed beats invented units.
    pub fn convert_micro(&self, axis: usize) -> Result<i64, SensorError> {
        let scale = self.scale_micro.ok_or(SensorError::ScaleUnknown)?;
        let raw = self.raw.get(axis).ok_or(SensorError::MalformedPayload)?;
        raw.checked_mul(scale).ok_or(SensorError::MalformedPayload)
    }

    /// Compass heading is refused uncalibrated (design lean);
    /// direction-only consumers use accel instead.
    pub fn compass_heading_allowed(&self) -> Result<(), SensorError> {
        if self.kind == SensorKind::Compass && !self.calibrated {
            return Err(SensorError::UncalibratedCompass);
        }
        Ok(())
    }
}

/// One client's subscription. Streams are off until a client
/// subscribes; the rate cap is wiring-supplied policy, not a
/// protocol constant invented here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subscription {
    /// Subscription id.
    pub id: u64,
    /// Subscribed sensor.
    pub kind: SensorKind,
    /// Requested rate, Hz, within the cap.
    pub rate_hz: u32,
}

/// The sensor channel client: gate, subscriptions, calibration
/// state, and per-kind IIO exposure devices.
#[derive(Debug)]
pub struct AocSensors {
    gate: AocGate,
    calibrated: bool,
    subscriptions: Vec<Subscription>,
    next_id: u64,
    devices: Vec<(SensorKind, IioDevice)>,
    /// Last published timestamp per kind (monotonic guard).
    last_timestamp: Vec<(SensorKind, u64)>,
    /// Last delivery time per subscription id (rate pacing).
    last_delivery: Vec<(u64, u64)>,
    registry: IioRegistry,
    published: Vec<(SensorKind, u32)>,
}

impl AocSensors {
    /// No AoC, no calibration, no streams: the power-on state.
    pub fn new() -> Self {
        Self {
            gate: AocGate::NotBooted,
            calibrated: false,
            subscriptions: Vec::new(),
            next_id: 1,
            devices: Vec::new(),
            last_timestamp: Vec::new(),
            last_delivery: Vec::new(),
            registry: IioRegistry::new(),
            published: Vec::new(),
        }
    }

    /// Record AoC channel evidence from wiring. A generation
    /// change (AoC reset) invalidates every subscription: no
    /// stale stream is served as live.
    pub fn set_gate(&mut self, gate: AocGate) {
        let generation_changed = match (self.gate, gate) {
            (AocGate::Running { generation: old }, AocGate::Running { generation: new }) => {
                old != new
            }
            (AocGate::Running { .. }, AocGate::NotBooted) => true,
            _ => false,
        };
        if generation_changed {
            self.subscriptions.clear();
            self.last_timestamp.clear();
            self.last_delivery.clear();
            for (_, dev) in &mut self.devices {
                let _ = dev.set_buffer_enabled(false);
            }
            // Retire registry ids: a pre-reset iio:device<N>
            // path must never name the post-reset device.
            for (_, id) in self.published.drain(..) {
                self.registry.unregister(id);
            }
        }
        self.gate = gate;
    }

    /// Current gate.
    pub const fn gate(&self) -> AocGate {
        self.gate
    }

    /// Factory calibration/registry loaded from the per-device
    /// extraction (never committed). Absent is a flag on every
    /// sample, not a boot failure.
    pub fn set_calibrated(&mut self, calibrated: bool) {
        self.calibrated = calibrated;
    }

    /// Whether calibration is loaded.
    pub const fn calibrated(&self) -> bool {
        self.calibrated
    }

    /// Load factory calibration/registry from the per-device
    /// extraction. Absent, empty, or digest-mismatched
    /// extraction is not fatal: sensors stay flagged
    /// uncalibrated (auto-rotate still allowed, compass
    /// heading refused), per the design lean. Returns
    /// whether calibration is now in force. The blob itself
    /// never enters this model or the tree.
    pub fn load_registry(&mut self, blob: Option<&SensorRegistryBlob>) -> bool {
        self.calibrated = matches!(
            blob,
            Some(b) if b.size > 0 && b.expected_digest == b.actual_digest
        );
        self.calibrated
    }

    /// The non-HID IIO registry this client publishes into.
    pub fn registry(&self) -> &IioRegistry {
        &self.registry
    }

    /// `iio:device<N>` id a kind is published under, once
    /// it has published in the current AoC generation.
    pub fn published_id(&self, kind: SensorKind) -> Option<u32> {
        self.published
            .iter()
            .find(|(k, _)| *k == kind)
            .map(|(_, id)| *id)
    }

    /// Live subscriptions.
    pub fn subscriptions(&self) -> &[Subscription] {
        &self.subscriptions
    }

    /// Subscribe a client at `rate_hz`, capped by
    /// `rate_cap_hz` policy. Refused unless the AoC runs.
    pub fn subscribe(
        &mut self,
        kind: SensorKind,
        rate_hz: u32,
        rate_cap_hz: u32,
    ) -> Result<u64, SensorError> {
        if !matches!(self.gate, AocGate::Running { .. }) {
            return Err(SensorError::AocNotRunning);
        }
        if rate_hz == 0 || rate_hz > rate_cap_hz {
            return Err(SensorError::RateRefused);
        }
        let id = self.next_id;
        self.next_id += 1;
        self.subscriptions.push(Subscription { id, kind, rate_hz });
        Ok(id)
    }

    /// Drop one subscription.
    pub fn unsubscribe(&mut self, id: u64) -> Result<(), SensorError> {
        let pos = self
            .subscriptions
            .iter()
            .position(|s| s.id == id)
            .ok_or(SensorError::UnknownSubscription)?;
        self.subscriptions.remove(pos);
        Ok(())
    }

    /// Decode one USF payload. `protocol_sourced` is wiring's
    /// attestation that the format comes from sourced vectors;
    /// without it the payload is refused whole, never partially
    /// decoded. The sourced shape modelled here is only the
    /// axis-count/timestamp envelope the ABI needs — the wire
    /// encoding itself remains the sourced lane's to supply.
    pub fn decode(
        &self,
        kind: SensorKind,
        raw_axes: &[i64],
        timestamp_ms: u64,
        protocol_sourced: bool,
    ) -> Result<SensorSample, SensorError> {
        let generation = match self.gate {
            AocGate::Running { generation } => generation,
            AocGate::NotBooted => return Err(SensorError::AocNotRunning),
        };
        if !protocol_sourced {
            return Err(SensorError::ProtocolUnsourced);
        }
        if raw_axes.len() != kind.axes().len() {
            return Err(SensorError::MalformedPayload);
        }
        Ok(SensorSample {
            kind,
            raw: raw_axes.to_vec(),
            timestamp_ms,
            generation,
            calibrated: self.calibrated,
            scale_micro: None,
        })
    }

    /// Accept a decoded sample into IIO exposure. Stale
    /// (pre-reset) samples refuse; the kind's `IioDevice` is
    /// built on first use over `crate::iio_core`, with the
    /// timestamp channel last per Linux scan layout.
    pub fn publish(&mut self, sample: &SensorSample) -> Result<(), SensorError> {
        match self.gate {
            AocGate::Running { generation } if generation == sample.generation => {}
            AocGate::Running { .. } => return Err(SensorError::StaleGeneration),
            AocGate::NotBooted => return Err(SensorError::AocNotRunning),
        }
        if sample.raw.len() != sample.kind.axes().len() {
            return Err(SensorError::MalformedPayload);
        }
        if let Some((_, last)) = self.last_timestamp.iter().find(|(k, _)| *k == sample.kind) {
            if sample.timestamp_ms < *last {
                return Err(SensorError::OutOfOrderSample);
            }
        }
        match self
            .last_timestamp
            .iter_mut()
            .find(|(k, _)| *k == sample.kind)
        {
            Some((_, last)) => *last = sample.timestamp_ms,
            None => self.last_timestamp.push((sample.kind, sample.timestamp_ms)),
        }
        if self.published_id(sample.kind).is_none() {
            if let Ok(id) = self.registry.register(sample.kind.iio_name()) {
                self.published.push((sample.kind, id));
            }
        }
        let dev = self.device_mut(sample.kind);
        if !dev.buffer_enabled() {
            let mask = (1u64 << (sample.kind.axes().len() + 1)) - 1;
            let _ = dev.set_scan_mask(mask);
            let _ = dev.set_trigger(Some("aoc2ap"));
            let _ = dev.set_buffer_enabled(true);
        }
        let mut values: Vec<(u32, u64)> = sample
            .raw
            .iter()
            .enumerate()
            .map(|(i, v)| (i as u32, *v as u64))
            .collect();
        values.push((sample.kind.axes().len() as u32, sample.timestamp_ms));
        dev.push_sample(&values)
            .map_err(|_| SensorError::MalformedPayload)
    }

    fn device_mut(&mut self, kind: SensorKind) -> &mut IioDevice {
        if let Some(pos) = self.devices.iter().position(|(k, _)| *k == kind) {
            return &mut self.devices[pos].1;
        }
        let mut dev = IioDevice::new(kind.iio_name(), 0);
        for (i, axis) in kind.axes().iter().enumerate() {
            let _ = dev.add_channel(Channel {
                kind: kind.chan_type(),
                modifier: String::from(*axis),
                scan_index: i as u32,
                real_bits: 32,
                storage_bits: 32,
            });
        }
        let _ = dev.add_channel(Channel {
            kind: ChanType::Timestamp,
            modifier: String::new(),
            scan_index: kind.axes().len() as u32,
            real_bits: 64,
            storage_bits: 64,
        });
        self.devices.push((kind, dev));
        let last = self.devices.len() - 1;
        &mut self.devices[last].1
    }

    /// IIO exposure device for a kind, once published to.
    pub fn device(&self, kind: SensorKind) -> Option<&IioDevice> {
        self.devices
            .iter()
            .find(|(k, _)| *k == kind)
            .map(|(_, d)| d)
    }
}

impl Default for AocSensors {
    fn default() -> Self {
        Self::new()
    }
}

impl AocSensors {
    /// Subscription ids due a delivery at `now_ms` under
    /// their subscribed rates: a subscription is due when at
    /// least `1000 / rate_hz` ms elapsed since its last
    /// delivery (first delivery is always due). Marking is
    /// separate ([`Self::mark_delivered`]) so a caller that
    /// fails to deliver does not silently consume the slot.
    pub fn due_subscriptions(&self, now_ms: u64) -> Vec<u64> {
        self.subscriptions
            .iter()
            .filter(|sub| {
                let period_ms = (1000 / u64::from(sub.rate_hz)).max(1);
                match self.last_delivery.iter().find(|(id, _)| *id == sub.id) {
                    None => true,
                    Some((_, last)) => now_ms.saturating_sub(*last) >= period_ms,
                }
            })
            .map(|sub| sub.id)
            .collect()
    }

    /// Record a delivery to one subscription at `now_ms`.
    pub fn mark_delivered(&mut self, id: u64, now_ms: u64) -> Result<(), SensorError> {
        if !self.subscriptions.iter().any(|s| s.id == id) {
            return Err(SensorError::UnknownSubscription);
        }
        match self.last_delivery.iter_mut().find(|(i, _)| *i == id) {
            Some((_, last)) => *last = now_ms,
            None => self.last_delivery.push((id, now_ms)),
        }
        Ok(())
    }

    /// Age of the newest sample for `kind` at `now_ms`, or
    /// `None` if none published this generation. Consumers
    /// (auto-rotate, brightness) use this to distrust stale
    /// streams instead of acting on old direction/light.
    pub fn sample_age_ms(&self, kind: SensorKind, now_ms: u64) -> Option<u64> {
        self.last_timestamp
            .iter()
            .find(|(k, _)| *k == kind)
            .map(|(_, last)| now_ms.saturating_sub(*last))
    }
}

/// Per-device sensor registry/calibration extraction
/// descriptor. The blob is extracted from the user's own
/// vendor image into the rootfs, never committed; wiring
/// supplies size and digests only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SensorRegistryBlob {
    /// Blob size in bytes.
    pub size: u64,
    /// Digest recorded at extraction time.
    pub expected_digest: [u8; 32],
    /// Digest of the blob actually presented.
    pub actual_digest: [u8; 32],
}

/// The compositor hand-off seam: debounced orientation
/// events (sequence-numbered, so a compositor can tell a
/// fresh rotation from a replay) and a brightness request
/// derived only from sourced light scale. Wiring owns the
/// actual compositor protocol; this layer decides what may
/// be handed over at all.
#[derive(Debug)]
pub struct CompositorSeam {
    rotate: AutoRotate,
    seq: u64,
    last_event: Option<(u64, Orientation)>,
    brightness_permille: Option<u16>,
}

impl CompositorSeam {
    /// A seam with the given auto-rotate debounce (samples).
    pub fn new(debounce_samples: u32) -> Self {
        Self {
            rotate: AutoRotate::new(debounce_samples),
            seq: 0,
            last_event: None,
            brightness_permille: None,
        }
    }

    /// Current effective orientation (manual/lock aware).
    pub fn orientation(&self) -> Orientation {
        self.rotate.orientation()
    }

    /// Rotation lock passthrough: sensor input ignored
    /// while locked.
    pub fn set_locked(&mut self, locked: bool) {
        self.rotate.set_locked(locked);
    }

    /// Manual override passthrough; wins over sensor+lock.
    pub fn set_manual(&mut self, manual: Option<Orientation>) {
        self.rotate.set_manual(manual);
    }

    /// Feed one accel sample. Returns the sequence-numbered
    /// orientation event only on an actual rotation;
    /// non-accel or malformed samples are refused whole.
    /// Direction-only: uncalibrated accel still rotates.
    pub fn on_accel_sample(
        &mut self,
        sample: &SensorSample,
    ) -> Result<Option<(u64, Orientation)>, SensorError> {
        if sample.kind != SensorKind::Accel || sample.raw.len() != 3 {
            return Err(SensorError::MalformedPayload);
        }
        match self
            .rotate
            .on_accel(sample.raw[0], sample.raw[1], sample.raw[2])
        {
            Some(orientation) => {
                self.seq += 1;
                self.last_event = Some((self.seq, orientation));
                Ok(self.last_event)
            }
            None => Ok(None),
        }
    }

    /// Last orientation event handed to the compositor.
    pub const fn last_event(&self) -> Option<(u64, Orientation)> {
        self.last_event
    }

    /// Derive a brightness request (permille) from a light
    /// sample. Requires the sample's sourced scale and a
    /// wiring-supplied full-scale reference in the same
    /// micro-units; unknown scale refuses rather than
    /// guessing lux. The request clamps to 0..=1000.
    pub fn on_light_sample(
        &mut self,
        sample: &SensorSample,
        full_scale_micro: Option<i64>,
    ) -> Result<u16, SensorError> {
        if sample.kind != SensorKind::Light || sample.raw.len() != 1 {
            return Err(SensorError::MalformedPayload);
        }
        let value_micro = sample.convert_micro(0)?;
        let full = full_scale_micro
            .filter(|f| *f > 0)
            .ok_or(SensorError::ScaleUnknown)?;
        let permille = (value_micro.saturating_mul(1_000) / full).clamp(0, 1_000) as u16;
        self.brightness_permille = Some(permille);
        Ok(permille)
    }

    /// Last brightness request, permille, if any.
    pub const fn brightness_permille(&self) -> Option<u16> {
        self.brightness_permille
    }
}

/// Compositor orientation from accel direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Orientation {
    /// Portrait, upright.
    Portrait,
    /// Landscape, rotated clockwise.
    LandscapeCw,
    /// Portrait, upside down.
    PortraitInverted,
    /// Landscape, rotated counter-clockwise.
    LandscapeCcw,
}

/// Auto-rotate model: hysteresis + debounce so flap never
/// reaches the compositor, flat posture holds the last
/// orientation, and rotation lock / manual override win over
/// the sensor. Direction-only: works uncalibrated.
#[derive(Debug)]
pub struct AutoRotate {
    current: Orientation,
    candidate: Option<Orientation>,
    candidate_streak: u32,
    /// Consecutive agreeing samples required to rotate.
    debounce_samples: u32,
    locked: bool,
    manual: Option<Orientation>,
}

impl AutoRotate {
    /// Start portrait; `debounce_samples` is compositor
    /// policy (0 is treated as 1).
    pub fn new(debounce_samples: u32) -> Self {
        Self {
            current: Orientation::Portrait,
            candidate: None,
            candidate_streak: 0,
            debounce_samples: debounce_samples.max(1),
            locked: false,
            manual: None,
        }
    }

    /// Effective orientation: manual override, else current.
    pub fn orientation(&self) -> Orientation {
        self.manual.unwrap_or(self.current)
    }

    /// Rotation lock: sensor input is ignored while locked.
    pub fn set_locked(&mut self, locked: bool) {
        self.locked = locked;
        if locked {
            self.candidate = None;
            self.candidate_streak = 0;
        }
    }

    /// Manual override wins over sensor and lock; clearing it
    /// returns to the sensor's current orientation.
    pub fn set_manual(&mut self, manual: Option<Orientation>) {
        self.manual = manual;
    }

    /// Feed one accel sample (raw x/y/z, any consistent
    /// scale). Returns the new orientation only on an actual
    /// rotation. Flat (z-dominant) and ambiguous (no axis
    /// dominant by 2x) samples hold the last orientation and
    /// reset the candidate streak.
    pub fn on_accel(&mut self, x: i64, y: i64, z: i64) -> Option<Orientation> {
        if self.locked || self.manual.is_some() {
            return None;
        }
        let (ax, ay, az) = (x.unsigned_abs(), y.unsigned_abs(), z.unsigned_abs());
        let dominant = if az >= ax && az >= ay {
            None // flat: hold
        } else if ax >= ay.saturating_mul(2) {
            Some(if x >= 0 {
                Orientation::LandscapeCw
            } else {
                Orientation::LandscapeCcw
            })
        } else if ay >= ax.saturating_mul(2) {
            Some(if y >= 0 {
                Orientation::Portrait
            } else {
                Orientation::PortraitInverted
            })
        } else {
            None // ambiguous diagonal: hold
        };
        let dominant = match dominant {
            Some(d) => d,
            None => {
                self.candidate = None;
                self.candidate_streak = 0;
                return None;
            }
        };
        if dominant == self.current {
            self.candidate = None;
            self.candidate_streak = 0;
            return None;
        }
        if self.candidate == Some(dominant) {
            self.candidate_streak += 1;
        } else {
            self.candidate = Some(dominant);
            self.candidate_streak = 1;
        }
        if self.candidate_streak >= self.debounce_samples {
            self.current = dominant;
            self.candidate = None;
            self.candidate_streak = 0;
            return Some(dominant);
        }
        None
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::*;

    fn running() -> AocSensors {
        let mut s = AocSensors::new();
        s.set_gate(AocGate::Running { generation: 1 });
        s
    }

    fn smoke_sensors_gate_and_subscribe() -> TestResult {
        let mut s = AocSensors::new();
        if s.subscribe(SensorKind::Accel, 50, 100) != Err(SensorError::AocNotRunning) {
            return TestResult::Fail("subscribed without AoC");
        }
        s.set_gate(AocGate::Running { generation: 1 });
        if s.subscribe(SensorKind::Accel, 200, 100) != Err(SensorError::RateRefused)
            || s.subscribe(SensorKind::Accel, 0, 100) != Err(SensorError::RateRefused)
        {
            return TestResult::Fail("rate cap not enforced");
        }
        let id = match s.subscribe(SensorKind::Accel, 50, 100) {
            Ok(id) => id,
            Err(_) => return TestResult::Fail("subscribe refused"),
        };
        if !SensorKind::Accel.gates_desktop()
            || !SensorKind::Light.gates_desktop()
            || SensorKind::Gyro.gates_desktop()
        {
            return TestResult::Fail("gating kinds wrong");
        }
        // AoC reset invalidates streams.
        s.set_gate(AocGate::Running { generation: 2 });
        if !s.subscriptions().is_empty()
            || s.unsubscribe(id) != Err(SensorError::UnknownSubscription)
        {
            return TestResult::Fail("stale subscription survived reset");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/aoc_sensors",
        smoke_sensors_gate_and_subscribe
    );

    fn smoke_sensors_decode_and_calibration() -> TestResult {
        let mut s = running();
        if s.decode(SensorKind::Accel, &[1, 2, 3], 10, false) != Err(SensorError::ProtocolUnsourced)
        {
            return TestResult::Fail("unsourced USF decoded");
        }
        if s.decode(SensorKind::Accel, &[1, 2], 10, true) != Err(SensorError::MalformedPayload) {
            return TestResult::Fail("truncated payload decoded");
        }
        let sample = match s.decode(SensorKind::Compass, &[1, 2, 3], 10, true) {
            Ok(v) => v,
            Err(_) => return TestResult::Fail("decode refused"),
        };
        if sample.calibrated
            || sample.compass_heading_allowed() != Err(SensorError::UncalibratedCompass)
            || sample.convert_micro(0) != Err(SensorError::ScaleUnknown)
        {
            return TestResult::Fail("uncalibrated/unknown-scale not flagged");
        }
        s.set_calibrated(true);
        let sample = match s.decode(SensorKind::Compass, &[1, 2, 3], 11, true) {
            Ok(v) => v,
            Err(_) => return TestResult::Fail("decode refused"),
        };
        if !sample.calibrated || sample.compass_heading_allowed().is_err() {
            return TestResult::Fail("calibrated compass refused");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/aoc_sensors",
        smoke_sensors_decode_and_calibration
    );

    fn smoke_sensors_iio_exposure() -> TestResult {
        let mut s = running();
        let sample = match s.decode(SensorKind::Accel, &[10, -20, 30], 1234, true) {
            Ok(v) => v,
            Err(_) => return TestResult::Fail("decode"),
        };
        if s.publish(&sample).is_err() {
            return TestResult::Fail("publish refused");
        }
        let dev = match s.device(SensorKind::Accel) {
            Some(d) => d,
            None => return TestResult::Fail("no IIO device"),
        };
        if dev.name() != "aoc_accel"
            || dev.channels().len() != 4
            || dev.channels()[3].kind != ChanType::Timestamp
            || !dev.buffer_enabled()
            || dev.capture_len() != 1
            || dev.record_bytes() != 24
        {
            return TestResult::Fail("IIO exposure shape wrong");
        }
        // Pre-reset sample refuses after a generation change.
        s.set_gate(AocGate::Running { generation: 2 });
        if s.publish(&sample) != Err(SensorError::StaleGeneration) {
            return TestResult::Fail("stale sample published");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/aoc_sensors", smoke_sensors_iio_exposure);

    fn smoke_auto_rotate_hysteresis() -> TestResult {
        let mut r = AutoRotate::new(3);
        // Two landscape samples: not yet (debounce).
        if r.on_accel(100, 0, 0).is_some() || r.on_accel(100, 0, 0).is_some() {
            return TestResult::Fail("rotated before debounce");
        }
        // Flat sample resets the streak and holds portrait.
        if r.on_accel(0, 0, 100).is_some() || r.orientation() != Orientation::Portrait {
            return TestResult::Fail("flat posture rotated");
        }
        if r.on_accel(100, 0, 0).is_some() || r.on_accel(100, 0, 0).is_some() {
            return TestResult::Fail("streak not reset by flat");
        }
        if r.on_accel(100, 0, 0) != Some(Orientation::LandscapeCw) {
            return TestResult::Fail("debounced rotation missing");
        }
        // Ambiguous diagonal holds; lock and manual win.
        if r.on_accel(70, 70, 0).is_some() {
            return TestResult::Fail("diagonal rotated");
        }
        r.set_locked(true);
        for _ in 0..5 {
            if r.on_accel(0, 100, 0).is_some() {
                return TestResult::Fail("locked rotation");
            }
        }
        r.set_manual(Some(Orientation::PortraitInverted));
        if r.orientation() != Orientation::PortraitInverted {
            return TestResult::Fail("manual override ignored");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/aoc_sensors", smoke_auto_rotate_hysteresis);

    fn smoke_sensors_monotonic_and_pacing() -> TestResult {
        let mut sensors = AocSensors::new();
        sensors.set_gate(AocGate::Running { generation: 1 });
        let fast = match sensors.subscribe(SensorKind::Accel, 100, 200) {
            Ok(id) => id,
            Err(_) => return TestResult::Fail("subscribe fast"),
        };
        let slow = match sensors.subscribe(SensorKind::Light, 1, 200) {
            Ok(id) => id,
            Err(_) => return TestResult::Fail("subscribe slow"),
        };
        // Both due initially; after delivery at t=0 the 100Hz
        // sub is due again at t=10, the 1Hz sub not until 1000.
        if sensors.due_subscriptions(0).len() != 2 {
            return TestResult::Fail("initial due");
        }
        if sensors.mark_delivered(fast, 0).is_err()
            || sensors.mark_delivered(slow, 0).is_err()
            || sensors.mark_delivered(9999, 0).is_ok()
        {
            return TestResult::Fail("mark delivered");
        }
        let due = sensors.due_subscriptions(10);
        if due != alloc::vec![fast] {
            return TestResult::Fail("pacing window");
        }
        if sensors.due_subscriptions(1000).len() != 2 {
            return TestResult::Fail("slow due at 1s");
        }
        // Out-of-order sample refuses; equal timestamp admits.
        let sample = match sensors.decode(SensorKind::Accel, &[1, 2, 3], 500, true) {
            Ok(s) => s,
            Err(_) => return TestResult::Fail("decode"),
        };
        if sensors.publish(&sample).is_err() {
            return TestResult::Fail("publish");
        }
        let older = SensorSample {
            timestamp_ms: 499,
            ..sample.clone()
        };
        if sensors.publish(&older) != Err(SensorError::OutOfOrderSample) {
            return TestResult::Fail("out-of-order admitted");
        }
        if sensors.sample_age_ms(SensorKind::Accel, 750) != Some(250)
            || sensors.sample_age_ms(SensorKind::Gyro, 750).is_some()
        {
            return TestResult::Fail("sample age");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/aoc_sensors",
        smoke_sensors_monotonic_and_pacing
    );

    fn smoke_sensors_registry_and_extraction() -> TestResult {
        let mut s = running();
        let blob = SensorRegistryBlob {
            size: 128,
            expected_digest: [5; 32],
            actual_digest: [5; 32],
        };
        if s.load_registry(Some(&blob)) != true || !s.calibrated() {
            return TestResult::Fail("verified registry not loaded");
        }
        let bad = SensorRegistryBlob {
            actual_digest: [6; 32],
            ..blob
        };
        if s.load_registry(Some(&bad)) || s.calibrated() || s.load_registry(None) {
            return TestResult::Fail("bad/absent registry calibrated sensors");
        }
        let sample = match s.decode(SensorKind::Accel, &[1, 0, 0], 1, true) {
            Ok(v) => v,
            Err(_) => return TestResult::Fail("decode"),
        };
        if s.publish(&sample).is_err() || s.published_id(SensorKind::Accel) != Some(0) {
            return TestResult::Fail("kind not registered on publish");
        }
        // Reset retires the id; republishing gets a fresh one.
        s.set_gate(AocGate::Running { generation: 2 });
        if s.published_id(SensorKind::Accel).is_some() {
            return TestResult::Fail("stale registry id survived reset");
        }
        let sample = match s.decode(SensorKind::Accel, &[1, 0, 0], 2, true) {
            Ok(v) => v,
            Err(_) => return TestResult::Fail("decode gen2"),
        };
        if s.publish(&sample).is_err() || s.published_id(SensorKind::Accel) != Some(1) {
            return TestResult::Fail("registry id reused after reset");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/aoc_sensors",
        smoke_sensors_registry_and_extraction
    );

    fn smoke_compositor_seam() -> TestResult {
        let mut seam = CompositorSeam::new(2);
        let accel = SensorSample {
            kind: SensorKind::Accel,
            raw: alloc::vec![100, 0, 0],
            timestamp_ms: 0,
            generation: 1,
            calibrated: false,
            scale_micro: None,
        };
        if seam.on_accel_sample(&accel) != Ok(None) {
            return TestResult::Fail("rotated before debounce");
        }
        if seam.on_accel_sample(&accel) != Ok(Some((1, Orientation::LandscapeCw))) {
            return TestResult::Fail("sequenced rotation event missing");
        }
        // Light without sourced scale: no guessed brightness.
        let mut light = SensorSample {
            kind: SensorKind::Light,
            raw: alloc::vec![500],
            timestamp_ms: 0,
            generation: 1,
            calibrated: false,
            scale_micro: None,
        };
        if seam.on_light_sample(&light, Some(1_000_000)) != Err(SensorError::ScaleUnknown) {
            return TestResult::Fail("brightness guessed from unknown scale");
        }
        light.scale_micro = Some(1_000);
        if seam.on_light_sample(&light, Some(1_000_000)) != Ok(500)
            || seam.brightness_permille() != Some(500)
        {
            return TestResult::Fail("brightness permille wrong");
        }
        if seam.on_light_sample(&accel, Some(1)) != Err(SensorError::MalformedPayload) {
            return TestResult::Fail("accel accepted as light");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input/aoc_sensors", smoke_compositor_seam);
}
