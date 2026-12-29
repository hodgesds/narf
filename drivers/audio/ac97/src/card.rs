// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) by Jaroslav Kysela <perex@perex.cz>
// Linux sources for this file:
// - sound/pci/ac97/ac97_codec.c (snd_ac97_cnew, card names) (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/sound/pci/ac97/ac97_codec.c
// Modified 2026-12-24: rewritten in Rust for the NARF sound core.
// Linux kernel credits: see LICENSES.md.

//! A bus as part of a sound card: what the sound core's `PcmDevice` asks
//! about controls, names and `/proc` files, answered once for every
//! controller driver.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use narf_drivers_sound::format::SampleRate;
use narf_drivers_sound::hardware::ControlWire;
use narf_drivers_sound::mixer::{ControlId, ControlInfo, ControlKind, ControlValue};
use narf_drivers_sound::SoundError;
use narf_scheduler::device_lock::DeviceLock;

use crate::bus::{Bus, ControlRef};
use crate::codec::{rate, Error};
use crate::control::{Shape, Value};

impl From<Error> for SoundError {
    fn from(e: Error) -> Self {
        match e {
            Error::NoControl => SoundError::NoSuchControl,
            Error::Invalid => SoundError::OutOfRange,
            Error::Busy => SoundError::DeviceBusy,
            Error::ReadOnly => SoundError::InvalidParams,
            Error::NoCodec | Error::NotAudio => SoundError::BadState,
        }
    }
}

/// The sound core's names for a set of [`rate`] bits, slowest first.
pub fn sample_rates(bits: u32) -> Vec<SampleRate> {
    [
        (rate::R5512, SampleRate::R5512),
        (rate::R8000, SampleRate::R8000),
        (rate::R11025, SampleRate::R11025),
        (rate::R16000, SampleRate::R16000),
        (rate::R22050, SampleRate::R22050),
        (rate::R32000, SampleRate::R32000),
        (rate::R44100, SampleRate::R44100),
        (rate::R48000, SampleRate::R48000),
        (rate::R88200, SampleRate::R88200),
        (rate::R96000, SampleRate::R96000),
    ]
    .into_iter()
    .filter(|(bit, _)| bits & bit != 0)
    .map(|(_, rate)| rate)
    .collect()
}

/// The bus, and the streams that were closed while it was away.
#[derive(Debug)]
struct Away {
    bus: Option<Bus>,
    closed: Vec<usize>,
}

/// A card's bus. The bus is away while [`CardBus::resume`] has it, and for
/// good after [`CardBus::disconnect`]: nothing can reach the codecs then.
#[derive(Debug)]
pub struct CardBus {
    bus: DeviceLock<Away>,
    /// Every control, in the order of the card's numbering. A mixer does
    /// not change once it is on a card.
    controls: Vec<(ControlRef, ControlKind)>,
    /// The first codec's names, for the card's.
    name: String,
    short_name: &'static str,
    components: String,
}

impl CardBus {
    pub fn new(bus: Bus) -> Self {
        let controls = bus
            .controls()
            .filter_map(|(at, control)| {
                let info = bus.control_info(at)?;
                let kind = match info.shape {
                    Shape::Integer(_) => ControlKind::NamedInteger,
                    Shape::Switch => ControlKind::NamedSwitch,
                    Shape::Enum(_) => ControlKind::NamedEnum,
                    Shape::Status if control.name.ends_with("Con Mask") => {
                        ControlKind::Iec958ConMask
                    }
                    Shape::Status if info.read_only => ControlKind::Iec958ProMask,
                    Shape::Status => ControlKind::Iec958Default,
                };
                Some((at, kind))
            })
            .collect();
        Self {
            controls,
            name: bus.codec(0).map_or(String::new(), |c| c.name()),
            short_name: bus.codec(0).map_or("", |c| c.short_name()),
            components: bus.components(),
            bus: DeviceLock::new(Away {
                bus: Some(bus),
                closed: Vec::new(),
            }),
        }
    }

    /// Work on the bus.
    pub fn with<R>(&self, f: impl FnOnce(&mut Bus) -> R) -> Result<R, SoundError> {
        self.bus
            .lock()
            .bus
            .as_mut()
            .map(f)
            .ok_or(SoundError::BadState)
    }

    /// Give a stream's slots back.
    pub fn close_stream(&self, index: usize) {
        let mut state = self.bus.lock();
        match state.bus.as_mut() {
            Some(bus) => bus.close_stream(index),
            None => state.closed.push(index),
        }
    }

    /// The card's mixer name: its first codec's.
    pub fn mixer_name(&self) -> &str {
        &self.name
    }

    /// The first codec's chip, without who made it.
    pub fn short_name(&self) -> &'static str {
        self.short_name
    }

    pub fn components(&self) -> &str {
        &self.components
    }

    // ── controls ────────────────────────────────────────────────────

    pub fn len(&self) -> usize {
        self.controls.len()
    }

    pub fn is_empty(&self) -> bool {
        self.controls.is_empty()
    }

    pub fn controls(&self) -> impl Iterator<Item = ControlId> + '_ {
        (0..)
            .zip(&self.controls)
            .map(|(index, (_, kind))| ControlId { index, kind: *kind })
    }

    fn at(&self, id: ControlId) -> Result<ControlRef, SoundError> {
        self.controls
            .get(id.index as usize)
            .filter(|(_, kind)| *kind == id.kind)
            .map(|(at, _)| *at)
            .ok_or(SoundError::NoSuchControl)
    }

    pub fn control_info(&self, id: ControlId) -> Result<ControlInfo, SoundError> {
        let at = self.at(id)?;
        let info = self
            .with(|bus| bus.control_info(at))?
            .ok_or(SoundError::NoSuchControl)?;
        let status = info.shape == Shape::Status;
        Ok(ControlInfo {
            id,
            name: id.kind.name(),
            value_min: 0,
            value_max: if status { 0 } else { info.shape.max() },
            step: i32::from(!status),
            channels: if status { 1 } else { info.channels },
            is_boolean: info.shape == Shape::Switch,
            is_read_only: info.read_only,
        })
    }

    pub fn control_items(&self, id: ControlId) -> Vec<&'static str> {
        let info = self
            .at(id)
            .and_then(|at| self.with(|bus| bus.control_info(at)));
        match info {
            Ok(Some(info)) => match info.shape {
                Shape::Enum(items) => items.to_vec(),
                _ => Vec::new(),
            },
            _ => Vec::new(),
        }
    }

    /// A control's name, and its codec's number as the index
    /// (`snd_ac97_cnew`).
    pub fn control_wire(&self, id: ControlId) -> Option<ControlWire> {
        let (codec, index) = self.at(id).ok()?;
        self.with(|bus| {
            let c = bus.codec(codec)?;
            Some(ControlWire {
                device: 0,
                index: u32::from(c.num),
                name: Some(c.controls().get(index)?.name.to_string()),
                iface: None,
            })
        })
        .ok()?
    }

    /// The decibel scale, as TLV words.
    pub fn control_tlv(&self, id: ControlId) -> Result<Vec<u32>, SoundError> {
        let (codec, index) = self.at(id)?;
        self.with(|bus| bus.codec(codec)?.controls().get(index)?.db)?
            .map(|db| db.words().to_vec())
            .ok_or(SoundError::NoSuchControl)
    }

    pub fn get_control(&self, id: ControlId) -> Result<ControlValue, SoundError> {
        let at = self.at(id)?;
        Ok(match self.with(|bus| bus.get_control(at))?? {
            Value::Pair([left, right]) => ControlValue::Integer { left, right },
            Value::Status(status) => ControlValue::iec958(&status),
        })
    }

    pub fn set_control(&self, id: ControlId, value: ControlValue) -> Result<(), SoundError> {
        let at = self.at(id)?;
        let value = match value {
            ControlValue::Integer { left, right } => Value::Pair([left, right]),
            ControlValue::Iec958([a, b, c, d, ..]) => Value::Status([a, b, c, d]),
            _ => return Err(SoundError::InvalidParams),
        };
        self.with(|bus| bus.set_control(at, value))??;
        Ok(())
    }

    // ── /proc ───────────────────────────────────────────────────────

    /// Each codec's report and register dump (`snd_ac97_proc_init`).
    pub fn proc_files(&self) -> Vec<String> {
        self.with(|bus| {
            bus.codecs()
                .flat_map(|c| {
                    let name = c.proc_name();
                    [
                        format!("codec97#0/{name}"),
                        format!("codec97#0/{name}+regs"),
                    ]
                })
                .collect()
        })
        .unwrap_or_default()
    }

    pub fn proc_text(&self, name: &str) -> Option<String> {
        let name = name.strip_prefix("codec97#0/")?;
        let (name, dump) = match name.strip_suffix("+regs") {
            Some(name) => (name, true),
            None => (name, false),
        };
        self.with(|bus| {
            let c = bus.codecs_mut().find(|c| c.proc_name() == name)?;
            Some(if dump { c.proc_regs() } else { c.proc_text() })
        })
        .ok()?
    }

    // ── power ───────────────────────────────────────────────────────

    pub fn suspend(&self) {
        let _ = self.with(|bus| bus.codecs_mut().for_each(|c| c.suspend()));
    }

    /// Wake the codecs, which takes hundreds of milliseconds: the bus is
    /// away for that long, rather than others waiting for the lock.
    pub fn resume(&self) {
        let Some(mut bus) = self.bus.lock().bus.take() else {
            return;
        };
        bus.codecs_mut().for_each(|c| c.resume());
        let mut state = self.bus.lock();
        for stream in core::mem::take(&mut state.closed) {
            bus.close_stream(stream);
        }
        state.bus = Some(bus);
    }

    /// Let go of the codecs for good. A program may still have a stream or
    /// the mixer open, and the hardware may be someone else's by then.
    pub fn disconnect(&self) {
        let bus = self.bus.lock().bus.take();
        drop(bus);
    }
}
