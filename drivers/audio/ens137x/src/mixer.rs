// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) by Jaroslav Kysela <perex@perex.cz>,
//                  Thomas Sailer <sailer@ife.ee.ethz.ch>
// Linux sources for this file:
// - sound/pci/ens1370.c (mixer section) (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/sound/pci/ens1370.c
// Modified 2026-12-24: rewritten in Rust for the NARF sound core.
// Linux kernel credits: see LICENSES.md.

//! The card's controls: the codec's, and then the controller's own.

use alloc::boxed::Box;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_drivers_audio_ac97::{regs as ac97, scap, Bus, BusOps, CardBus, Codec, Link, Template};
use narf_drivers_sound::hardware::ControlWire;
use narf_drivers_sound::mixer::{ControlId, ControlInfo, ControlKind, ControlValue};
use narf_drivers_sound::SoundError;

use crate::ak4531::{self, Ak4531};
use crate::link::Registers;
use crate::regs::{self, control, status};

/// `SNDRV_CTL_ELEM_IFACE_CARD` and `_PCM`.
const IFACE_CARD: u32 = 0;
const IFACE_PCM: u32 = 3;

/// `SNDRV_PCM_DEFAULT_CON_SPDIF`: consumer, PCM, original, 48 kHz.
const DEFAULT_CONSUMER: u32 = 0x0200_8200;

/// A control of the controller itself.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Own {
    LineIsOutput,
    MicBias,
    SpdifSwitch,
    SpdifDefault,
    SpdifMask,
    SpdifStream,
    RearCopy,
    LineToRear,
}

impl Own {
    fn name(self) -> &'static str {
        match self {
            Self::LineIsOutput => "PCM 0 Output also on Line-In Jack",
            Self::MicBias => "Mic +5V bias",
            Self::SpdifSwitch => "IEC958 Playback Switch",
            Self::SpdifDefault => "IEC958 Playback Default",
            Self::SpdifMask => "IEC958 Playback Mask",
            Self::SpdifStream => "IEC958 Playback PCM Stream",
            Self::RearCopy => "AC97 2ch->4ch Copy Switch",
            Self::LineToRear => "Line In->Rear Out Switch",
        }
    }

    fn kind(self) -> ControlKind {
        match self {
            Self::SpdifDefault | Self::SpdifStream => ControlKind::Iec958Default,
            Self::SpdifMask => ControlKind::Iec958ConMask,
            _ => ControlKind::NamedSwitch,
        }
    }

    fn iface(self) -> Option<u32> {
        match self {
            Self::LineIsOutput | Self::MicBias => Some(IFACE_CARD),
            Self::SpdifDefault | Self::SpdifMask | Self::SpdifStream => Some(IFACE_PCM),
            _ => None,
        }
    }
}

#[derive(Debug)]
pub enum Chip {
    Ak4531(Ak4531),
    Ac97(Box<CardBus>),
}

#[derive(Debug)]
pub struct Mixer {
    chip: Chip,
    own: Vec<Own>,
    /// The digital output is this card's second: the codec has one too.
    second_spdif: bool,
}

/// Where a control is.
enum At<'a> {
    Ak4531(&'a Ak4531, &'static ak4531::Control),
    Ac97(&'a CardBus),
    Own(Own),
}

impl Mixer {
    /// Bring the codec up, and find out which controls there are.
    pub fn bring_up(link: &Arc<Registers>) -> Result<Self, narf_drivers_audio_ac97::Error> {
        if link.id.is_es1370() {
            return Ok(Self {
                chip: Chip::Ak4531(Ak4531::bring_up(link)),
                own: alloc::vec![Own::LineIsOutput, Own::MicBias],
                second_spdif: false,
            });
        }
        let template = Template {
            num: 0,
            scaps: scap::AUDIO,
            subsystem: link.id.board,
        };
        let ops: Arc<dyn BusOps> = link.clone();
        let codec = Codec::bring_up(ops, Link::STANDARD, template)?;
        let ext_id = codec.ext_id;
        let mut bus = Bus::new(Link::STANDARD);
        bus.insert(0, codec);
        let mut own = Vec::new();
        if link.id.is_late() {
            {
                let mut s = link.shared();
                s.spdif_default = DEFAULT_CONSUMER;
                s.spdif_stream = DEFAULT_CONSUMER;
            }
            link.io.write32(regs::CHANNEL_STATUS, DEFAULT_CONSUMER);
            own.extend([
                Own::SpdifSwitch,
                Own::SpdifDefault,
                Own::SpdifMask,
                Own::SpdifStream,
            ]);
        }
        if ext_id & ac97::ei::SDAC != 0 {
            // Rear speakers play what the front ones do.
            link.update_status(status::REAR_MASK, status::REAR_COPY);
            own.push(Own::RearCopy);
        }
        if link.id.has_line_to_rear() {
            own.push(Own::LineToRear);
        }
        Ok(Self {
            chip: Chip::Ac97(Box::new(CardBus::new(bus))),
            own,
            second_spdif: ext_id & ac97::ei::SPDIF != 0,
        })
    }

    pub fn name(&self) -> &str {
        match &self.chip {
            Chip::Ak4531(_) => Ak4531::NAME,
            Chip::Ac97(bus) => bus.mixer_name(),
        }
    }

    pub fn components(&self) -> &str {
        match &self.chip {
            Chip::Ak4531(_) => "AK4531",
            Chip::Ac97(bus) => bus.components(),
        }
    }

    pub fn proc_files(&self) -> Vec<String> {
        match &self.chip {
            Chip::Ak4531(_) => alloc::vec!["ak4531".to_string()],
            Chip::Ac97(bus) => bus.proc_files(),
        }
    }

    pub fn proc_text(&self, name: &str) -> Option<String> {
        match &self.chip {
            Chip::Ak4531(codec) => (name == "ak4531").then(|| codec.proc_text()),
            Chip::Ac97(bus) => bus.proc_text(name),
        }
    }

    pub fn suspend(&self, link: &Registers) {
        match &self.chip {
            Chip::Ak4531(codec) => codec.suspend(link),
            Chip::Ac97(bus) => bus.suspend(),
        }
    }

    pub fn resume(&self, link: &Registers) {
        match &self.chip {
            Chip::Ak4531(codec) => codec.resume(link),
            Chip::Ac97(bus) => bus.resume(),
        }
    }

    /// Leave the codec alone from now on.
    pub fn disconnect(&self) {
        if let Chip::Ac97(bus) = &self.chip {
            bus.disconnect();
        }
        // The AK4531 is written through the registers alone, which know that
        // the card is off.
    }

    // ── controls ────────────────────────────────────────────────────

    fn codec_controls(&self) -> usize {
        match &self.chip {
            Chip::Ak4531(_) => ak4531::CONTROLS.len(),
            Chip::Ac97(bus) => bus.len(),
        }
    }

    pub fn controls(&self) -> Vec<ControlId> {
        let mut all: Vec<ControlId> = match &self.chip {
            Chip::Ak4531(_) => (0..)
                .zip(ak4531::CONTROLS)
                .map(|(index, c)| ControlId {
                    index,
                    kind: c.kind(),
                })
                .collect(),
            Chip::Ac97(bus) => bus.controls().collect(),
        };
        let first = all.len() as u32;
        all.extend((first..).zip(&self.own).map(|(index, own)| ControlId {
            index,
            kind: own.kind(),
        }));
        all
    }

    fn at(&self, id: ControlId) -> Result<At<'_>, SoundError> {
        let index = id.index as usize;
        let (at, kind) = match index.checked_sub(self.codec_controls()) {
            Some(own) => {
                let own = *self.own.get(own).ok_or(SoundError::NoSuchControl)?;
                (At::Own(own), own.kind())
            }
            None => match &self.chip {
                Chip::Ak4531(codec) => {
                    let control = &ak4531::CONTROLS[index];
                    (At::Ak4531(codec, control), control.kind())
                }
                // It looks at the kind itself.
                Chip::Ac97(bus) => (At::Ac97(bus), id.kind),
            },
        };
        if kind == id.kind {
            Ok(at)
        } else {
            Err(SoundError::NoSuchControl)
        }
    }

    pub fn control_info(&self, id: ControlId) -> Result<ControlInfo, SoundError> {
        let info = |max: i32, channels, is_boolean, is_read_only| ControlInfo {
            id,
            name: id.kind.name(),
            value_min: 0,
            value_max: max,
            step: i32::from(max != 0),
            channels,
            is_boolean,
            is_read_only,
        };
        Ok(match self.at(id)? {
            At::Ac97(bus) => return bus.control_info(id),
            At::Ak4531(_, c) => info(i32::from(c.max), c.channels(), c.max == 1, false),
            At::Own(Own::SpdifMask) => info(0, 1, false, true),
            At::Own(Own::SpdifDefault | Own::SpdifStream) => info(0, 1, false, false),
            At::Own(_) => info(1, 1, true, false),
        })
    }

    pub fn control_items(&self, id: ControlId) -> Vec<&'static str> {
        match self.at(id) {
            Ok(At::Ac97(bus)) => bus.control_items(id),
            _ => Vec::new(),
        }
    }

    pub fn control_wire(&self, id: ControlId) -> Option<ControlWire> {
        let (name, index, iface) = match self.at(id).ok()? {
            At::Ac97(bus) => return bus.control_wire(id),
            At::Ak4531(_, c) => (c.name, c.index, None),
            At::Own(own) => {
                let spdif = !matches!(
                    own,
                    Own::LineIsOutput | Own::MicBias | Own::RearCopy | Own::LineToRear
                );
                let index = u32::from(spdif && self.second_spdif);
                (own.name(), index, own.iface())
            }
        };
        Some(ControlWire {
            device: 0,
            index,
            name: Some(name.to_string()),
            iface,
        })
    }

    pub fn control_tlv(&self, id: ControlId) -> Result<Vec<u32>, SoundError> {
        match self.at(id)? {
            At::Ac97(bus) => bus.control_tlv(id),
            At::Ak4531(_, c) => c
                .tlv()
                .map(|words| words.to_vec())
                .ok_or(SoundError::NoSuchControl),
            At::Own(_) => Err(SoundError::NoSuchControl),
        }
    }

    pub fn get_control(&self, link: &Registers, id: ControlId) -> Result<ControlValue, SoundError> {
        let own = match self.at(id)? {
            At::Ac97(bus) => return bus.get_control(id),
            At::Ak4531(codec, c) => return Ok(codec.get(c)),
            At::Own(own) => own,
        };
        let s = link.shared();
        let on = match own {
            Own::LineIsOutput => s.control & control::XCTL0 != 0,
            Own::MicBias => s.control & control::XCTL1 != 0,
            Own::SpdifSwitch => s.control & control::SPDIF_THRU != 0,
            Own::RearCopy => s.status & status::REAR_MASK == status::REAR_COPY,
            Own::LineToRear => s.control & control::LINE_TO_REAR != 0,
            Own::SpdifDefault => return Ok(ControlValue::iec958(&s.spdif_default.to_le_bytes())),
            Own::SpdifStream => return Ok(ControlValue::iec958(&s.spdif_stream.to_le_bytes())),
            Own::SpdifMask => return Ok(ControlValue::iec958(&[0xff; 4])),
        };
        Ok(ControlValue::integer(i32::from(on), i32::from(on)))
    }

    /// Set a control. `playing` says whether a DAC is open, which decides
    /// whose channel status the digital output sends.
    pub fn set_control(
        &self,
        link: &Registers,
        id: ControlId,
        value: ControlValue,
        playing: bool,
    ) -> Result<(), SoundError> {
        let own = match self.at(id)? {
            At::Ac97(bus) => return bus.set_control(id, value),
            At::Ak4531(codec, c) => return codec.set(link, c, value),
            At::Own(own) => own,
        };
        if let Own::SpdifDefault | Own::SpdifStream = own {
            let ControlValue::Iec958([a, b, c, d, ..]) = value else {
                return Err(SoundError::InvalidParams);
            };
            let bits = u32::from_le_bytes([a, b, c, d]);
            let mut s = link.shared();
            let present = if own == Own::SpdifStream {
                s.spdif_stream = bits;
                playing
            } else {
                s.spdif_default = bits;
                !playing
            };
            if present && !s.asleep {
                link.io.write32(regs::CHANNEL_STATUS, bits);
            }
            return Ok(());
        }
        let on = match value {
            ControlValue::Integer { left: 0, .. } => false,
            ControlValue::Integer { left: 1, .. } => true,
            ControlValue::Integer { .. } => return Err(SoundError::OutOfRange),
            _ => return Err(SoundError::InvalidParams),
        };
        let set = |bit| if on { bit } else { 0 };
        match own {
            Own::LineIsOutput => link.update_control(control::XCTL0, set(control::XCTL0)),
            Own::MicBias => link.update_control(control::XCTL1, set(control::XCTL1)),
            Own::SpdifSwitch => {
                link.update_control(control::SPDIF_THRU, set(control::SPDIF_THRU));
                link.update_status(status::SPDIF_ON, set(status::SPDIF_ON));
            }
            Own::RearCopy => {
                let value = if on {
                    status::REAR_COPY
                } else {
                    status::REAR_OWN
                };
                link.update_status(status::REAR_MASK, value);
            }
            Own::LineToRear => {
                link.update_control(control::LINE_TO_REAR, set(control::LINE_TO_REAR));
            }
            Own::SpdifMask | Own::SpdifDefault | Own::SpdifStream => {
                return Err(SoundError::InvalidParams)
            }
        }
        Ok(())
    }
}
