// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) by Jaroslav Kysela <perex@perex.cz>
// Linux sources for this file:
// - sound/pci/ak4531_codec.c, include/sound/ak4531_codec.h
//   (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/sound/pci/ak4531_codec.c
// Modified 2026-12-24: rewritten in Rust, with the decibel scales of the two
// master volumes on the volumes instead of on their switches.
// Linux kernel credits: see LICENSES.md.

//! The ES1370's codec and mixer, an Asahi Kasei AK4531. Its registers can
//! only be written, so the values are kept here.

use alloc::string::String;

use narf_drivers_audio_ac97::{delay_us, DeviceLock};
use narf_drivers_sound::mixer::{ControlKind, ControlValue};
use narf_drivers_sound::SoundError;

use crate::link::Registers;

const LMASTER: u8 = 0x00;
const RMASTER: u8 = 0x01;
/// "Voice" is DAC2, "FM" is DAC1.
const LVOICE: u8 = 0x02;
const RVOICE: u8 = 0x03;
const LFM: u8 = 0x04;
const RFM: u8 = 0x05;
const LCD: u8 = 0x06;
const RCD: u8 = 0x07;
const LLINE: u8 = 0x08;
const RLINE: u8 = 0x09;
const LAUX: u8 = 0x0a;
const RAUX: u8 = 0x0b;
const MONO1: u8 = 0x0c;
const MONO2: u8 = 0x0d;
const MIC: u8 = 0x0e;
const MONO_OUT: u8 = 0x0f;
const OUT_SW1: u8 = 0x10;
const OUT_SW2: u8 = 0x11;
const LIN_SW1: u8 = 0x12;
const RIN_SW1: u8 = 0x13;
const LIN_SW2: u8 = 0x14;
const RIN_SW2: u8 = 0x15;
const RESET: u8 = 0x16;
const CLOCK: u8 = 0x17;
const AD_IN: u8 = 0x18;
const MIC_GAIN: u8 = 0x19;
const REGISTERS: usize = 0x1a;

/// Everything muted, and recording from the mixer.
const INITIAL: [u8; REGISTERS] = {
    let mut map = [0; REGISTERS];
    let mut i = 0;
    while i < MONO_OUT as usize {
        map[i] = 0x9f;
        i += 1;
    }
    map[MONO_OUT as usize] = 0x87;
    map[MIC_GAIN as usize] = 0x01;
    map
};

/// A field of a register: its number and the lowest bit.
type Field = (u8, u8);

#[derive(Copy, Clone, Debug)]
pub struct Control {
    pub name: &'static str,
    /// Which of the controls of that name.
    pub index: u32,
    /// One for each channel.
    fields: &'static [Field],
    pub max: u8,
    /// The register has attenuation, or a mute.
    invert: bool,
    /// The decibel scale's lowest value and step, in hundredths.
    db: Option<(i16, u16)>,
}

impl Control {
    pub fn channels(&self) -> u8 {
        self.fields.len() as u8
    }

    pub fn kind(&self) -> ControlKind {
        if self.max == 1 {
            ControlKind::NamedSwitch
        } else {
            ControlKind::NamedInteger
        }
    }

    /// `SNDRV_CTL_TLVT_DB_SCALE`.
    pub fn tlv(&self) -> Option<[u32; 4]> {
        let (lowest, step) = self.db?;
        Some([1, 8, i32::from(lowest) as u32, u32::from(step)])
    }
}

const fn switch(name: &'static str, index: u32, fields: &'static [Field], invert: bool) -> Control {
    Control {
        name,
        index,
        fields,
        max: 1,
        invert,
        db: None,
    }
}

const fn volume(name: &'static str, index: u32, fields: &'static [Field]) -> Control {
    Control {
        name,
        index,
        fields,
        max: 0x1f,
        invert: true,
        db: Some((-5000, 200)),
    }
}

pub const CONTROLS: &[Control] = &[
    switch(
        "Master Playback Switch",
        0,
        &[(LMASTER, 7), (RMASTER, 7)],
        true,
    ),
    Control {
        db: Some((-6200, 200)),
        ..volume("Master Playback Volume", 0, &[(LMASTER, 0), (RMASTER, 0)])
    },
    switch("Master Mono Playback Switch", 0, &[(MONO_OUT, 7)], true),
    Control {
        max: 7,
        db: Some((-2800, 400)),
        ..volume("Master Mono Playback Volume", 0, &[(MONO_OUT, 0)])
    },
    switch("PCM Switch", 0, &[(LVOICE, 7), (RVOICE, 7)], true),
    volume("PCM Volume", 0, &[(LVOICE, 0), (RVOICE, 0)]),
    switch(
        "PCM Playback Switch",
        0,
        &[(OUT_SW2, 3), (OUT_SW2, 2)],
        false,
    ),
    switch(
        "PCM Capture Switch",
        0,
        &[(LIN_SW2, 2), (RIN_SW2, 2)],
        false,
    ),
    switch("PCM Switch", 1, &[(LFM, 7), (RFM, 7)], true),
    volume("PCM Volume", 1, &[(LFM, 0), (RFM, 0)]),
    switch(
        "PCM Playback Switch",
        1,
        &[(OUT_SW1, 6), (OUT_SW1, 5)],
        false,
    ),
    // The four of a route: left to left, left to right, right to left, right
    // to right.
    switch(
        "PCM Capture Route",
        1,
        &[(LIN_SW1, 6), (RIN_SW1, 6), (LIN_SW1, 5), (RIN_SW1, 5)],
        false,
    ),
    switch("CD Switch", 0, &[(LCD, 7), (RCD, 7)], true),
    volume("CD Volume", 0, &[(LCD, 0), (RCD, 0)]),
    switch(
        "CD Playback Switch",
        0,
        &[(OUT_SW1, 2), (OUT_SW1, 1)],
        false,
    ),
    switch(
        "CD Capture Route",
        0,
        &[(LIN_SW1, 2), (RIN_SW1, 2), (LIN_SW1, 1), (RIN_SW1, 1)],
        false,
    ),
    switch("Line Switch", 0, &[(LLINE, 7), (RLINE, 7)], true),
    volume("Line Volume", 0, &[(LLINE, 0), (RLINE, 0)]),
    switch(
        "Line Playback Switch",
        0,
        &[(OUT_SW1, 4), (OUT_SW1, 3)],
        false,
    ),
    switch(
        "Line Capture Route",
        0,
        &[(LIN_SW1, 4), (RIN_SW1, 4), (LIN_SW1, 3), (RIN_SW1, 3)],
        false,
    ),
    switch("Aux Switch", 0, &[(LAUX, 7), (RAUX, 7)], true),
    volume("Aux Volume", 0, &[(LAUX, 0), (RAUX, 0)]),
    switch(
        "Aux Playback Switch",
        0,
        &[(OUT_SW2, 5), (OUT_SW2, 4)],
        false,
    ),
    switch(
        "Aux Capture Route",
        0,
        &[(LIN_SW2, 4), (RIN_SW2, 4), (LIN_SW2, 3), (RIN_SW2, 3)],
        false,
    ),
    switch("Mono Switch", 0, &[(MONO1, 7)], true),
    volume("Mono Volume", 0, &[(MONO1, 0)]),
    switch("Mono Playback Switch", 0, &[(OUT_SW2, 0)], false),
    switch(
        "Mono Capture Switch",
        0,
        &[(LIN_SW2, 0), (RIN_SW2, 0)],
        false,
    ),
    switch("Mono Switch", 1, &[(MONO2, 7)], true),
    volume("Mono Volume", 1, &[(MONO2, 0)]),
    switch("Mono Playback Switch", 1, &[(OUT_SW2, 1)], false),
    switch(
        "Mono Capture Switch",
        1,
        &[(LIN_SW2, 1), (RIN_SW2, 1)],
        false,
    ),
    volume("Mic Volume", 0, &[(MIC, 0)]),
    switch("Mic Switch", 0, &[(MIC, 7)], true),
    switch("Mic Playback Switch", 0, &[(OUT_SW1, 0)], false),
    switch(
        "Mic Capture Switch",
        0,
        &[(LIN_SW1, 0), (RIN_SW1, 0)],
        false,
    ),
    switch(
        "Mic Bypass Capture Switch",
        0,
        &[(LIN_SW2, 7), (RIN_SW2, 7)],
        false,
    ),
    switch(
        "Mono1 Bypass Capture Switch",
        0,
        &[(LIN_SW2, 6), (RIN_SW2, 6)],
        false,
    ),
    switch(
        "Mono2 Bypass Capture Switch",
        0,
        &[(LIN_SW2, 5), (RIN_SW2, 5)],
        false,
    ),
    switch("AD Input Select", 0, &[(AD_IN, 0)], false),
    switch("Mic Boost (+30dB)", 0, &[(MIC_GAIN, 0)], false),
];

#[derive(Debug)]
pub struct Ak4531 {
    regs: DeviceLock<[u8; REGISTERS]>,
}

fn pulse_reset(link: &Registers) {
    for value in [0x02, 0x03] {
        link.ak4531_write(RESET, value);
        delay_us(100);
    }
}

impl Ak4531 {
    pub const NAME: &'static str = "Asahi Kasei AK4531";

    /// Reset the codec and mute it (`snd_ak4531_mixer`).
    pub fn bring_up(link: &Registers) -> Self {
        pulse_reset(link);
        let codec = Self {
            regs: DeviceLock::new(INITIAL),
        };
        codec.resume(link);
        codec
    }

    pub fn suspend(&self, link: &Registers) {
        pulse_reset(link);
        // Mute, then power down.
        link.ak4531_write(LMASTER, 0x9f);
        link.ak4531_write(RMASTER, 0x9f);
        link.ak4531_write(RESET, 0x01);
    }

    pub fn resume(&self, link: &Registers) {
        link.ak4531_write(RESET, 0x03);
        delay_us(100);
        let regs = self.regs.lock();
        // Both converters run off the controller's clock.
        link.ak4531_write(CLOCK, 0);
        for (reg, value) in (0u8..).zip(*regs) {
            if reg != RESET && reg != CLOCK {
                link.ak4531_write(reg, value);
            }
        }
    }

    pub fn get(&self, control: &Control) -> ControlValue {
        let regs = self.regs.lock();
        let value = |(reg, shift): &Field| {
            let v = regs[usize::from(*reg)] >> shift & control.max;
            i32::from(if control.invert { control.max - v } else { v })
        };
        let mut values = [0; 4];
        for (value_of, field) in values.iter_mut().zip(control.fields) {
            *value_of = value(field);
        }
        match control.fields.len() {
            1 => ControlValue::integer(values[0], values[0]),
            2 => ControlValue::integer(values[0], values[1]),
            n => ControlValue::integers(&values[..n]),
        }
    }

    pub fn set(
        &self,
        link: &Registers,
        control: &Control,
        value: ControlValue,
    ) -> Result<(), SoundError> {
        let pair;
        let values = match &value {
            ControlValue::Integer { left, right } if control.fields.len() <= 2 => {
                pair = [*left, *right];
                &pair[..control.fields.len()]
            }
            ControlValue::Integers { len, values } if usize::from(*len) == control.fields.len() => {
                &values[..usize::from(*len)]
            }
            _ => return Err(SoundError::InvalidParams),
        };
        if values
            .iter()
            .any(|v| !(0..=i32::from(control.max)).contains(v))
        {
            return Err(SoundError::OutOfRange);
        }
        let mut regs = self.regs.lock();
        for ((reg, shift), value) in control.fields.iter().zip(values) {
            // Within the maximum, so within a byte.
            let mut v = *value as u8;
            if control.invert {
                v = control.max - v;
            }
            let at = &mut regs[usize::from(*reg)];
            *at = *at & !(control.max << shift) | v << shift;
        }
        for (i, (reg, _)) in control.fields.iter().enumerate() {
            if control.fields[..i].iter().all(|(before, _)| before != reg) {
                link.ak4531_write(*reg, regs[usize::from(*reg)]);
            }
        }
        Ok(())
    }

    /// `/proc/asound/cardN/ak4531`.
    pub fn proc_text(&self) -> String {
        let regs = self.regs.lock();
        let bit = |reg: u8| regs[usize::from(reg)] & 1 != 0;
        alloc::format!(
            "{}\n\nRecording source   : {}\nMIC gain           : {}\n",
            Self::NAME,
            if bit(AD_IN) { "external" } else { "mixer" },
            if bit(MIC_GAIN) { "+30dB" } else { "+0dB" }
        )
    }
}
