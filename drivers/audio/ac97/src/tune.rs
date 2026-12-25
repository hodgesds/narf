// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) by Jaroslav Kysela <perex@perex.cz>
// Linux sources for this file:
// - sound/pci/ac97/ac97_codec.c (snd_ac97_tune_hardware) (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/sound/pci/ac97/ac97_codec.c
// Modified 2026-12-24: rewritten in Rust.
// Linux kernel credits: see LICENSES.md.

//! What a board does with a codec: jacks wired to other outputs than their
//! label says, and the amplifier pin put to another use.

use crate::codec::{scap, Codec};
use crate::control::{Bits, Op};
use crate::regs::{self, id, pd};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Tune {
    None,
    /// The line output is not connected: master drives the headphones too.
    HeadphoneOnly,
    /// The line output is the headphone one, and the reverse.
    SwapHeadphone,
    /// The line output is on the surround channels.
    SwapSurround,
    /// An Analog Devices codec with a microphone on the centre output.
    AdSharing,
    /// A Realtek codec that detects its jacks.
    AlcJack,
    /// The amplifier bit is active high.
    InvertEapd,
    /// The amplifier bit is the mute LED.
    MuteLed,
    /// Both [`Tune::HeadphoneOnly`] and [`Tune::MuteLed`].
    HeadphoneMuteLed,
}

impl Tune {
    /// Linux's name for it, as its `ac97_quirk` module option takes.
    pub fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "none" => Self::None,
            "hp_only" => Self::HeadphoneOnly,
            "swap_hp" => Self::SwapHeadphone,
            "swap_surround" => Self::SwapSurround,
            "ad_sharing" => Self::AdSharing,
            "alc_jack" => Self::AlcJack,
            "inv_eapd" => Self::InvertEapd,
            "mute_led" => Self::MuteLed,
            "hp_mute_led" => Self::HeadphoneMuteLed,
            _ => return None,
        })
    }
}

/// A board (`struct ac97_quirk`).
#[derive(Copy, Clone, Debug)]
pub struct Board {
    pub vendor: u16,
    pub device: u16,
    /// Compare only these bits of the device.
    pub mask: u16,
    /// Only with this codec, if not 0.
    pub codec: u32,
    pub name: &'static str,
    pub tune: Tune,
}

impl Board {
    pub const fn new(vendor: u16, device: u16, name: &'static str, tune: Tune) -> Self {
        Self {
            vendor,
            device,
            mask: 0xffff,
            codec: 0,
            name,
            tune,
        }
    }
    pub const fn masked(self, mask: u16) -> Self {
        Self { mask, ..self }
    }
    pub const fn with_codec(self, codec: u32) -> Self {
        Self { codec, ..self }
    }
}

const MASTER_SWITCH: &str = "Master Playback Switch";
const MASTER_VOLUME: &str = "Master Playback Volume";
const HEADPHONE_SWITCH: &str = "Headphone Playback Switch";
const HEADPHONE_VOLUME: &str = "Headphone Playback Volume";
const AMPLIFIER: &str = "External Amplifier";

impl Codec {
    /// Apply the first entry of `boards` that is this one; what it was.
    pub fn tune_board(&mut self, boards: &'static [Board]) -> Option<&'static Board> {
        let (vendor, device) = self.subsystem;
        let board = boards.iter().find(|b| {
            b.vendor == vendor
                && b.device == device & b.mask
                && (b.codec == 0 || b.codec == self.id)
        })?;
        let _ = self.tune(board.tune);
        Some(board)
    }

    /// Whether the codec has what `tune` changes.
    pub fn tune(&mut self, tune: Tune) -> bool {
        match tune {
            Tune::None => true,
            Tune::HeadphoneOnly => self.headphone_only(),
            Tune::SwapHeadphone => {
                if self.find(HEADPHONE_SWITCH).is_none() {
                    return false;
                }
                self.rename_pair("Master Playback", "Line-Out Playback");
                self.rename_pair("Headphone Playback", "Master Playback");
                true
            }
            Tune::SwapSurround => {
                self.swap(MASTER_SWITCH, "Surround Playback Switch")
                    && self.swap(MASTER_VOLUME, "Surround Playback Volume")
            }
            Tune::AdSharing => {
                if self.id & 0xffff_ff00 != 0x4144_5300 {
                    return false;
                }
                let v = self.read(regs::AD_SERIAL_CFG);
                self.write_cache(regs::AD_SERIAL_CFG, v | 0x0200);
                true
            }
            Tune::AlcJack => {
                if self.id & 0xffff_ff00 != 0x414c_4700 {
                    return false;
                }
                // Detect jacks, and mute the line output for headphones.
                let _ = self.update_bits(regs::ALC650_CLOCK, 0x21, 0x21);
                if self.id == id::ALC658D {
                    let _ = self.update_bits(regs::ALC650_MISC, 0x0800, 0x0800);
                }
                let detect = Bits::single(regs::ALC650_CLOCK, 5, 1, false);
                let _ = self.add(("Jack Detect", Op::Bits(detect)));
                true
            }
            Tune::InvertEapd => self.invert_eapd(),
            Tune::MuteLed => self.mute_led(),
            Tune::HeadphoneMuteLed => self.headphone_only() && self.mute_led(),
        }
    }

    fn headphone_only(&mut self) -> bool {
        if self.find(MASTER_SWITCH).is_none() || self.find(MASTER_VOLUME).is_none() {
            return false;
        }
        for name in [MASTER_SWITCH, MASTER_VOLUME] {
            if let Some(c) = self.find_mut(name) {
                c.with_headphone = true;
            }
        }
        self.remove(HEADPHONE_SWITCH);
        self.remove(HEADPHONE_VOLUME);
        true
    }

    fn mute_led(&mut self) -> bool {
        let Some(master) = self.find_mut(MASTER_SWITCH) else {
            return false;
        };
        master.mute_led = true;
        self.remove(AMPLIFIER);
        // Everything starts muted.
        let _ = self.update_bits(regs::POWERDOWN, pd::EAPD, pd::EAPD);
        self.scaps |= scap::EAPD_LED;
        true
    }
}
