// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 2000 Jaroslav Kysela <perex@perex.cz>
// Linux sources for this file:
// - sound/pci/intel8x0.c (registers, ich_reg_info, snd_intel8x0_ids, shortnames) (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/sound/pci/intel8x0.c
// Modified 2026-12-24: rewritten in Rust.
// Linux kernel credits: see LICENSES.md.

//! Registers, and what differs between the chipsets.

/// A stream's registers, from its base.
pub mod stream {
    /// Address of the 32 buffer descriptors.
    pub const BDBAR: u16 = 0x00;
    /// The descriptor in use.
    pub const CIV: u16 = 0x04;
    /// The last descriptor that is ready.
    pub const LVI: u16 = 0x05;
    pub const SR: u16 = 0x06;
    /// What is left of the descriptor in use.
    pub const PICB: u16 = 0x08;
    pub const CR: u16 = 0x0b;

    pub const DESCRIPTORS: usize = 32;

    pub const SR_FIFO_ERROR: u8 = 0x10;
    pub const SR_COMPLETE: u8 = 0x08;
    pub const SR_LAST: u8 = 0x04;
    pub const SR_HALTED: u8 = 0x01;
    /// The bits that a write clears.
    pub const SR_CLEAR: u8 = SR_FIFO_ERROR | SR_COMPLETE | SR_LAST;

    pub const CR_INTERRUPT: u8 = 0x10;
    pub const CR_RESET: u8 = 0x02;
    pub const CR_RUN: u8 = 0x01;
}

/// Global registers of all but the ALi.
pub mod global {
    pub const CONTROL: u16 = 0x2c;
    /// Samples of the digital output go in slots 10 and 11 (ICH4).
    pub const SPDIF_MASK: u32 = 0xc000_0000;
    pub const SPDIF_SLOTS_10_11: u32 = 0xc000_0000;
    pub const PCM_20BIT: u32 = 0x0040_0000;
    pub const CHANNELS_MASK: u32 = 0x0030_0000;
    pub const CHANNELS_8: u32 = 0x0030_0000;
    pub const CHANNELS_6: u32 = 0x0020_0000;
    pub const CHANNELS_4: u32 = 0x0010_0000;
    pub const SIS_CHANNELS_MASK: u32 = 0xc0;
    pub const SIS_CHANNELS_6: u32 = 0x80;
    pub const SIS_CHANNELS_4: u32 = 0x40;
    pub const LINK_OFF: u32 = 1 << 3;
    pub const WARM_RESET: u32 = 1 << 2;
    /// Clear while the link is in cold reset.
    pub const NO_COLD_RESET: u32 = 1 << 1;

    pub const STATUS: u16 = 0x30;
    pub const TERTIARY_RESUME: u32 = 0x2000_0000;
    pub const TERTIARY_READY: u32 = 0x1000_0000;
    pub const INT_SPDIF: u32 = 0x0400_0000;
    pub const INT_PCM_IN2: u32 = 0x0200_0000;
    pub const INT_MIC2: u32 = 0x0100_0000;
    pub const SAMPLE_CAP: u32 = 0x00c0_0000;
    pub const SAMPLE_16_20: u32 = 0x0040_0000;
    pub const SIS_TERTIARY_RESUME: u32 = 0x0008_0000;
    pub const SIS_TERTIARY_READY: u32 = 0x0004_0000;
    /// The last codec read got no answer.
    pub const READ_TIMEOUT: u32 = 0x8000;
    pub const SECONDARY_RESUME: u32 = 0x800;
    pub const PRIMARY_RESUME: u32 = 0x400;
    pub const SECONDARY_READY: u32 = 0x200;
    pub const PRIMARY_READY: u32 = 0x100;
    pub const INT_MIC: u32 = 0x80;
    pub const INT_PCM_OUT: u32 = 0x40;
    pub const INT_PCM_IN: u32 = 0x20;
    pub const INT_NVIDIA_SPDIF: u32 = 0x10;
    pub const GPI_CHANGE: u32 = 1;

    /// A byte; reading it takes the codec semaphore.
    pub const SEMAPHORE: u16 = 0x34;
    pub const SEMAPHORE_TAKEN: u8 = 1;

    /// Which serial input feeds which stream (ICH4).
    pub const SDM: u16 = 0x80;
    pub const SDM_INPUT2_SHIFT: u8 = 6;
    pub const SDM_INPUT1_SHIFT: u8 = 4;
    pub const SDM_INPUTS_MASK: u8 = 0xf0;
    pub const SDM_STEER: u8 = 1 << 3;
    /// The input that the last codec read came in on.
    pub const SDM_LAST_MASK: u8 = 3;

    /// SiS: bit 0 lets the output through.
    pub const SIS_UNMUTE: u16 = 0x4c;
}

/// Registers of the ALi M5455.
pub mod ali {
    pub const SCR: u16 = 0x00;
    /// Master reset; clear for the link to run.
    pub const SCR_RESET: u32 = 1 << 31;
    pub const SCR_CHANNELS_MASK: u32 = 3 << 8;
    pub const SCR_CHANNELS_6: u32 = 2 << 8;
    pub const SCR_CHANNELS_4: u32 = 1 << 8;
    pub const SCR_COLD_RESET: u32 = 1 << 1;
    pub const SCR_WARM_RESET: u32 = 1 << 0;
    /// Bit n runs stream n, bit n + 16 pauses it.
    pub const DMACR: u16 = 0x08;
    pub const FIFOCR: [u16; 3] = [0x0c, 0x1c, 0x2c];
    pub const INTERFACECR: u16 = 0x10;
    pub const IF_SPDIF_OUT: u32 = 1 << 21;
    pub const IF_PCM_IN: u32 = 1 << 19;
    pub const IF_PCM_OUT: u32 = 1 << 1;
    pub const INTERRUPTCR: u16 = 0x14;
    pub const INTERRUPTSR: u16 = 0x18;
    pub const INT_SPDIF_OUT: u32 = 1 << 23;
    pub const INT_SPDIF_IN: u32 = 1 << 22;
    pub const INT_CODEC_SPDIF_OUT: u32 = 1 << 19;
    pub const INT_MIC: u32 = 1 << 18;
    pub const INT_PCM_OUT: u32 = 1 << 17;
    pub const INT_PCM_IN: u32 = 1 << 16;
    pub const INT_GPIO: u32 = 1 << 1;
    pub const CPR: u16 = 0x20;
    pub const CPR_ADDR: u16 = 0x22;
    pub const CPR_SECONDARY: u16 = 0x100;
    pub const CPR_READ: u16 = 0x80;
    pub const SPR: u16 = 0x24;
    pub const RTSR: u16 = 0x34;
    pub const RTSR_PRIMARY: u32 = 0x80;
    pub const RTSR_SECONDARY: u32 = 0x40;
    pub const CSPSR: u16 = 0x38;
    pub const CSPSR_CODEC_READY: u8 = 0x08;
    pub const CSPSR_READ_OK: u8 = 0x02;
    pub const CSPSR_WRITE_OK: u8 = 0x01;
    pub const CAS: u16 = 0x3c;
    pub const CAS_BUSY: u32 = 1 << 31;
    /// The first stream's registers.
    pub const STREAMS: u16 = 0x40;
}

/// Streams by number, which are not PCM devices. The numbers from 3 on
/// depend on the chipset.
pub const PCM_IN: usize = 0;
pub const PCM_OUT: usize = 1;
pub const MIC: usize = 2;
pub const ICH4_MIC2: usize = 3;
pub const ICH4_PCM_IN2: usize = 4;
pub const ICH4_SPDIF: usize = 5;
/// nForce and ALi.
pub const SPDIF: usize = 3;

pub const MAX_STREAMS: usize = 6;

/// Where a stream's registers are, and its interrupt bit.
#[derive(Copy, Clone, Debug)]
pub struct StreamAt {
    pub base: u16,
    pub int: u32,
}

const fn at(base: u16, int: u32) -> StreamAt {
    StreamAt { base, int }
}

const INTEL_STREAMS: [StreamAt; 6] = [
    at(0x00, global::INT_PCM_IN),
    at(0x10, global::INT_PCM_OUT),
    at(0x20, global::INT_MIC),
    at(0x40, global::INT_MIC2),
    at(0x50, global::INT_PCM_IN2),
    at(0x60, global::INT_SPDIF),
];
const NFORCE_STREAMS: [StreamAt; 4] = [
    at(0x00, global::INT_PCM_IN),
    at(0x10, global::INT_PCM_OUT),
    at(0x20, global::INT_MIC),
    at(0x70, global::INT_NVIDIA_SPDIF),
];
/// The last two belong to a digital interface that Linux does not use
/// either; they are only reset.
const ALI_STREAMS: [StreamAt; 6] = [
    at(0x40, ali::INT_PCM_IN),
    at(0x50, ali::INT_PCM_OUT),
    at(0x60, ali::INT_MIC),
    at(0x70, ali::INT_CODEC_SPDIF_OUT),
    at(0xa0, ali::INT_SPDIF_IN),
    at(0xb0, ali::INT_SPDIF_OUT),
];

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Family {
    /// ICH to ICH3, and AMD's copies.
    Intel,
    /// ICH4 to ICH7.
    Ich4,
    Sis,
    Ali,
    Nforce,
}

impl Family {
    pub fn streams(self) -> &'static [StreamAt] {
        match self {
            Self::Intel | Self::Sis => &INTEL_STREAMS[..3],
            Self::Ich4 => &INTEL_STREAMS,
            Self::Nforce => &NFORCE_STREAMS,
            Self::Ali => &ALI_STREAMS,
        }
    }

    /// The ready bit of each serial input's codec.
    pub fn ready_bits(self) -> &'static [u32] {
        match self {
            Self::Ich4 => &[
                global::PRIMARY_READY,
                global::SECONDARY_READY,
                global::TERTIARY_READY,
            ],
            Self::Sis => &[
                global::PRIMARY_READY,
                global::SECONDARY_READY,
                global::SIS_TERTIARY_READY,
            ],
            _ => &[global::PRIMARY_READY, global::SECONDARY_READY],
        }
    }

    /// Status bits that writing back would clear, and must not be lost.
    pub fn resume_bits(self) -> u32 {
        let two = global::PRIMARY_RESUME | global::SECONDARY_RESUME;
        match self {
            Self::Ich4 => two | global::TERTIARY_RESUME,
            Self::Sis => two | global::SIS_TERTIARY_RESUME,
            _ => two,
        }
    }

    /// Where a stream's status and what it has left are: the SiS has the
    /// two the other way round.
    pub fn status_reg(self) -> u16 {
        if self == Self::Sis {
            stream::PICB
        } else {
            stream::SR
        }
    }
    pub fn left_reg(self) -> u16 {
        if self == Self::Sis {
            stream::SR
        } else {
            stream::PICB
        }
    }

    /// The stream with the digital output of its own.
    pub fn spdif_stream(self) -> Option<usize> {
        match self {
            Self::Ich4 => Some(ICH4_SPDIF),
            Self::Nforce | Self::Ali => Some(SPDIF),
            Self::Intel | Self::Sis => None,
        }
    }

    /// Linux's `card->driver`, by which alsa-lib picks the configuration
    /// with the digital output's device number.
    pub fn driver_name(self, own_spdif: bool) -> &'static str {
        match self {
            Self::Nforce if own_spdif => "NFORCE",
            Self::Ich4 if own_spdif => "ICH4",
            _ => "ICH",
        }
    }
}

const INTEL: u16 = 0x8086;
const SIS: u16 = 0x1039;
const NVIDIA: u16 = 0x10de;
const AMD: u16 = 0x1022;
const ALI: u16 = 0x10b9;

/// The Intel 440MX, whose bus master aborts when it finds a sample in a CPU
/// cache (82443MX specification update, 245051).
pub const INTEL_440MX: (u16, u16) = (INTEL, 0x7195);

/// Vendor, device, family and Linux's short name.
pub const DEVICES: &[(u16, u16, Family, &str)] = &[
    (INTEL, 0x2415, Family::Intel, "Intel 82801AA-ICH"),
    (INTEL, 0x2425, Family::Intel, "Intel 82901AB-ICH0"),
    (INTEL, 0x2445, Family::Intel, "Intel 82801BA-ICH2"),
    (INTEL, 0x2485, Family::Intel, "Intel 82801CA-ICH3"),
    (INTEL, 0x24c5, Family::Ich4, "Intel 82801DB-ICH4"),
    (INTEL, 0x24d5, Family::Ich4, "Intel ICH5"),
    (INTEL, 0x25a6, Family::Ich4, "Intel 6300ESB"),
    (INTEL, 0x266e, Family::Ich4, "Intel ICH6"),
    (INTEL, 0x27de, Family::Ich4, "Intel ICH7"),
    (INTEL, 0x2698, Family::Ich4, "Intel ESB2"),
    (INTEL, 0x7195, Family::Intel, "Intel 440MX"),
    (SIS, 0x7012, Family::Sis, "SiS SI7012"),
    (NVIDIA, 0x01b1, Family::Nforce, "NVidia nForce"),
    (NVIDIA, 0x003a, Family::Nforce, "NVidia MCP04"),
    (NVIDIA, 0x006a, Family::Nforce, "NVidia nForce2"),
    (NVIDIA, 0x0059, Family::Nforce, "NVidia CK804"),
    (NVIDIA, 0x008a, Family::Nforce, "NVidia CK8"),
    (NVIDIA, 0x00da, Family::Nforce, "NVidia nForce3"),
    (NVIDIA, 0x00ea, Family::Nforce, "NVidia CK8S"),
    (NVIDIA, 0x026b, Family::Nforce, "Intel ICH"),
    (AMD, 0x746d, Family::Intel, "AMD AMD8111"),
    (AMD, 0x7445, Family::Intel, "AMD AMD768"),
    (ALI, 0x5455, Family::Ali, "ALi M5455"),
];
