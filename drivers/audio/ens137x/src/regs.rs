// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) by Jaroslav Kysela <perex@perex.cz>,
//                  Thomas Sailer <sailer@ife.ee.ethz.ch>
// Linux sources for this file:
// - sound/pci/ens1370.c (register map, device and board tables)
//   (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/sound/pci/ens1370.c
// Modified 2026-12-24: rewritten in Rust; the tables became methods.
// Linux kernel credits: see LICENSES.md.

//! Registers, and what differs between the chips.

/// Interrupt and chip select control.
pub const CONTROL: u16 = 0x00;
/// Interrupt and chip select status; the ES1373 has controls there too.
pub const STATUS: u16 = 0x04;
pub const UART_CONTROL: u16 = 0x09;
pub const UART_TEST: u16 = 0x0a;
/// What the registers from 0x30 are.
pub const MEM_PAGE: u16 = 0x0c;
/// ES1370: write to the AK4531, the register's number in the high byte.
pub const AK4531_CODEC: u16 = 0x10;
/// ES1371: the sample rate converter's memory.
pub const SRC: u16 = 0x10;
/// ES1371: the AC'97 codec.
pub const AC97_CODEC: u16 = 0x14;
/// ES1371: Sound Blaster emulation.
pub const LEGACY: u16 = 0x18;
/// ES1373: the first four bytes of the S/PDIF channel status.
pub const CHANNEL_STATUS: u16 = 0x1c;
/// Serial interface control.
pub const SERIAL: u16 = 0x20;

/// Page of the DACs' frame registers.
pub const PAGE_DAC: u32 = 0x0c;
pub const PAGE_ADC: u32 = 0x0d;
/// ES1370, page [`PAGE_ADC`]: where samples go that belong to no channel.
pub const PHANTOM_FRAME: u16 = 0x38;
pub const PHANTOM_COUNT: u16 = 0x3c;

/// Bits of [`CONTROL`].
pub mod control {
    pub const UART_ON: u32 = 1 << 3;
    pub const JOYSTICK_ON: u32 = 1 << 2;

    // ES1370.
    /// The microphone gets its 5 V.
    pub const XCTL1: u32 = 1 << 30;
    /// The line input is an output of DAC1.
    pub const XCTL0: u32 = 1 << 8;
    /// The divisor that DAC2 and the ADC get their rate from.
    pub const DIVISOR_SHIFT: u32 = 16;
    pub const DIVISOR_MASK: u32 = 0x1fff << 16;
    /// DAC1's rate: 5512 Hz, doubled as many times.
    pub const DAC1_RATE_SHIFT: u32 = 12;
    pub const DAC1_RATE_MASK: u32 = 3 << 12;
    pub const CODEC_ON: u32 = 1 << 1;
    /// Do not raise SERR.
    pub const SERR_DISABLE: u32 = 1;

    // ES1371.
    /// DAC1 is not resampled.
    pub const BYPASS_DAC1: u32 = 1 << 31;
    /// S/PDIF carries what the serial output does.
    pub const SPDIF_THRU: u32 = 1 << 26;
    pub const JOYSTICK_PORT_SHIFT: u32 = 24;
    pub const AMPLIFIER: u32 = 1 << 16;
    /// The line input goes to the rear output.
    pub const LINE_TO_REAR: u32 = 4 << 16;
    /// Warm AC'97 reset.
    pub const SYNC_RESET: u32 = 1 << 14;
}

/// Bits of [`STATUS`].
pub mod status {
    pub const INTERRUPT: u32 = 1 << 31;
    /// CT5880: take the AC'97 link out of reset.
    pub const AC97_RESET: u32 = 1 << 29;
    /// ES1373 rear output: bits 27, 26 and 24 are 010 to copy the front, and
    /// 101 for the other DAC.
    pub const REAR_MASK: u32 = 1 << 27 | 1 << 26 | 1 << 24;
    pub const REAR_COPY: u32 = 1 << 26;
    pub const REAR_OWN: u32 = 1 << 27 | 1 << 24;
    pub const SPDIF_ON: u32 = 1 << 18;
    /// ES1370: the codec is busy or a write is in progress.
    pub const CODEC_BUSY: u32 = 1 << 10;
}

/// Bits of [`SRC`].
pub mod src {
    pub const ADDRESS_SHIFT: u32 = 25;
    pub const WRITE: u32 = 1 << 24;
    pub const BUSY: u32 = 1 << 23;
    pub const DISABLE: u32 = 1 << 22;
    pub const FREEZE_DAC1: u32 = 1 << 21;
    pub const FREEZE_DAC2: u32 = 1 << 20;
    pub const FREEZE_ADC: u32 = 1 << 19;
    pub const KEEP: u32 = DISABLE | FREEZE_DAC1 | FREEZE_DAC2 | FREEZE_ADC;
    /// Asks for the state, and with [`STATE_MASK`] is the one in which the
    /// memory has the answer and the codec can be written to.
    pub const STATE: u32 = 1 << 16;
    pub const STATE_MASK: u32 = 0x0087_0000;

    /// A channel's four words.
    pub const DAC1: u8 = 0x70;
    pub const DAC2: u8 = 0x74;
    pub const ADC: u8 = 0x78;
    pub const TRUNC_N: u8 = 0;
    pub const INT_REGS: u8 = 1;
    pub const VFREQ_FRAC: u8 = 3;
    pub const VOL_ADC: u8 = 0x6c;
    pub const VOL_DAC1: u8 = 0x7c;
    pub const VOL_DAC2: u8 = 0x7e;
}

/// Bits of [`AC97_CODEC`].
pub mod codec {
    pub const READY: u32 = 1 << 31;
    pub const BUSY: u32 = 1 << 30;
    /// The EV1938 wants this in every command.
    pub const EV1938: u32 = 1 << 26;
    pub const READ: u32 = 1 << 23;
    pub const ADDRESS_SHIFT: u32 = 16;
}

/// One of the three channels: DAC1, DAC2 and the ADC.
#[derive(Copy, Clone, Debug)]
pub struct Channel {
    pub capture: bool,
    /// Its bit in [`STATUS`].
    pub pending: u32,
    /// Its enable bit in [`CONTROL`].
    pub enable: u32,
    /// Bits in [`SERIAL`]: interrupt enable, pause (the DACs only), where
    /// the sample format is, and the others that a new buffer resets.
    pub interrupt: u32,
    pub pause: u32,
    pub mode_shift: u32,
    pub clear: u32,
    /// Its sample count register, and its paged address and size registers.
    pub count: u16,
    pub page: u32,
    pub frame: u16,
    pub size: u16,
}

pub const DAC1: usize = 0;
pub const DAC2: usize = 1;
pub const ADC: usize = 2;
pub const CHANNELS: usize = 3;

/// DAC2 in 16 bits steps this many bytes at the end of a buffer that does
/// not loop, and half in 8 bits.
pub const DAC2_END_SHIFT: u32 = 19;

pub const CHANNEL: [Channel; CHANNELS] = [
    Channel {
        capture: false,
        pending: 1 << 2,
        enable: 1 << 6,
        interrupt: 1 << 8,
        pause: 1 << 11,
        mode_shift: 0,
        // Loop, no forced reload of the count.
        clear: 1 << 13 | 1 << 7,
        count: 0x24,
        page: PAGE_DAC,
        frame: 0x30,
        size: 0x34,
    },
    Channel {
        capture: false,
        pending: 1 << 1,
        enable: 1 << 5,
        interrupt: 1 << 9,
        pause: 1 << 12,
        mode_shift: 2,
        // Loop, zeros when stopped, and the steps at the end and the start.
        clear: 1 << 14 | 1 << 6 | 7 << 19 | 7 << 16,
        count: 0x28,
        page: PAGE_DAC,
        frame: 0x38,
        size: 0x3c,
    },
    Channel {
        capture: true,
        pending: 1,
        enable: 1 << 4,
        interrupt: 1 << 10,
        pause: 0,
        mode_shift: 4,
        clear: 1 << 15,
        count: 0x2c,
        page: PAGE_ADC,
        frame: 0x30,
        size: 0x34,
    },
];

/// Every channel's enable bit.
pub const ALL_ENABLES: u32 = CHANNEL[DAC1].enable | CHANNEL[DAC2].enable | CHANNEL[ADC].enable;

/// The ES1370's clock for DAC2 and the ADC, before the divisor.
pub const ES1370_CLOCK: u32 = 1_411_200;

const ENSONIQ: u16 = 0x1274;
const ECTIVA: u16 = 0x1102;
const ES1370: u16 = 0x5000;
const ES1371: u16 = 0x1371;
const CT5880: u16 = 0x5880;
const EV1938: u16 = 0x8938;

pub const DEVICES: &[(u16, u16)] = &[
    (ENSONIQ, ES1370),
    (ENSONIQ, ES1371),
    (ENSONIQ, CT5880),
    (ECTIVA, EV1938),
];

/// A card, from its PCI configuration space.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    pub vendor: u16,
    pub device: u16,
    pub revision: u8,
    /// Subsystem vendor and device.
    pub board: (u16, u16),
}

impl Identity {
    /// An ES1370, with its AK4531 codec. Everything else has an AC'97 codec
    /// and a sample rate converter.
    pub fn is_es1370(&self) -> bool {
        self.device == ES1370
    }

    pub fn is_ev1938(&self) -> bool {
        self.device == EV1938
    }

    /// The later chips under the older names: a reset bit for the codec
    /// (`es1371_ac97_reset_hack`), and a digital output
    /// (`es1371_spdif_present`).
    pub fn is_late(&self) -> bool {
        self.vendor == ENSONIQ
            && match self.device {
                CT5880 => matches!(self.revision, 2..=4),
                ES1371 => matches!(self.revision, 7 | 8),
                _ => false,
            }
    }

    /// Boards that switch their amplifier with a GPIO pin.
    pub fn has_amplifier(&self) -> bool {
        matches!(
            self.board,
            (0x107b, 0x2150)      // Gateway Solo 2150
                | (0x13bd, 0x100c)  // Mebius PC-MJ100V
                | (0x1102, 0x5938)  // Targa Xtender300
                | (0x1102, 0x8938) // IPC Topnote G
        )
    }

    /// Boards that can send the line input to the rear output.
    pub fn has_line_to_rear(&self) -> bool {
        // GA-7DXR and GA-8IEXP.
        matches!(self.board, (0x1274, 0x2000) | (0x1458, 0xa000))
    }
}
