// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! BCM2835/BCM2711 PCM/I2S (`brcm,bcm2835-i2s`) as a loadable
//! module (tracker #3944, Lane 8), leds pattern: the built-in
//! interface stays in `narf-drivers-platform` (`bcm2835_i2s.rs`,
//! same `hw_params` program words); this crate is the `.ko`.
//! Neither build has a codec/card consumer yet — the module
//! binds the node, resolves its PCM clock, owns the registers
//! and programs the same configuration words on request through
//! its internal state, exactly the built-in slice's scope.
//! Config `"m"` suppresses the facade's built-in registration.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

extern crate alloc;

use narf_driver_macros::narf_driver;

pub const COMPATIBLE: &str = "brcm,bcm2835-i2s";
pub const REG_WINDOW: u64 = 0x24;

const MODE_FSI: u32 = 1 << 20;
const MODE_FSM: u32 = 1 << 21;
const MODE_CLKI: u32 = 1 << 22;
const MODE_CLKM: u32 = 1 << 23;
const MODE_FTXP: u32 = 1 << 24;
const MODE_FRXP: u32 = 1 << 25;
const CS_TXTHR_1: u32 = 1 << 5;
const CS_RXTHR_1: u32 = 1 << 7;
const CS_DMAEN: u32 = 1 << 9;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FrameFormat {
    I2s,
    LeftJustified,
    RightJustified,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub sample_bits: u32,
    pub rate_hz: u32,
    pub channels: u32,
    pub format: FrameFormat,
    pub bit_clock_master: bool,
    pub frame_sync_master: bool,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Program {
    pub mode: u32,
    pub rxc: u32,
    pub txc: u32,
    pub dreq: u32,
    pub cs_dma_bits: u32,
    pub bclk_hz: u64,
}

/// Linux `bcm2835_i2s_hw_params` register words for the non-TDM
/// 2-slot case (identical to the built-in driver's `program`).
pub fn program(config: &Config) -> Option<Program> {
    if !matches!(config.sample_bits, 16 | 24 | 32)
        || !(8_000..=384_000).contains(&config.rate_hz)
        || config.channels != 2
    {
        return None;
    }
    let bits = config.sample_bits;
    let frame_length = bits * 2;
    let (data_delay, frame_start_falling) = match config.format {
        FrameFormat::I2s => (1, true),
        FrameFormat::LeftJustified | FrameFormat::RightJustified => (0, false),
    };
    let mut chan = (1 << 14) | ((bits - 8) & 0xf);
    if bits >= 24 {
        chan |= 1 << 15;
    }
    let chan_reg = (chan << 16) | chan | (data_delay << 20) | ((bits + data_delay) << 4);
    let mut mode = ((frame_length - 1) << 10) | (frame_length / 2);
    if bits <= 16 {
        mode |= MODE_FTXP | MODE_FRXP;
    }
    if !config.bit_clock_master {
        mode |= MODE_CLKM;
    }
    if !config.frame_sync_master {
        mode |= MODE_FSM;
    }
    mode |= MODE_CLKI;
    if frame_start_falling {
        mode |= MODE_FSI;
    }
    Some(Program {
        mode,
        rxc: chan_reg,
        txc: chan_reg,
        dreq: (0x10 << 24) | (0x30 << 16) | (0x30 << 8) | 0x20,
        cs_dma_bits: CS_RXTHR_1 | CS_TXTHR_1 | CS_DMAEN,
        bclk_hz: u64::from(config.rate_hz) * u64::from(frame_length),
    })
}

#[cfg(feature = "module")]
#[path = "../../../dt_module.rs"]
pub(crate) mod dt;

#[cfg(feature = "module")]
mod module_probe;

narf_driver! {
    name: "bcm2835-i2s",
    module: {
        version: "0.1.0",
        license: "GPL-2.0-or-later",
        author: "narf",
        description: "BCM2835 PCM/I2S interface",
        target_domain: "platform",
        required_caps: "BusDevice:Write,Clock:Write",
    },
    register: do_register => i32,
    exit: module_probe::exit,
}

#[cfg(feature = "builtin")]
fn do_register() -> i32 {
    0
}

#[cfg(feature = "module")]
fn do_register() -> i32 {
    module_probe::register()
}

#[cfg(all(test, feature = "module"))]
extern crate std;
#[cfg(all(test, feature = "module"))]
mod tests {
    use super::*;

    #[test]
    fn program_matches_hw_params() {
        // S16_LE 48 kHz I2S, bit/frame master: FLEN 31, FSLEN 16,
        // FTXP|FRXP (<=16 bits), CLKI|FSI; BCLK 48k*32.
        let prog = program(&Config {
            sample_bits: 16,
            rate_hz: 48_000,
            channels: 2,
            format: FrameFormat::I2s,
            bit_clock_master: true,
            frame_sync_master: true,
        })
        .unwrap();
        assert_eq!(prog.bclk_hz, 1_536_000);
        assert_eq!(
            prog.mode,
            (31 << 10) | 16 | (1 << 24) | (1 << 25) | (1 << 22) | (1 << 20)
        );
        assert_eq!(prog.dreq, 0x1030_3020);
        assert_eq!(prog.cs_dma_bits, (1 << 7) | (1 << 5) | (1 << 9));
        // Slave clocks set CLKM|FSM; S32 sets CHWEX.
        let prog = program(&Config {
            sample_bits: 32,
            rate_hz: 48_000,
            channels: 2,
            format: FrameFormat::LeftJustified,
            bit_clock_master: false,
            frame_sync_master: false,
        })
        .unwrap();
        assert_eq!(prog.mode & ((1 << 23) | (1 << 21)), (1 << 23) | (1 << 21));
        assert_ne!(prog.txc & (1 << 15), 0);
        assert!(program(&Config {
            sample_bits: 20,
            rate_hz: 48_000,
            channels: 2,
            format: FrameFormat::I2s,
            bit_clock_master: true,
            frame_sync_master: true,
        })
        .is_none());
    }
}
