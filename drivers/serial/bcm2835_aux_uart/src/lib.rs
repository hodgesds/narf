// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! BCM2835/BCM2711 mini-UART (`brcm,bcm2835-aux-uart`) as a
//! loadable module (tracker #3944, Lane 8), leds pattern: the
//! built-in port stays in `narf-drivers-serial`
//! (`bcm2835_aux_uart.rs`, same divisor/configure sequences);
//! this crate is the `.ko`, publishing through
//! `narf_serial_register_dt`. Config `"m"` suppresses the
//! facade's built-in registration. The clock is whatever the
//! node's `clocks` resolves to — never a hardcoded core rate.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

extern crate alloc;

use narf_driver_macros::narf_driver;

pub const COMPATIBLE: &str = "brcm,bcm2835-aux-uart";
pub const REG_WINDOW: u64 = 0x40;
pub const DEFAULT_BAUD: u32 = 115_200;

/// BAUD divisor: baud = clock / (8 * (divisor + 1)), rounded to
/// nearest as Linux's 8250 core rounds.
pub fn divisor_for(clock_hz: u32, baud: u32) -> Option<u16> {
    if clock_hz == 0 || baud == 0 {
        return None;
    }
    let denom = u64::from(baud) * 8;
    let steps = (u64::from(clock_hz) + denom / 2) / denom;
    if steps == 0 || steps > u64::from(u16::MAX) + 1 {
        return None;
    }
    Some((steps - 1) as u16)
}

pub fn achieved_baud(clock_hz: u32, divisor: u16) -> u32 {
    if clock_hz == 0 {
        return 0;
    }
    clock_hz / (8 * (u32::from(divisor) + 1))
}

#[cfg(feature = "module")]
#[path = "../../../dt_module.rs"]
pub(crate) mod dt;

#[cfg(feature = "module")]
mod module_probe;

narf_driver! {
    name: "bcm2835-aux-uart",
    module: {
        version: "0.1.0",
        license: "GPL-2.0-or-later",
        author: "narf",
        description: "BCM2835 mini-UART",
        target_domain: "platform",
        required_caps: "BusDevice:Write,Clock:Write,PlatformDriver:Write",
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
    #[test]
    fn divisor_matches_8250_bcm2835aux() {
        // 250 MHz aux clock, 115200 baud: steps = 271.27 -> 271,
        // divisor 270, achieved 115313.
        assert_eq!(super::divisor_for(250_000_000, 115_200), Some(270));
        assert_eq!(super::achieved_baud(250_000_000, 270), 115_313);
        assert_eq!(super::divisor_for(0, 115_200), None);
        assert_eq!(super::divisor_for(250_000_000, 0), None);
        assert_eq!(super::divisor_for(1_000_000, 115_200), Some(0));
        assert_eq!(super::divisor_for(100_000, 115_200), None);
    }
}
