// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! BCM2835/BCM2711 PWM controller (`brcm,bcm2835-pwm`) as a
//! loadable module (tracker #3944, Lane 8), leds pattern: the
//! built-in controller stays in `narf-drivers-platform`
//! (`bcm2835_pwm.rs`, same tick conversion and CTL sequencing);
//! this crate is the `.ko`, registering through
//! `narf_pwm_register_controller` under the node's own phandle.
//! Config `"m"` suppresses the facade's built-in registration.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

extern crate alloc;

use narf_driver_macros::narf_driver;

pub const COMPATIBLE: &str = "brcm,bcm2835-pwm";
pub const REG_WINDOW: u64 = 0x28;
pub const CHANNELS: u32 = 2;

/// Period/duty ticks at `rate_hz` (Linux `pwm-bcm2835`: RNG is
/// the period in clock ticks, DAT the high time, mark-space
/// mode, rounded to nearest). `None` when unrepresentable.
pub fn ticks(rate_hz: u64, frequency_hz: u32, duty_cycle_ns: u64) -> Option<(u32, u32)> {
    if rate_hz == 0 || frequency_hz == 0 {
        return None;
    }
    let period_ns = 1_000_000_000u64 / u64::from(frequency_hz);
    if duty_cycle_ns > period_ns {
        return None;
    }
    let rng = (u128::from(rate_hz) * u128::from(period_ns) + 500_000_000) / 1_000_000_000;
    let dat = (u128::from(rate_hz) * u128::from(duty_cycle_ns) + 500_000_000) / 1_000_000_000;
    if rng == 0 || rng > u128::from(u32::MAX) || dat > rng {
        return None;
    }
    Some((rng as u32, dat as u32))
}

#[cfg(feature = "module")]
#[path = "../../../dt_module.rs"]
pub(crate) mod dt;

#[cfg(feature = "module")]
mod module_probe;

narf_driver! {
    name: "bcm2835-pwm",
    module: {
        version: "0.1.0",
        license: "GPL-2.0-or-later",
        author: "narf",
        description: "BCM2835 PWM controller",
        target_domain: "platform",
        required_caps: "BusDevice:Write,Clock:Write,Pwm:Write",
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
    fn ticks_match_pwm_bcm2835() {
        // Pi assigned rate 10 MHz, 1 kHz period, 25% duty:
        // RNG 10000 ticks, DAT 2500.
        assert_eq!(
            super::ticks(10_000_000, 1_000, 250_000),
            Some((10_000, 2_500))
        );
        // Full duty: DAT == RNG.
        assert_eq!(
            super::ticks(10_000_000, 1_000, 1_000_000),
            Some((10_000, 10_000))
        );
        assert_eq!(super::ticks(0, 1_000, 0), None);
        assert_eq!(super::ticks(10_000_000, 0, 0), None);
        assert_eq!(super::ticks(10_000_000, 1_000, 1_000_001), None);
    }
}
