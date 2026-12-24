// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! BCM2835/BCM2711 AUX gate clocks (`brcm,bcm2835-aux`) as a
//! loadable module (tracker #3944, Lane 8), following the leds
//! pattern: the built-in provider stays in `narf-drivers-platform`
//! (`bcm2835_aux_clk.rs`, same `AUX_ENABLES` gate logic); this
//! crate is the `.ko`, registering through
//! `narf_clk_register_provider` under the node's own phandle.
//! Config `"m"` suppresses the facade's built-in registration.
//!
//! Parent handling: the consumer KABI is prepare+enable combined,
//! so the parent (CPRMAN VPU clock) is prepare-enabled on the
//! first prepare/enable of a gate and disable-unprepared on its
//! unprepare — the gate bit itself follows enable/disable
//! exactly, and the parent never drops under a live gate.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

extern crate alloc;

use narf_driver_macros::narf_driver;

pub const COMPATIBLE: &str = "brcm,bcm2835-aux";
pub const REG_WINDOW: u64 = 0x8;
pub const CLOCK_COUNT: u32 = 3;
#[cfg(feature = "module")]
const REG_ENABLES: u64 = 0x04;

/// The `AUX_ENABLES` bit for a clock specifier (Linux
/// `clk-bcm2835-aux`: UART 0, SPI1 1, SPI2 2).
pub fn enable_bit(specifier: &[u32]) -> Option<u32> {
    match specifier {
        [id] if *id < CLOCK_COUNT => Some(1 << id),
        _ => None,
    }
}

#[cfg(feature = "module")]
#[path = "../../../dt_module.rs"]
pub(crate) mod dt;

#[cfg(feature = "module")]
mod module_probe;

narf_driver! {
    name: "bcm2835-aux-clk",
    module: {
        version: "0.1.0",
        license: "GPL-2.0-or-later",
        author: "narf",
        description: "BCM2835 AUX gate clock provider",
        target_domain: "platform",
        required_caps: "BusDevice:Write,Clock:Write",
    },
    register: do_register => i32,
    exit: module_probe::exit,
}

#[cfg(feature = "builtin")]
fn do_register() -> i32 {
    // The facade owns built-in registration (see module docs).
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
    fn enable_bits_match_dt_bindings() {
        assert_eq!(super::enable_bit(&[0]), Some(0b001)); // UART
        assert_eq!(super::enable_bit(&[1]), Some(0b010)); // SPI1
        assert_eq!(super::enable_bit(&[2]), Some(0b100)); // SPI2
        assert_eq!(super::enable_bit(&[3]), None);
        assert_eq!(super::enable_bit(&[]), None);
        assert_eq!(super::enable_bit(&[0, 0]), None);
    }
}
