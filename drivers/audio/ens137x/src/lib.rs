// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) by Jaroslav Kysela <perex@perex.cz>,
//                  Thomas Sailer <sailer@ife.ee.ethz.ch>
// Linux sources for this file:
// - sound/pci/ens1370.c, sound/pci/ens1371.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/sound/pci/ens1370.c
// Modified 2026-12-24: rewritten in Rust for NARF's sound core.
// Linux kernel credits: see LICENSES.md.

//! `narf-drivers-audio-ens137x` — the Ensoniq AudioPCI sound cards, which
//! Creative sold as the Sound Blaster PCI 64 and 128: the ES1370, and the
//! ES1371 with its successors ES1373, CT5880 and EV1938. VMware's default
//! sound card is an ES1371, and QEMU's `ES1370` is the first of them.
//!
//! [`regs`] has the register map, [`link`] starts the chip and reaches the
//! codec, [`chip`] runs the three channels, [`mixer`] has the controls, with
//! the ES1370's codec in [`ak4531`] and the others' in
//! `narf-drivers-audio-ac97`, and [`pci`] makes a sound card of it.
//!
//! Not covered: the MIDI port and the joystick port, for which NARF has no
//! interface.

#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

pub mod ak4531;
pub mod chip;
pub mod link;
pub mod mixer;
pub mod pci;
pub mod regs;

#[cfg(feature = "kernel-test")]
mod tests;

pub use pci::register_pci_driver;
