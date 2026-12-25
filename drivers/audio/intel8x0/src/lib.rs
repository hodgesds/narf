// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 2000 Jaroslav Kysela <perex@perex.cz>
// Linux sources for this file:
// - sound/pci/intel8x0.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/sound/pci/intel8x0.c
// Modified 2026-12-24: rewritten in Rust for NARF's sound core.
// Linux kernel credits: see LICENSES.md.

//! `narf-drivers-audio-intel8x0` — the AC'97 sound controllers that PC
//! chipsets had from 1999 to about 2005: Intel's ICH to ICH7, their
//! relatives from AMD, SiS and nVidia, and the ALi M5455. QEMU's `AC97` and
//! VirtualBox's default sound card are the first ICH.
//!
//! The codecs, and with them the mixer, are `narf-drivers-audio-ac97`'s.
//! This crate moves the samples: [`regs`] says what differs between the
//! chipsets, [`link`] resets them and reaches the codecs, [`chip`] runs the
//! streams, and [`pci`] makes a sound card of it.
//!
//! Not covered, as on Linux: the ALi's digital interfaces that do not go
//! through the codec, and the modem function next to the sound one.

#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

pub mod chip;
pub mod link;
pub mod pci;
mod quirks;
pub mod regs;

#[cfg(feature = "kernel-test")]
mod tests;

pub use pci::register_pci_driver;
