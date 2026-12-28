// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) by Jaroslav Kysela <perex@perex.cz>
// Linux sources for this file:
// - sound/pci/ac97/ac97_codec.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/sound/pci/ac97/ac97_codec.c
// Modified 2026-12-24: rewritten in Rust for NARF's sound core.
// Linux kernel credits: see LICENSES.md.

//! `narf-drivers-audio-ac97` — the codec side of AC'97 sound cards.
//!
//! An AC'97 sound card is a controller that moves samples and a codec chip
//! with the converters and the analogue mixer, joined by a five-wire link.
//! The controllers differ and have a driver each; every codec is driven
//! from here, by its registers alone, which a controller reaches through
//! [`BusOps`].
//!
//! A driver brings each codec up with [`Codec::bring_up`], puts it in a
//! [`Bus`], and shares the link's slots out with [`Bus::assign`]. The mixer
//! is [`Bus::controls`].
//!
//! Not covered: modem codecs (MC'97), and turning converters off while no
//! stream runs, which Linux leaves off by default.

#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

mod bus;
mod card;
mod codec;
mod control;
mod ids;
mod lock;
mod mixer;
#[cfg(feature = "kernel-test")]
pub mod model;
mod patch;
mod proc;
pub mod regs;
mod tune;
mod wolfson;

#[cfg(feature = "kernel-test")]
mod tests;

pub use bus::{Bus, ControlRef, Stream, Want, DOUBLE_RATE_SLOTS, MAX_CODECS};
pub use card::{sample_rates, CardBus};
pub use codec::{
    conv, delay_us, flag, poll_ms, rate, scap, sleep_ms, BusOps, Codec, Error, Link, Template,
};
pub use control::{Control, Db, Info, Shape, Value};
pub use lock::{DeviceGuard, DeviceLock};
pub use tune::{Board, Tune};
