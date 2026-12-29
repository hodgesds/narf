// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2020 Arm Ltd.
// Copyright (C) 2020 Arm Limited
// Linux sources for portions of this file:
// - drivers/char/hw_random/arm_smccc_trng.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/char/hw_random/arm_smccc_trng.c
//   Original authors: Andre Przywara (Arm Ltd.)
//   Taken: the read loop (192 bits per RND64 call, X3/X2/X1 copy
//   order, NO_ENTROPY retried SMCCC_TRNG_MAX_TRIES = 20 times by a
//   waiting read) and the hwrng name smccc_trng.
// - drivers/firmware/smccc/smccc.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/firmware/smccc/smccc.c
//   Original authors: Arm Limited
//   Taken: TRNG discovery once the SMCCC conduit is known, before the
//   hwrng source exists.
// - arch/arm64/include/asm/archrandom.h (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/arch/arm64/include/asm/archrandom.h
//   Original authors: Linux kernel contributors (no notice in the file)
//   Taken: smccc_probe_trng's test, TRNG_VERSION of at least 1.0
//   through an SMCCC 1.1 call.
// Related Linux source (v7.3-rc4): include/linux/arm-smccc.h.
// Protocol: Arm DEN0098 (SMCCC True Random Number Generator).
// Modified for NARF. Attribution updated 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! Arm SMCCC TRNG firmware interface (Arm DEN0098) as an hwrng
//! source, `smccc_trng` — Linux `arm_smccc_trng.c`.
//!
//! The protocol is DEN0098 1.0's; the read loop and the discovery
//! test follow Linux (see the file header). Discovery ([`probe`]) needs an
//! SMCCC 1.1+ conduit, a TRNG_VERSION of at least 1.0 and, beyond
//! what Linux checks, a TRNG_FEATURES answer that RND64 is
//! implemented; anything else leaves the source unregistered with
//! the reason recorded ([`status`]). On QEMU TCG the PSCI emulation
//! reports SMCCC 1.0, so no TRNG call is ever issued there; KVM and
//! TF-A firmware with a TRNG backend register it.
//!
//! A read asks RND64 for up to 192 bits at a time and copies X3,
//! then X2, then X1, little-endian (the requested bits are the low
//! bits of X3:X2:X1). `NO_ENTROPY` ends a non-waiting read with what
//! it has and is retried up to 20 times by a waiting one (Linux
//! `SMCCC_TRNG_MAX_TRIES`); any other error fails the read. The
//! quality is the core's default, as Linux sets none.

use core::sync::atomic::{AtomicU8, Ordering};

use narf_arch::aarch64::psci;
use narf_crypto::hwrng::{self, HwRngError};

/// The hwrng source name (Linux `trng->name`).
pub const HWRNG_NAME: &str = "smccc_trng";
/// Bits one RND64 call returns at most (Linux `MAX_BITS_PER_CALL`).
pub const MAX_BITS_PER_CALL: usize = psci::TRNG_RND64_MAX_BITS as usize;
/// `NO_ENTROPY` retries in a waiting read (Linux
/// `SMCCC_TRNG_MAX_TRIES`).
pub const MAX_TRIES: u32 = 20;

/// Why discovery did not register the source.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Unavailable {
    /// No SMCCC 1.1+ conduit, or TRNG_VERSION not implemented or
    /// below 1.0.
    NoTrng,
    /// TRNG is present but RND64 is not implemented.
    NoRnd64,
    /// The hwrng core refused the registration.
    Register(HwRngError),
}

/// Discovery result: 0 not run, 1 registered, 2 no TRNG, 3 no RND64,
/// 4 registration refused.
static STATUS: AtomicU8 = AtomicU8::new(0);

/// The last [`probe`]'s outcome; `None` before one ran.
pub fn status() -> Option<Result<(), Unavailable>> {
    match STATUS.load(Ordering::Acquire) {
        0 => None,
        1 => Some(Ok(())),
        2 => Some(Err(Unavailable::NoTrng)),
        3 => Some(Err(Unavailable::NoRnd64)),
        _ => Some(Err(Unavailable::Register(HwRngError::Exists))),
    }
}

/// Copy `bytes` (at most 24) of an RND64 result: X3 first, then X2,
/// then X1, each little-endian (Linux `copy_from_registers`).
fn copy_from_registers(out: &mut [u8], regs: &[u64; 3], bytes: usize) -> usize {
    let n = bytes.min(out.len()).min(24);
    let mut done = 0;
    for r in [regs[2], regs[1], regs[0]] {
        if done >= n {
            break;
        }
        let take = (n - done).min(8);
        out[done..done + take].copy_from_slice(&r.to_le_bytes()[..take]);
        done += take;
    }
    done
}

/// The read loop over one RND64 call per step (Linux
/// `smccc_trng_read`); `rnd64` is the seam the smokes drive.
pub(crate) fn read_with(
    rnd64: &mut dyn FnMut(u32) -> (i32, [u64; 3]),
    buf: &mut [u8],
    wait: bool,
) -> Result<usize, HwRngError> {
    let mut copied = 0usize;
    let mut tries = 0u32;
    while copied < buf.len() {
        let bits = ((buf.len() - copied) * 8).min(MAX_BITS_PER_CALL);
        let (status, mut regs) = rnd64(bits as u32);
        match status {
            0 => {
                copied += copy_from_registers(&mut buf[copied..], &regs, bits / 8);
                tries = 0;
            }
            psci::TRNG_NO_ENTROPY => {
                if !wait {
                    return Ok(copied);
                }
                tries += 1;
                if tries >= MAX_TRIES {
                    return Ok(copied);
                }
            }
            _ => return Err(HwRngError::Io),
        }
        regs.fill(0);
    }
    Ok(copied)
}

/// The firmware TRNG.
#[derive(Debug)]
struct SmcccTrng;

impl hwrng::HwRng for SmcccTrng {
    fn read(&self, buf: &mut [u8], wait: bool) -> Result<usize, HwRngError> {
        read_with(&mut psci::trng_rnd64, buf, wait)
    }
}

/// Discover the TRNG (DEN0098 §2: TRNG_VERSION, then TRNG_FEATURES
/// for RND64) and register it with the hwrng core. Linux registers
/// the `smccc_trng` platform device from `smccc_devices_init`.
pub fn probe() -> Result<(), Unavailable> {
    let r = if psci::trng_version().is_none() {
        Err(Unavailable::NoTrng)
    } else if psci::trng_features(psci::TRNG_RND64) < 0 {
        Err(Unavailable::NoRnd64)
    } else {
        hwrng::register(HWRNG_NAME, 0, narf_lib::sync::shared_arc(SmcccTrng))
            .map_err(Unavailable::Register)
    };
    STATUS.store(
        match r {
            Ok(()) => 1,
            Err(Unavailable::NoTrng) => 2,
            Err(Unavailable::NoRnd64) => 3,
            Err(Unavailable::Register(_)) => 4,
        },
        Ordering::Release,
    );
    r
}

#[cfg(feature = "kernel-test")]
#[path = "smccc_trng_tests.rs"]
mod tests;
