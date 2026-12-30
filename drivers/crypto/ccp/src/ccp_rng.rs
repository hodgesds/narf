// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2013,2017,2019 Advanced Micro Devices, Inc.
// Linux sources for portions of this file:
// - drivers/crypto/ccp/ccp-dev.h (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/crypto/ccp/ccp-dev.h
//   Original authors: Tom Lendacky, Gary R Hook (Advanced Micro Devices, Inc.)
// - drivers/crypto/ccp/ccp-dev.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/crypto/ccp/ccp-dev.c
//   Original authors: Tom Lendacky, Gary R Hook (Advanced Micro Devices, Inc.)
// Linux kernel credits: see LICENSES.md.
// Modified for NARF. Attribution updated 2026-12-15.

//! The CCP's true random number generator as an hwrng source.
//!
//! Like Linux's `ccp_trng_read`, a read takes 32-bit words from
//! `TRNG_OUT_REG`. A zero word means no data yet or a bad-entropy
//! condition; more than [`TRNG_RETRIES`] zero reads in a row is
//! reported as a failed device (`-EIO`). The source is named
//! `ccp-<n>-rng` with `n` counting bound CCPs from 1, and registers
//! with no quality of its own, so the core's default applies.
//!
//! A read never waits: it reads at most one hwrng buffer's worth of
//! words and returns what it got, possibly nothing, so it is bounded
//! whether the feeder or a `/dev/hwrng` reader calls it, and both may
//! at once (each word is one register read under the device lock).

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU32, Ordering};

use narf_crypto::hwrng::{self, HwRng, HwRngError, RNG_BUFFER_SIZE};

use crate::ccp::CcpDevice;

/// Consecutive zero reads tolerated before the source is reported
/// failed (Linux `TRNG_RETRIES`).
pub const TRNG_RETRIES: u32 = 10;

/// Linux's `ccp_unit_ordinal`: the next CCP's number.
static ORDINAL: AtomicU32 = AtomicU32::new(0);

/// The hwrng name for the next bound CCP (`ccp-%u-rng`).
pub fn next_name() -> String {
    format!("ccp-{}-rng", ORDINAL.fetch_add(1, Ordering::Relaxed) + 1)
}

/// One CCP's TRNG (Linux `ccp_device::hwrng`).
#[derive(Debug)]
pub struct CcpTrng {
    dev: Arc<CcpDevice>,
    /// Zero reads in a row (`hwrng_retries`).
    retries: AtomicU32,
}

impl CcpTrng {
    pub fn new(dev: Arc<CcpDevice>) -> Self {
        Self {
            dev,
            retries: AtomicU32::new(0),
        }
    }
}

impl HwRng for CcpTrng {
    fn read(&self, buf: &mut [u8], _wait: bool) -> Result<usize, HwRngError> {
        let want = buf.len().min(RNG_BUFFER_SIZE);
        let mut n = 0;
        while n < want {
            let Some(word) = self.dev.trng_word() else {
                return if n > 0 {
                    Ok(n)
                } else {
                    Err(HwRngError::NoDevice)
                };
            };
            if word == 0 {
                // ccp_trng_read: a zero after more than TRNG_RETRIES
                // zeros is an error; the count only resets on data.
                let seen = self.retries.fetch_add(1, Ordering::AcqRel);
                if n > 0 {
                    return Ok(n);
                }
                return if seen > TRNG_RETRIES {
                    Err(HwRngError::Io)
                } else {
                    Ok(0)
                };
            }
            self.retries.store(0, Ordering::Release);
            let take = (want - n).min(4);
            buf[n..n + take].copy_from_slice(&word.to_le_bytes()[..take]);
            n += take;
        }
        Ok(n)
    }
}

/// Register `dev`'s TRNG as `name` (Linux `ccp_register_rng`).
pub fn register(dev: &Arc<CcpDevice>, name: &str) -> Result<(), HwRngError> {
    hwrng::register(
        name,
        0,
        narf_lib::sync::shared_arc(CcpTrng::new(dev.clone())),
    )
}

/// Remove the TRNG registered as `name` (Linux `ccp_unregister_rng`).
pub fn unregister(name: &str) -> bool {
    hwrng::unregister(name)
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use alloc::boxed::Box;
    use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};

    use crate::ccp::Variant;
    use crate::ccp_model::{CcpModel, ModelHandle};

    fn model() -> Option<(Arc<CcpDevice>, ModelHandle)> {
        let h = ModelHandle::new(CcpModel::new(0b00110, (1 << 2) | (1 << 11)));
        let dev =
            CcpDevice::init(Box::new(h.clone()), Variant::V5a, String::from("ccp-model")).ok()?;
        Some((dev, h))
    }

    fn smoke_ccp_trng_reads_words() -> TestResult {
        let Some((dev, h)) = model() else {
            return TestResult::Fail("init failed on the model");
        };
        let rng = CcpTrng::new(dev);
        let mut buf = [0u8; 10];
        let before = h.0.lock().trng_reads;
        kt_assert_eq!(rng.read(&mut buf, false), Ok(10));
        // Three words for ten bytes, none of them zero.
        kt_assert_eq!(h.0.lock().trng_reads - before, 3);
        kt_assert!(buf.iter().any(|&b| b != 0));
        // At most one hwrng buffer per call.
        let mut big = [0u8; 4 * RNG_BUFFER_SIZE];
        kt_assert_eq!(rng.read(&mut big, true), Ok(RNG_BUFFER_SIZE));
        TestResult::Pass
    }
    kernel_test_in!("drivers/crypto", smoke_ccp_trng_reads_words);

    fn smoke_ccp_trng_zero_retries() -> TestResult {
        let Some((dev, h)) = model() else {
            return TestResult::Fail("init failed on the model");
        };
        let rng = CcpTrng::new(dev);
        let mut buf = [0u8; 8];
        // A few empty reads are "no data yet" ...
        h.0.lock().trng_zeros = 3;
        for _ in 0..3 {
            kt_assert_eq!(rng.read(&mut buf, false), Ok(0));
        }
        kt_assert_eq!(rng.read(&mut buf, false), Ok(8));
        // ... and data resets the count, so the next run of zeros may
        // again go to TRNG_RETRIES + 1 before the 12th fails.
        h.0.lock().trng_zeros = 100;
        for _ in 0..=TRNG_RETRIES {
            kt_assert_eq!(rng.read(&mut buf, false), Ok(0));
        }
        kt_assert_eq!(rng.read(&mut buf, false), Err(HwRngError::Io));
        kt_assert_eq!(rng.read(&mut buf, true), Err(HwRngError::Io));
        h.0.lock().trng_zeros = 0;
        kt_assert_eq!(rng.read(&mut buf, false), Ok(8));
        TestResult::Pass
    }
    kernel_test_in!("drivers/crypto", smoke_ccp_trng_zero_retries);

    fn smoke_ccp_trng_hwrng_registration() -> TestResult {
        let Some((dev, _h)) = model() else {
            return TestResult::Fail("init failed on the model");
        };
        let name = "ccp-model-rng";
        let feeder = hwrng::__test_set_feeder_autostart(false);
        let snap = hwrng::__test_snapshot();
        let r = register(&dev, name);
        let dup = register(&dev, name);
        let listed = hwrng::available().iter().any(|n| n == name);
        let quality = hwrng::quality_of(name);
        let removed = unregister(name);
        hwrng::__test_restore(&snap);
        hwrng::__test_set_feeder_autostart(feeder);
        kt_assert_eq!(r, Ok(()));
        kt_assert!(listed);
        // No quality given: the core default (Linux leaves
        // hwrng.quality unset for the CCP).
        kt_assert_eq!(quality, Some(hwrng::QUALITY_MAX));
        kt_assert_eq!(dup, Err(HwRngError::Exists));
        kt_assert!(removed);
        kt_assert!(!hwrng::available().iter().any(|n| n == name));
        // A stopped device reads as gone.
        let rng = CcpTrng::new(dev.clone());
        dev.shutdown();
        let mut buf = [0u8; 4];
        kt_assert_eq!(rng.read(&mut buf, false), Err(HwRngError::NoDevice));
        let n = next_name();
        kt_assert!(n.starts_with("ccp-") && n.ends_with("-rng"));
        TestResult::Pass
    }
    kernel_test_in!("drivers/crypto", smoke_ccp_trng_hwrng_registration);
}
