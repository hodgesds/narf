// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2004 IBM Corporation
// Copyright (C) 2014 Intel Corporation
// Copyright (C) 2015 Intel Corporation
// Linux sources for portions of this file:
// - drivers/char/tpm/tpm-chip.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/char/tpm/tpm-chip.c
//   Original authors: Jarkko Sakkinen; Leendert van Doorn; Dave Safford;
//   Reiner Sailer; Kylene Hall
//   Taken: the tpm-rng-<dev_num> source name and tpm_hwrng_read's
//   one GetRandom per read.
// - drivers/char/tpm/tpm.h (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/char/tpm/tpm.h
//   Original authors: Leendert van Doorn; Dave Safford; Reiner Sailer;
//   Kylene Hall
//   Taken: TPM_MAX_RNG_DATA.
// Related Linux source (v7.3-rc4): drivers/char/tpm/tpm2-cmd.c
// (tpm2_get_random).
// Modified for NARF. Attribution updated 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! A TPM as an hwrng source (Linux `tpm_add_hwrng`): each chip the
//! platform probe brings up registers as `tpm-rng-N` with the hwrng
//! core (`narf_crypto::hwrng`), N being the lowest number no other
//! TPM source holds (Linux's `dev_num`), at the core's default
//! quality, as Linux sets none. A read is one TPM2_GetRandom
//! (TPM 2.0 Part 3 §16.1) for at most [`MAX_RNG_DATA`] bytes, through
//! [`crate::TpmDevice::get_random`].
//!
//! The read is synchronous and may run on the executor (the hwrng
//! feeder is a task), where `block_on` is forbidden: it polls the
//! command's future directly, ticking the sleep pumps between polls
//! (`narf_crypto::hwrng::wait_until`), for at most [`TIMEOUT_MS`].
//! The transports' futures are self-waking register polls, so they
//! progress on every poll; a command that does not finish in time
//! is dropped and the read fails with a device error.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::task::{Context, Poll, Waker};

use narf_crypto::hwrng::{self as core_hwrng, HwRngError};
use narf_lib::sync::IrqSafeSpinLock;

use crate::TpmDevice;

/// Most bytes one TPM2_GetRandom is asked for (Linux
/// `TPM_MAX_RNG_DATA`).
pub const MAX_RNG_DATA: usize = 128;
/// Longest a read waits for the command (TPM 2.0 PTP's long
/// command duration for GetRandom is 2 s; Linux waits that long).
pub const TIMEOUT_MS: u64 = 2_000;

/// One registered chip: its device and source number.
struct Chip {
    dev: Arc<dyn TpmDevice>,
    num: u32,
}

static CHIPS: IrqSafeSpinLock<Vec<Chip>> = IrqSafeSpinLock::new(Vec::new());

/// The hwrng source over one TPM.
struct TpmRng {
    dev: Arc<dyn TpmDevice>,
}

impl core::fmt::Debug for TpmRng {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TpmRng").finish_non_exhaustive()
    }
}

impl core_hwrng::HwRng for TpmRng {
    fn read(&self, buf: &mut [u8], _wait: bool) -> Result<usize, HwRngError> {
        // Linux tpm_hwrng_read ignores `wait`: GetRandom always
        // answers or fails.
        let want = buf.len().min(MAX_RNG_DATA);
        if want == 0 {
            return Ok(0);
        }
        let mut fut = self.dev.get_random(want as u16);
        let mut cx = Context::from_waker(Waker::noop());
        let mut out = None;
        let done = core_hwrng::wait_until(
            &mut || match fut.as_mut().poll(&mut cx) {
                Poll::Ready(r) => {
                    out = Some(r);
                    true
                }
                Poll::Pending => false,
            },
            TIMEOUT_MS,
        );
        match out {
            Some(Ok(mut bytes)) if done => {
                let n = bytes.len().min(want);
                buf[..n].copy_from_slice(&bytes[..n]);
                bytes.fill(0);
                Ok(n)
            }
            _ => Err(HwRngError::Io),
        }
    }
}

/// The source name for chip number `num` (Linux `"tpm-rng-%d"`).
pub fn source_name(num: u32) -> String {
    format!("tpm-rng-{num}")
}

/// Register `dev` with the hwrng core (Linux `tpm_add_hwrng`);
/// returns its source name. A device already registered keeps its
/// name.
pub fn add(dev: &Arc<dyn TpmDevice>) -> Result<String, HwRngError> {
    let num = {
        let mut chips = CHIPS.lock();
        if let Some(c) = chips.iter().find(|c| Arc::ptr_eq(&c.dev, dev)) {
            return Ok(source_name(c.num));
        }
        let mut num = 0;
        while chips.iter().any(|c| c.num == num) {
            num += 1;
        }
        chips.push(Chip {
            dev: dev.clone(),
            num,
        });
        num
    };
    let name = source_name(num);
    if let Err(e) = core_hwrng::register(&name, 0, Arc::new(TpmRng { dev: dev.clone() })) {
        CHIPS.lock().retain(|c| !Arc::ptr_eq(&c.dev, dev));
        return Err(e);
    }
    Ok(name)
}

/// Unregister `dev`'s source (Linux `tpm_chip_unregister` →
/// `hwrng_unregister`). Returns whether it was registered.
pub fn remove(dev: &Arc<dyn TpmDevice>) -> bool {
    let num = {
        let mut chips = CHIPS.lock();
        let Some(i) = chips.iter().position(|c| Arc::ptr_eq(&c.dev, dev)) else {
            return false;
        };
        chips.remove(i).num
    };
    core_hwrng::unregister(&source_name(num));
    true
}

/// `dev`'s source name, if it is registered.
pub fn name_of(dev: &Arc<dyn TpmDevice>) -> Option<String> {
    CHIPS
        .lock()
        .iter()
        .find(|c| Arc::ptr_eq(&c.dev, dev))
        .map(|c| source_name(c.num))
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use crate::{TpmError, TpmInfo};
    use alloc::boxed::Box;
    use async_trait::async_trait;
    use core::sync::atomic::{AtomicU32, Ordering};
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// GetRandom answering after `pending` polls with a counting
    /// pattern, or failing.
    struct RngTpm {
        pending: u32,
        fail: bool,
        asked: AtomicU32,
    }

    struct Delay(u32);
    impl core::future::Future for Delay {
        type Output = ();
        fn poll(mut self: core::pin::Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
            if self.0 == 0 {
                Poll::Ready(())
            } else {
                self.0 -= 1;
                Poll::Pending
            }
        }
    }

    #[async_trait]
    impl TpmDevice for RngTpm {
        fn get_info(&self) -> TpmInfo {
            TpmInfo {
                manufacturer: 0,
                version: 1,
                spec_level: 2,
            }
        }
        async fn submit_raw(&self, _cmd: &[u8]) -> Result<Vec<u8>, TpmError> {
            Err(TpmError::HardwareError)
        }
        async fn get_random(&self, bytes: u16) -> Result<Vec<u8>, TpmError> {
            self.asked.store(u32::from(bytes), Ordering::Relaxed);
            Delay(self.pending).await;
            if self.fail {
                return Err(TpmError::HardwareError);
            }
            Ok((0..bytes).map(|i| i as u8).collect())
        }
        async fn extend_pcr(&self, _pcr: u32, _digest: &[u8]) -> Result<(), TpmError> {
            Ok(())
        }
        async fn read_pcr(&self, _pcr: u32) -> Result<Vec<u8>, TpmError> {
            Ok(Vec::new())
        }
    }

    fn smoke_tpm_hwrng_source() -> TestResult {
        let good = Arc::new(RngTpm {
            pending: 3,
            fail: false,
            asked: AtomicU32::new(0),
        });
        let bad = Arc::new(RngTpm {
            pending: 0,
            fail: true,
            asked: AtomicU32::new(0),
        });
        // A read through the source: GetRandom capped at 128 bytes,
        // finished across several polls without an executor.
        let src = TpmRng { dev: good.clone() };
        let mut buf = [0u8; 200];
        let r = core_hwrng::HwRng::read(&src, &mut buf, false);
        if r != Ok(128) || good.asked.load(Ordering::Relaxed) != 128 || buf[127] != 127 {
            return TestResult::Fail("TPM read is not one GetRandom of at most 128 bytes");
        }
        let src = TpmRng { dev: bad.clone() };
        if core_hwrng::HwRng::read(&src, &mut buf, true) != Err(HwRngError::Io) {
            return TestResult::Fail("a failed GetRandom must be a device error");
        }
        // Registration: lowest free number, removal frees it. The
        // feeder is held off so it never reads the mocks.
        let autostart = core_hwrng::__test_set_feeder_autostart(false);
        let saved = core_hwrng::__test_snapshot();
        let held: Vec<u32> = CHIPS.lock().iter().map(|c| c.num).collect();
        let first_free = (0..).find(|n| !held.contains(n)).unwrap_or(0);
        let a: Arc<dyn TpmDevice> = good;
        let b: Arc<dyn TpmDevice> = bad;
        let r = (|| {
            let na = add(&a).map_err(|_| "first TPM did not register")?;
            let nb = add(&b).map_err(|_| "second TPM did not register")?;
            if na != source_name(first_free) || nb == na || add(&a).ok() != Some(na.clone()) {
                return Err("TPM sources not named tpm-rng-N by lowest free N");
            }
            if core_hwrng::quality_of(&na) != Some(1024) {
                return Err("TPM source not at the default quality");
            }
            if !remove(&a) || remove(&a) || core_hwrng::quality_of(&na).is_some() {
                return Err("TPM source removal");
            }
            if add(&a).ok() != Some(na.clone()) {
                return Err("a freed TPM source number was not reused");
            }
            Ok(())
        })();
        remove(&a);
        remove(&b);
        core_hwrng::__test_restore(&saved);
        core_hwrng::__test_set_feeder_autostart(autostart);
        match r {
            Ok(()) => TestResult::Pass,
            Err(e) => TestResult::Fail(e),
        }
    }
    kernel_test_in!("tpm/hwrng", smoke_tpm_hwrng_source);
}
