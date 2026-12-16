// SPDX-License-Identifier: GPL-2.0-or-later AND (BSD-3-Clause OR GPL-2.0-only)
// SPDX-FileCopyrightText: NARF contributors
// Copyright Stephan Mueller <smueller@chronox.de>, 2015 - 2023
// Linux sources for portions of this file:
// - crypto/jitterentropy-kcapi.c (BSD-3-Clause OR GPL-2.0-only; notice below)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/crypto/jitterentropy-kcapi.c
//   Original authors: Stephan Mueller
//   Taken: the registration (name jitterentropy_rng, priority 100,
//   registered only after the power-up test passes) and the no-op seed.
// Related Linux source (v7.3-rc4): crypto/jitterentropy.c.
// Modified for NARF. Attribution updated 2026-12-15.
// Linux kernel credits: see LICENSES.md.
//
// Notice of crypto/jitterentropy-kcapi.c, retained in its entirety as
// its clause 1 requires:
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions
// are met:
// 1. Redistributions of source code must retain the above copyright
//    notice, and the entire permission notice in its entirety,
//    including the disclaimer of warranties.
// 2. Redistributions in binary form must reproduce the above copyright
//    notice, this list of conditions and the following disclaimer in the
//    documentation and/or other materials provided with the distribution.
// 3. The name of the author may not be used to endorse or promote
//    products derived from this software without specific prior
//    written permission.
//
// ALTERNATIVELY, this product may be distributed under the terms of
// the GNU General Public License, in which case the provisions of the GPL2 are
// required INSTEAD OF the above restrictions.  (This clause is
// necessary due to a potential bad interaction between the GPL and
// the restrictions contained in a BSD-style copyright.)
//
// THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED
// WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
// OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ALL OF
// WHICH ARE HEREBY DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR BE
// LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
// CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT
// OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR
// BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
// LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
// (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE
// USE OF THIS SOFTWARE, EVEN IF NOT ADVISED OF THE POSSIBILITY OF SUCH
// DAMAGE.

//! `jitterentropy_rng`: the CPU-jitter noise source ([`crate::jitter`])
//! as a crypto API `rng` algorithm (Linux `crypto/jitterentropy-kcapi.c`).
//!
//! Registered once, at priority 100, only if the cycle counter passes
//! the SP 800-90B power-up test (Linux `jent_mod_init`). Each handle
//! owns a collector; seeding and reseeding are no-ops (Linux
//! `jent_kcapi_reset`), and a request fails with
//! [`CryptoError::Entropy`] on any health-test failure — never with
//! untested output. The DRBGs ([`super::drbg`]) mix it into their
//! seeds when it is present and go on without it when it is not.
//!
//! The timer is the raw CPU cycle counter (`RDTSC`, `CNTPCT_EL0`),
//! Linux's `random_get_entropy()`. On an emulator it passes the tests
//! without the claim behind them meaning much; see [`crate::jitter`].

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU8, Ordering};

use super::{AlgInfo, CryptoError, Imp, Kind, RngImpl, RngState};
use crate::jitter::{power_up_test, Collector, JentError, Timer, OSR};

/// Algorithm and driver name.
pub const NAME: &str = "jitterentropy_rng";
/// Registration priority (Linux `jent_alg.cra_priority`).
pub const PRIORITY: u32 = 100;

/// The kernel timer: the raw cycle counter.
fn cycles() -> u64 {
    narf_scheduler::narf_time::raw_cycles()
}

/// Power-up result: 0 not run, 1 passed, else 2 + the error's index.
static POWER_UP: AtomicU8 = AtomicU8::new(0);

const ERRORS: [JentError; 6] = [
    JentError::NoTime,
    JentError::NotMonotonic,
    JentError::CoarseTime,
    JentError::Stuck,
    JentError::Intermittent,
    JentError::Permanent,
];

/// The power-up test's result, once [`register`] ran it.
pub fn power_up_status() -> Option<Result<(), JentError>> {
    match POWER_UP.load(Ordering::Acquire) {
        0 => None,
        1 => Some(Ok(())),
        n => Some(Err(ERRORS[(n as usize - 2).min(ERRORS.len() - 1)])),
    }
}

/// `jitterentropy_rng` over `timer`.
#[derive(Debug)]
pub struct JentAlg {
    timer: Timer,
}

impl JentAlg {
    /// The noise source over `timer` (tests pass synthetic ones).
    pub const fn new(timer: Timer) -> Self {
        Self { timer }
    }
}

struct JentState(Collector);

impl RngState for JentState {
    fn reseed(&mut self, _entropy: &[u8], _addtl: &[u8]) -> Result<(), CryptoError> {
        Ok(())
    }

    fn generate(&mut self, _addtl: &[u8], out: &mut [u8]) -> Result<(), CryptoError> {
        self.0.read(out).map_err(|_| CryptoError::Entropy)
    }
}

impl RngImpl for JentAlg {
    fn instantiate(&self, _seed: &[u8], _pers: &[u8]) -> Result<Box<dyn RngState>, CryptoError> {
        Ok(Box::new(JentState(Collector::new(self.timer, OSR))))
    }

    fn instantiate_fresh(
        &self,
        _seed_len: usize,
        pers: &[u8],
    ) -> Result<Box<dyn RngState>, CryptoError> {
        // A noise source takes no seed: nothing to draw.
        self.instantiate(&[], pers)
    }
}

/// Run the power-up test on the cycle counter and, if it passes,
/// register `jitterentropy_rng`. Returns the test's verdict, or the
/// registration error.
pub fn register() -> Result<(), CryptoError> {
    if let Err(e) = power_up_test(cycles, OSR) {
        let i = ERRORS
            .iter()
            .position(|x| *x == e)
            .unwrap_or(ERRORS.len() - 1);
        POWER_UP.store(2 + i as u8, Ordering::Release);
        return Err(CryptoError::Entropy);
    }
    POWER_UP.store(1, Ordering::Release);
    super::register(
        AlgInfo {
            name: String::from(NAME),
            driver: String::from(NAME),
            priority: PRIORITY,
            kind: Kind::Rng,
            block_size: 0,
            out_size: 0,
            iv_size: 0,
            key_sizes: Vec::new(),
            offload: false,
        },
        Imp::Rng(Arc::new(JentAlg::new(cycles))),
    )
}

#[path = "jent_tests.rs"]
mod tests;
