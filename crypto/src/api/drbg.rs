// SPDX-License-Identifier: GPL-2.0-or-later AND (BSD-3-Clause OR GPL-2.0-only)
// SPDX-FileCopyrightText: NARF contributors
// Copyright Stephan Mueller <smueller@chronox.de>, 2014
// Copyright 2026 Google LLC
// Linux sources for portions of this file:
// - crypto/drbg.c (BSD-3-Clause OR GPL-2.0-only; notice below)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/crypto/drbg.c
//   Original authors: Stephan Mueller; Google LLC
//   Taken: the driver names and their registration order (drbg_cores[]
//   up to v7.2), the priority scheme ending at drbg_nopr_hmac_sha512's
//   201, DRBG_MAX_REQUESTS, DRBG_MAX_REQUEST_BYTES,
//   DRBG_MAX_ADDTL_BYTES, and the 32 bytes of get_random_bytes()
//   appended to a no-PR request's additional input.
// Related Linux source (v7.3-rc4): crypto/rng.c, crypto/testmgr.c
// (alg_test_drbg, drbg_cavs_test).
// Modified for NARF. Attribution updated 2026-12-15.
// Linux kernel credits: see LICENSES.md.
//
// Notice of crypto/drbg.c, retained in its entirety as its clause 1
// requires:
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
// the GNU General Public License, in which case the provisions of the GPL are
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

//! SP 800-90A DRBGs as crypto API `rng` algorithms (Linux
//! `crypto/drbg.c`).
//!
//! Every DRBG registers under the algorithm name `"stdrng"` with
//! Linux's driver names: `drbg_{pr,nopr}_hmac_sha{256,384,512}`
//! (HMAC_DRBG), `drbg_{pr,nopr}_sha{256,384,512}` (Hash_DRBG) and
//! `drbg_{pr,nopr}_ctr_aes{128,192,256}` (CTR_DRBG with the
//! derivation function). Linux v7.3 kept only
//! `drbg_nopr_hmac_sha512`, at priority 201; the others are the set
//! it carried until v7.2, registered in that release's order —
//! prediction-resistant variants first, then the rest, priorities
//! ascending — and shifted so the last, `drbg_nopr_hmac_sha512`,
//! keeps 201 and is what `"stdrng"` returns, in v7.3 and before.
//!
//! The mechanisms are [`crate::drbg`]; this layer is Linux's policy
//! around them:
//!
//! - **Seeding.** A fresh instance draws `3/2 × strength` bytes
//!   (entropy plus nonce) from kernel entropy
//!   ([`crate::try_fill_random_bytes`], Linux `get_random_bytes`) and,
//!   when `jitterentropy_rng` is registered and healthy, as many
//!   again from it; a reseed draws `strength` bytes the same way. A
//!   jitter failure is not fatal (Linux outside FIPS mode).
//! - **Reseed interval.** After 4096 requests the next generate
//!   reseeds first, using its additional input for the reseed (SP
//!   800-90A §9.3.1 step 7; Linux v7.3 `DRBG_MAX_REQUESTS`).
//! - **Prediction resistance.** The `drbg_pr_*` variants reseed
//!   before every request, as SP 800-90A §9.3.1 prescribes for a
//!   prediction-resistance request.
//! - **Forward secrecy.** Outside test mode a `nopr` request appends
//!   32 bytes of kernel randomness to its additional input (Linux
//!   v7.3 `drbg_hmac_generate`, after Woodage & Shumow 2018), which
//!   also makes a kernel-pool reseed show up at once.
//! - **Limits.** Requests are split into 64 KiB generates (Linux
//!   `DRBG_MAX_REQUEST_BYTES`); personalization and additional input
//!   above `u32::MAX - 1` bytes are refused.
//! - **Test mode.** [`RngState::set_entropy`] (Linux
//!   `crypto_rng_set_entropy`) makes an instance deterministic: its
//!   own reseeds take the given entropy and nothing is drawn from the
//!   kernel. The known-answer self-test and CAVP-style tests use it.
//!
//! The known-answer vectors ([`kat`]) are NIST CAVP vectors, one per
//! driver: for a `nopr` DRBG a `drbgvectors_pr_false` vector (with a
//! reseed), for a `pr` DRBG a `drbgvectors_pr_true` one, each with a
//! personalization string and additional input.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use zeroize::Zeroizing;

use super::testmgr::RngVector;
use super::{AlgInfo, CryptoError, Imp, Kind, RngImpl, RngState, RngTfm};
use crate::drbg::{Drbg, Mech};

/// Requests between reseeds (Linux v7.3 `DRBG_MAX_REQUESTS`).
pub const MAX_REQUESTS: u64 = 4096;
/// Bytes one generate may return (Linux `DRBG_MAX_REQUEST_BYTES`).
pub const MAX_REQUEST_BYTES: usize = 1 << 16;
/// Longest personalization string or additional input (Linux
/// `DRBG_MAX_ADDTL_BYTES`).
pub const MAX_ADDTL_BYTES: u64 = u32::MAX as u64 - 1;
/// Kernel randomness appended to a `nopr` request's additional input.
const ADDTL_RANDOM: usize = 32;

/// `(driver, mechanism, prediction resistance)` in Linux's
/// registration order; priority is [`PRIORITY_BASE`] + index.
pub const DRIVERS: [(&str, Mech, bool); 18] = [
    ("drbg_pr_ctr_aes128", Mech::CtrAes128, true),
    ("drbg_pr_ctr_aes192", Mech::CtrAes192, true),
    ("drbg_pr_ctr_aes256", Mech::CtrAes256, true),
    ("drbg_pr_sha384", Mech::HashSha384, true),
    ("drbg_pr_sha512", Mech::HashSha512, true),
    ("drbg_pr_sha256", Mech::HashSha256, true),
    ("drbg_pr_hmac_sha384", Mech::HmacSha384, true),
    ("drbg_pr_hmac_sha256", Mech::HmacSha256, true),
    ("drbg_pr_hmac_sha512", Mech::HmacSha512, true),
    ("drbg_nopr_ctr_aes128", Mech::CtrAes128, false),
    ("drbg_nopr_ctr_aes192", Mech::CtrAes192, false),
    ("drbg_nopr_ctr_aes256", Mech::CtrAes256, false),
    ("drbg_nopr_sha384", Mech::HashSha384, false),
    ("drbg_nopr_sha512", Mech::HashSha512, false),
    ("drbg_nopr_sha256", Mech::HashSha256, false),
    ("drbg_nopr_hmac_sha384", Mech::HmacSha384, false),
    ("drbg_nopr_hmac_sha256", Mech::HmacSha256, false),
    ("drbg_nopr_hmac_sha512", Mech::HmacSha512, false),
];

/// Priority of the first registration; the last,
/// `drbg_nopr_hmac_sha512`, lands on Linux v7.3's 201.
pub const PRIORITY_BASE: u32 = 201 - (DRIVERS.len() as u32 - 1);

/// A DRBG algorithm (one driver).
#[derive(Debug)]
pub struct DrbgAlg {
    mech: Mech,
    pr: bool,
}

impl DrbgAlg {
    /// The DRBG with `mech`, prediction-resistant when `pr`.
    pub const fn new(mech: Mech, pr: bool) -> Self {
        Self { mech, pr }
    }

    /// Entropy-plus-nonce length for instantiation: `3/2 × strength`
    /// (SP 800-90A §8.6.7, nonce at least half the strength).
    pub const fn seed_len(&self) -> usize {
        self.mech.strength().div_ceil(2) * 3
    }
}

struct DrbgState {
    drbg: Drbg,
    pr: bool,
    /// Test entropy (`set_entropy`): `Some` puts the instance in test
    /// mode.
    test: Option<Zeroizing<Vec<u8>>>,
    /// `jitterentropy_rng` instance mixed into every (re)seed.
    jent: Option<RngTfm>,
}

impl DrbgState {
    /// Entropy for an internal (re)seed: the test entropy in test
    /// mode, else `len` bytes of kernel entropy followed by `len`
    /// bytes from jitterentropy when it delivers.
    fn gather(&mut self, len: usize) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        if let Some(t) = &self.test {
            if t.is_empty() {
                return Err(CryptoError::Entropy);
            }
            return Ok(Zeroizing::new(t.to_vec()));
        }
        gather_kernel(len, self.jent.as_mut())
    }
}

/// `len` bytes of kernel entropy, then `len` from `jent` if it
/// delivers (Linux `drbg_seed`).
fn gather_kernel(len: usize, jent: Option<&mut RngTfm>) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let mut buf = Zeroizing::new(alloc::vec![0u8; len]);
    crate::try_fill_random_bytes(&mut buf).map_err(|_| CryptoError::Entropy)?;
    if let Some(j) = jent {
        let mut extra = Zeroizing::new(alloc::vec![0u8; len]);
        if j.generate(&[], &mut extra).is_ok() {
            buf.extend_from_slice(&extra);
        }
    }
    Ok(buf)
}

impl RngState for DrbgState {
    fn reseed(&mut self, entropy: &[u8], addtl: &[u8]) -> Result<(), CryptoError> {
        if addtl.len() as u64 > MAX_ADDTL_BYTES {
            return Err(CryptoError::BadLength);
        }
        if entropy.is_empty() {
            let e = self.gather(self.drbg.mech().strength())?;
            self.drbg.reseed(&e, addtl);
        } else {
            self.drbg.reseed(entropy, addtl);
        }
        Ok(())
    }

    fn generate(&mut self, addtl: &[u8], out: &mut [u8]) -> Result<(), CryptoError> {
        if addtl.len() as u64 > MAX_ADDTL_BYTES {
            return Err(CryptoError::BadLength);
        }
        let strength = self.drbg.mech().strength();
        for chunk in out.chunks_mut(MAX_REQUEST_BYTES) {
            let mut a = addtl;
            if self.pr || self.drbg.reseed_counter() > MAX_REQUESTS {
                // SP 800-90A §9.3.1 steps 7.1-7.4: reseed with the
                // additional input, then generate without it.
                let e = self.gather(strength)?;
                self.drbg.reseed(&e, a);
                a = &[];
            }
            if !self.pr && self.test.is_none() {
                let mut extra = Zeroizing::new(Vec::with_capacity(a.len() + ADDTL_RANDOM));
                extra.extend_from_slice(a);
                let mut r = [0u8; ADDTL_RANDOM];
                if crate::try_fill_random_bytes(&mut r).is_ok() {
                    extra.extend_from_slice(&r);
                }
                zeroize::Zeroize::zeroize(&mut r);
                self.drbg.generate(&extra, chunk);
            } else {
                self.drbg.generate(a, chunk);
            }
        }
        Ok(())
    }

    fn set_entropy(&mut self, entropy: &[u8]) {
        self.test = Some(Zeroizing::new(entropy.to_vec()));
    }
}

impl RngImpl for DrbgAlg {
    fn instantiate(&self, seed: &[u8], pers: &[u8]) -> Result<Box<dyn RngState>, CryptoError> {
        if seed.is_empty() {
            return Err(CryptoError::Entropy);
        }
        if pers.len() as u64 > MAX_ADDTL_BYTES {
            return Err(CryptoError::BadLength);
        }
        Ok(Box::new(DrbgState {
            drbg: Drbg::instantiate(self.mech, seed, pers),
            pr: self.pr,
            test: None,
            jent: None,
        }))
    }

    fn instantiate_fresh(
        &self,
        _seed_len: usize,
        pers: &[u8],
    ) -> Result<Box<dyn RngState>, CryptoError> {
        if pers.len() as u64 > MAX_ADDTL_BYTES {
            return Err(CryptoError::BadLength);
        }
        // Linux allocates "jitterentropy_rng" per instance and goes on
        // without it when it is unavailable (outside FIPS mode).
        let mut jent = super::alloc_rng("jitterentropy_rng").ok();
        let seed = gather_kernel(self.seed_len(), jent.as_mut())?;
        Ok(Box::new(DrbgState {
            drbg: Drbg::instantiate(self.mech, &seed, pers),
            pr: self.pr,
            test: None,
            jent,
        }))
    }
}

/// The DRBG set as `(info, implementation)` pairs.
pub fn algorithms() -> Vec<(AlgInfo, Imp)> {
    DRIVERS
        .iter()
        .enumerate()
        .map(|(i, &(driver, mech, pr))| {
            (
                AlgInfo {
                    name: String::from("stdrng"),
                    driver: String::from(driver),
                    priority: PRIORITY_BASE + i as u32,
                    kind: Kind::Rng,
                    block_size: 0,
                    // Linux's DRBGs take no seed (`seedsize: 0`).
                    out_size: 0,
                    iv_size: 0,
                    key_sizes: Vec::new(),
                    offload: false,
                },
                Imp::Rng(alloc::sync::Arc::new(DrbgAlg::new(mech, pr))),
            )
        })
        .collect()
}

/// Register (and self-test) the DRBGs. Returns the drivers that
/// failed their self-test, which should be none.
pub fn register_all() -> Vec<String> {
    let mut failed = Vec::new();
    for (info, imp) in algorithms() {
        let driver = info.driver.clone();
        if let Err(CryptoError::SelfTest) = super::register(info, imp) {
            failed.push(driver);
        }
    }
    failed
}

/// Known-answer vectors for the DRBG registered as `driver`.
pub(crate) fn kat(driver: &str) -> Option<&'static [RngVector]> {
    Some(match driver {
        "drbg_nopr_hmac_sha256" => DRBG_NOPR_HMAC_SHA256,
        "drbg_nopr_hmac_sha384" => DRBG_NOPR_HMAC_SHA384,
        "drbg_nopr_hmac_sha512" => DRBG_NOPR_HMAC_SHA512,
        "drbg_nopr_sha256" => DRBG_NOPR_SHA256,
        "drbg_nopr_sha384" => DRBG_NOPR_SHA384,
        "drbg_nopr_sha512" => DRBG_NOPR_SHA512,
        "drbg_nopr_ctr_aes128" => DRBG_NOPR_CTR_AES128,
        "drbg_nopr_ctr_aes192" => DRBG_NOPR_CTR_AES192,
        "drbg_nopr_ctr_aes256" => DRBG_NOPR_CTR_AES256,
        "drbg_pr_hmac_sha256" => DRBG_PR_HMAC_SHA256,
        "drbg_pr_hmac_sha384" => DRBG_PR_HMAC_SHA384,
        "drbg_pr_hmac_sha512" => DRBG_PR_HMAC_SHA512,
        "drbg_pr_sha256" => DRBG_PR_SHA256,
        "drbg_pr_sha384" => DRBG_PR_SHA384,
        "drbg_pr_sha512" => DRBG_PR_SHA512,
        "drbg_pr_ctr_aes128" => DRBG_PR_CTR_AES128,
        "drbg_pr_ctr_aes192" => DRBG_PR_CTR_AES192,
        "drbg_pr_ctr_aes256" => DRBG_PR_CTR_AES256,
        _ => return None,
    })
}

#[path = "drbg_kat.rs"]
mod vectors;
use vectors::*;

#[path = "drbg_tests.rs"]
mod tests;
