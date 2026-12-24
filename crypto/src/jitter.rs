// SPDX-License-Identifier: GPL-2.0-or-later AND (BSD-3-Clause OR GPL-2.0-only)
// SPDX-FileCopyrightText: NARF contributors
// Copyright Stephan Mueller <smueller@chronox.de>, 2015 - 2023
// Linux sources for portions of this file:
// - crypto/jitterentropy.c (BSD-3-Clause OR GPL-2.0-only; notice below)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/crypto/jitterentropy.c
//   Original authors: Stephan Mueller
//   Taken: the health-test parameters (RCT cutoffs 30 x osr and
//   60 x osr, the APT cutoff tables jent_apt_cutoff_lookup and
//   jent_apt_cutoff_permanent_lookup), the (256 + 64) x osr samples per
//   block, the 100 + 1024-sample power-up test and the stuck test on
//   the delta and its first and second differences.
// - crypto/jitterentropy-kcapi.c (BSD-3-Clause OR GPL-2.0-only; notice below)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/crypto/jitterentropy-kcapi.c
//   Original authors: Stephan Mueller
//   Taken: SHA3-256 conditioning of the timing samples.
// Related Linux source (v7.3-rc4): crypto/jitterentropy.h.
// Modified for NARF. Attribution updated 2026-12-15.
// Linux kernel credits: see LICENSES.md.
//
// Notice of crypto/jitterentropy.c and crypto/jitterentropy-kcapi.c,
// retained in its entirety as its clause 1 requires:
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

//! CPU-jitter noise source with SP 800-90B health tests — the
//! mechanism behind the `jitterentropy_rng` algorithm.
//!
//! Built on NIST SP 800-90B (January 2018) §4.3 (health tests),
//! §4.4.1 (repetition count test) and §4.4.2 (adaptive proportion
//! test), and on Stephan Müller's CPU-jitter design as Linux carries
//! it (`crypto/jitterentropy.c`): execution time of a memory-access
//! loop, measured with the CPU cycle counter, varies with cache, TLB,
//! pipeline and interrupt state. The health-test parameters, sample
//! counts and conditioning follow that implementation; the file
//! header lists what was taken and carries its notice.
//!   <https://csrc.nist.gov/pubs/sp/800/90/b/final>
//!
//! # Samples and health
//!
//! One sample is the cycle-counter delta across a memory-access loop
//! over a private buffer (a stride that crosses cache lines, with a
//! loop count taken from the previous timestamp's low bits). A sample
//! is *stuck* when its delta, or its first or second difference from
//! the previous deltas, is zero — a timer that is too coarse or a
//! loop that stopped varying.
//!
//! The entropy claim is `1/osr` bits per sample (oversampling rate
//! [`OSR`]). Against that claim the continuous tests are:
//!
//! - **Repetition count** (§4.4.1) over the stuck indicator: a run of
//!   `30 × osr` stuck samples is an intermittent failure and of
//!   `60 × osr` a permanent one — `⌈−log2(α)/H⌉` at α = 2⁻³⁰ / 2⁻⁶⁰
//!   with H = 1/osr.
//! - **Adaptive proportion** (§4.4.2) over the four low bits of each
//!   delta in 512-sample windows: the window's first value recurring
//!   [`apt_cutoff`] times fails. The cutoffs are the critical values
//!   of Bin(511, 2^(−1/osr)) at α = 2⁻³⁰ (intermittent) and 2⁻⁶⁰
//!   (permanent), plus the reference sample, capped at the window.
//!
//! An intermittent failure discards the block being built and fails
//! that read (and every read while the run or window stays over the
//! cutoff); a permanent failure latches the collector off for good.
//! Every failure is fail-closed: nothing is returned that did not
//! pass.
//!
//! # Output
//!
//! Samples are conditioned with SHA3-256 (the vetted conditioning
//! component of SP 800-90B §3.1.5.1.1). A 32-byte block is released
//! once `(256 + 64) × osr` non-stuck samples were absorbed — full
//! entropy plus a 64-bit safety margin at the claimed rate — and the
//! next block's state starts from the previous output.
//!
//! # Power-up test
//!
//! [`power_up_test`] runs once before the source may be used (§4.3
//! startup testing): 1024 samples after 100 warm-up samples must show
//! a running, monotonic timer that is not too coarse, few stuck
//! samples, and pass both health tests.
//!
//! # On emulators
//!
//! Under QEMU TCG the cycle counter is derived from the host clock,
//! and the measured jitter is that of the emulator's translated code
//! and host scheduling, not of a CPU pipeline. The tests here cannot
//! tell the difference: they catch a stuck, coarse or non-varying
//! timer, not an attacker who can model the host. The DRBG therefore
//! treats this source as Linux does outside FIPS mode — mixed in when
//! it is healthy, never required.

use alloc::boxed::Box;

use zeroize::Zeroize;

/// Oversampling rate: the entropy claim is 1/OSR bits per sample
/// (Linux `CONFIG_CRYPTO_JITTERENTROPY_OSR`, default 3).
pub const OSR: u32 = 3;
/// Bytes per output block.
pub const BLOCK: usize = 32;
/// Adaptive proportion test window (§4.4.2, non-binary: 512).
pub const APT_WINDOW: u32 = 512;
/// Safety margin in bits collected beyond the output size.
const SAFETY_BITS: u32 = 64;
/// Size of the memory-access buffer.
const MEM_SIZE: usize = 16 * 1024;
/// Memory-access stride, a prime that crosses cache lines.
const MEM_STRIDE: usize = 1031;
/// Base memory accesses per sample.
const MEM_LOOPS: u64 = 128;
/// Power-up test: warm-up samples, then tested samples.
const WARMUP: u32 = 100;
const POWER_UP_SAMPLES: u32 = 1024;

/// Bin(511, 2^(−1/osr)) critical values at α = 2⁻³⁰ and 2⁻⁶⁰, plus
/// the window's reference sample, capped at [`APT_WINDOW`], for osr =
/// 1..=15 (osr above 15 uses the last row): Linux's
/// `jent_apt_cutoff_lookup` / `jent_apt_cutoff_permanent_lookup`,
/// which the host tests recompute from the distribution.
const APT_CUTOFFS: [(u32, u32); 15] = [
    (325, 355),
    (422, 447),
    (459, 479),
    (477, 494),
    (488, 502),
    (494, 507),
    (499, 510),
    (502, 512),
    (505, 512),
    (507, 512),
    (508, 512),
    (509, 512),
    (510, 512),
    (511, 512),
    (512, 512),
];

/// `(intermittent, permanent)` adaptive-proportion cutoffs for `osr`.
pub const fn apt_cutoff(osr: u32) -> (u32, u32) {
    let i = if osr == 0 {
        0
    } else if osr as usize > APT_CUTOFFS.len() {
        APT_CUTOFFS.len() - 1
    } else {
        osr as usize - 1
    };
    APT_CUTOFFS[i]
}

/// Why the source refused.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum JentError {
    /// The timer reads zero.
    NoTime,
    /// The timer went backwards more than three times in the
    /// power-up test.
    NotMonotonic,
    /// Most deltas were zero: the timer is too coarse.
    CoarseTime,
    /// Most samples were stuck in the power-up test.
    Stuck,
    /// A health test failed intermittently; the block was discarded.
    Intermittent,
    /// A health test failed permanently; the collector is off.
    Permanent,
}

/// A cycle-counter read.
pub type Timer = fn() -> u64;

/// One noise collector (Linux `struct rand_data`).
pub struct Collector {
    timer: Timer,
    osr: u32,
    mem: Box<[u8]>,
    mem_pos: usize,
    prev_time: u64,
    last_delta: u64,
    last_delta2: u64,
    rct_run: u32,
    apt_base: u8,
    apt_base_set: bool,
    apt_count: u32,
    apt_seen: u32,
    intermittent: bool,
    permanent: bool,
    /// Previous output block, chained into the next block's state.
    chain: [u8; BLOCK],
}

impl core::fmt::Debug for Collector {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Collector")
            .field("osr", &self.osr)
            .field("permanent", &self.permanent)
            .finish_non_exhaustive()
    }
}

impl Drop for Collector {
    fn drop(&mut self) {
        self.chain.zeroize();
        self.mem.zeroize();
        self.prev_time = 0;
        self.last_delta = 0;
        self.last_delta2 = 0;
    }
}

impl Collector {
    /// A collector over `timer` with oversampling rate `osr` (at
    /// least 1). The health tests start fresh.
    pub fn new(timer: Timer, osr: u32) -> Self {
        let mut c = Self {
            timer,
            osr: osr.max(1),
            mem: alloc::vec![0u8; MEM_SIZE].into_boxed_slice(),
            mem_pos: 0,
            prev_time: 0,
            last_delta: 0,
            last_delta2: 0,
            rct_run: 0,
            apt_base: 0,
            apt_base_set: false,
            apt_count: 0,
            apt_seen: 0,
            intermittent: false,
            permanent: false,
            chain: [0; BLOCK],
        };
        c.prev_time = (c.timer)();
        c
    }

    /// Whether a permanent health failure latched the collector off.
    pub fn failed(&self) -> bool {
        self.permanent
    }

    /// The memory-access loop whose duration is the noise.
    fn memaccess(&mut self) {
        let loops = MEM_LOOPS + (self.prev_time & 0x7f);
        for _ in 0..loops {
            self.mem_pos = (self.mem_pos + MEM_STRIDE) % MEM_SIZE;
            let p: *mut u8 = &mut self.mem[self.mem_pos];
            // SAFETY: `p` points at a valid, aligned byte of
            // `self.mem`, borrowed exclusively here; volatile keeps the
            // loop (and so its timing) from being optimized out.
            unsafe {
                let v = core::ptr::read_volatile(p);
                core::ptr::write_volatile(p, v.wrapping_add(1));
            }
        }
    }

    /// Take one sample: `(time, delta, stuck)`, after running it
    /// through the health tests.
    fn sample(&mut self) -> (u64, u64, bool) {
        self.memaccess();
        let now = (self.timer)();
        let delta = now.wrapping_sub(self.prev_time);
        self.prev_time = now;
        let delta2 = delta.wrapping_sub(self.last_delta);
        let delta3 = delta2.wrapping_sub(self.last_delta2);
        self.last_delta = delta;
        self.last_delta2 = delta2;
        let stuck = delta == 0 || delta2 == 0 || delta3 == 0;
        self.rct(stuck);
        self.apt((delta & 0xf) as u8);
        (now, delta, stuck)
    }

    /// Repetition count test over the stuck indicator.
    fn rct(&mut self, stuck: bool) {
        if !stuck {
            self.rct_run = 0;
            return;
        }
        self.rct_run += 1;
        // Both cutoffs apply to one run: a run that keeps going past
        // the intermittent cutoff becomes a permanent failure.
        if self.rct_run >= 60 * self.osr {
            self.permanent = true;
        } else if self.rct_run >= 30 * self.osr {
            self.intermittent = true;
        }
    }

    /// Adaptive proportion test over the low four bits of a delta.
    fn apt(&mut self, v: u8) {
        if !self.apt_base_set {
            self.apt_base = v;
            self.apt_base_set = true;
            self.apt_count = 1;
            self.apt_seen = 1;
            return;
        }
        if v == self.apt_base {
            self.apt_count += 1;
            let (cut, perm) = apt_cutoff(self.osr);
            if self.apt_count >= perm {
                self.permanent = true;
            } else if self.apt_count >= cut {
                self.intermittent = true;
            }
        }
        self.apt_seen += 1;
        if self.apt_seen >= APT_WINDOW {
            self.apt_base_set = false;
        }
    }

    /// Fill `out` with conditioned output. Fails closed: an
    /// intermittent health failure discards the block in progress and
    /// fails this read; a permanent one fails it and every later read.
    /// On failure `out` is zeroed.
    pub fn read(&mut self, out: &mut [u8]) -> Result<(), JentError> {
        let r = self.fill(out);
        if r.is_err() {
            out.zeroize();
        }
        r
    }

    fn fill(&mut self, out: &mut [u8]) -> Result<(), JentError> {
        let need = (BLOCK as u32 * 8 + SAFETY_BITS) * self.osr;
        for chunk in out.chunks_mut(BLOCK) {
            if self.permanent {
                return Err(JentError::Permanent);
            }
            let mut h = crate::sha3::Sha3_256::default();
            h.update(&self.chain);
            let mut good = 0u32;
            while good < need {
                let (_, delta, stuck) = self.sample();
                h.update(&delta.to_le_bytes());
                if !stuck {
                    good += 1;
                }
                if self.permanent {
                    return Err(JentError::Permanent);
                }
                if self.intermittent {
                    self.intermittent = false;
                    return Err(JentError::Intermittent);
                }
            }
            let mut block = h.finalize();
            self.chain = block;
            chunk.copy_from_slice(&block[..chunk.len()]);
            block.zeroize();
        }
        Ok(())
    }
}

/// The power-up test (§4.3): timer sanity and both health tests over
/// [`POWER_UP_SAMPLES`] samples after [`WARMUP`] warm-up samples.
pub fn power_up_test(timer: Timer, osr: u32) -> Result<(), JentError> {
    let mut c = Collector::new(timer, osr);
    let (mut backwards, mut coarse, mut stuck_n) = (0u32, 0u32, 0u32);
    let mut prev = c.prev_time;
    for i in 0..WARMUP + POWER_UP_SAMPLES {
        let (now, delta, stuck) = c.sample();
        if i < WARMUP {
            prev = now;
            // Warm-up samples do not count against the health tests.
            c.intermittent = false;
            c.permanent = false;
            c.rct_run = 0;
            c.apt_base_set = false;
            continue;
        }
        if now == 0 || prev == 0 {
            return Err(JentError::NoTime);
        }
        if now < prev {
            backwards += 1;
        }
        if delta == 0 {
            coarse += 1;
        }
        if stuck {
            stuck_n += 1;
        }
        prev = now;
    }
    let most = POWER_UP_SAMPLES / 10 * 9;
    if backwards > 3 {
        return Err(JentError::NotMonotonic);
    }
    if coarse > most {
        return Err(JentError::CoarseTime);
    }
    if stuck_n > most {
        return Err(JentError::Stuck);
    }
    if c.permanent {
        return Err(JentError::Permanent);
    }
    if c.intermittent {
        return Err(JentError::Intermittent);
    }
    Ok(())
}

#[cfg(test)]
#[path = "jitter_tests.rs"]
mod tests;
