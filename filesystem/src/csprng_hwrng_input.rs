// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): drivers/char/random.c
// (add_hwgenerator_randomness, credit_init_bits, crng_reseed),
// drivers/char/hw_random/core.c (hwrng_fillfn).
// Linux kernel credits: see LICENSES.md.

//! Hardware RNG input to the CSPRNG pool — Linux's
//! `add_hwgenerator_randomness`, fed by the hwrng core's feeder
//! (`narf_crypto::hwrng`) from whichever device source is current
//! (virtio-rng, a TPM, the SMCCC TRNG, an SoC RNG block).
//!
//! Every buffer is absorbed into a SHA-256 chaining value together
//! with the feeder's credit (`bytes × 8 × quality / 1024` bits),
//! capped at the pool size. The input reaches the pool in two ways:
//!
//! - **Riding along.** Every hardware (re)seed of the pool takes the
//!   chaining value's digest, XORed into the freshly drawn seed, and
//!   starts a new chain ([`fold_into_seed`]), as `device_input` does
//!   for device timings. XORing an independent value into a uniform
//!   seed leaves it uniform, so a hostile device cannot weaken an
//!   architectural seed.
//! - **As the seed.** On hardware with no architectural source the
//!   ladder's third rung ([`super::SeedClass::HwRng`]) draws its seed
//!   from here, and only once 256 bits are credited — Linux's
//!   `CRNG_INIT_CNT_BITS` — consuming the credit ([`draw_seed`]). The
//!   first feed that reaches 256 credited bits on an unseeded pool
//!   seeds it at once.
//!
//! [`add_hwgenerator_randomness`] reports the pool ready once it is
//! seeded — or once the credit is full, so a feeder on a machine
//! whose architectural source refuses (the ladder never routes around
//! it) is throttled instead of feeding a pool that cannot take it.

use narf_crypto::sha256::Sha256;
use narf_lib::sync::SharedRegistryLock;

/// Credited bits a seed draw needs (Linux `CRNG_INIT_CNT_BITS`).
pub const SEED_BITS: u32 = 256;

/// The chaining value, its credit and how many bytes it holds.
pub(crate) struct HwInput {
    chain: [u8; 32],
    credit: u32,
    bytes: u64,
}

impl HwInput {
    pub(crate) const fn new() -> Self {
        Self {
            chain: [0; 32],
            credit: 0,
            bytes: 0,
        }
    }

    fn hash(label: &[u8], chain: &[u8; 32], data: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(label);
        h.update(chain);
        h.update(data);
        h.finalize()
    }

    /// Absorb `buf` with a credit of `bits`.
    pub(crate) fn absorb(&mut self, buf: &[u8], bits: u32) {
        if buf.is_empty() {
            return;
        }
        let len = (buf.len() as u64).to_le_bytes();
        let mut h = Sha256::new();
        h.update(b"narf hwrng absorb");
        h.update(&self.chain);
        h.update(&len);
        h.update(buf);
        self.chain = h.finalize();
        self.credit = self.credit.saturating_add(bits).min(super::POOL_BITS);
        self.bytes = self.bytes.saturating_add(buf.len() as u64);
    }

    /// Credited bits held.
    pub(crate) fn credit(&self) -> u32 {
        self.credit
    }

    /// Start a new chain after an output: the next output never
    /// repeats this one, and an earlier state cannot be recovered
    /// from the new one.
    fn ratchet(&mut self) {
        self.chain = Self::hash(b"narf hwrng next", &self.chain, &[]);
        self.credit = 0;
        self.bytes = 0;
    }

    /// XOR the input's digest into `seed` and start a new chain;
    /// nothing happens when no byte arrived since the last output.
    pub(crate) fn fold(&mut self, seed: &mut [u8; 32]) {
        if self.bytes == 0 {
            return;
        }
        let mut d = Self::hash(b"narf hwrng fold", &self.chain, &[]);
        for (s, x) in seed.iter_mut().zip(d.iter()) {
            *s ^= x;
        }
        d.fill(0);
        self.ratchet();
    }

    /// A full seed, when [`SEED_BITS`] are credited.
    pub(crate) fn draw(&mut self, seed: &mut [u8; 32]) -> bool {
        if self.credit < SEED_BITS {
            return false;
        }
        *seed = Self::hash(b"narf hwrng seed", &self.chain, &[]);
        self.ratchet();
        true
    }
}

impl Drop for HwInput {
    fn drop(&mut self) {
        self.chain.fill(0);
    }
}

static INPUT: SharedRegistryLock<HwInput> = SharedRegistryLock::new(HwInput::new());

/// Mix `buf` from a hardware RNG into the pool's input with a credit
/// of `entropy_bits` (Linux `add_hwgenerator_randomness`); seeds an
/// unseeded pool once enough is credited. Returns whether the feeder
/// may throttle: the pool is seeded, or the credit is full. Installed
/// as the hwrng core's entropy sink by [`super::init_csprng`].
pub fn add_hwgenerator_randomness(buf: &[u8], entropy_bits: u32) -> bool {
    let credit = {
        let mut input = INPUT.lock();
        input.absorb(buf, entropy_bits);
        input.credit()
    };
    if !super::is_seeded() && credit >= SEED_BITS {
        // Reaches the hwrng rung only when no architectural source
        // exists; an architectural source still seeds (and folds this
        // input in) or refuses as the ladder says.
        let _ = super::global_seed_attempt();
    }
    super::is_seeded() || credit >= super::POOL_BITS
}

/// Mix `buf` in without credit (`write_pool_user`, `add_device_randomness`): it
/// reaches the pool with the next seed. A piece at a time, for the sake of what
/// waits for the lock.
pub fn add_uncredited(buf: &[u8]) {
    for piece in buf.chunks(256) {
        INPUT.lock().absorb(piece, 0);
    }
}

/// A digest of the input, which stays for the seed it is meant for: neither
/// that nor the input can be told from it.
pub(crate) fn digest() -> [u8; 32] {
    HwInput::hash(b"narf hwrng digest", &INPUT.lock().chain, &[])
}

/// Credited bits waiting in the input.
pub fn hwrng_credit_bits() -> u32 {
    INPUT.lock().credit()
}

/// Whether a seed draw would succeed now.
pub(crate) fn seed_ready() -> bool {
    INPUT.lock().credit() >= SEED_BITS
}

/// The ladder's hwrng draw: a full seed, consuming the credit.
pub(crate) fn draw_seed(seed: &mut [u8; 32]) -> bool {
    INPUT.lock().draw(seed)
}

/// XOR the pending hardware input into a freshly drawn seed.
pub(crate) fn fold_into_seed(seed: &mut [u8; 32]) {
    INPUT.lock().fold(seed);
}

// ── Tests ────────────────────────────────────────────────────────────

fn hwrng_input_credits_folds_and_draws() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    // A private input: the live feeder may be filling the global one.
    let mut input = HwInput::new();
    let mut seed = [0x5au8; 32];
    input.fold(&mut seed);
    if seed != [0x5au8; 32] {
        return TestResult::Fail("an empty input changed the seed");
    }
    input.absorb(&[1u8; 16], 100);
    if input.credit() != 100 || input.draw(&mut seed) {
        return TestResult::Fail("a draw below 256 credited bits must refuse");
    }
    input.absorb(&[2u8; 32], 200);
    let mut drawn = [0u8; 32];
    if !input.draw(&mut drawn) || drawn == [0u8; 32] || input.credit() != 0 {
        return TestResult::Fail("a draw at 256 bits must seed and consume the credit");
    }
    if input.draw(&mut drawn) {
        return TestResult::Fail("a consumed credit was drawn twice");
    }
    // The credit is capped at the pool size; uncredited bytes still mix.
    input.absorb(&[3u8; 64], u32::MAX);
    if input.credit() != super::POOL_BITS {
        return TestResult::Fail("credit not capped at the pool size");
    }
    input.absorb(&[4u8; 8], 0);
    let mut folded = [0x5au8; 32];
    input.fold(&mut folded);
    if folded == [0x5au8; 32] || input.credit() != 0 {
        return TestResult::Fail("a fold must mix the input and reset it");
    }
    // Same input, same digest; different input, another.
    let (mut a, mut b) = (HwInput::new(), HwInput::new());
    a.absorb(b"abc", 8);
    b.absorb(b"abd", 8);
    let (mut sa, mut sb) = ([0u8; 32], [0u8; 32]);
    a.fold(&mut sa);
    b.fold(&mut sb);
    if sa == sb {
        return TestResult::Fail("the fold must be a function of the input");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("filesystem/csprng", hwrng_input_credits_folds_and_draws);
