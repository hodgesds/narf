// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux device-timing input: drivers/char/random.c (add_disk_randomness,
// add_timer_randomness, fast_mix).
// Linux kernel credits: see LICENSES.md.

//! Device-timing input to the CSPRNG pool — what Linux's
//! `add_disk_randomness` feeds its input pool from the completions of a
//! queue whose `add_random` knob is on (`/sys/block/<disk>/queue/add_random`).
//!
//! Each event (`0x100 + disk`, the cycle counter at completion) is folded
//! into a 256-bit accumulator with a cheap ARX step (Linux `fast_mix`). The
//! accumulator reaches the pool only through a successful hardware reseed:
//! its SHA-256 digest is XORed into the freshly drawn seed before the seed is
//! installed ([`fold_into_seed`]). That keeps the seed floor of the module
//! docs intact — a timing sample is never seed material and never credited:
//! it cannot seed an unseeded pool, cannot advance a reseed, and XORing an
//! independent value into a uniformly random seed leaves it uniformly random.
//! Linux credits up to a bit per event from the timing deltas; NARF credits
//! nothing.

use narf_lib::sync::SharedRegistryLock;

/// The accumulator and how many events it holds since the last fold.
struct Input {
    words: [u64; 4],
    events: u64,
}

impl Input {
    const fn new() -> Self {
        Self {
            words: [0; 4],
            events: 0,
        }
    }

    fn mix(&mut self, num: u32, cycles: u64) {
        let sample = cycles ^ (u64::from(num) << 32) ^ u64::from(num);
        let i = (self.events % 4) as usize;
        let next = self.words[(i + 1) % 4];
        let w = &mut self.words[i];
        // One add-rotate-xor round per event (the shape of `fast_mix`).
        *w = w.wrapping_add(sample).rotate_left(23) ^ next;
        *w = w.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        self.events = self.events.wrapping_add(1);
    }

    /// Take the accumulator's digest into `seed` and empty it.
    fn fold(&mut self, seed: &mut [u8; 32]) {
        let (words, events) = (self.words, self.events);
        *self = Self::new();
        if events == 0 {
            return;
        }
        let mut h = narf_crypto::sha256::Sha256::new();
        for w in words {
            h.update(&w.to_le_bytes());
        }
        h.update(&events.to_le_bytes());
        let digest = h.finalize();
        for (s, d) in seed.iter_mut().zip(digest.iter()) {
            *s ^= d;
        }
    }
}

static INPUT: SharedRegistryLock<Input> = SharedRegistryLock::new(Input::new());

/// Mix one device event into the accumulator: `num` names the source
/// (`0x100 + disk` for a disk), `cycles` is the cycle counter at the event.
/// Installed as the block layer's entropy input
/// (`narf_block::knobs::install_disk_randomness`).
pub fn add_device_randomness(num: u32, cycles: u64) {
    INPUT.lock().mix(num, cycles);
}

/// XOR the digest of the accumulated device timings into `seed` (a seed
/// just drawn from a hardware source, about to be installed) and start a
/// new accumulator. Leaves `seed` untouched when no event arrived.
pub(crate) fn fold_into_seed(seed: &mut [u8; 32]) {
    // Take the state out first: the digest runs without the lock.
    let mut taken = core::mem::replace(&mut *INPUT.lock(), Input::new());
    taken.fold(seed);
}

/// A digest of the accumulated device timings, which stay for the next seed.
pub(crate) fn digest() -> [u8; 32] {
    let (words, events) = {
        let input = INPUT.lock();
        (input.words, input.events)
    };
    let mut digest = [0u8; 32];
    Input { words, events }.fold(&mut digest);
    digest
}

// ── Tests ────────────────────────────────────────────────────────────

fn device_input_folds_only_what_arrived() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    // A private accumulator: live disks may feed the global one meanwhile.
    let mut input = Input::new();
    let mut seed = [0x5au8; 32];
    input.fold(&mut seed);
    if seed != [0x5au8; 32] {
        return TestResult::Fail("an empty accumulator changed the seed");
    }
    input.mix(0x101, 12_345);
    input.mix(0x101, 67_890);
    if input.events != 2 {
        return TestResult::Fail("events were not counted");
    }
    input.fold(&mut seed);
    if seed == [0x5au8; 32] || input.events != 0 || input.words != [0; 4] {
        return TestResult::Fail("a fold must mix the events and reset the accumulator");
    }
    // The same events give the same digest; different timings another.
    let (mut again, mut other) = ([0x5au8; 32], [0x5au8; 32]);
    input.mix(0x101, 12_345);
    input.mix(0x101, 67_890);
    input.fold(&mut again);
    input.mix(0x101, 12_345);
    input.mix(0x101, 67_891);
    input.fold(&mut other);
    if again != seed || other == seed {
        return TestResult::Fail("the fold must be a function of the events");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("filesystem/csprng", device_input_folds_only_what_arrived);
