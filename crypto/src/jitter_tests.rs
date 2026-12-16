// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): crypto/jitterentropy.c (the APT
// cutoff tables the tests recompute).
// Linux kernel credits: see LICENSES.md.

//! Host unit tests for the jitter noise source: the health tests
//! against synthetic timers, with each test owning its timer state.

use core::sync::atomic::{AtomicU64, Ordering};

use super::*;

/// A timer advancing by `step(state)`; `state` is a xorshift64 word.
fn advance(t: &AtomicU64, s: &AtomicU64, step: impl Fn(u64) -> u64) -> u64 {
    let mut x = s.load(Ordering::Relaxed);
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    s.store(x, Ordering::Relaxed);
    t.fetch_add(step(x), Ordering::Relaxed) + step(x)
}

static NOISY_T: AtomicU64 = AtomicU64::new(1);
static NOISY_S: AtomicU64 = AtomicU64::new(0x9e37_79b9_7f4a_7c15);
fn noisy() -> u64 {
    advance(&NOISY_T, &NOISY_S, |x| 100 + (x & 0xff))
}

static STEADY_T: AtomicU64 = AtomicU64::new(1);
fn steady() -> u64 {
    STEADY_T.fetch_add(64, Ordering::Relaxed) + 64
}

// The same constant-delta timer for the RCT test: tests run on
// parallel threads, and a shared counter would make the deltas uneven.
static STEADY_RCT_T: AtomicU64 = AtomicU64::new(1);
fn steady_rct() -> u64 {
    STEADY_RCT_T.fetch_add(64, Ordering::Relaxed) + 64
}

static FROZEN: AtomicU64 = AtomicU64::new(5);
fn frozen() -> u64 {
    FROZEN.load(Ordering::Relaxed)
}

static NIBBLE_T: AtomicU64 = AtomicU64::new(1);
static NIBBLE_S: AtomicU64 = AtomicU64::new(0x2545_f491_4f6c_dd1d);
fn low_nibble_fixed() -> u64 {
    // Varying deltas whose low four bits are always zero.
    advance(&NIBBLE_T, &NIBBLE_S, |x| 16 * (1 + (x & 0x3f)))
}

#[test]
fn apt_cutoffs_match_binomial_critical_values() {
    assert_eq!(apt_cutoff(1), (325, 355));
    assert_eq!(apt_cutoff(3), (459, 479));
    assert_eq!(apt_cutoff(15), (512, 512));
    assert_eq!(apt_cutoff(40), (512, 512));
    assert_eq!(apt_cutoff(0), (325, 355));
}

#[test]
fn noisy_timer_passes_and_reads() {
    assert_eq!(power_up_test(noisy, OSR), Ok(()));
    let mut c = Collector::new(noisy, OSR);
    let (mut a, mut b) = ([0u8; 40], [0u8; 40]);
    c.read(&mut a).unwrap();
    c.read(&mut b).unwrap();
    assert_ne!(a, b);
    assert_ne!(a, [0u8; 40]);
    assert!(!c.failed());
}

#[test]
fn frozen_timer_fails_power_up() {
    assert_eq!(power_up_test(frozen, OSR), Err(JentError::CoarseTime));
}

#[test]
fn steady_timer_is_stuck() {
    // A constant delta: every second difference is zero.
    assert_eq!(power_up_test(steady, OSR), Err(JentError::Stuck));
}

#[test]
fn rct_fails_intermittent_then_permanent_and_zeroes() {
    let mut c = Collector::new(steady_rct, OSR);
    let mut out = [0xaau8; 32];
    assert_eq!(c.read(&mut out), Err(JentError::Intermittent));
    assert_eq!(out, [0u8; 32]);
    let mut last = Err(JentError::Intermittent);
    for _ in 0..(30 * OSR + 2) {
        last = c.read(&mut out);
        if last == Err(JentError::Permanent) {
            break;
        }
    }
    assert_eq!(last, Err(JentError::Permanent));
    assert!(c.failed());
    assert_eq!(c.read(&mut out), Err(JentError::Permanent));
}

#[test]
fn apt_fails_on_a_repeating_low_nibble() {
    let mut c = Collector::new(low_nibble_fixed, OSR);
    let mut out = [0x55u8; 32];
    assert_eq!(c.read(&mut out), Err(JentError::Intermittent));
    assert_eq!(out, [0u8; 32]);
    let (cut, perm) = apt_cutoff(OSR);
    let mut last = Err(JentError::Intermittent);
    for _ in 0..(perm - cut + 2) {
        last = c.read(&mut out);
        if last == Err(JentError::Permanent) {
            break;
        }
    }
    assert_eq!(last, Err(JentError::Permanent));
    assert_eq!(
        power_up_test(low_nibble_fixed, OSR),
        Err(JentError::Permanent)
    );
}
