// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): crypto/jitterentropy-kcapi.c.
// Linux kernel credits: see LICENSES.md.

//! Smokes for `jitterentropy_rng` (subsystem `crypto/rng`): the
//! registration on this machine's timer, and the health tests failing
//! closed on synthetic timers.

use core::sync::atomic::{AtomicU64, Ordering};

use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};

use super::super::{alloc_rng, alloc_rng_driver};
use super::*;

fn smoke_jent_registration_follows_power_up() -> TestResult {
    let tfm = alloc_rng(NAME);
    match power_up_status() {
        None => TestResult::Fail("power-up test did not run"),
        Some(Err(_)) => {
            // Linux leaves the algorithm unregistered.
            kt_assert!(tfm.is_err());
            TestResult::Skip("cycle counter fails the jitter power-up test")
        }
        Some(Ok(())) => {
            let Ok(mut tfm) = tfm else {
                return TestResult::Fail("jitterentropy_rng passed power-up but is missing");
            };
            kt_assert_eq!(tfm.info().priority, PRIORITY);
            kt_assert_eq!(tfm.info().out_size, 0);
            // Intermittent failures are allowed to fail one request.
            let (mut a, mut b) = ([0u8; 48], [0u8; 48]);
            let ok_a = tfm.generate(&[], &mut a).is_ok() || tfm.generate(&[], &mut a).is_ok();
            let ok_b = tfm.generate(&[], &mut b).is_ok() || tfm.generate(&[], &mut b).is_ok();
            kt_assert!(ok_a && ok_b);
            kt_assert!(a != b);
            // Seeding is a no-op, as in Linux.
            kt_assert!(tfm.reset(&[1, 2, 3], &[]).is_ok());
            kt_assert!(tfm.reseed(&[4], &[]).is_ok());
            kt_assert!(alloc_rng_driver(NAME).is_ok());
            TestResult::Pass
        }
    }
}
kernel_test_in!("crypto/rng", smoke_jent_registration_follows_power_up);

static STEADY: AtomicU64 = AtomicU64::new(1);
fn steady() -> u64 {
    STEADY.fetch_add(40, Ordering::Relaxed) + 40
}

static FROZEN: AtomicU64 = AtomicU64::new(7);
fn frozen() -> u64 {
    FROZEN.load(Ordering::Relaxed)
}

static NIBBLE_T: AtomicU64 = AtomicU64::new(1);
static NIBBLE_S: AtomicU64 = AtomicU64::new(0x2545_f491_4f6c_dd1d);
fn low_nibble_fixed() -> u64 {
    let mut x = NIBBLE_S.load(Ordering::Relaxed);
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    NIBBLE_S.store(x, Ordering::Relaxed);
    let step = 16 * (1 + (x & 0x3f));
    NIBBLE_T.fetch_add(step, Ordering::Relaxed) + step
}

fn smoke_jent_health_tests_fail_closed() -> TestResult {
    // Power-up: a frozen timer is too coarse, a constant-rate one is
    // stuck, a repeating low nibble trips the adaptive proportion test.
    kt_assert_eq!(power_up_test(frozen, OSR), Err(JentError::CoarseTime));
    kt_assert_eq!(power_up_test(steady, OSR), Err(JentError::Stuck));
    kt_assert_eq!(
        power_up_test(low_nibble_fixed, OSR),
        Err(JentError::Permanent)
    );

    // Runtime: requests through the API fail with Entropy and return
    // zeros, then fail for good once a test failed permanently.
    for timer in [steady as Timer, low_nibble_fixed as Timer] {
        let alg = JentAlg::new(timer);
        let Ok(mut st) = alg.instantiate(&[], &[]) else {
            return TestResult::Fail("instantiate");
        };
        let mut out = [0xa5u8; 32];
        kt_assert_eq!(st.generate(&[], &mut out), Err(CryptoError::Entropy));
        kt_assert_eq!(out, [0u8; 32]);
        let mut c = Collector::new(timer, OSR);
        let mut last = Ok(());
        for _ in 0..200 {
            last = c.read(&mut out);
            if last == Err(JentError::Permanent) {
                break;
            }
        }
        kt_assert_eq!(last, Err(JentError::Permanent));
        kt_assert!(c.failed());
        kt_assert_eq!(c.read(&mut out), Err(JentError::Permanent));
    }
    TestResult::Pass
}
kernel_test_in!("crypto/rng", smoke_jent_health_tests_fail_closed);
