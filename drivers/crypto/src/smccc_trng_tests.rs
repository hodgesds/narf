// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): drivers/char/hw_random/arm_smccc_trng.c.
// Linux kernel credits: see LICENSES.md.

//! Smokes for the SMCCC TRNG source: the RND64 read loop and
//! register order on scripted results, and discovery against a fake
//! firmware (PSCI's test trap) with and without a TRNG.

use core::sync::atomic::{AtomicU8, Ordering};

use narf_arch::aarch64::psci::{self, Conduit};
use narf_kernel_test::{kernel_test_in, TestResult};

use super::*;

fn smoke_smccc_trng_read_loop() -> TestResult {
    // Register order: X3 low bytes first, then X2, then X1.
    let regs = [
        0x1818_1818_1818_1818u64,
        0x2020_2020_2020_2020,
        0x0706_0504_0302_0100,
    ];
    let mut calls = alloc::vec::Vec::new();
    let mut ok = |bits: u32| {
        calls.push(bits);
        (0, regs)
    };
    let mut buf = [0u8; 30];
    if read_with(&mut ok, &mut buf, false) != Ok(30) {
        return TestResult::Fail("full read did not fill the buffer");
    }
    if buf[..8] != [0, 1, 2, 3, 4, 5, 6, 7] || buf[8..16] != [0x20; 8] || buf[16..24] != [0x18; 8] {
        return TestResult::Fail("RND64 registers copied out of order");
    }
    // 30 bytes: one 192-bit call, then 48 bits.
    if calls != [192, 48] {
        return TestResult::Fail("RND64 bit counts differ from Linux's split");
    }
    // NO_ENTROPY: a non-waiting read returns what it has; a waiting
    // one retries 20 times and then returns what it has.
    let mut n = 0u32;
    let mut starved = |_bits: u32| {
        n += 1;
        (psci::TRNG_NO_ENTROPY, [0; 3])
    };
    if read_with(&mut starved, &mut buf, false) != Ok(0) || n != 1 {
        return TestResult::Fail("non-waiting NO_ENTROPY read did not return at once");
    }
    n = 0;
    let mut starved = |_bits: u32| {
        n += 1;
        (psci::TRNG_NO_ENTROPY, [0; 3])
    };
    if read_with(&mut starved, &mut buf, true) != Ok(0) || n != MAX_TRIES {
        return TestResult::Fail("waiting NO_ENTROPY read did not stop after 20 tries");
    }
    // Any other status is a device error.
    let mut bad = |_bits: u32| (psci::SMCCC_RET_NOT_SUPPORTED, [0; 3]);
    if read_with(&mut bad, &mut buf, true) != Err(HwRngError::Io) {
        return TestResult::Fail("RND64 error did not fail the read");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/crypto/smccc-trng", smoke_smccc_trng_read_loop);

/// Fake firmware mode: 0 = SMCCC 1.0 only, 1 = TRNG 1.0 with RND64,
/// 2 = TRNG present without RND64.
static FAKE_MODE: AtomicU8 = AtomicU8::new(0);
/// TRNG calls the fake saw.
static FAKE_TRNG_CALLS: AtomicU8 = AtomicU8::new(0);

fn fake_firmware(_c: Conduit, fid: u32, a1: u64, _a2: u64, _a3: u64) -> [u64; 4] {
    let neg = |v: i32| v as i64 as u64;
    let mode = FAKE_MODE.load(Ordering::Relaxed);
    let smccc_11 = mode != 0;
    match fid {
        // PSCI_VERSION 1.1; PSCI_FEATURES answers for SMCCC_VERSION
        // only when the firmware speaks SMCCC 1.1.
        0x8400_0000 => [0x1_0001, 0, 0, 0],
        0x8400_000A => {
            if a1 as u32 == psci::SMCCC_VERSION && !smccc_11 {
                [neg(-1), 0, 0, 0]
            } else {
                [0, 0, 0, 0]
            }
        }
        psci::SMCCC_VERSION => [if smccc_11 { 0x1_0002 } else { neg(-1) }, 0, 0, 0],
        psci::TRNG_VERSION => {
            FAKE_TRNG_CALLS.fetch_add(1, Ordering::Relaxed);
            [0x1_0000, 0, 0, 0]
        }
        psci::TRNG_FEATURES => {
            FAKE_TRNG_CALLS.fetch_add(1, Ordering::Relaxed);
            if a1 as u32 == psci::TRNG_RND64 && mode == 1 {
                [0, 0, 0, 0]
            } else {
                [neg(-1), 0, 0, 0]
            }
        }
        psci::TRNG_RND64 => {
            FAKE_TRNG_CALLS.fetch_add(1, Ordering::Relaxed);
            [0, 0x11, 0x22, 0x33]
        }
        _ => [neg(-1), 0, 0, 0],
    }
}

fn smoke_smccc_trng_discovery() -> TestResult {
    // The boot's own registration (if any) stays as it was: discovery
    // under the fake uses the core's duplicate check, so a real
    // `smccc_trng` makes the fake registration fail with Exists.
    let real_present = hwrng::quality_of(HWRNG_NAME).is_some();
    let autostart = hwrng::__test_set_feeder_autostart(false);
    let saved = hwrng::__test_snapshot();
    let status = STATUS.load(Ordering::Acquire);
    let r = (|| {
        psci::set_fake_trap(Some(fake_firmware));
        // SMCCC 1.0 firmware (QEMU TCG): no TRNG call is ever issued.
        FAKE_MODE.store(0, Ordering::Relaxed);
        FAKE_TRNG_CALLS.store(0, Ordering::Relaxed);
        let _ = psci::init();
        if probe() != Err(Unavailable::NoTrng) || FAKE_TRNG_CALLS.load(Ordering::Relaxed) != 0 {
            return Err("SMCCC 1.0 firmware was asked for TRNG");
        }
        // TRNG without RND64.
        FAKE_MODE.store(2, Ordering::Relaxed);
        let _ = psci::init();
        if probe() != Err(Unavailable::NoRnd64) {
            return Err("TRNG without RND64 was registered");
        }
        // A full TRNG registers as smccc_trng and reads through RND64.
        FAKE_MODE.store(1, Ordering::Relaxed);
        let _ = psci::init();
        let got = probe();
        if real_present {
            if got != Err(Unavailable::Register(HwRngError::Exists)) {
                return Err("a second smccc_trng registration was not refused");
            }
            return Ok(());
        }
        if got != Ok(()) || hwrng::quality_of(HWRNG_NAME) != Some(1024) {
            return Err("TRNG was not registered at the default quality");
        }
        let mut buf = [0u8; 9];
        if hwrng::store_current(HWRNG_NAME).is_err()
            || hwrng::read(&mut buf, false) != Ok(9)
            || buf != [0x33, 0, 0, 0, 0, 0, 0, 0, 0x22]
        {
            return Err("smccc_trng read through the core differs");
        }
        Ok(())
    })();
    psci::set_fake_trap(None);
    let _ = psci::init();
    if !real_present {
        hwrng::unregister(HWRNG_NAME);
    }
    hwrng::__test_restore(&saved);
    hwrng::__test_set_feeder_autostart(autostart);
    STATUS.store(status, Ordering::Release);
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("drivers/crypto/smccc-trng", smoke_smccc_trng_discovery);
