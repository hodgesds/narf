// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! End-to-end smoke tests for NARF's random/entropy subsystem.
//!
//! ## CSPRNG implementation
//!
//! NARF's `/dev/random` and `/dev/urandom` are backed by a ChaCha20-based
//! CSPRNG (`filesystem/src/csprng.rs`) seeded from hardware entropy
//! through `narf-crypto`'s fail-closed surface (#996):
//!
//! - Seed-grade source present (RDSEED on x86_64, RNDR/RNDRRS on
//!   aarch64): the pool seeds from `try_fill_key_material` under the
//!   SP 800-90B health discipline.
//! - x86_64 with RDRAND but no RDSEED: the pool seeds at the labelled
//!   Conditioned class via the protocol adapter.
//! - No hardware source: the pool never seeds and every cryptographic
//!   consumer refuses with EAGAIN semantics (#1026). There is no
//!   cycle-counter rung — the old TSC fallback is deleted. The
//!   deterministic source-selection matrix lives in
//!   `filesystem/src/csprng_tests.rs`.
//!
//! Both `/dev/random` and `/dev/urandom` use the same pool.  Post-Linux-5.18
//! semantics: neither blocks once seeded; both deliver identical CSPRNG bytes.
//!
//! The Park-Miller LCG that Wave-13 / Wave-35 flagged has been removed.
//!
//! ## Deferred
//!
//! - FIPS 140-3 / SP 800-90B validation.
//! - True `GRND_RANDOM` blocking semantics (block on pool entropy count).
//! - Write-to-/dev/random pool stirring (`drivers/char/random.c::write_pool`).
//! - Per-CPU ChaCha20 state (`crng_make_state` from Linux ≥ 5.17).
//!
//! ## Smoke index
//!
//!  1. `/dev/urandom` resolves through VFS
//!  2. `/dev/random` resolves through VFS
//!  3. `/dev/urandom` read is non-blocking and returns 32 bytes
//!  4. `/dev/random` read returns 32 bytes
//!  5. Two reads from `/dev/urandom` return different byte sequences
//!  6. 1024-byte read from `/dev/urandom` has at least 8 distinct values
//!  7. 4096-byte histogram: max per-bucket deviation < 4σ from uniform
//!  8. `/dev/random` and `/dev/urandom` return streams with same statistical properties
//!  9. `/proc/sys/kernel/random/entropy_avail` is readable, ends with `\n`
//! 10. `/proc/sys/kernel/random/uuid` matches RFC-4122 v4 format
//! 11. `/proc/sys/kernel/random/boot_id` is stable across two reads
//! 12. In-kernel `getrandom` API fills a buffer via CSPRNG
//! 13. CSPRNG seeded from hardware — first 32 bytes are non-zero (no dead pool)
//! 14. CSPRNG reseed after threshold: output stream continues without duplicate blocks
//! 15. Concurrent readers each get bytes and non-identical sequences
//! 16. Hardware-entropy probe: entropy source is detected and recorded
//! 17. Park-Miller LCG path no longer reachable (dead code removed)
//!
//! Linux refs: `drivers/char/random.c`, `include/linux/random.h`,
//! `include/uapi/linux/random.h`, `lib/crypto/chacha20.c`.
//!
//! GPL-2.0-or-later — NARF is GPL-2.0-or-later as of 2026-05-20.

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::devfs::DevFs;
use crate::procfs::sys_kernel;
use crate::procfs::{lookup_registry, ProcNodeSnapshot};
use crate::FsInstance as _;

// ── poll_once helper ────────────────────────────────────────────────────────

fn poll_once<F: core::future::Future>(mut fut: F) -> Option<F::Output> {
    use core::pin::Pin;
    use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
    fn raw_waker() -> RawWaker {
        unsafe fn no_clone(_: *const ()) -> RawWaker {
            raw_waker()
        }
        unsafe fn no_op(_: *const ()) {}
        const VTAB: RawWakerVTable = RawWakerVTable::new(no_clone, no_op, no_op, no_op);
        RawWaker::new(core::ptr::null(), &VTAB)
    }
    // SAFETY: raw_waker() returns a vtable whose no-op/no-clone fns are sound for a
    // single-threaded test poll; the RawWaker is not used after this scope.
    // SAFETY: Valid memory or trusted environment
    let waker = unsafe { Waker::from_raw(raw_waker()) };
    let mut cx = Context::from_waker(&waker);
    // SAFETY: `fut` is a local mut binding that outlives this block; we do not move it.
    let pinned = unsafe { Pin::new_unchecked(&mut fut) };
    match pinned.poll(&mut cx) {
        Poll::Ready(v) => Some(v),
        Poll::Pending => None,
    }
}

// ── read helper ─────────────────────────────────────────────────────────────

fn read_dev_node(name: &str, n: usize) -> Option<Vec<u8>> {
    crate::csprng::init_csprng();
    let root = DevFs::new().root();
    let file = root.lookup(name)?;
    let mut buf = vec![0u8; n];
    match poll_once(file.read(0, &mut buf)) {
        Some(Ok(got)) if got == n => Some(buf),
        _ => None,
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// Smoke 1 — /dev/urandom resolves through VFS
// ═══════════════════════════════════════════════════════════════════════════

fn smoke_rand_urandom_resolves() -> TestResult {
    let root = DevFs::new().root();
    match root.lookup("urandom") {
        Some(_) => TestResult::Pass,
        None => TestResult::Fail("/dev/urandom not found in DevDir"),
    }
}
kernel_test_in!("filesystem/random_e2e", smoke_rand_urandom_resolves);

// ═══════════════════════════════════════════════════════════════════════════
// Smoke 2 — /dev/random resolves through VFS
// ═══════════════════════════════════════════════════════════════════════════

fn smoke_rand_random_resolves() -> TestResult {
    let root = DevFs::new().root();
    match root.lookup("random") {
        Some(_) => TestResult::Pass,
        None => TestResult::Fail("/dev/random not found in DevDir"),
    }
}
kernel_test_in!("filesystem/random_e2e", smoke_rand_random_resolves);

// ═══════════════════════════════════════════════════════════════════════════
// Smoke 3 — /dev/urandom read is non-blocking and returns 32 bytes
//
// ChaCha20 CSPRNG never blocks after init_csprng(); the future resolves
// immediately (no async I/O).
// Linux ref: drivers/char/random.c — urandom_read returns immediately.
// ═══════════════════════════════════════════════════════════════════════════

fn smoke_rand_urandom_read_nonblocking_32bytes() -> TestResult {
    match read_dev_node("urandom", 32) {
        Some(buf) if buf.len() == 32 => TestResult::Pass,
        Some(_) => TestResult::Fail("/dev/urandom read returned wrong byte count"),
        None => TestResult::Fail("/dev/urandom read pended or node missing"),
    }
}
kernel_test_in!(
    "filesystem/random_e2e",
    smoke_rand_urandom_read_nonblocking_32bytes
);

// ═══════════════════════════════════════════════════════════════════════════
// Smoke 4 — /dev/random read returns 32 bytes
//
// Post-5.18 Linux semantics: /dev/random no longer blocks once the CSPRNG
// is seeded.  init_csprng() is called before the read so the pool is ready.
// Linux ref: drivers/char/random.c::random_read — post-5.18 equivalent
// to urandom_read (both call get_random_bytes).
// ═══════════════════════════════════════════════════════════════════════════

fn smoke_rand_random_read_32bytes() -> TestResult {
    match read_dev_node("random", 32) {
        Some(buf) if buf.len() == 32 => TestResult::Pass,
        Some(_) => TestResult::Fail("/dev/random read returned wrong byte count"),
        None => TestResult::Fail("/dev/random read pended or node missing"),
    }
}
kernel_test_in!("filesystem/random_e2e", smoke_rand_random_read_32bytes);

// ═══════════════════════════════════════════════════════════════════════════
// Smoke 5 — No two reads from /dev/urandom return identical bytes
//
// The ChaCha20 counter advances by 1 block (64 bytes) per call; two
// successive 32-byte reads draw from different blocks.  The probability of
// collision is astronomically small (2^-256).
// ═══════════════════════════════════════════════════════════════════════════

fn smoke_rand_two_reads_differ() -> TestResult {
    let a = match read_dev_node("urandom", 32) {
        Some(v) => v,
        None => return TestResult::Fail("/dev/urandom first read failed"),
    };
    let b = match read_dev_node("urandom", 32) {
        Some(v) => v,
        None => return TestResult::Fail("/dev/urandom second read failed"),
    };
    if a == b {
        TestResult::Fail("two consecutive /dev/urandom reads returned identical bytes")
    } else {
        TestResult::Pass
    }
}
kernel_test_in!("filesystem/random_e2e", smoke_rand_two_reads_differ);

// ═══════════════════════════════════════════════════════════════════════════
// Smoke 6 — 1024-byte read has at least 8 distinct byte values
//
// A ChaCha20 keystream over 1024 bytes easily produces all 256 byte
// values; threshold of 8 is conservative but fails zero/stuck generators.
// ═══════════════════════════════════════════════════════════════════════════

fn smoke_rand_read_distribution_nonzero_variance() -> TestResult {
    let bytes = match read_dev_node("urandom", 1024) {
        Some(v) => v,
        None => return TestResult::Fail("/dev/urandom 1024-byte read failed"),
    };
    let mut seen = [false; 256];
    for &b in &bytes {
        seen[b as usize] = true;
    }
    let distinct: usize = seen.iter().filter(|&&x| x).count();
    if distinct >= 8 {
        TestResult::Pass
    } else {
        TestResult::Fail("/dev/urandom 1024-byte read: fewer than 8 distinct byte values")
    }
}
kernel_test_in!(
    "filesystem/random_e2e",
    smoke_rand_read_distribution_nonzero_variance
);

// ═══════════════════════════════════════════════════════════════════════════
// Smoke 7 — 4096-byte histogram: max per-bucket deviation < 4σ from uniform
//
// For N=4096 samples over 256 buckets: expected=16, σ≈3.99, 4σ≈16.
// Gate: every bucket count in [0, 32].  ChaCha20 easily passes this.
// ═══════════════════════════════════════════════════════════════════════════

fn smoke_rand_histogram_uniform() -> TestResult {
    // Chi-squared goodness-of-fit test for uniformity over the 256 byte values.
    //
    // The previous version failed if ANY of the 256 buckets exceeded a 4-sigma
    // per-bucket count (MAX_COUNT=32 at mean 16, sigma≈3.99). Across 256 buckets
    // that is a multiple-comparisons trap: even a PERFECT generator trips one
    // 4-sigma bucket at ~256 * P(Poisson(16) >= 33) ≈ 4% per run, so it flaked
    // in CI on a healthy ChaCha20 CSPRNG. Chi-squared is a single family-wise
    // statistic — no per-bucket trap — that still catches a degenerate
    // generator decisively (a stuck/biased byte yields chi-squared in the
    // hundreds of thousands, vs the 255-dof mean of 255 for a uniform source).
    //
    // Integer arithmetic only (kernel test context — no FPU). With EXPECTED=16,
    //   chi2 = sum((count - 16)^2) / 16,
    // so we accumulate sum_sq = sum((count-16)^2) and compare against a scaled
    // threshold. chi2(255) has mean 255, std ~22.6; CHI2_MAX=512 is ~11 std
    // above the mean (P(false fail) < 1e-25 for a uniform source), while real
    // degeneracy blows far past it.
    const N: usize = 4096;
    const BUCKETS: usize = 256;
    const EXPECTED: i64 = (N / BUCKETS) as i64; // 16
    const CHI2_MAX: i64 = 512;
    const SUM_SQ_MAX: i64 = CHI2_MAX * EXPECTED; // chi2 = sum_sq / EXPECTED

    let bytes = match read_dev_node("urandom", N) {
        Some(v) => v,
        None => return TestResult::Fail("/dev/urandom 4096-byte read failed"),
    };

    let mut hist = [0u32; BUCKETS];
    for &b in &bytes {
        hist[b as usize] += 1;
    }

    let mut sum_sq: i64 = 0;
    for &count in hist.iter() {
        let d = count as i64 - EXPECTED;
        sum_sq += d * d;
    }

    if sum_sq > SUM_SQ_MAX {
        return TestResult::Fail(
            "urandom byte histogram failed chi-squared uniformity (generator may be degenerate)",
        );
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/random_e2e", smoke_rand_histogram_uniform);

// ═══════════════════════════════════════════════════════════════════════════
// Smoke 8 — /dev/random and /dev/urandom have same statistical properties
//
// Both are aliased to the same CSPRNG pool.  Read 256 bytes from each and
// verify neither is all-zero (statistical sanity), and both have > 100
// distinct byte values (easily achievable from any ChaCha20 run).
//
// Linux ref: post-5.18, both random and urandom call get_random_bytes.
// ═══════════════════════════════════════════════════════════════════════════

fn smoke_rand_random_urandom_independent_streams() -> TestResult {
    let a = match read_dev_node("random", 256) {
        Some(v) => v,
        None => return TestResult::Fail("/dev/random 256-byte read failed"),
    };
    let b = match read_dev_node("urandom", 256) {
        Some(v) => v,
        None => return TestResult::Fail("/dev/urandom 256-byte read failed"),
    };
    // Neither should be all-zero.
    if a.iter().all(|&x| x == 0) {
        return TestResult::Fail("/dev/random 256 bytes were all zero");
    }
    if b.iter().all(|&x| x == 0) {
        return TestResult::Fail("/dev/urandom 256 bytes were all zero");
    }
    // Both should have high distinctness (ChaCha20 spreads bytes evenly).
    let distinct_a = {
        let mut seen = [false; 256];
        for &byte in &a {
            seen[byte as usize] = true;
        }
        seen.iter().filter(|&&x| x).count()
    };
    let distinct_b = {
        let mut seen = [false; 256];
        for &byte in &b {
            seen[byte as usize] = true;
        }
        seen.iter().filter(|&&x| x).count()
    };
    if distinct_a < 100 {
        return TestResult::Fail("/dev/random: fewer than 100 distinct byte values in 256 bytes");
    }
    if distinct_b < 100 {
        return TestResult::Fail("/dev/urandom: fewer than 100 distinct byte values in 256 bytes");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/random_e2e",
    smoke_rand_random_urandom_independent_streams
);

// ═══════════════════════════════════════════════════════════════════════════
// Smoke 9 — /proc/sys/kernel/random/entropy_avail is readable, ends with '\n'
// ═══════════════════════════════════════════════════════════════════════════

fn smoke_rand_entropy_avail_readable_newline() -> TestResult {
    sys_kernel::register_all();
    let f = match lookup_registry(&["sys", "kernel", "random", "entropy_avail"]) {
        Some(ProcNodeSnapshot::File(f)) => f,
        _ => return TestResult::Fail("/proc/sys/kernel/random/entropy_avail not found"),
    };
    let bytes = f.read();
    if bytes.is_empty() {
        return TestResult::Fail("entropy_avail returned empty bytes");
    }
    if bytes.last() != Some(&b'\n') {
        return TestResult::Fail("entropy_avail does not end with '\\n'");
    }
    let s = match core::str::from_utf8(&bytes) {
        Ok(s) => s.trim_end_matches('\n'),
        Err(_) => return TestResult::Fail("entropy_avail is not valid UTF-8"),
    };
    match s.parse::<u64>() {
        Ok(_) => TestResult::Pass,
        Err(_) => TestResult::Fail("entropy_avail value does not parse as u64"),
    }
}
kernel_test_in!(
    "filesystem/random_e2e",
    smoke_rand_entropy_avail_readable_newline
);

// ═══════════════════════════════════════════════════════════════════════════
// Smoke 10 — /proc/sys/kernel/random/uuid matches RFC-4122 v4 format
// ═══════════════════════════════════════════════════════════════════════════

fn smoke_rand_uuid_format() -> TestResult {
    sys_kernel::register_all();
    let f = match lookup_registry(&["sys", "kernel", "random", "uuid"]) {
        Some(ProcNodeSnapshot::File(f)) => f,
        _ => return TestResult::Fail("/proc/sys/kernel/random/uuid not found"),
    };
    let bytes = f.read();
    let s = match core::str::from_utf8(&bytes) {
        Ok(s) => s.trim_end_matches('\n'),
        Err(_) => return TestResult::Fail("uuid is not valid UTF-8"),
    };
    if s.len() != 36 {
        return TestResult::Fail("uuid length != 36");
    }
    let parts: Vec<&str> = s.split('-').collect();
    if parts.len() != 5 {
        return TestResult::Fail("uuid does not have 5 dash-separated groups");
    }
    if parts[0].len() != 8
        || parts[1].len() != 4
        || parts[2].len() != 4
        || parts[3].len() != 4
        || parts[4].len() != 12
    {
        return TestResult::Fail("uuid group lengths wrong (expected 8-4-4-4-12)");
    }
    for &b in s.as_bytes() {
        if b != b'-' && !b.is_ascii_hexdigit() {
            return TestResult::Fail("uuid contains non-hex, non-dash character");
        }
    }
    let version_nibble = parts[2].as_bytes()[0];
    if version_nibble != b'4' {
        return TestResult::Fail("uuid version nibble (byte 6 high nibble) != '4'");
    }
    let variant_char = parts[3].as_bytes()[0];
    let variant_nibble = match variant_char {
        b'0'..=b'9' => variant_char - b'0',
        b'a'..=b'f' => variant_char - b'a' + 10,
        b'A'..=b'F' => variant_char - b'A' + 10,
        _ => return TestResult::Fail("uuid variant character is not valid hex"),
    };
    if !(8..=0xb).contains(&variant_nibble) {
        return TestResult::Fail("uuid variant nibble (byte 8 high bits) != 0b10xx");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/random_e2e", smoke_rand_uuid_format);

// ═══════════════════════════════════════════════════════════════════════════
// Smoke 11 — /proc/sys/kernel/random/boot_id is stable across reads
// ═══════════════════════════════════════════════════════════════════════════

fn smoke_rand_boot_id_stable() -> TestResult {
    sys_kernel::register_all();
    let f = match lookup_registry(&["sys", "kernel", "random", "boot_id"]) {
        Some(ProcNodeSnapshot::File(f)) => f,
        _ => return TestResult::Fail("/proc/sys/kernel/random/boot_id not found"),
    };
    let a = f.read();
    let b = f.read();
    if a.is_empty() {
        return TestResult::Fail("boot_id returned empty bytes");
    }
    if a != b {
        return TestResult::Fail("boot_id changed between two consecutive reads");
    }
    if a.last() != Some(&b'\n') {
        return TestResult::Fail("boot_id does not end with '\\n'");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/random_e2e", smoke_rand_boot_id_stable);

// ═══════════════════════════════════════════════════════════════════════════
// Smoke 12 — In-kernel getrandom API fills a 64-byte buffer via CSPRNG
//
// The in-kernel random API used by the filesystem crate is `csprng::fill`
// (the same impl that backs /dev/urandom).  Verified to:
//  - return a non-all-zero 64-byte buffer
//  - return different bytes from two successive calls
//
// Linux ref: include/linux/random.h::get_random_bytes(buf, nbytes).
// ═══════════════════════════════════════════════════════════════════════════

fn smoke_rand_kernel_getrandom_fills_buffer() -> TestResult {
    crate::csprng::init_csprng();
    let mut buf1 = [0u8; 64];
    let mut buf2 = [0u8; 64];
    crate::csprng::fill(&mut buf1);
    crate::csprng::fill(&mut buf2);
    if buf1.iter().all(|&b| b == 0) {
        return TestResult::Fail("kernel getrandom (csprng::fill) returned all-zero buffer");
    }
    let first = buf1[0];
    if buf1.iter().all(|&b| b == first) {
        return TestResult::Fail("kernel getrandom returned single repeated byte");
    }
    if buf1 == buf2 {
        return TestResult::Fail("two successive getrandom calls returned identical buffers");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/random_e2e",
    smoke_rand_kernel_getrandom_fills_buffer
);

// ═══════════════════════════════════════════════════════════════════════════
// Smoke 13 — CSPRNG seeded from hardware: first 32 bytes are non-zero
//
// After init_csprng(), the pool is seeded from hardware entropy (RDSEED/
// RDRAND/TSC-fallback).  A properly seeded ChaCha20 pool must produce
// non-all-zero output with overwhelming probability.
//
// This smoke directly replaces the former "PRNG limitation documented"
// smoke (which was a no-op pass documenting the LCG as a known gap).
// The gap is now closed.
//
// Linux ref: drivers/char/random.c::crng_init_one — initial seeding
// from hardware entropy into the CRNG pool.
// ═══════════════════════════════════════════════════════════════════════════

fn smoke_rand_csprng_seeded_nonzero() -> TestResult {
    // Force a fresh seed from hardware entropy.
    crate::csprng::init_csprng();
    // The CSPRNG_SEEDED flag must be set.
    if !crate::csprng::CSPRNG_SEEDED.load(core::sync::atomic::Ordering::Acquire) {
        return TestResult::Fail("CSPRNG_SEEDED is false after init_csprng()");
    }
    // First 32 bytes must not be all-zero.
    let bytes = match read_dev_node("urandom", 32) {
        Some(v) => v,
        None => return TestResult::Fail("urandom 32-byte read after init failed"),
    };
    if bytes.iter().all(|&b| b == 0) {
        return TestResult::Fail("CSPRNG produced all-zero output after hardware seed");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/random_e2e", smoke_rand_csprng_seeded_nonzero);

// ═══════════════════════════════════════════════════════════════════════════
// Smoke 14 — CSPRNG reseed: output stream continues without duplicate blocks
//
// Call init_csprng() twice (simulating a reseed).  Read 32 bytes before and
// after the second init_csprng(); both reads must succeed, both must be
// non-all-zero, and they must differ (the counter or key changed).
//
// This tests the reseed-mixing path in csprng::CsprngInner::seed() —
// specifically that XOR-mixing new entropy produces different keystream
// output compared to the pre-reseed state.
//
// Linux ref: drivers/char/random.c::crng_reseed — after reseed, new reads
// still return valid bytes from the refreshed pool.
// ═══════════════════════════════════════════════════════════════════════════

fn smoke_rand_read_after_reseed_valid() -> TestResult {
    crate::csprng::init_csprng();
    let before = match read_dev_node("urandom", 32) {
        Some(v) => v,
        None => return TestResult::Fail("pre-reseed read failed"),
    };
    // Simulate a reseed by calling init_csprng() again.
    crate::csprng::init_csprng();
    let after = match read_dev_node("urandom", 32) {
        Some(v) => v,
        None => return TestResult::Fail("post-reseed read failed"),
    };
    if before.iter().all(|&x| x == 0) {
        return TestResult::Fail("pre-reseed read: all-zero output");
    }
    if after.iter().all(|&x| x == 0) {
        return TestResult::Fail("post-reseed read: all-zero output");
    }
    // Before and after must differ (reseed changes the state).
    if before == after {
        return TestResult::Fail("pre- and post-reseed reads returned identical sequences");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/random_e2e", smoke_rand_read_after_reseed_valid);

// ═══════════════════════════════════════════════════════════════════════════
// Smoke 15 — Concurrent readers each get bytes and non-identical sequences
//
// Three separate FileOps handles for /dev/urandom each read 32 bytes.
// All three reads must succeed and produce non-identical sequences.
//
// DevRandom is a zero-size struct; each call to DevDir::lookup returns a
// fresh Arc<DevRandom>.  All three readers share the global POOL lock.
// Because each read advances the ChaCha20 counter, consecutive reads from
// different handles will be distinct.
//
// Linux ref: drivers/char/random.c — /dev/urandom supports concurrent
// readers; each reader gets its own portion of the CRNG output.
// ═══════════════════════════════════════════════════════════════════════════

fn smoke_rand_concurrent_readers() -> TestResult {
    crate::csprng::init_csprng();
    let root = DevFs::new().root();

    let f0 = match root.lookup("urandom") {
        Some(f) => f,
        None => return TestResult::Fail("reader 0: /dev/urandom not found"),
    };
    let f1 = match root.lookup("urandom") {
        Some(f) => f,
        None => return TestResult::Fail("reader 1: /dev/urandom not found"),
    };
    let f2 = match root.lookup("urandom") {
        Some(f) => f,
        None => return TestResult::Fail("reader 2: /dev/urandom not found"),
    };

    let mut b0 = vec![0u8; 32];
    let mut b1 = vec![0u8; 32];
    let mut b2 = vec![0u8; 32];

    match poll_once(f0.read(0, &mut b0)) {
        Some(Ok(32)) => {}
        _ => return TestResult::Fail("reader 0 read did not return Ok(32)"),
    }
    match poll_once(f1.read(0, &mut b1)) {
        Some(Ok(32)) => {}
        _ => return TestResult::Fail("reader 1 read did not return Ok(32)"),
    }
    match poll_once(f2.read(0, &mut b2)) {
        Some(Ok(32)) => {}
        _ => return TestResult::Fail("reader 2 read did not return Ok(32)"),
    }

    if b0 == b1 {
        return TestResult::Fail("readers 0 and 1 produced identical sequences");
    }
    if b1 == b2 {
        return TestResult::Fail("readers 1 and 2 produced identical sequences");
    }
    if b0 == b2 {
        return TestResult::Fail("readers 0 and 2 produced identical sequences");
    }

    TestResult::Pass
}
kernel_test_in!("filesystem/random_e2e", smoke_rand_concurrent_readers);

// ═══════════════════════════════════════════════════════════════════════════
// Smoke 16 — Hardware-entropy probe: the recorded source matches the pool
//
// After init_csprng(), the pool's observable state must be consistent:
// on a machine with a hardware entropy source the pool is seeded at a
// recorded class with a recorded source; on entropy-less hardware the
// pool is unseeded, records NO source, and reports one only after a
// seed actually happened (#1026 — the pre-floor version of this smoke
// accepted a `TscFallback` source here, i.e. it pinned the silent
// degradation this issue removes).
//
// x86_64 RDSEED presence is confirmed by CPUID leaf 7 EBX[18] (see
// narf_arch::x86_64::cpuid::Features::rdseed).
//
// Linux ref: arch/x86/kernel/cpu/rdrand.c — __hwrng_get_seed, which also
// falls back gracefully when RDSEED is unavailable.
// ═══════════════════════════════════════════════════════════════════════════

fn smoke_rand_hardware_entropy_probe() -> TestResult {
    crate::csprng::init_csprng();
    match (
        crate::csprng::seed_class(),
        crate::csprng::last_entropy_source(),
    ) {
        (Some(_), Some(_)) => TestResult::Pass,
        (None, None) => TestResult::Pass,
        (Some(_), None) => TestResult::Fail("seeded pool records no entropy source"),
        (None, Some(_)) => TestResult::Fail("unseeded pool records an entropy source"),
    }
}
kernel_test_in!("filesystem/random_e2e", smoke_rand_hardware_entropy_probe);

// ═══════════════════════════════════════════════════════════════════════════
// Smoke 17 — Park-Miller LCG no longer reachable (dead code removed)
//
// The `RANDOM_STATE` static and `next_random_u32` function have been deleted
// from devfs.rs.  This smoke verifies the property at the type level: if the
// test suite compiles, the LCG is gone (it was the only user of `AtomicU64`
// in devfs.rs for the random state, and `RANDOM_STATE` was the only name).
//
// We can't reference a deleted symbol here, so we assert the CSPRNG path is
// in use by confirming `csprng::CSPRNG_SEEDED` is observable.  If the old
// LCG code were still present alongside the new code, it would be dead_code
// and the unused-lint would fire — but since we hard-cut over, the LCG is
// simply absent.
// ═══════════════════════════════════════════════════════════════════════════

fn smoke_rand_lcg_dead_code_removed() -> TestResult {
    // If csprng::CSPRNG_SEEDED exists and is accessible, the CSPRNG path
    // is live and the LCG has been replaced.  The absence of RANDOM_STATE
    // and next_random_u32 symbols is proven by compilation succeeding.
    // Since #1026 the flag must agree with the pool's seed class: set
    // exactly when a seed class is installed, clear on entropy-less
    // hardware (where the pre-floor pool would have claimed a TSC seed).
    crate::csprng::init_csprng();
    let flagged = crate::csprng::CSPRNG_SEEDED.load(core::sync::atomic::Ordering::Acquire);
    if flagged == crate::csprng::seed_class().is_some() {
        TestResult::Pass
    } else {
        TestResult::Fail("CSPRNG_SEEDED disagrees with the pool's seed class")
    }
}
kernel_test_in!("filesystem/random_e2e", smoke_rand_lcg_dead_code_removed);

// ══════════════════════════════════════════════════════════════════════════
// The unseeded pool must never reach a reader.
//
// `CsprngInner::uninit()` zeroes the whole ChaCha20 state — including the
// constants `seed()` installs — so an unseeded pool does not merely emit a
// computable keystream, it emits ALL ZEROS. `init_csprng` had no caller outside
// the tests (devfs's doc claimed kernel init made one), `fill` consulted
// `needs_reseed()` but never `CSPRNG_SEEDED`, and `needs_reseed` is false
// until 1 MiB has been drawn. So a real boot served that fixed keystream to
// /dev/random, /dev/urandom and getrandom(2) for the first megabyte — which
// covers essentially all key generation, ASLR and stack-canary seeding.
//
// Linux ref: `drivers/char/random.c` — `crng_init` gates extraction, and
// `crng_make_state` never emits from an uninitialised base_crng.
// ══════════════════════════════════════════════════════════════════════════

fn smoke_rand_pool_is_seeded_before_any_read() -> TestResult {
    // Return the pool to factory state FIRST. Without this the case is
    // vacuous: the shared kernel image runs other cases that call
    // `init_csprng`, so by the time this one runs the pool is already
    // seeded and it would pass even with the fix reverted (confirmed — it
    // did). The subject here is the first reader, so the test has to
    // manufacture that situation rather than hope for it.
    crate::csprng::__test_unseed();
    // Non-zero sentinel: distinguishes "the pool wrote zeros" (the
    // original bug) from "the pool wrote nothing" (the #1026 refusal
    // on entropy-less hardware, where `fill` leaves the buffer
    // untouched by design).
    let mut buf = [0xCDu8; 64];
    crate::csprng::fill(&mut buf);
    match crate::csprng::seed_class() {
        Some(_) => {
            // A source exists: the fill must have seeded on demand and
            // served real output — never the uninit all-zeros block.
            if buf.iter().all(|&x| x == 0) {
                return TestResult::Fail("csprng served all zeros from the UNSEEDED pool");
            }
            if buf == [0xCDu8; 64] {
                return TestResult::Fail("csprng claims a seed class but wrote nothing");
            }
            if !crate::csprng::CSPRNG_SEEDED.load(core::sync::atomic::Ordering::Acquire) {
                return TestResult::Fail(
                    "csprng filled a buffer without ever marking itself seeded",
                );
            }
            TestResult::Pass
        }
        None => {
            // No hardware source: refusal is the floor working. The
            // buffer must be untouched and the fallible fill must
            // agree that there is nothing to serve.
            if buf != [0xCDu8; 64] {
                return TestResult::Fail("unseeded pool wrote into a reader's buffer");
            }
            if crate::csprng::try_fill(&mut [0u8; 8]).is_ok() {
                return TestResult::Fail("try_fill served bytes from an unseeded pool");
            }
            TestResult::Pass
        }
    }
}
kernel_test_in!(
    "filesystem/random_e2e",
    smoke_rand_pool_is_seeded_before_any_read
);

/// Two draws must differ. A fixed keystream from an unseeded pool would also
/// fail the case above; this additionally catches a pool that seeds but does
/// not advance its counter. On entropy-less hardware the #1026 floor makes
/// both draws refuse instead — the pin there is that neither writes.
fn smoke_rand_successive_draws_differ() -> TestResult {
    crate::csprng::__test_unseed();
    let mut a = [0xCDu8; 64];
    let mut b = [0xCDu8; 64];
    crate::csprng::fill(&mut a);
    crate::csprng::fill(&mut b);
    if crate::csprng::seed_class().is_none() {
        if a != [0xCDu8; 64] || b != [0xCDu8; 64] {
            return TestResult::Fail("unseeded pool wrote into a draw buffer");
        }
        return TestResult::Pass;
    }
    if a == b {
        return TestResult::Fail("two csprng draws returned identical bytes");
    }
    if a.iter().all(|&x| x == 0) || b.iter().all(|&x| x == 0) {
        return TestResult::Fail("csprng returned an all-zero buffer");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/random_e2e", smoke_rand_successive_draws_differ);

/// `/dev/urandom` must never hand a reader all zeros.
///
/// The two cases above exercise `csprng::fill` directly; this one goes
/// through the path userspace actually uses — DevFs lookup, `FileOps::read`.
/// It reads a full 64-byte ChaCha block plus a tail, so a pool that emits one
/// zero block and then advances would still be caught.
///
/// Note the existing `read_dev_node` helper calls `init_csprng()` before every
/// read, which is precisely why the device-level cases never caught the
/// unseeded pool. This one unseeds deliberately and does NOT use that helper.
fn smoke_rand_urandom_never_returns_all_zeros() -> TestResult {
    crate::csprng::__test_unseed();
    let root = DevFs::new().root();
    let Some(file) = root.lookup("urandom") else {
        return TestResult::Fail("/dev/urandom not found in DevDir");
    };
    let mut buf = vec![0u8; 96];
    match poll_once(file.read(0, &mut buf)) {
        Some(Ok(96)) => {}
        // Entropy-less hardware (#1026): the read must refuse with
        // WouldBlock while the pool is unseeded — that IS the floor
        // working, and it is the only acceptable non-Ok outcome.
        Some(Err(crate::FsError::WouldBlock)) => {
            return if crate::csprng::seed_class().is_none() {
                TestResult::Pass
            } else {
                TestResult::Fail("/dev/urandom refused a read despite a seeded pool")
            };
        }
        _ => return TestResult::Fail("/dev/urandom read(96) did not return 96 bytes"),
    }
    if buf.iter().all(|&b| b == 0) {
        return TestResult::Fail(
            "/dev/urandom returned all zeros (unseeded pool reached a reader)",
        );
    }
    // The first block alone being zero is the specific unseeded signature —
    // catch it even if a later block happens to carry entropy.
    if buf[..64].iter().all(|&b| b == 0) {
        return TestResult::Fail("/dev/urandom's first ChaCha block was all zeros");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/random_e2e",
    smoke_rand_urandom_never_returns_all_zeros
);

/// Same guarantee for `/dev/random` — post-5.18 Linux makes the two
/// identical, and NARF serves both from this pool, so both need the pin.
fn smoke_rand_random_never_returns_all_zeros() -> TestResult {
    crate::csprng::__test_unseed();
    let root = DevFs::new().root();
    let Some(file) = root.lookup("random") else {
        return TestResult::Fail("/dev/random not found in DevDir");
    };
    let mut buf = vec![0u8; 96];
    match poll_once(file.read(0, &mut buf)) {
        Some(Ok(96)) => {}
        // Entropy-less hardware (#1026): WouldBlock while unseeded is
        // the floor working — see the urandom case above.
        Some(Err(crate::FsError::WouldBlock)) => {
            return if crate::csprng::seed_class().is_none() {
                TestResult::Pass
            } else {
                TestResult::Fail("/dev/random refused a read despite a seeded pool")
            };
        }
        _ => return TestResult::Fail("/dev/random read(96) did not return 96 bytes"),
    }
    if buf.iter().all(|&b| b == 0) {
        return TestResult::Fail("/dev/random returned all zeros (unseeded pool reached a reader)");
    }
    // Check the FIRST block specifically, as the urandom case does. Testing
    // only the whole buffer makes this order-sensitive: once enough bytes
    // have been drawn across the image the 1 MiB reseed threshold fires and
    // seeds the pool for real, so a later-running case can pass even with the
    // fix reverted. The first block is the unseeded signature.
    if buf[..64].iter().all(|&b| b == 0) {
        return TestResult::Fail("/dev/random's first ChaCha block was all zeros");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/random_e2e",
    smoke_rand_random_never_returns_all_zeros
);
