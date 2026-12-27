// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Source-selection fixtures for the userspace CSPRNG floor (#1026).
//!
//! The matrix under test is seed-grade present / absent /
//! health-latched × consumer class. The deterministic fixtures drive
//! the pool through scripted draws ([`super::fill_pool`] /
//! [`super::obtain_seed`]) so every cell of the matrix runs on any
//! CPU; the native fixture at the end pins the contract against the
//! real `narf-crypto` surface on whatever machine executes it.
//!
//! The properties pinned here:
//!
//! - No source at all ⇒ refusal, and neither draw is even attempted.
//! - Seed-grade present ⇒ the key-material draw seeds the pool and
//!   the conditioned draw is never consulted.
//! - Seed-grade present but refusing (starved or SP 800-90B
//!   health-latched) ⇒ refusal, and the conditioned draw is STILL
//!   never consulted — the latch is not a routing hint.
//! - No seed-grade source + RDRAND present ⇒ the conditioned class
//!   seeds the pool, labelled `SeedClass::Conditioned`.
//! - A reseed never changes the pool's class and never downgrades: a
//!   failed reseed leaves the pool serving from its existing key,
//!   counted, with the retry deferred — never silently, never from
//!   the other class's draw.
//! - There is no scripted draw that models a cycle counter: the
//!   ladder's third rung is the credited hardware RNG input (a
//!   virtio-rng device in the fixtures below), not a timing source,
//!   so no fixture (and no machine) can make timing output reach a
//!   cryptographic consumer.
//! - The hwrng rung seeds only when no architectural source exists
//!   at all, is never consulted around a refusing higher rung, is
//!   labelled `SeedClass::HwRng` (never architectural), and an
//!   hwrng-seeded pool reseeds from the hwrng draw only.

use core::cell::Cell;

use narf_kernel_test::{kernel_test_in, TestResult};

use super::*;

/// Deterministic stand-in for a healthy seed-grade draw: fills with a
/// non-constant pattern so seeded output is recognisably keyed.
fn healthy_draw(tag: u8) -> impl FnMut(&mut [u8; 32]) -> Result<(), CsprngError> {
    move |buf: &mut [u8; 32]| {
        for (i, b) in buf.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(31).wrapping_add(tag);
        }
        Ok(())
    }
}

fn refusing_draw(_buf: &mut [u8; 32]) -> Result<(), CsprngError> {
    Err(CsprngError::EntropyUnavailable)
}

/// A healthy draw that counts its invocations, so a fixture can
/// prove a rung was (or was not) consulted.
fn counting_draw<'a>(
    tag: u8,
    calls: &'a Cell<usize>,
) -> impl FnMut(&mut [u8; 32]) -> Result<(), CsprngError> + 'a {
    move |buf: &mut [u8; 32]| {
        calls.set(calls.get() + 1);
        healthy_draw(tag)(buf)
    }
}

fn non_constant(buf: &[u8]) -> bool {
    buf.iter().any(|&b| b != buf[0])
}

// ── No source: refusal, and no draw is even attempted ────────────────────────

fn csprng_floor_no_source_refuses() -> TestResult {
    // Entropy-less machine: no seed-grade source, no conditioned
    // source. The pool must refuse, and the refusal must happen
    // on presence alone — neither draw may be attempted.
    let km_calls = Cell::new(0usize);
    let cd_calls = Cell::new(0usize);
    let vt_calls = Cell::new(0usize);
    let mut km = |buf: &mut [u8; 32]| {
        km_calls.set(km_calls.get() + 1);
        healthy_draw(0x11)(buf)
    };
    let mut cd = |buf: &mut [u8; 32]| {
        cd_calls.set(cd_calls.get() + 1);
        healthy_draw(0x22)(buf)
    };
    let mut vt = counting_draw(0x33, &vt_calls);
    let mut state = PoolState::uninit();
    let mut buf = [0xCDu8; 32];
    match fill_pool(
        &mut state,
        SeedDraws {
            seed_grade_present: false,
            conditioned_present: false,
            hwrng_present: false,
            key_material: &mut km,
            conditioned: &mut cd,
            hwrng: &mut vt,
        },
        &mut buf,
    ) {
        Err(CsprngError::EntropyUnavailable) => {}
        Ok(()) => return TestResult::Fail("fill_pool succeeded with no entropy source"),
    }
    if km_calls.get() != 0 || cd_calls.get() != 0 || vt_calls.get() != 0 {
        return TestResult::Fail("a draw was attempted despite no source being present");
    }
    if state.class.is_some() {
        return TestResult::Fail("pool claims a seed class after refusing");
    }
    if buf != [0xCDu8; 32] {
        return TestResult::Fail("refused fill wrote into the caller's buffer");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/csprng", csprng_floor_no_source_refuses);

// ── Seed-grade present: it seeds, conditioned never consulted ────────────────

fn csprng_floor_seed_grade_preferred() -> TestResult {
    // Both sources present: the key-material draw seeds the pool
    // at SeedGrade and the conditioned draw is never consulted.
    let cd_calls = Cell::new(0usize);
    let vt_calls = Cell::new(0usize);
    let mut km = healthy_draw(0x33);
    let mut cd = |buf: &mut [u8; 32]| {
        cd_calls.set(cd_calls.get() + 1);
        healthy_draw(0x44)(buf)
    };
    let mut vt = counting_draw(0x5A, &vt_calls);
    let mut state = PoolState::uninit();
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    if fill_pool(
        &mut state,
        SeedDraws {
            seed_grade_present: true,
            conditioned_present: true,
            hwrng_present: true,
            key_material: &mut km,
            conditioned: &mut cd,
            hwrng: &mut vt,
        },
        &mut a,
    )
    .is_err()
    {
        return TestResult::Fail("seed-grade fill refused");
    }
    if fill_pool(
        &mut state,
        SeedDraws {
            seed_grade_present: true,
            conditioned_present: true,
            hwrng_present: true,
            key_material: &mut km,
            conditioned: &mut cd,
            hwrng: &mut vt,
        },
        &mut b,
    )
    .is_err()
    {
        return TestResult::Fail("second seed-grade fill refused");
    }
    if state.class != Some(SeedClass::SeedGrade) {
        return TestResult::Fail("pool is not SeedGrade with a seed-grade source present");
    }
    if cd_calls.get() != 0 {
        return TestResult::Fail("conditioned draw consulted despite seed-grade source");
    }
    if vt_calls.get() != 0 {
        return TestResult::Fail("virtio draw consulted despite seed-grade source");
    }
    if a == b {
        return TestResult::Fail("successive fills are identical");
    }
    if !non_constant(&a) || !non_constant(&b) {
        return TestResult::Fail("pool output is constant");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/csprng", csprng_floor_seed_grade_preferred);

// ── Seed-grade present but refusing: refusal, never a bypass ─────────────────

fn csprng_floor_latched_seed_grade_never_bypassed() -> TestResult {
    // The anti-bypass cell: a seed-grade source is PRESENT but
    // its draw refuses — the SP 800-90B health latch or starvation
    // in narf-crypto. The pool must refuse too. Consulting the
    // conditioned draw here would route around the latch (on
    // aarch64 it draws the very instructions that latched), so
    // the fixture asserts it is never called.
    let cd_calls = Cell::new(0usize);
    let vt_calls = Cell::new(0usize);
    let mut km = refusing_draw;
    let mut cd = |buf: &mut [u8; 32]| {
        cd_calls.set(cd_calls.get() + 1);
        healthy_draw(0x55)(buf)
    };
    let mut vt = counting_draw(0x5A, &vt_calls);
    let mut state = PoolState::uninit();
    let mut buf = [0u8; 16];
    match fill_pool(
        &mut state,
        SeedDraws {
            seed_grade_present: true,
            conditioned_present: true,
            hwrng_present: true,
            key_material: &mut km,
            conditioned: &mut cd,
            hwrng: &mut vt,
        },
        &mut buf,
    ) {
        Err(CsprngError::EntropyUnavailable) => {}
        Ok(()) => return TestResult::Fail("pool served bytes around a refused seed-grade draw"),
    }
    if cd_calls.get() != 0 {
        return TestResult::Fail("conditioned draw consulted after seed-grade refusal");
    }
    if vt_calls.get() != 0 {
        return TestResult::Fail("virtio draw consulted after seed-grade refusal");
    }
    if state.class.is_some() {
        return TestResult::Fail("pool claims a seed class after the latch refusal");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/csprng",
    csprng_floor_latched_seed_grade_never_bypassed
);

// ── No seed-grade source + RDRAND: the labelled Conditioned class ────────────

fn csprng_floor_conditioned_only_without_seed_grade() -> TestResult {
    // The RDRAND-only x86_64 shape: no seed-grade source, RDRAND
    // present. The pool seeds at the Conditioned class — served,
    // but labelled degraded, never SeedGrade.
    let km_calls = Cell::new(0usize);
    let vt_calls = Cell::new(0usize);
    let mut km = |buf: &mut [u8; 32]| {
        km_calls.set(km_calls.get() + 1);
        healthy_draw(0x66)(buf)
    };
    let mut cd = healthy_draw(0x77);
    let mut vt = counting_draw(0x5A, &vt_calls);
    let mut state = PoolState::uninit();
    let mut buf = [0u8; 32];
    if fill_pool(
        &mut state,
        SeedDraws {
            seed_grade_present: false,
            conditioned_present: true,
            hwrng_present: true,
            key_material: &mut km,
            conditioned: &mut cd,
            hwrng: &mut vt,
        },
        &mut buf,
    )
    .is_err()
    {
        return TestResult::Fail("conditioned-class fill refused");
    }
    if state.class != Some(SeedClass::Conditioned) {
        return TestResult::Fail("RDRAND-only pool is not labelled Conditioned");
    }
    if km_calls.get() != 0 {
        return TestResult::Fail("key-material draw attempted with no seed-grade source");
    }
    if vt_calls.get() != 0 {
        return TestResult::Fail("virtio draw consulted despite conditioned source");
    }
    if !non_constant(&buf) {
        return TestResult::Fail("conditioned-class output is constant");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/csprng",
    csprng_floor_conditioned_only_without_seed_grade
);

// ── Reseed discipline: class-preserving, failure-tolerant, no downgrade ──────

fn csprng_floor_reseed_preserves_class_and_tolerates_failure() -> TestResult {
    // Seed a pool at SeedGrade.
    let mut state = PoolState::uninit();
    let mut buf = [0u8; 16];
    let mut vt = refusing_draw;
    {
        let mut km = healthy_draw(0x88);
        let mut cd = healthy_draw(0x99);
        if fill_pool(
            &mut state,
            SeedDraws {
                seed_grade_present: true,
                conditioned_present: true,
                hwrng_present: false,
                key_material: &mut km,
                conditioned: &mut cd,
                hwrng: &mut vt,
            },
            &mut buf,
        )
        .is_err()
        {
            return TestResult::Fail("initial seed-grade fill refused");
        }
    }
    if state.class != Some(SeedClass::SeedGrade) {
        return TestResult::Fail("pool did not seed at SeedGrade");
    }

    // Drive the pool to its reseed threshold and make the
    // seed-grade draw fail. The fill must still succeed — the
    // pool serves from its existing, properly seeded key — the
    // class must not move, the failure must be counted, and the
    // conditioned draw must not be used as a downgrade path.
    state.inner.bytes_since_reseed = RESEED_THRESHOLD;
    let km_calls = Cell::new(0usize);
    let cd_calls = Cell::new(0usize);
    let mut km_fail = |_buf: &mut [u8; 32]| {
        km_calls.set(km_calls.get() + 1);
        Err(CsprngError::EntropyUnavailable)
    };
    let mut cd = |buf: &mut [u8; 32]| {
        cd_calls.set(cd_calls.get() + 1);
        healthy_draw(0xAA)(buf)
    };
    if fill_pool(
        &mut state,
        SeedDraws {
            seed_grade_present: true,
            conditioned_present: true,
            hwrng_present: false,
            key_material: &mut km_fail,
            conditioned: &mut cd,
            hwrng: &mut vt,
        },
        &mut buf,
    )
    .is_err()
    {
        return TestResult::Fail("fill failed on a reseed draw failure against a live pool");
    }
    if state.class != Some(SeedClass::SeedGrade) {
        return TestResult::Fail("reseed failure changed the pool's class");
    }
    if state.reseed_failures != 1 {
        return TestResult::Fail("reseed failure was not counted");
    }
    if cd_calls.get() != 0 {
        return TestResult::Fail("reseed downgraded to the conditioned draw");
    }
    if km_calls.get() != 1 {
        return TestResult::Fail("reseed draw was not attempted exactly once");
    }

    // Inside the retry slice, further fills do not spin the draw.
    if fill_pool(
        &mut state,
        SeedDraws {
            seed_grade_present: true,
            conditioned_present: true,
            hwrng_present: false,
            key_material: &mut km_fail,
            conditioned: &mut cd,
            hwrng: &mut vt,
        },
        &mut buf,
    )
    .is_err()
    {
        return TestResult::Fail("fill inside the retry slice refused");
    }
    if km_calls.get() != 1 {
        return TestResult::Fail("reseed draw retried inside its deferral slice");
    }

    // Past the slice, a healthy draw reseeds and clears the count.
    state.inner.bytes_since_reseed = state.reseed_blocked_until;
    let mut km_ok = healthy_draw(0xBB);
    if fill_pool(
        &mut state,
        SeedDraws {
            seed_grade_present: true,
            conditioned_present: true,
            hwrng_present: false,
            key_material: &mut km_ok,
            conditioned: &mut cd,
            hwrng: &mut vt,
        },
        &mut buf,
    )
    .is_err()
    {
        return TestResult::Fail("deferred reseed refused");
    }
    if state.reseed_failures != 0 {
        return TestResult::Fail("successful reseed did not clear the failure count");
    }
    if cd_calls.get() != 0 {
        return TestResult::Fail("conditioned draw used for a seed-grade pool");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/csprng",
    csprng_floor_reseed_preserves_class_and_tolerates_failure
);

fn csprng_floor_conditioned_reseed_stays_conditioned() -> TestResult {
    // A Conditioned pool reseeds from the conditioned draw only:
    // the key-material draw is never attempted for it (there is
    // no seed-grade source on the machine that produced it).
    let mut state = PoolState::uninit();
    let mut buf = [0u8; 16];
    let km_calls = Cell::new(0usize);
    let mut km = |buf: &mut [u8; 32]| {
        km_calls.set(km_calls.get() + 1);
        healthy_draw(0xCC)(buf)
    };
    let mut cd = healthy_draw(0xDD);
    let mut vt = refusing_draw;
    if fill_pool(
        &mut state,
        SeedDraws {
            seed_grade_present: false,
            conditioned_present: true,
            hwrng_present: false,
            key_material: &mut km,
            conditioned: &mut cd,
            hwrng: &mut vt,
        },
        &mut buf,
    )
    .is_err()
    {
        return TestResult::Fail("conditioned seed refused");
    }
    state.inner.bytes_since_reseed = RESEED_THRESHOLD;
    if fill_pool(
        &mut state,
        SeedDraws {
            seed_grade_present: false,
            conditioned_present: true,
            hwrng_present: false,
            key_material: &mut km,
            conditioned: &mut cd,
            hwrng: &mut vt,
        },
        &mut buf,
    )
    .is_err()
    {
        return TestResult::Fail("conditioned reseed refused");
    }
    if state.class != Some(SeedClass::Conditioned) {
        return TestResult::Fail("conditioned pool changed class on reseed");
    }
    if km_calls.get() != 0 {
        return TestResult::Fail("key-material draw attempted for a conditioned pool");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/csprng",
    csprng_floor_conditioned_reseed_stays_conditioned
);

// ── HwRng rung: seeds only without an architectural source ───────────────────

fn csprng_floor_virtio_seeds_when_no_arch_source() -> TestResult {
    // The RNG-less shape with a virtio-rng device: no seed-grade
    // source, no conditioned source, virtio present. The pool seeds
    // at the labelled HwRng class — served, but never
    // architectural.
    let vt_calls = Cell::new(0usize);
    let mut km = refusing_draw;
    let mut cd = refusing_draw;
    let mut vt = counting_draw(0x5A, &vt_calls);
    let mut state = PoolState::uninit();
    let mut buf = [0u8; 64];
    if fill_pool(
        &mut state,
        SeedDraws {
            seed_grade_present: false,
            conditioned_present: false,
            hwrng_present: true,
            key_material: &mut km,
            conditioned: &mut cd,
            hwrng: &mut vt,
        },
        &mut buf,
    )
    .is_err()
    {
        return TestResult::Fail("virtio-class fill refused");
    }
    if state.class != Some(SeedClass::HwRng) {
        return TestResult::Fail("hwrng-seeded pool is not labelled HwRng");
    }
    if vt_calls.get() != 1 {
        return TestResult::Fail("virtio draw was not attempted exactly once for the seed");
    }
    if !non_constant(&buf) {
        return TestResult::Fail("virtio-class output is constant");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/csprng",
    csprng_floor_virtio_seeds_when_no_arch_source
);

fn csprng_floor_virtio_not_consulted_when_conditioned_refuses() -> TestResult {
    // The new terminal rule for the conditioned rung: a conditioned
    // source is PRESENT but its draw refuses, and a healthy virtio
    // draw is available. The pool must refuse too — the virtio rung
    // exists only for hardware with no architectural source, not as
    // a route around a refusing one.
    let vt_calls = Cell::new(0usize);
    let mut km = refusing_draw;
    let mut cd = refusing_draw;
    let mut vt = counting_draw(0x5A, &vt_calls);
    let mut state = PoolState::uninit();
    let mut buf = [0u8; 16];
    match fill_pool(
        &mut state,
        SeedDraws {
            seed_grade_present: false,
            conditioned_present: true,
            hwrng_present: true,
            key_material: &mut km,
            conditioned: &mut cd,
            hwrng: &mut vt,
        },
        &mut buf,
    ) {
        Err(CsprngError::EntropyUnavailable) => {}
        Ok(()) => return TestResult::Fail("pool served bytes around a refused conditioned draw"),
    }
    if vt_calls.get() != 0 {
        return TestResult::Fail("virtio draw consulted after conditioned refusal");
    }
    if state.class.is_some() {
        return TestResult::Fail("pool claims a seed class after the conditioned refusal");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/csprng",
    csprng_floor_virtio_not_consulted_when_conditioned_refuses
);

fn csprng_floor_virtio_reseed_stays_virtio() -> TestResult {
    // An HwRng pool reseeds from the hwrng draw only: neither
    // architectural draw is attempted for it (there is no
    // architectural source on the machine that produced it).
    let vt_calls = Cell::new(0usize);
    let km_calls = Cell::new(0usize);
    let cd_calls = Cell::new(0usize);
    let mut km = |buf: &mut [u8; 32]| {
        km_calls.set(km_calls.get() + 1);
        healthy_draw(0x66)(buf)
    };
    let mut cd = |buf: &mut [u8; 32]| {
        cd_calls.set(cd_calls.get() + 1);
        healthy_draw(0x77)(buf)
    };
    let mut vt = counting_draw(0x5A, &vt_calls);
    let mut state = PoolState::uninit();
    let mut buf = [0u8; 16];
    if fill_pool(
        &mut state,
        SeedDraws {
            seed_grade_present: false,
            conditioned_present: false,
            hwrng_present: true,
            key_material: &mut km,
            conditioned: &mut cd,
            hwrng: &mut vt,
        },
        &mut buf,
    )
    .is_err()
    {
        return TestResult::Fail("virtio seed refused");
    }
    state.inner.bytes_since_reseed = RESEED_THRESHOLD;
    if fill_pool(
        &mut state,
        SeedDraws {
            seed_grade_present: false,
            conditioned_present: false,
            hwrng_present: true,
            key_material: &mut km,
            conditioned: &mut cd,
            hwrng: &mut vt,
        },
        &mut buf,
    )
    .is_err()
    {
        return TestResult::Fail("virtio reseed refused");
    }
    if state.class != Some(SeedClass::HwRng) {
        return TestResult::Fail("virtio pool changed class on reseed");
    }
    if vt_calls.get() != 2 {
        return TestResult::Fail("virtio draw was not attempted exactly once per (re)seed");
    }
    if km_calls.get() != 0 || cd_calls.get() != 0 {
        return TestResult::Fail("architectural draw attempted for a virtio pool");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/csprng", csprng_floor_virtio_reseed_stays_virtio);

fn csprng_floor_virtio_refusal_when_device_fails() -> TestResult {
    // Virtio present but its draw fails: the pool refuses, exactly
    // as it would with no source at all.
    let mut km = refusing_draw;
    let mut cd = refusing_draw;
    let mut vt = refusing_draw;
    let mut state = PoolState::uninit();
    let mut buf = [0u8; 16];
    match fill_pool(
        &mut state,
        SeedDraws {
            seed_grade_present: false,
            conditioned_present: false,
            hwrng_present: true,
            key_material: &mut km,
            conditioned: &mut cd,
            hwrng: &mut vt,
        },
        &mut buf,
    ) {
        Err(CsprngError::EntropyUnavailable) => {}
        Ok(()) => return TestResult::Fail("pool served bytes from a failing virtio draw"),
    }
    if state.class.is_some() {
        return TestResult::Fail("pool claims a seed class after the virtio refusal");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/csprng",
    csprng_floor_virtio_refusal_when_device_fails
);

fn csprng_hwrng_sink_installed_and_ready() -> TestResult {
    // init_csprng installs the hardware RNG input as the hwrng core's
    // sink; on a seeded pool a feed reports ready, so the feeder
    // throttles to the reseed interval instead of feeding again.
    init_csprng();
    if !is_seeded() {
        return TestResult::Skip("pool unseeded on this machine");
    }
    if !add_hwgenerator_randomness(&[0x42; 16], 0) {
        return TestResult::Fail("a seeded pool must report ready to the feeder");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/csprng", csprng_hwrng_sink_installed_and_ready);

// ── Native contract: the real surface on the executing machine ───────────────

fn csprng_native_contract() -> TestResult {
    // Whichever class the hardware offers, the observable state
    // must agree with what fills do.
    init_csprng();
    match seed_class() {
        Some(_) => {
            let mut a = [0u8; 32];
            let mut b = [0u8; 32];
            if try_fill(&mut a).is_err() || try_fill(&mut b).is_err() {
                return TestResult::Fail("try_fill refused on a seeded pool");
            }
            if a == b {
                return TestResult::Fail("successive native fills are identical");
            }
            if entropy_avail_bits() != 4096 {
                return TestResult::Fail("seeded pool does not report full entropy_avail");
            }
            if last_entropy_source().is_none() {
                return TestResult::Fail("seeded pool records no entropy source");
            }
            if !is_seeded() || !CSPRNG_SEEDED.load(Ordering::Acquire) {
                return TestResult::Fail("seeded pool does not report seeded");
            }
            TestResult::Pass
        }
        None => {
            let mut buf = [0u8; 16];
            if try_fill(&mut buf).is_ok() {
                return TestResult::Fail("try_fill served bytes from an unseeded pool");
            }
            if entropy_avail_bits() != 0 {
                return TestResult::Fail("unseeded pool reports entropy available");
            }
            if last_entropy_source().is_some() {
                return TestResult::Fail("unseeded pool records an entropy source");
            }
            // The infallible in-kernel fill answers, and says that the
            // bytes are not from the pool.
            let (mut one, mut two) = ([0u8; 16], [0u8; 16]);
            if fill(&mut one) || fill(&mut two) {
                return TestResult::Fail("fill() took an unseeded pool for a seeded one");
            }
            if one == two || one == [0u8; 16] {
                return TestResult::Fail("fill() repeats itself without a seed");
            }
            TestResult::Pass
        }
    }
}
kernel_test_in!("filesystem/csprng", csprng_native_contract);

/// `fill` answers without a seed: every 32 bytes and every call
/// differ, and an answer that is no multiple of 32 is filled to its end.
fn csprng_unseeded_answers_differ() -> TestResult {
    let (mut a, mut b) = ([0u8; 80], [0u8; 80]);
    fill_unseeded(&mut a);
    fill_unseeded(&mut b);
    let mut blocks: alloc::vec::Vec<&[u8]> = a.chunks(16).chain(b.chunks(16)).collect();
    blocks.sort_unstable();
    blocks.dedup();
    if blocks.len() != 10 {
        return TestResult::Fail("an unseeded answer repeats itself");
    }
    if blocks.contains(&&[0u8; 16][..]) {
        return TestResult::Fail("an unseeded answer left part of the buffer unwritten");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/csprng", csprng_unseeded_answers_differ);

/// One request is the ChaCha20 stream of the pool's key from byte 32 on, whatever
/// its length, and the 32 bytes before are the next key: the one it was made
/// with is in the pool no more (`crng_fast_key_erasure`).
fn csprng_every_request_replaces_the_key() -> TestResult {
    let key = [0x42u8; 32];
    let mut expected = [0u8; 192];
    let mut whole = Stream::new(&key);
    whole.fill(&mut expected);
    if expected[..64] == expected[64..128] {
        return TestResult::Fail("the stream repeats a block");
    }
    for len in [1usize, 31, 32, 33, 96, 160] {
        let mut inner = CsprngInner::uninit();
        inner.seed(&key);
        let mut out = [0u8; 160];
        inner.fill(&mut out[..len]);
        if out[..len] != expected[32..32 + len] || out[len..].iter().any(|&b| b != 0) {
            return TestResult::Fail("a request is not the stream of the pool's key");
        }
        if inner.key != expected[..32] || inner.bytes_since_reseed != len {
            return TestResult::Fail("a request did not leave the next key behind");
        }
        let mut next = [0u8; 160];
        inner.fill(&mut next[..len]);
        if len >= 31 && next[..len] == out[..len] {
            return TestResult::Fail("two requests are alike");
        }
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/csprng", csprng_every_request_replaces_the_key);

/// Two pools in the same state part with the first input that one of them takes.
fn csprng_copies_part_with_new_input() -> TestResult {
    let (mut one, mut two) = (CsprngInner::uninit(), CsprngInner::uninit());
    one.seed(&[0x17; 32]);
    two.seed(&[0x17; 32]);
    let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
    one.fill(&mut a);
    two.fill(&mut b);
    if a != b {
        return TestResult::Fail("fixture: the pools were not alike");
    }
    one.mix(&[1; 32]);
    one.fill(&mut a);
    two.fill(&mut b);
    if a == b {
        return TestResult::Fail("new input did not change the output");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/csprng", csprng_copies_part_with_new_input);

/// `crng_reseed_interval`: a second at first, then half the uptime, and a minute
/// once the machine has been up for two.
fn csprng_seed_gets_a_minute_old() -> TestResult {
    const S: u64 = 1_000_000_000;
    let expected = [
        (0, S),
        (S, S),
        (10 * S, 5 * S),
        (119 * S, 119 * S / 2),
        (120 * S, 60 * S),
        (1 << 50, 60 * S),
    ];
    if expected
        .iter()
        .any(|&(uptime, interval)| reseed_interval_ns(uptime) != interval)
    {
        return TestResult::Fail("the reseed interval is not Linux's");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/csprng", csprng_seed_gets_a_minute_old);

/// Every processor answers from a key of its own. It takes a new one from the
/// pool after a seed and after a slice of output, and only then does the pool's
/// key change (`crng_make_state`).
fn csprng_processors_have_keys_of_their_own() -> TestResult {
    let pool = SharedRegistryLock::new(PoolState::uninit());
    let generation = AtomicU64::new(1);
    pool.lock().install(&[0x21; 32], SeedClass::SeedGrade);
    let (mut one, mut two) = (CpuCrng::new(), CpuCrng::new());
    let ask = |crng: &mut CpuCrng, len: usize| {
        let mut out = [0u8; 32];
        let (mut stream, renewed) = crng.draw(&pool, &generation, len);
        stream.fill(&mut out);
        (out, renewed, pool.lock().inner.key)
    };
    let (a, renewed_a, key_a) = ask(&mut one, 32);
    let (b, renewed_b, key_b) = ask(&mut two, 32);
    if !renewed_a || !renewed_b || a == b || key_a == key_b {
        return TestResult::Fail("two processors do not have keys of their own");
    }
    let (c, renewed, key) = ask(&mut one, RESEED_RETRY_SLICE);
    if renewed || c == a || key != key_b {
        return TestResult::Fail("a request with a fresh key went to the pool");
    }
    if !ask(&mut one, 32).1 || pool.lock().inner.bytes_since_reseed < RESEED_RETRY_SLICE {
        return TestResult::Fail("a slice of output did not count towards the next seed");
    }
    pool.lock().install(&[0x22; 32], SeedClass::SeedGrade);
    generation.store(2, Ordering::Release);
    if !ask(&mut one, 32).1 || !ask(&mut two, 32).1 || ask(&mut two, 32).1 {
        return TestResult::Fail("a new seed did not reach every processor once");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/csprng",
    csprng_processors_have_keys_of_their_own
);

/// A reseed on demand works on a seeded pool only, and leaves its class alone.
fn csprng_reseed_on_demand() -> TestResult {
    init_csprng();
    let class = seed_class();
    if reseed().is_ok() != class.is_some() || seed_class() != class {
        return TestResult::Fail("reseed on demand disagrees with the state of the pool");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/csprng", csprng_reseed_on_demand);

/// A copied machine's pool keeps its class when it is seeded again, and whoever
/// asked to be told is told.
fn csprng_seeds_a_copied_machine_again() -> TestResult {
    use core::sync::atomic::AtomicU32;
    static TOLD: AtomicU32 = AtomicU32::new(0);
    fn tell() {
        TOLD.fetch_add(1, Ordering::Relaxed);
    }
    TOLD.store(0, Ordering::Relaxed);
    init_csprng();
    let class = seed_class();
    register_vmfork_notifier(tell);
    add_vmfork_randomness(&[0x6e; 16]);
    unregister_vmfork_notifier(tell);
    if TOLD.load(Ordering::Relaxed) != 1 {
        return TestResult::Fail("a notifier was not called once");
    }
    if seed_class() != class {
        return TestResult::Fail("a machine's ID changed the class of its pool");
    }
    add_vmfork_randomness(&[0x6f; 16]);
    if TOLD.load(Ordering::Relaxed) != 1 {
        return TestResult::Fail("a notifier that was taken out was called");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/csprng", csprng_seeds_a_copied_machine_again);

/// Going to sleep and waking up go into the pool's input, and neither changes
/// the class of the pool.
fn csprng_takes_in_a_sleep() -> TestResult {
    init_csprng();
    let class = seed_class();
    for resumed in [false, true] {
        let before = hwrng_input::digest();
        let from = narf_console::klog::next_seq();
        pm_notification(resumed);
        let log = narf_console::klog::text_since(from);
        let line = b"random: crng reseeded on system resumption\n";
        if resumed && is_seeded() && !log.windows(line.len()).any(|w| w == line) {
            return TestResult::Fail("the seed after a sleep is not in the kernel log");
        }
        if hwrng_input::digest() == before || seed_class() != class {
            return TestResult::Fail(
                "a sleep did not reach the pool's input, or changed its class",
            );
        }
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/csprng", csprng_takes_in_a_sleep);

/// The first seed queues the work item for the next one, also when a request
/// brings it.
fn csprng_first_seed_queues_the_next() -> TestResult {
    init_csprng();
    // A hardware RNG device's seed is used up, and the next one takes a while.
    if matches!(seed_class(), None | Some(SeedClass::HwRng)) {
        return TestResult::Pass;
    }
    workqueue::cancel_delayed_work(&NEXT_RESEED);
    __test_unseed();
    if try_fill(&mut [0u8; 16]).is_err() {
        return TestResult::Fail("a pool that was seeded before got no seed");
    }
    if !NEXT_RESEED.is_pending() {
        return TestResult::Fail("the first seed did not queue the work item");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/csprng", csprng_first_seed_queues_the_next);

/// What is written to `/dev/random` goes into the input of the next seed.
fn csprng_takes_in_what_is_written() -> TestResult {
    let before = hwrng_input::digest();
    add_uncredited(&[0x5a; 600]);
    if hwrng_input::digest() == before {
        return TestResult::Fail("written bytes did not reach the input");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/csprng", csprng_takes_in_what_is_written);
