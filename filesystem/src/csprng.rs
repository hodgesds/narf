// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! ChaCha20-based CSPRNG for `/dev/random` and `/dev/urandom`.
//!
//! Replaces the non-cryptographic Park-Miller LCG that Wave-13 and
//! Wave-35 audits flagged as a security gap.
//!
//! # Design
//!
//! The pool is one 256-bit ChaCha20 key, and every processor has a key of its
//! own that is drawn from it after each seed ([`CpuCrng`], Linux
//! `crng_make_state`). Every request takes a block of its processor's key stream
//! under that key's lock: its first half is the next key, and the rest, with the
//! blocks that follow, is what the request gets, made after the lock is dropped
//! ([`Stream`]). So the lock is held for one block whatever the size of the
//! request, and what is left in memory after it says nothing about its bytes or
//! earlier ones (Linux `crng_fast_key_erasure`).
//!
//! The pool is seeded from hardware entropy through `narf-crypto`'s
//! entropy surface — the tree has exactly one entropy truth, and it is
//! not probed privately here (issue #1026). It is seeded again after a
//! minute, sooner in the first two minutes (`crng_reseed_interval`), and after
//! `RESEED_THRESHOLD` bytes; on each reseed another 32 bytes of hardware
//! entropy are mixed in via XOR into the key. A work item reseeds on time, as
//! Linux's does; a request that comes when the seed is too old does it itself.
//!
//! # Seed discipline — the floor (issue #1026)
//!
//! This module used to gather its own entropy: RDSEED → RDRAND →
//! cycle-counter TSC on x86_64, RNDRRS → RNDR → TSC on aarch64. The
//! cycle-counter tail was a silent security downgrade: on a machine
//! (or VM) without the RNG instructions, every userspace key — SSH/TLS
//! keys, tokens, nonces — drew from a predictable source, with one
//! warning log line as the only signal. The TSC gather is **deleted**;
//! no path in this module can seed the pool from a timing counter.
//!
//! A seed is now drawn by a three-class ladder — two architectural
//! rungs over `narf-crypto`, plus a host-provided rung for hardware
//! with no architectural source at all (issue #1074):
//!
//! 1. **Seed-grade** — `narf_crypto::try_fill_key_material`: RDSEED on
//!    x86_64, RNDR/RNDRRS on aarch64, every released byte covered by
//!    the SP 800-90B health tests of issue #996, fail-closed. This is
//!    the only class that can seed the pool when a seed-grade source
//!    is present: if the key-material surface refuses (source starved
//!    or health-latched off), the pool refuses too. The weaker draws
//!    are never consulted as a route around the health latch — on
//!    aarch64 the conditioned draw uses the very same instructions.
//! 2. **Conditioned** (x86_64 only) — when no seed-grade source exists
//!    but RDRAND does, the pool seeds through the protocol adapter
//!    `narf_crypto::try_fill_random_bytes`. RDRAND is a conditioned
//!    DRBG output, not an entropy source (crypto specification §6),
//!    and the crypto specification's own protocol adapter trusts it
//!    for protocol secrets (§3.2); the pool accepts it as a degraded
//!    class rather than bricking userspace randomness on RDRAND-only
//!    hardware. The class is never silent: it is recorded in
//!    [`seed_class`], announced on the kernel log when installed, and
//!    printed by the boot console line.
//! 3. **HwRng** — when no architectural source exists at all, the
//!    pool seeds from the hardware RNG input
//!    ([`add_hwgenerator_randomness`]) once the hwrng core's feeder
//!    has credited 256 bits from the current device source
//!    (virtio-rng, a TPM, the SMCCC TRNG, an SoC RNG block; see
//!    `narf_crypto::hwrng`). This is a degraded class with a
//!    different trust story from either architectural rung: a device
//!    (for virtio-rng, the host) is in the entropy path, so the class
//!    is explicitly labelled everywhere the other classes are —
//!    [`seed_class`], the kernel log, the boot console line — and it
//!    is never permitted to seed key generation, which stays
//!    seed-grade-only. A present-but-refusing higher rung is
//!    terminal, exactly as for seed-grade: the hwrng input is never
//!    consulted to route around a starved or latched architectural
//!    source. It exists only for hardware with no architectural
//!    source, and only once a source has fed enough — the feed that
//!    reaches 256 credited bits seeds the pool, and [`try_fill`]
//!    re-attempts seeding while unseeded. On every other machine the
//!    hardware RNG input rides along with each hardware (re)seed,
//!    uncredited, as device timings do.
//!
//! When no class is available the pool **stays unseeded** and
//! every cryptographic fill refuses (see "Blocking semantics"). A
//! failed *reseed* is different: the pool keeps serving from its
//! existing, properly seeded key — output never degrades — and the
//! failure is counted (see `PoolState::reseed_failures`) and retried
//! after a further slice of output.
//!
//! # Blocking semantics
//!
//! [`try_fill`] is the cryptographic fill. While the pool is unseeded
//! it returns `Err(CsprngError::EntropyUnavailable)`, and the ABI
//! consumers translate that to Linux's not-ready signal:
//!
//! - `getrandom(2)` returns `-EAGAIN`. Linux would park a blocking
//!   call until the CRNG initialises and `-EAGAIN` only a
//!   `GRND_NONBLOCK` one; NARF syscall handlers have no readiness
//!   source to park on, so both take `-EAGAIN` (the same failure mode
//!   the compat read paths use). `GRND_INSECURE` waives the wait, as in
//!   Linux: it is served by [`fill`], while unseeded without a seed.
//!   On any machine with a hardware RNG the pool seeds at
//!   `Stage::Subsys` init, long before userspace runs, so the refusal
//!   window is "hardware with no RNG source", not "early boot".
//! - `/dev/random` and `/dev/urandom` reads fail with
//!   `FsError::WouldBlock` (`EAGAIN`), and `RNDGETENTCNT` plus
//!   `/proc/sys/kernel/random/entropy_avail` report the real pool
//!   state via [`entropy_avail_bits`] — 0 while unseeded — so
//!   userspace can observe readiness instead of guessing.
//!
//! `/dev/random` and `/dev/urandom` are **identical** post-5.18 Linux
//! semantics: both deliver CSPRNG bytes; neither blocks once the pool
//! is seeded.
//!
//! [`fill`] always answers, as Linux's `get_random_bytes` does before
//! `crng_ready()`: it draws from the pool and, only while that refuses,
//! from an uncredited hash chain beside it, which leaves the pool
//! unseeded. It says which of the two it was, so that the network stack,
//! which draws through it, makes no key of the second kind and keeps no
//! hash secret of that kind once the pool is seeded. It also serves
//! identifiers (`/proc/sys/kernel/random/uuid` and `boot_id`).
//!
//! # Thread safety
//!
//! The global pool and the key of each processor have an `SharedRegistryLock`; the
//! pool's is taken inside a processor's, never the other way round. Each `fill`
//! call locks, takes a key, and unlocks before it generates bytes.
//! Entropy draws (which may spin in the RDSEED bounded-retry loop, and
//! run the 90B startup test on first use) are performed with the pool
//! lock **dropped**, exactly as the previous gather path did. This is
//! safe from IRQ context because ChaCha20 is pure computation.
//!
//! # Linux refs
//!
//! - `linux/drivers/char/random.c::crng_fast_key_erasure` — output path
//! - `linux/drivers/char/random.c::crng_reseed` — reseed discipline
//! - `linux/drivers/char/random.c::crng_reseed_interval` — when it is due
//! - `linux/lib/crypto/chacha20.c` — ChaCha20 block function
//!
//! GPL-2.0-or-later — NARF is GPL-2.0-or-later as of 2026-05-20.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};

use narf_lib::sync::SharedRegistryLock;
use narf_scheduler::workqueue::{self, DelayedWork, WorkFn, WorkRef};
use zeroize::Zeroize;

// ── Reseed threshold ─────────────────────────────────────────────────────────
//
// Linux reseeds on time alone (`reseed_interval_ns`). NARF does so after 1 MiB
// of output as well.
const RESEED_THRESHOLD: usize = 1024 * 1024; // 1 MiB

/// After a failed reseed the pool keeps serving from its current key
/// and does not retry until this much further output has been drawn —
/// a starved or latched source must not turn every fill into a
/// bounded-retry spin, but a transient failure must not brick
/// reseeding for the rest of the boot either.
const RESEED_RETRY_SLICE: usize = RESEED_THRESHOLD / 8;

// ── ChaCha20 constants ───────────────────────────────────────────────────────

/// "expand 32-byte k" — RFC 8439 §2.3
const SIGMA: [u32; 4] = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574];

// ── Inner CSPRNG state ───────────────────────────────────────────────────────

struct CsprngInner {
    /// The key of the next request's stream. No output was made with it yet.
    key: [u8; 32],
    /// Bytes handed out since the last (re)seed.
    bytes_since_reseed: usize,
}

impl CsprngInner {
    /// Construct an un-seeded inner state.  `seed` must be called before
    /// any `draw` call produces meaningful output.
    const fn uninit() -> Self {
        Self {
            key: [0u8; 32],
            bytes_since_reseed: 0,
        }
    }

    /// (Re)seed from a 32-byte entropy buffer: XOR it into the key (same
    /// discipline as Linux's `crng_reseed` — mix, don't replace). Every request
    /// leaves a new key behind, so a source that momentarily returns zeros
    /// repeats nothing.
    fn seed(&mut self, entropy: &[u8; 32]) {
        self.mix(entropy);
        self.bytes_since_reseed = 0;
    }

    /// XOR `input` into the key, which is no reseed.
    fn mix(&mut self, input: &[u8; 32]) {
        for (k, &e) in self.key.iter_mut().zip(input.iter()) {
            *k ^= e;
        }
    }

    /// `crng_fast_key_erasure`: the stream for a request of `len` bytes. The key
    /// it runs on is gone from the pool afterwards.
    fn draw(&mut self, len: usize) -> Stream {
        let mut stream = Stream::new(&self.key);
        stream.next_block();
        self.key.copy_from_slice(&stream.block[..32]);
        stream.block[..32].fill(0);
        stream.pos = 32;
        self.bytes_since_reseed = self.bytes_since_reseed.saturating_add(len);
        stream
    }

    /// Fill `buf` with CSPRNG bytes.
    fn fill(&mut self, buf: &mut [u8]) {
        self.draw(buf.len()).fill(buf);
    }

    /// True iff the pool needs a reseed.
    fn needs_reseed(&self) -> bool {
        self.bytes_since_reseed >= RESEED_THRESHOLD
    }
}

/// The ChaCha20 stream one request is answered from. Wiped when it is done.
struct Stream {
    /// [constants(4), key(8), counter_lo, counter_hi, nonce(2)], the nonce 0:
    /// no key is used twice.
    state: [u32; 16],
    block: [u8; 64],
    /// How many bytes of `block` are used up.
    pos: usize,
}

impl Stream {
    fn new(key: &[u8; 32]) -> Self {
        let mut state = [0u32; 16];
        state[..4].copy_from_slice(&SIGMA);
        for (word, bytes) in state[4..12].iter_mut().zip(key.chunks_exact(4)) {
            *word = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        }
        Self {
            state,
            block: [0; 64],
            pos: 64,
        }
    }

    fn next_block(&mut self) {
        chacha20_block(&self.state, &mut self.block);
        self.pos = 0;
        let (low, carry) = self.state[12].overflowing_add(1);
        self.state[12] = low;
        self.state[13] = self.state[13].wrapping_add(u32::from(carry));
    }

    fn fill(&mut self, mut buf: &mut [u8]) {
        while !buf.is_empty() {
            if self.pos == 64 {
                self.next_block();
            }
            let count = buf.len().min(64 - self.pos);
            let (now, later) = buf.split_at_mut(count);
            now.copy_from_slice(&self.block[self.pos..self.pos + count]);
            self.pos += count;
            buf = later;
        }
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        self.state.zeroize();
        self.block.zeroize();
    }
}

// ── ChaCha20 block function ──────────────────────────────────────────────────
//
// Cleanroom implementation from RFC 8439. This remains a private copy
// rather than a re-export from narf-crypto: the pool is a persistent
// key that every request replaces, with XOR-mix reseeding — a different
// state model from narf-crypto's fresh-seed-per-fill streams — and
// coupling the pool's state semantics to that API would blur both.
// The algorithm is identical to narf_crypto::chacha20::chacha20_block,
// verified by the same RFC 8439 test vectors in Wave 31.
//
// Reference: https://datatracker.ietf.org/doc/html/rfc8439#section-2.3

#[inline(always)]
fn qr(a: &mut u32, b: &mut u32, c: &mut u32, d: &mut u32) {
    *a = a.wrapping_add(*b);
    *d ^= *a;
    *d = d.rotate_left(16);
    *c = c.wrapping_add(*d);
    *b ^= *c;
    *b = b.rotate_left(12);
    *a = a.wrapping_add(*b);
    *d ^= *a;
    *d = d.rotate_left(8);
    *c = c.wrapping_add(*d);
    *b ^= *c;
    *b = b.rotate_left(7);
}

fn chacha20_block(state: &[u32; 16], out: &mut [u8; 64]) {
    let mut x = *state;
    for _ in 0..10 {
        // Column rounds.
        let (mut a, mut b, mut c, mut d) = (x[0], x[4], x[8], x[12]);
        qr(&mut a, &mut b, &mut c, &mut d);
        x[0] = a;
        x[4] = b;
        x[8] = c;
        x[12] = d;
        let (mut a, mut b, mut c, mut d) = (x[1], x[5], x[9], x[13]);
        qr(&mut a, &mut b, &mut c, &mut d);
        x[1] = a;
        x[5] = b;
        x[9] = c;
        x[13] = d;
        let (mut a, mut b, mut c, mut d) = (x[2], x[6], x[10], x[14]);
        qr(&mut a, &mut b, &mut c, &mut d);
        x[2] = a;
        x[6] = b;
        x[10] = c;
        x[14] = d;
        let (mut a, mut b, mut c, mut d) = (x[3], x[7], x[11], x[15]);
        qr(&mut a, &mut b, &mut c, &mut d);
        x[3] = a;
        x[7] = b;
        x[11] = c;
        x[15] = d;
        // Diagonal rounds.
        let (mut a, mut b, mut c, mut d) = (x[0], x[5], x[10], x[15]);
        qr(&mut a, &mut b, &mut c, &mut d);
        x[0] = a;
        x[5] = b;
        x[10] = c;
        x[15] = d;
        let (mut a, mut b, mut c, mut d) = (x[1], x[6], x[11], x[12]);
        qr(&mut a, &mut b, &mut c, &mut d);
        x[1] = a;
        x[6] = b;
        x[11] = c;
        x[12] = d;
        let (mut a, mut b, mut c, mut d) = (x[2], x[7], x[8], x[13]);
        qr(&mut a, &mut b, &mut c, &mut d);
        x[2] = a;
        x[7] = b;
        x[8] = c;
        x[13] = d;
        let (mut a, mut b, mut c, mut d) = (x[3], x[4], x[9], x[14]);
        qr(&mut a, &mut b, &mut c, &mut d);
        x[3] = a;
        x[4] = b;
        x[9] = c;
        x[14] = d;
    }
    for i in 0..16 {
        let val = x[i].wrapping_add(state[i]);
        out[i * 4..(i + 1) * 4].copy_from_slice(&val.to_le_bytes());
    }
    // The rounds can be undone, down to the key (`chacha_zeroize_state`).
    x.zeroize();
}

// ── Seed classes and the draw discipline ─────────────────────────────────────

/// The class of entropy the pool was seeded from.
///
/// The class is part of the pool's observable state ([`seed_class`]):
/// degradation is a fact userspace tooling and operators can query,
/// never a silent property of the bytes served.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SeedClass {
    /// Seeded from the seed-grade architectural source through
    /// `narf_crypto::try_fill_key_material` — RDSEED on x86_64,
    /// RNDR/RNDRRS on aarch64 — under the SP 800-90B health discipline
    /// of issue #996. The only class permitted to seed key generation
    /// anywhere in the tree.
    SeedGrade,
    /// x86_64 only: no seed-grade source exists, so the pool seeded
    /// from RDRAND through the protocol adapter
    /// `narf_crypto::try_fill_random_bytes`. RDRAND output is
    /// conditioned (crypto specification §6), not raw entropy; the
    /// class exists so RDRAND-only hardware still gets a real CSPRNG
    /// instead of a predictable one, and it is announced — kernel log
    /// at install, boot console line, and this queryable state — every
    /// time. A `SeedGrade` pool can never become `Conditioned`, and a
    /// `Conditioned` pool never claims to be `SeedGrade`.
    Conditioned,
    /// No architectural source exists, so the pool seeded from the
    /// hardware RNG input: 256 bits credited by the hwrng core's
    /// feeder from a device source (virtio-rng, VirtIO 1.2 §5.4,
    /// issue #1074; a TPM; the SMCCC TRNG; an SoC RNG block). A
    /// device — for virtio-rng, the host — is in the entropy path, so
    /// the class is announced — kernel log at install, boot console
    /// line, and this queryable state — every time, and it is never
    /// permitted to seed key generation. A higher-class pool never
    /// downgrades to `HwRng`, and an `HwRng` pool never claims to be
    /// architectural.
    HwRng,
}

/// The pool could not produce bytes: it is unseeded and no seed could
/// be drawn (no hardware source, or the source starved, or the 90B
/// health tests latched it off). ABI consumers map this to `EAGAIN`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CsprngError {
    /// No seed-grade, conditioned, or hardware-RNG entropy is
    /// available.
    EntropyUnavailable,
}

/// Whether the seed-grade architectural source is present on this CPU:
/// RDSEED on x86_64, the FEAT_RNG instructions (RNDR/RNDRRS) on
/// aarch64. Probed from the same `narf-arch` feature surface the
/// crypto crate's key-material path consults — presence only; the
/// seed-grade *trust* decision (startup test, continuous health
/// tests, latching) lives in `narf-crypto` and is not duplicated here.
fn seed_grade_present() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        // SAFETY: CPUID is legal at CPL=0 for any leaf, and unsupported
        // leaves return zeros rather than faulting (the arch cpuid
        // contract); this probe runs in kernel context only.
        unsafe { narf_arch::x86_64::cpuid::Features::probe() }.rdseed
    }
    #[cfg(target_arch = "aarch64")]
    {
        narf_arch::aarch64::rndr::supported()
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        false
    }
}

/// Whether the conditioned architectural source is present. Only
/// x86_64 has one distinct from its seed-grade source: RDRAND. On
/// aarch64 the protocol adapter draws RNDR/RNDRRS themselves, so
/// there is no separate conditioned class to fall back to.
fn conditioned_present() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        // SAFETY: as for `seed_grade_present` — CPUID at CPL=0, kernel
        // context only.
        unsafe { narf_arch::x86_64::cpuid::Features::probe() }.rdrand
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

/// Draw one 32-byte seed under the class discipline.
///
/// - `current == Some(class)`: a reseed. The draw uses the SAME class
///   the pool was seeded with — reseeds preserve class and can never
///   downgrade (a seed-grade pool whose RDSEED latched off refuses
///   the reseed rather than quietly continuing on RDRAND).
/// - `current == None`: an initial seed. Seed-grade wins whenever it
///   is present, and its refusal is terminal: when a seed-grade
///   source exists but `try_fill_key_material` refuses (starved or
///   health-latched), the conditioned draw is NOT consulted — on
///   aarch64 it would draw the same latched instructions without the
///   health tests, and on x86_64 routing around a latched-off RDSEED
///   with RDRAND would defeat the latch. Only when no seed-grade
///   source exists at all may the conditioned draw seed the pool.
///   Only when no architectural source exists at all may the
///   hardware RNG input seed the pool (issue #1074), as the labelled
///   `HwRng` class — never as a route around a refusing higher rung.
fn obtain_seed(
    draws: SeedDraws<'_>,
    current: Option<SeedClass>,
) -> Result<([u8; 32], SeedClass), CsprngError> {
    let mut seed = [0u8; 32];
    let class = match current {
        Some(SeedClass::SeedGrade) => {
            (draws.key_material)(&mut seed)?;
            SeedClass::SeedGrade
        }
        Some(SeedClass::Conditioned) => {
            (draws.conditioned)(&mut seed)?;
            SeedClass::Conditioned
        }
        Some(SeedClass::HwRng) => {
            (draws.hwrng)(&mut seed)?;
            SeedClass::HwRng
        }
        None => {
            if draws.seed_grade_present {
                (draws.key_material)(&mut seed)?;
                SeedClass::SeedGrade
            } else if draws.conditioned_present {
                (draws.conditioned)(&mut seed)?;
                SeedClass::Conditioned
            } else if draws.hwrng_present {
                (draws.hwrng)(&mut seed)?;
                SeedClass::HwRng
            } else {
                return Err(CsprngError::EntropyUnavailable);
            }
        }
    };
    Ok((seed, class))
}

/// Best-effort wipe of a local seed buffer once it has been installed
/// into the pool (volatile writes so the compiler cannot elide them).
fn wipe(seed: &mut [u8; 32]) {
    for byte in seed.iter_mut() {
        // SAFETY: `byte` points into the caller's live `[u8; 32]`
        // array; a volatile byte write to it is valid and cannot
        // race (the array is stack-local to the seed path).
        unsafe { core::ptr::write_volatile(byte, 0) };
    }
    core::sync::atomic::compiler_fence(Ordering::SeqCst);
}

/// The draws a seed attempt may consult, bundled so the seed path
/// stays under clippy's argument-count limit. Presence is separate
/// from the draw itself: a present-but-refusing source is terminal,
/// and an absent source's draw is never consulted.
struct SeedDraws<'a> {
    seed_grade_present: bool,
    conditioned_present: bool,
    hwrng_present: bool,
    key_material: &'a mut dyn FnMut(&mut [u8; 32]) -> Result<(), CsprngError>,
    conditioned: &'a mut dyn FnMut(&mut [u8; 32]) -> Result<(), CsprngError>,
    hwrng: &'a mut dyn FnMut(&mut [u8; 32]) -> Result<(), CsprngError>,
}

// ── Pool state ───────────────────────────────────────────────────────────────

/// The userspace CSPRNG pool: the ChaCha20 stream plus the seed-class
/// bookkeeping the floor discipline needs.
struct PoolState {
    inner: CsprngInner,
    /// Class of the installed seed; `None` while the pool has never
    /// been seeded this boot.
    class: Option<SeedClass>,
    /// Reseed draws that failed since the last successful (re)seed.
    /// Non-zero means "serving from an older key than the reseed
    /// schedule wants" — counted, never silent (the first failure is
    /// also kernel-logged).
    reseed_failures: u32,
    /// `inner.bytes_since_reseed` value at which a failed reseed may
    /// be retried.
    reseed_blocked_until: usize,
}

/// `crng_reseed_interval`: how old a seed may get `uptime_ns` after boot. A
/// minute, but at first a second and then half the uptime.
fn reseed_interval_ns(uptime_ns: u64) -> u64 {
    const SECOND: u64 = 1_000_000_000;
    const INTERVAL: u64 = 60 * SECOND;
    if uptime_ns >= 2 * INTERVAL {
        INTERVAL
    } else {
        (uptime_ns / 2).max(SECOND)
    }
}

impl PoolState {
    const fn uninit() -> Self {
        Self {
            inner: CsprngInner::uninit(),
            class: None,
            reseed_failures: 0,
            reseed_blocked_until: 0,
        }
    }

    /// A reseed is due when the byte threshold is reached and a
    /// previously failed attempt's retry slice has elapsed.
    fn reseed_due(&self) -> bool {
        self.inner.needs_reseed() && self.inner.bytes_since_reseed >= self.reseed_blocked_until
    }

    /// Install a freshly drawn seed (initial seed or reseed mix).
    fn install(&mut self, seed: &[u8; 32], class: SeedClass) {
        self.inner.seed(seed);
        self.class = Some(class);
        self.reseed_failures = 0;
        self.reseed_blocked_until = 0;
    }

    /// Record a failed reseed draw against a live pool: the pool
    /// keeps serving from its existing key, and the next attempt is
    /// deferred by one retry slice.
    fn note_reseed_failure(&mut self) {
        self.reseed_failures = self.reseed_failures.saturating_add(1);
        self.reseed_blocked_until = self
            .inner
            .bytes_since_reseed
            .saturating_add(RESEED_RETRY_SLICE);
    }
}

/// Seed (or reseed) a pool from scripted draws — the deterministic
/// seam the source-selection fixtures drive. Returns the pool's class
/// after the attempt. A failed draw against an already-seeded pool is
/// NOT an error: the pool keeps its class and its key, the failure is
/// counted, and `Ok(class)` reports that the pool remains serviceable.
/// A failed draw against an unseeded pool is `Err`.
fn seed_pool(state: &mut PoolState, draws: SeedDraws<'_>) -> Result<SeedClass, CsprngError> {
    match obtain_seed(draws, state.class) {
        Ok((mut seed, class)) => {
            state.install(&seed, class);
            wipe(&mut seed);
            Ok(class)
        }
        Err(e) => match state.class {
            Some(class) => {
                state.note_reseed_failure();
                Ok(class)
            }
            None => Err(e),
        },
    }
}

/// Fill `buf` from a pool, seeding/reseeding from scripted draws as
/// needed. Mirrors the global [`try_fill`] discipline but for the age of the
/// seed.
fn fill_pool(
    state: &mut PoolState,
    draws: SeedDraws<'_>,
    buf: &mut [u8],
) -> Result<(), CsprngError> {
    if buf.is_empty() {
        return Ok(());
    }
    if state.class.is_none() || state.reseed_due() {
        seed_pool(state, draws)?;
    }
    state.inner.fill(buf);
    Ok(())
}

// ── Global pool ──────────────────────────────────────────────────────────────

static POOL: SharedRegistryLock<PoolState> = SharedRegistryLock::new(PoolState::uninit());

/// `base_crng.generation`: another number whenever something went into the
/// pool's key. Changed under the pool's lock.
static GENERATION: AtomicU64 = AtomicU64::new(1);

/// When the next seed is due.
static RESEED_AT_NS: AtomicU64 = AtomicU64::new(0);

/// `crngs`: the key of one processor.
struct CpuCrng {
    inner: CsprngInner,
    /// The [`GENERATION`] of the pool that the key is from; 0 for none.
    generation: u64,
}

impl CpuCrng {
    const fn new() -> Self {
        Self {
            inner: CsprngInner::uninit(),
            generation: 0,
        }
    }

    /// `crng_make_state`: the stream for a request of `len` bytes. The key is
    /// drawn from `pool` first when that was seeded since, and after a slice of
    /// output, which then counts towards the pool's next seed. Also returns
    /// whether it was.
    fn draw(
        &mut self,
        pool: &SharedRegistryLock<PoolState>,
        generation: &AtomicU64,
        len: usize,
    ) -> (Stream, bool) {
        let drawn = self.inner.bytes_since_reseed;
        let renew =
            self.generation != generation.load(Ordering::Acquire) || drawn >= RESEED_RETRY_SLICE;
        if renew {
            let mut key = [0u8; 32];
            {
                let mut pool = pool.lock();
                pool.inner.bytes_since_reseed = pool.inner.bytes_since_reseed.saturating_add(drawn);
                pool.inner.fill(&mut key);
                self.generation = generation.load(Ordering::Acquire);
            }
            self.inner.seed(&key);
            wipe(&mut key);
        }
        (self.inner.draw(len), renew)
    }
}

/// On a cache line of its own.
#[repr(align(64))]
struct CpuSlot(SharedRegistryLock<CpuCrng>);

/// Processors beyond this many share the slots.
const CPU_SLOTS: usize = 64;

static CPU_CRNGS: [CpuSlot; CPU_SLOTS] =
    [const { CpuSlot(SharedRegistryLock::new(CpuCrng::new())) }; CPU_SLOTS];

/// `next_reseed`.
///
/// Built-in domain scoping (#4011 S4): the reseed work declares
/// KEYS, with dm-crypt key handling. Audit: it draws seed material
/// through the crypto pool's own closures (hardware RNG input is
/// the feeder's credited bytes, no device conversation on this
/// path), installs it in the FRAME-heap pool and re-arms; no
/// driver, module or BPF callback, no foreign tagged heap or
/// private slot, and it does not sleep.
static NEXT_RESEED: DelayedWork = DelayedWork::new_in_domain(
    WorkFn::Sync(reseed_work),
    false,
    narf_lib::id::DomainId::KEYS,
);

fn reseed_work(_: WorkRef) {
    if is_seeded() && seed_is_old() {
        let _ = global_seed_attempt();
    }
    schedule_reseed();
}

/// Have the work item seed the pool when that is due. The first seed starts
/// it; after that it queues itself.
#[cold]
fn schedule_reseed() {
    const SECOND: u64 = 1_000_000_000;
    if !is_seeded() {
        return;
    }
    let now = narf_time::monotonic_ns();
    let wait = match RESEED_AT_NS.load(Ordering::Relaxed).saturating_sub(now) {
        // Due, but the hardware RNG has not fed enough for it: look again
        // later. A request may come first.
        0 => reseed_interval_ns(now),
        left => left.max(SECOND),
    };
    // SAFETY: the delayed work is a static.
    unsafe {
        workqueue::queue_delayed_work(
            workqueue::system_unbound_wq(),
            &NEXT_RESEED,
            narf_time::timer::ns_to_jiffies(wait),
        )
    };
}

/// The pool was seeded, or a seed that was due failed: the next one is due when
/// this one is old.
fn seed_from_now() {
    let now = narf_time::monotonic_ns();
    RESEED_AT_NS.store(
        now.saturating_add(reseed_interval_ns(now)),
        Ordering::Relaxed,
    );
}

/// `true` after the pool's first seed; part of filesystem's public
/// contract (kernel-test assertions read it directly). The pool never
/// un-seeds: once set, the flag stays set for the boot.
pub static CSPRNG_SEEDED: AtomicBool = AtomicBool::new(false);

/// Encoding of the pool's [`SeedClass`] for lock-free readers:
/// 0 = unseeded, 1 = seed-grade, 2 = conditioned, 3 = hardware RNG.
static SEED_CLASS_CODE: AtomicU8 = AtomicU8::new(0);

/// One-shot guard for the unseeded-refusal kernel-log line: the
/// refusal is logged once per boot (plus once after each successful
/// seed that a later latch could follow), not once per failed fill.
static REFUSAL_LOGGED: AtomicBool = AtomicBool::new(false);

/// One-shot guard for the reseed-failure kernel-log line.
static RESEED_FAILURE_LOGGED: AtomicBool = AtomicBool::new(false);

// ── Entropy source tracking ──────────────────────────────────────────────────

/// Which hardware entropy instruction the pool's seed class draws
/// from — retained for boot diagnostics and kernel tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntropySource {
    /// x86_64 RDSEED instruction.
    Rdseed,
    /// x86_64 RDRAND instruction.
    Rdrand,
    /// aarch64 FEAT_RNG RNDRRS instruction.
    Rndrrs,
    /// aarch64 FEAT_RNG RNDR instruction.
    Rndr,
    /// A hardware RNG device through the hwrng core (virtio-rng, a
    /// TPM, the SMCCC TRNG, an SoC RNG block). Not an architectural
    /// instruction: a device is in the entropy path.
    HwRng,
}

/// Atomic encoding of the last entropy source used (255 = none yet).
static LAST_SOURCE: AtomicU8 = AtomicU8::new(255);

/// The instruction a seed class draws on this architecture. The
/// crypto surface deliberately does not say WHICH of RNDR/RNDRRS a
/// draw used, so the seed-grade class records `Rndrrs` on aarch64 —
/// the reseeding variant #996 prefers — as representative.
fn source_of(class: SeedClass) -> EntropySource {
    match class {
        SeedClass::SeedGrade => {
            if cfg!(target_arch = "x86_64") {
                EntropySource::Rdseed
            } else {
                EntropySource::Rndrrs
            }
        }
        SeedClass::Conditioned => EntropySource::Rdrand,
        SeedClass::HwRng => EntropySource::HwRng,
    }
}

fn record_source(src: EntropySource) {
    let val: u8 = match src {
        EntropySource::Rdseed => 0,
        EntropySource::Rdrand => 1,
        EntropySource::Rndrrs => 2,
        EntropySource::Rndr => 3,
        EntropySource::HwRng => 4,
    };
    LAST_SOURCE.store(val, Ordering::Release);
}

/// The entropy source the pool's seed came from, or `None` if the
/// pool has not been seeded yet this boot.
pub fn last_entropy_source() -> Option<EntropySource> {
    match LAST_SOURCE.load(Ordering::Acquire) {
        0 => Some(EntropySource::Rdseed),
        1 => Some(EntropySource::Rdrand),
        2 => Some(EntropySource::Rndrrs),
        3 => Some(EntropySource::Rndr),
        4 => Some(EntropySource::HwRng),
        _ => None,
    }
}

// ── Public API ───────────────────────────────────────────────────────────────

/// Whether the pool has been seeded this boot.
pub fn is_seeded() -> bool {
    CSPRNG_SEEDED.load(Ordering::Acquire)
}

/// The class of the pool's seed, or `None` while unseeded. This is
/// the userspace-observable distinction the #1026 floor requires:
/// degraded service is a queryable fact, not a silent property.
pub fn seed_class() -> Option<SeedClass> {
    match SEED_CLASS_CODE.load(Ordering::Acquire) {
        1 => Some(SeedClass::SeedGrade),
        2 => Some(SeedClass::Conditioned),
        3 => Some(SeedClass::HwRng),
        _ => None,
    }
}

/// Capacity reported by the Linux random-device and sysctl interfaces, in bits.
pub const POOL_BITS: u32 = 4096;

/// Bits of entropy userspace readiness queries report
/// (`RNDGETENTCNT`, `/proc/sys/kernel/random/entropy_avail`): the
/// full 4096-bit pool size once seeded, 0 while unseeded — the real
/// pool state, replacing the constants those interfaces used to
/// fabricate.
pub fn entropy_avail_bits() -> u32 {
    if is_seeded() {
        POOL_BITS
    } else {
        0
    }
}

fn log_refusal_once() {
    if !REFUSAL_LOGGED.swap(true, Ordering::AcqRel) {
        narf_console::klog::record(
            "csprng: no usable hardware entropy source - pool NOT seeded; \
             getrandom(2) and /dev/random reads will fail EAGAIN (#1026)\n",
        );
    }
}

fn log_reseed_failure_once() {
    if !RESEED_FAILURE_LOGGED.swap(true, Ordering::AcqRel) {
        narf_console::klog::record(
            "csprng: entropy reseed draw failed - continuing on the existing \
             pool key (#1026)\n",
        );
    }
}

/// Publish a successfully installed seed class to the lock-free
/// observers, announcing a first-time degraded seed on the kernel
/// log (conditioned or hardware RNG).
fn publish_class(class: SeedClass) {
    let code = match class {
        SeedClass::SeedGrade => 1,
        SeedClass::Conditioned => 2,
        SeedClass::HwRng => 3,
    };
    let previous = SEED_CLASS_CODE.swap(code, Ordering::AcqRel);
    CSPRNG_SEEDED.store(true, Ordering::Release);
    record_source(source_of(class));
    if class == SeedClass::Conditioned && previous == 0 {
        narf_console::klog::record(
            "csprng: WARNING - no seed-grade entropy source; pool seeded from \
             RDRAND conditioned output (DEGRADED class, #1026)\n",
        );
    }
    if class == SeedClass::HwRng && previous == 0 {
        narf_console::klog::record(
            "csprng: WARNING - no architectural entropy source; pool seeded \
             from a hardware RNG device (DEGRADED class, #1074)\n",
        );
    }
    if previous == 0 {
        // `crng_reseed` queues the next one.
        schedule_reseed();
    }
}

/// One seed attempt against the global pool, drawing through
/// `narf-crypto` with the pool lock dropped (the draw may spin in the
/// RDSEED bounded-retry loop and runs the 90B startup test on first
/// use). Mirrors [`seed_pool`]'s discipline: `Err` only when the pool
/// is unseeded and unseedable.
fn global_seed_attempt() -> Result<SeedClass, CsprngError> {
    let current = POOL.lock().class;
    let mut key_material = |buf: &mut [u8; 32]| {
        narf_crypto::try_fill_key_material(buf).map_err(|_| CsprngError::EntropyUnavailable)
    };
    let mut conditioned = |buf: &mut [u8; 32]| {
        narf_crypto::try_fill_random_bytes(buf).map_err(|_| CsprngError::EntropyUnavailable)
    };
    // The hardware RNG draw takes the feeder's credited input; no
    // device conversation happens on this path.
    let mut hwrng = |buf: &mut [u8; 32]| {
        if hwrng_input::draw_seed(buf) {
            Ok(())
        } else {
            Err(CsprngError::EntropyUnavailable)
        }
    };
    let draws = SeedDraws {
        seed_grade_present: seed_grade_present(),
        conditioned_present: conditioned_present(),
        hwrng_present: hwrng_input::seed_ready(),
        key_material: &mut key_material,
        conditioned: &mut conditioned,
        hwrng: &mut hwrng,
    };
    match obtain_seed(draws, current) {
        Ok((mut seed, class)) => {
            // Device timings and hardware RNG input ride along with a
            // hardware seed, never in place of one (`device_input`,
            // `hwrng_input`).
            device_input::fold_into_seed(&mut seed);
            hwrng_input::fold_into_seed(&mut seed);
            {
                let mut pool = POOL.lock();
                pool.install(&seed, class);
                GENERATION.fetch_add(1, Ordering::AcqRel);
            }
            seed_from_now();
            wipe(&mut seed);
            publish_class(class);
            Ok(class)
        }
        Err(e) => {
            let mut pool = POOL.lock();
            match pool.class {
                Some(class) => {
                    pool.note_reseed_failure();
                    drop(pool);
                    seed_from_now();
                    log_reseed_failure_once();
                    Ok(class)
                }
                None => {
                    drop(pool);
                    log_refusal_once();
                    Err(e)
                }
            }
        }
    }
}

/// Attempt to (re-)seed the pool, called once per boot from
/// `frame`'s Stage::Subsys initcall and again by kernel tests.
///
/// The outcome is observable via [`seed_class`] /
/// [`last_entropy_source`] and is announced by the seed path itself
/// (kernel log + the boot console line): on entropy-less hardware the
/// pool stays unseeded and fills refuse with `EAGAIN` semantics
/// rather than serving predictable bytes.
pub fn init_csprng() {
    // Hardware RNG sources feed the pool from here on (Linux
    // `hwrng_fillfn` → `add_hwgenerator_randomness`).
    narf_crypto::hwrng::set_entropy_sink(hwrng_input::add_hwgenerator_randomness);
    let _ = global_seed_attempt();
}

/// Seed the pool (synchronously) if it is not already seeded, then
/// fill `buf` with CSPRNG bytes.
///
/// This is the ONLY fill cryptographic consumers may use:
/// `getrandom(2)`, `/dev/random`, `/dev/urandom`, and the ELF
/// `AT_RANDOM` aux vector. Returns
/// `Err(CsprngError::EntropyUnavailable)` — writing nothing — while
/// the pool is unseeded. See the module docs for the seed-class
/// discipline and the per-ABI refusal mapping.
pub fn try_fill(buf: &mut [u8]) -> Result<(), CsprngError> {
    if buf.is_empty() {
        return Ok(());
    }
    if !is_seeded() || seed_is_old() {
        global_seed_attempt()?;
    }
    // The guard goes with the statement: the bytes are made without it.
    let (mut stream, renewed) = CPU_CRNGS[narf_lib::percpu::current_cpu() % CPU_SLOTS]
        .0
        .lock()
        .draw(&POOL, &GENERATION, buf.len());
    stream.fill(buf);
    // Only then has the pool's own count changed.
    if renewed && POOL.lock().reseed_due() {
        let _ = global_seed_attempt();
    }
    Ok(())
}

/// `crng_reseed`: seed the pool again now, for one that may have been copied. The
/// clocks and the input that has come in go into the key at once, whatever the
/// pool's source gives then. An error while it was never seeded.
pub fn reseed() -> Result<(), CsprngError> {
    use narf_crypto::sha256::Sha256;
    if !is_seeded() {
        return Err(CsprngError::EntropyUnavailable);
    }
    let mut input = [0u8; 32];
    device_input::fold_into_seed(&mut input);
    let mut h = Sha256::new();
    h.update(b"narf reseed");
    h.update(&input);
    h.update(&hwrng_input::digest());
    h.update(&narf_time::monotonic_ns().to_le_bytes());
    h.update(&narf_time::now_cycles().to_le_bytes());
    h.update(&narf_time::wall::wall_offset_ns().to_le_bytes());
    let mut mixed = h.finalize();
    wipe(&mut input);
    let class = {
        let mut pool = POOL.lock();
        pool.inner.mix(&mixed);
        GENERATION.fetch_add(1, Ordering::AcqRel);
        pool.class
    };
    wipe(&mut mixed);
    if class != Some(SeedClass::HwRng) || hwrng_input::seed_ready() {
        global_seed_attempt()?;
    }
    Ok(())
}

/// `random_pm_notification`: the machine goes to sleep, or is back (`resumed`).
/// The moment goes into the input of the next seed, and after a sleep the pool
/// is seeded again at once.
pub fn pm_notification(resumed: bool) {
    add_uncredited(&[u8::from(resumed)]);
    add_uncredited(&narf_time::monotonic_ns().to_le_bytes());
    add_uncredited(&narf_time::wall::wall_offset_ns().to_le_bytes());
    add_uncredited(&narf_time::now_cycles().to_le_bytes());
    if resumed && reseed().is_ok() {
        use core::fmt::Write as _;
        let _ = writeln!(
            narf_console::PriorityWriter::<5>,
            "random: crng reseeded on system resumption"
        );
    }
}

/// `vmfork_chain`: whom a copy of this machine concerns.
static VMFORK_CHAIN: SharedRegistryLock<Vec<fn()>> = SharedRegistryLock::new(Vec::new());

/// `register_random_vmfork_notifier`: have `f` called after the pool of a copied
/// machine was seeded again.
pub fn register_vmfork_notifier(f: fn()) {
    VMFORK_CHAIN.lock().push(f);
}

/// `unregister_random_vmfork_notifier`.
pub fn unregister_vmfork_notifier(f: fn()) {
    VMFORK_CHAIN
        .lock()
        .retain(|&other| !core::ptr::fn_addr_eq(other, f));
}

/// `add_vmfork_randomness`: this virtual machine is a copy, and `id` is new to
/// it. The pool, which others may have too, is seeded again with it.
pub fn add_vmfork_randomness(id: &[u8]) {
    add_uncredited(id);
    if reseed().is_ok() {
        use core::fmt::Write as _;
        let _ = writeln!(
            narf_console::PriorityWriter::<5>,
            "random: crng reseeded due to virtual machine fork"
        );
    }
    let chain = VMFORK_CHAIN.lock().clone();
    for f in chain {
        f();
    }
}

/// Whether the seeded pool's seed is too old. One that lives on a hardware RNG
/// device waits until that has fed enough.
fn seed_is_old() -> bool {
    narf_time::monotonic_ns() >= RESEED_AT_NS.load(Ordering::Relaxed)
        && (seed_class() != Some(SeedClass::HwRng) || hwrng_input::seed_ready())
}

/// Fill `buf` whatever the state of the pool (`get_random_bytes`): from the
/// pool when it is seeded or can be, else with the best this machine has.
/// Returns whether it was the pool. Without it the bytes do for an identifier
/// (`proc_do_uuid`), a hash seed or a backoff, never for a key, a token or a
/// nonce: who cannot do without those takes [`try_fill`] and its refusal.
pub fn fill(buf: &mut [u8]) -> bool {
    let seeded = try_fill(buf).is_ok();
    if !seeded {
        fill_unseeded(buf);
    }
    seeded
}

/// The hash chain [`fill_unseeded`] answers from.
static UNSEEDED_CHAIN: SharedRegistryLock<[u8; 32]> = SharedRegistryLock::new([0; 32]);

/// Bytes for [`fill`] without a seed: a SHA-256 chain that takes
/// in, for every 32 bytes, the clocks, the device timings and what the CPU's
/// random instruction gives, and what the hardware RNG and writers to
/// `/dev/random` have put in. No two answers are the same and none leads back
/// to an earlier one, but nothing here is credited or reaches the pool. The
/// input itself is left for the seed it is credited to.
#[cold]
#[inline(never)]
fn fill_unseeded(buf: &mut [u8]) {
    use narf_crypto::sha256::Sha256;
    for out in buf.chunks_mut(32) {
        // Zeros where there is no such instruction or it refuses.
        let mut cpu = [0u8; 32];
        let _ = narf_crypto::try_fill_random_bytes(&mut cpu);
        let mut chain = UNSEEDED_CHAIN.lock();
        let mut h = Sha256::new();
        h.update(b"narf unseeded mix");
        h.update(&*chain);
        h.update(&cpu);
        h.update(&device_input::digest());
        h.update(&hwrng_input::digest());
        h.update(&narf_time::monotonic_ns().to_le_bytes());
        h.update(&narf_time::now_cycles().to_le_bytes());
        // `random_init`'s `ktime_get_real`: two boots alike differ in it.
        h.update(&narf_time::wall::wall_offset_ns().to_le_bytes());
        let mixed = h.finalize();
        let step = |label: &[u8]| {
            let mut h = Sha256::new();
            h.update(label);
            h.update(&mixed);
            h.finalize()
        };
        *chain = step(b"narf unseeded next");
        out.copy_from_slice(&step(b"narf unseeded out")[..out.len()]);
    }
}

/// Reset the pool to the un-seeded state — test support only, used by
/// the kernel-test end-to-end smokes to exercise the seed-on-demand
/// and refusal paths from a known state.
#[doc(hidden)]
pub fn __test_unseed() {
    {
        let mut pool = POOL.lock();
        *pool = PoolState::uninit();
        GENERATION.fetch_add(1, Ordering::AcqRel);
    }
    CSPRNG_SEEDED.store(false, Ordering::Release);
    SEED_CLASS_CODE.store(0, Ordering::Release);
    LAST_SOURCE.store(255, Ordering::Release);
    REFUSAL_LOGGED.store(false, Ordering::Release);
    RESEED_FAILURE_LOGGED.store(false, Ordering::Release);
}

#[path = "csprng_device_input.rs"]
mod device_input;
pub use device_input::add_device_randomness;

#[path = "csprng_hwrng_input.rs"]
mod hwrng_input;
pub use hwrng_input::{add_hwgenerator_randomness, add_uncredited, hwrng_credit_bits};

// ── Tests ────────────────────────────────────────────────────────────

#[path = "csprng_tests.rs"]
mod tests;
