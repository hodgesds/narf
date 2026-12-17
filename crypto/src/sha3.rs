// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): lib/crypto/sha3.c, crypto/sha3.c,
// include/crypto/sha3.h (the same FIPS 202 functions under the same
// names; the code here is written from the standard).
// Linux kernel credits: see LICENSES.md.

//! SHA-3 and SHAKE (FIPS 202).
//!
//! Written from NIST FIPS 202, *SHA-3 Standard: Permutation-Based
//! Hash and Extendable-Output Functions* (August 2015):
//! <https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.202.pdf>.
//! The round constants and rotation offsets are not tabulated here;
//! they are computed at compile time by the standard's own
//! Algorithms 2 (ρ offsets) and 5 (`rc(t)`), so the tables cannot
//! drift from the text.
//!
//! - [`keccak_f1600`] is KECCAK-p[1600, 24] (§3.3), the permutation
//!   every function here runs. It dispatches to a CPU implementation
//!   where one is registered (ARMv8.2 SHA3 instructions) and
//!   otherwise runs [`keccak_f1600_portable`].
//! - [`Keccak`] is the sponge (§4) with the multi-rate padding
//!   `pad10*1` (§5.1) and a domain-separation suffix: `01` for the
//!   SHA3 hashes, `1111` for SHAKE (§6.1, §6.2; the suffix bits and
//!   the first padding bit are the one byte `0x06` / `0x1F`).
//! - SHA3-224/256/384/512 ([`Sha3_256`] …) and the XOFs SHAKE128 /
//!   SHAKE256 ([`Shake128`], [`Shake256`]) sit on it. ML-KEM and
//!   ML-DSA draw their matrices and samples from incremental SHAKE
//!   reads ([`ShakeXof::squeeze`]).
//!
//! The state is wiped on drop: SHAKE absorbs ML-KEM / ML-DSA seeds
//! and HMAC-SHA3 absorbs keys.

use zeroize::Zeroize;

/// Lanes in the KECCAK-p[1600] state (5 × 5 × 64 bits).
pub const LANES: usize = 25;
/// Rounds of KECCAK-f[1600] (`12 + 2ℓ`, ℓ = 6).
pub const ROUNDS: usize = 24;

/// FIPS 202 Algorithm 5, `rc(t)`: one output bit of the degree-8
/// LFSR `x⁸ + x⁶ + x⁵ + x⁴ + 1`. Bit `j` of `r` is the standard's
/// `R[j]`; `R = 0 ‖ R` is a left shift.
const fn rc_bit(t: u32) -> u64 {
    let t = t % 255;
    if t == 0 {
        return 1;
    }
    let mut r: u32 = 1;
    let mut i = 1;
    while i <= t {
        r <<= 1;
        let b8 = (r >> 8) & 1;
        r ^= b8 | (b8 << 4) | (b8 << 5) | (b8 << 6);
        r &= 0xff;
        i += 1;
    }
    (r & 1) as u64
}

/// FIPS 202 §3.2.5, step mapping ι: the round constant of round
/// `i_r` has bit `2^j − 1` set to `rc(j + 7·i_r)` for `j = 0..=ℓ`.
const fn round_constants() -> [u64; ROUNDS] {
    let mut out = [0u64; ROUNDS];
    let mut ir = 0;
    while ir < ROUNDS {
        let mut rc = 0u64;
        let mut j = 0u32;
        while j <= 6 {
            rc |= rc_bit(j + 7 * ir as u32) << ((1u32 << j) - 1);
            j += 1;
        }
        out[ir] = rc;
        ir += 1;
    }
    out
}

/// FIPS 202 Algorithm 2 (ρ): lane `(x, y)` is rotated by
/// `(t + 1)(t + 2) / 2 mod 64` where `t` is its position on the walk
/// `(x, y) ← (y, (2x + 3y) mod 5)` from `(1, 0)`; lane `(0, 0)` is
/// not rotated. Indexed `x + 5y` (§3.1.2).
const fn rho_offsets() -> [u32; LANES] {
    let mut r = [0u32; LANES];
    let (mut x, mut y) = (1usize, 0usize);
    let mut t = 0usize;
    while t < 24 {
        r[x + 5 * y] = (((t + 1) * (t + 2) / 2) % 64) as u32;
        let nx = y;
        let ny = (2 * x + 3 * y) % 5;
        x = nx;
        y = ny;
        t += 1;
    }
    r
}

/// The 24 ι round constants.
pub const RC: [u64; ROUNDS] = round_constants();
/// ρ rotation offsets, indexed `x + 5y`.
pub const RHO: [u32; LANES] = rho_offsets();

/// KECCAK-p[1600, 24] on `a`, lanes indexed `x + 5y`, each lane the
/// little-endian load of its eight state bytes (§3.1.2). Portable.
pub fn keccak_f1600_portable(a: &mut [u64; LANES]) {
    for rc in RC {
        // θ (§3.2.1).
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                a[x + 5 * y] ^= d;
            }
        }
        // ρ (§3.2.2) and π (§3.2.3): A′[x, y] = A[(x + 3y) mod 5, x],
        // i.e. old lane (x, y) moves to (y, (2x + 3y) mod 5).
        let mut b = [0u64; LANES];
        for x in 0..5 {
            for y in 0..5 {
                b[y + 5 * ((2 * x + 3 * y) % 5)] = a[x + 5 * y].rotate_left(RHO[x + 5 * y]);
            }
        }
        // χ (§3.2.4).
        for y in 0..5 {
            for x in 0..5 {
                a[x + 5 * y] = b[x + 5 * y] ^ (!b[(x + 1) % 5 + 5 * y] & b[(x + 2) % 5 + 5 * y]);
            }
        }
        // ι (§3.2.5).
        a[0] ^= rc;
    }
}

/// A CPU implementation of the permutation, installed by an
/// architecture back end (see `crate::arch`).
pub type PermuteFn = fn(&mut [u64; LANES]);

static ACCEL: core::sync::atomic::AtomicPtr<()> =
    core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());

/// Install `f` as the permutation [`keccak_f1600`] runs. The caller
/// must have checked `f` against [`keccak_f1600_portable`]; this is
/// done once by the architecture back end at its registration.
#[allow(dead_code)] // Installed by the aarch64 SHA3-extension back end.
pub(crate) fn set_accel(f: Option<PermuteFn>) {
    let p = f.map_or(core::ptr::null_mut(), |f| f as *mut ());
    ACCEL.store(p, core::sync::atomic::Ordering::Release);
}

/// KECCAK-p[1600, 24], on the fastest implementation available.
#[inline]
pub fn keccak_f1600(a: &mut [u64; LANES]) {
    let p = ACCEL.load(core::sync::atomic::Ordering::Acquire);
    if p.is_null() {
        keccak_f1600_portable(a);
    } else {
        // SAFETY: only `set_accel` stores here, and it stores a
        // `PermuteFn` cast to a data pointer; function and data
        // pointers have the same size and representation on every
        // target this crate builds for.
        let f: PermuteFn = unsafe { core::mem::transmute::<*mut (), PermuteFn>(p) };
        f(a);
    }
}

#[inline]
fn load64(b: &[u8]) -> u64 {
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

/// The KECCAK[c] sponge (FIPS 202 §4) with `pad10*1` and a domain
/// suffix. `rate` is in bytes and a multiple of 8.
#[derive(Clone)]
pub struct Keccak {
    a: [u64; LANES],
    rate: usize,
    pos: usize,
    ds: u8,
    squeezing: bool,
    /// Always [`keccak_f1600_portable`], never the accelerated
    /// permutation: the crypto API's generic drivers.
    portable: bool,
}

impl core::fmt::Debug for Keccak {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Keccak")
            .field("rate", &self.rate)
            .field("squeezing", &self.squeezing)
            .finish_non_exhaustive()
    }
}

impl Drop for Keccak {
    fn drop(&mut self) {
        self.a.zeroize();
    }
}

impl Keccak {
    /// A fresh sponge of `rate` bytes whose padding starts with the
    /// byte `ds` (domain suffix plus the first `pad10*1` bit).
    pub const fn new(rate: usize, ds: u8) -> Self {
        assert!(rate % 8 == 0 && rate > 0 && rate < LANES * 8);
        Self {
            a: [0; LANES],
            rate,
            pos: 0,
            ds,
            squeezing: false,
            portable: false,
        }
    }

    /// [`Keccak::new`] on [`keccak_f1600_portable`] whatever
    /// [`set_accel`] installed: what the crypto API's generic SHA-3
    /// drivers use, so an accelerated permutation is checked against
    /// independent code.
    #[cfg(feature = "kernel")]
    pub(crate) fn new_portable(rate: usize, ds: u8) -> Self {
        let mut k = Self::new(rate, ds);
        k.portable = true;
        k
    }

    #[inline]
    fn permute(&mut self) {
        if self.portable {
            keccak_f1600_portable(&mut self.a);
        } else {
            keccak_f1600(&mut self.a);
        }
    }

    /// Rate in bytes.
    pub const fn rate(&self) -> usize {
        self.rate
    }

    #[inline]
    fn xor_byte(&mut self, i: usize, b: u8) {
        self.a[i / 8] ^= u64::from(b) << (8 * (i % 8));
    }

    /// Absorb `data`. Absorbing after the first squeeze is a caller
    /// bug; it is ignored (the output stream stays well defined).
    pub fn absorb(&mut self, mut data: &[u8]) {
        if self.squeezing {
            debug_assert!(false, "Keccak::absorb after squeeze");
            return;
        }
        while !data.is_empty() {
            if self.pos == 0 && data.len() >= self.rate {
                for (i, lane) in data[..self.rate].chunks_exact(8).enumerate() {
                    self.a[i] ^= load64(lane);
                }
                self.permute();
                data = &data[self.rate..];
                continue;
            }
            let take = core::cmp::min(self.rate - self.pos, data.len());
            for (k, &b) in data[..take].iter().enumerate() {
                self.xor_byte(self.pos + k, b);
            }
            self.pos += take;
            data = &data[take..];
            if self.pos == self.rate {
                self.permute();
                self.pos = 0;
            }
        }
    }

    fn pad(&mut self) {
        self.xor_byte(self.pos, self.ds);
        self.xor_byte(self.rate - 1, 0x80);
        self.permute();
        self.pos = 0;
        self.squeezing = true;
    }

    /// Pad and return the state the first output block is read from;
    /// the multi-way sponges (`crate::sha3x4`) continue from it.
    pub(crate) fn padded_state(mut self) -> [u64; LANES] {
        if !self.squeezing {
            self.pad();
        }
        self.a
    }

    /// Squeeze `out.len()` bytes, continuing where the last squeeze
    /// stopped. The first squeeze pads.
    pub fn squeeze(&mut self, out: &mut [u8]) {
        if !self.squeezing {
            self.pad();
        }
        let mut out = out;
        while !out.is_empty() {
            if self.pos == self.rate {
                self.permute();
                self.pos = 0;
            }
            if self.pos == 0 && out.len() >= self.rate {
                for (i, lane) in out[..self.rate].chunks_exact_mut(8).enumerate() {
                    lane.copy_from_slice(&self.a[i].to_le_bytes());
                }
                self.pos = self.rate;
                out = &mut out[self.rate..];
                continue;
            }
            let take = core::cmp::min(self.rate - self.pos, out.len());
            for (k, o) in out[..take].iter_mut().enumerate() {
                let i = self.pos + k;
                *o = (self.a[i / 8] >> (8 * (i % 8))) as u8;
            }
            self.pos += take;
            out = &mut out[take..];
        }
    }
}

macro_rules! sha3_fixed {
    ($(#[$doc:meta])* $name:ident, $one:ident, $out:expr) => {
        $(#[$doc])*
        #[derive(Clone, Debug)]
        pub struct $name(Keccak);

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl $name {
            /// Digest length in bytes.
            pub const OUTPUT_LEN: usize = $out;
            /// Rate (block size) in bytes: `200 − 2·OUTPUT_LEN`.
            pub const RATE: usize = 200 - 2 * $out;

            /// A fresh hash.
            pub const fn new() -> Self {
                Self(Keccak::new(Self::RATE, 0x06))
            }

            /// Absorb `data`.
            pub fn update(&mut self, data: &[u8]) {
                self.0.absorb(data);
            }

            /// The digest.
            pub fn finalize(mut self) -> [u8; $out] {
                let mut out = [0u8; $out];
                self.0.squeeze(&mut out);
                out
            }
        }

        /// One-shot digest of `data`.
        pub fn $one(data: &[u8]) -> [u8; $out] {
            let mut h = $name::new();
            h.update(data);
            h.finalize()
        }
    };
}

sha3_fixed!(
    /// SHA3-224 (FIPS 202 §6.1).
    Sha3_224,
    sha3_224,
    28
);
sha3_fixed!(
    /// SHA3-256 (FIPS 202 §6.1).
    Sha3_256,
    sha3_256,
    32
);
sha3_fixed!(
    /// SHA3-384 (FIPS 202 §6.1).
    Sha3_384,
    sha3_384,
    48
);
sha3_fixed!(
    /// SHA3-512 (FIPS 202 §6.1).
    Sha3_512,
    sha3_512,
    64
);

/// A SHAKE output stream: read any number of bytes, in any number of
/// calls; the concatenation is the XOF output.
#[derive(Clone, Debug)]
pub struct ShakeXof(Keccak);

impl ShakeXof {
    /// The next `out.len()` bytes of output.
    pub fn squeeze(&mut self, out: &mut [u8]) {
        self.0.squeeze(out);
    }

    /// Rate in bytes (SHAKE128: 168, SHAKE256: 136). ML-KEM and
    /// ML-DSA read their rejection samplers a block at a time.
    pub fn rate(&self) -> usize {
        self.0.rate()
    }
}

macro_rules! shake {
    ($(#[$doc:meta])* $name:ident, $one:ident, $rate:expr) => {
        $(#[$doc])*
        #[derive(Clone, Debug)]
        pub struct $name(Keccak);

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl $name {
            /// Rate (block size) in bytes.
            pub const RATE: usize = $rate;

            /// A fresh XOF.
            pub const fn new() -> Self {
                Self(Keccak::new($rate, 0x1F))
            }

            /// Absorb `data`.
            pub fn update(&mut self, data: &[u8]) {
                self.0.absorb(data);
            }

            /// Switch to squeezing.
            pub fn finalize_xof(self) -> ShakeXof {
                ShakeXof(self.0)
            }
        }

        /// One-shot: fill `out` with the XOF of `data`.
        pub fn $one(data: &[u8], out: &mut [u8]) {
            let mut x = $name::new();
            x.update(data);
            x.finalize_xof().squeeze(out);
        }
    };
}

shake!(
    /// SHAKE128 (FIPS 202 §6.2).
    Shake128,
    shake128,
    168
);
shake!(
    /// SHAKE256 (FIPS 202 §6.2).
    Shake256,
    shake256,
    136
);

#[cfg(test)]
mod host_tests {
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap_or(0))
            .collect()
    }

    #[test]
    fn constants_match_the_standard_tables() {
        // Spot values from FIPS 202 §3.2.5 Table / Keccak reference.
        assert_eq!(RC[0], 0x0000_0000_0000_0001);
        assert_eq!(RC[1], 0x0000_0000_0000_8082);
        assert_eq!(RC[23], 0x8000_0000_8000_8008);
        assert_eq!(RHO[1], 1);
        assert_eq!(RHO[5 * 4 + 4], 14);
    }

    #[test]
    fn kats() {
        // Expected values computed with Python hashlib (OpenSSL).
        assert_eq!(
            sha3_256(b"abc").to_vec(),
            hex("3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532")
        );
        let mut o = [0u8; 32];
        shake128(b"", &mut o);
        assert_eq!(
            o.to_vec(),
            hex("7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26")
        );
    }

    #[test]
    fn incremental_matches_one_shot() {
        let data: Vec<u8> = (0..1000u32).map(|i| (i * 7 + 3) as u8).collect();
        for split in [0usize, 1, 135, 136, 137, 500, 1000] {
            let mut h = Sha3_256::new();
            h.update(&data[..split]);
            h.update(&data[split..]);
            assert_eq!(h.finalize(), sha3_256(&data));
        }
        let mut whole = vec![0u8; 700];
        shake256(&data, &mut whole);
        let mut x = Shake256::new();
        x.update(&data);
        let mut x = x.finalize_xof();
        let mut parts = vec![0u8; 700];
        let (a, rest) = parts.split_at_mut(5);
        x.squeeze(a);
        let (b, c) = rest.split_at_mut(300);
        x.squeeze(b);
        x.squeeze(c);
        assert_eq!(parts, whole);
    }
}
