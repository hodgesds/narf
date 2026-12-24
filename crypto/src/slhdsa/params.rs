// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): none (Linux has no SLH-DSA).
// Linux kernel credits: see LICENSES.md.

//! The twelve SLH-DSA parameter sets (FIPS 205 §11, Table 2).

/// Which family of tweakable hash functions a set uses (FIPS 205 §11.1
/// SHAKE, §11.2 SHA-2).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Family {
    /// SHA-256 (and SHA-512 for security categories 3 and 5).
    Sha2,
    /// SHAKE256.
    Shake,
}

/// An SLH-DSA parameter set.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Params {
    /// FIPS 205 name, e.g. `"SLH-DSA-SHA2-128s"`.
    pub name: &'static str,
    /// Hash family.
    pub family: Family,
    /// Security parameter (hash output bytes).
    pub n: usize,
    /// Total hypertree height.
    pub h: usize,
    /// Hypertree layers.
    pub d: usize,
    /// XMSS tree height `h′ = h / d`.
    pub hp: usize,
    /// FORS tree height.
    pub a: usize,
    /// FORS trees.
    pub k: usize,
    /// Message-digest bytes.
    pub m: usize,
}

/// `lg w` (every approved set uses `w = 16`).
pub const LG_W: usize = 4;
/// Winternitz parameter `w`.
pub const W: u32 = 1 << LG_W;
/// Largest `n` of any set.
pub const MAX_N: usize = 32;

impl Params {
    /// `len₁ = ⌈8n / lg w⌉`.
    pub const fn len1(&self) -> usize {
        (8 * self.n).div_ceil(LG_W)
    }
    /// `len₂ = ⌊log₂(len₁·(w − 1)) / lg w⌋ + 1`.
    pub const fn len2(&self) -> usize {
        ((self.len1() * (W as usize - 1)).ilog2() as usize) / LG_W + 1
    }
    /// `len = len₁ + len₂` WOTS⁺ chains.
    pub const fn wots_len(&self) -> usize {
        self.len1() + self.len2()
    }
    /// Public key bytes, `PK.seed ‖ PK.root`.
    pub const fn pk_len(&self) -> usize {
        2 * self.n
    }
    /// Private key bytes, `SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root`.
    pub const fn sk_len(&self) -> usize {
        4 * self.n
    }
    /// One FORS signature: `k(a + 1)` hashes.
    pub const fn fors_len(&self) -> usize {
        self.k * (self.a + 1) * self.n
    }
    /// One XMSS signature: WOTS⁺ signature and authentication path.
    pub const fn xmss_len(&self) -> usize {
        (self.wots_len() + self.hp) * self.n
    }
    /// Signature bytes, `n(1 + k(1 + a) + h + d·len)`.
    pub const fn sig_len(&self) -> usize {
        self.n + self.fors_len() + self.d * self.xmss_len()
    }
}

/// A set from its Table 2 row `[n, h, d, a, k, m]`.
const fn set(name: &'static str, family: Family, row: [usize; 6]) -> Params {
    let [n, h, d, a, k, m] = row;
    Params {
        name,
        family,
        n,
        h,
        d,
        hp: h / d,
        a,
        k,
        m,
    }
}

/// SLH-DSA-SHA2-128s.
pub const SHA2_128S: Params = set("SLH-DSA-SHA2-128s", Family::Sha2, [16, 63, 7, 12, 14, 30]);
/// SLH-DSA-SHAKE-128s.
pub const SHAKE_128S: Params = set("SLH-DSA-SHAKE-128s", Family::Shake, [16, 63, 7, 12, 14, 30]);
/// SLH-DSA-SHA2-128f.
pub const SHA2_128F: Params = set("SLH-DSA-SHA2-128f", Family::Sha2, [16, 66, 22, 6, 33, 34]);
/// SLH-DSA-SHAKE-128f.
pub const SHAKE_128F: Params = set("SLH-DSA-SHAKE-128f", Family::Shake, [16, 66, 22, 6, 33, 34]);
/// SLH-DSA-SHA2-192s.
pub const SHA2_192S: Params = set("SLH-DSA-SHA2-192s", Family::Sha2, [24, 63, 7, 14, 17, 39]);
/// SLH-DSA-SHAKE-192s.
pub const SHAKE_192S: Params = set("SLH-DSA-SHAKE-192s", Family::Shake, [24, 63, 7, 14, 17, 39]);
/// SLH-DSA-SHA2-192f.
pub const SHA2_192F: Params = set("SLH-DSA-SHA2-192f", Family::Sha2, [24, 66, 22, 8, 33, 42]);
/// SLH-DSA-SHAKE-192f.
pub const SHAKE_192F: Params = set("SLH-DSA-SHAKE-192f", Family::Shake, [24, 66, 22, 8, 33, 42]);
/// SLH-DSA-SHA2-256s.
pub const SHA2_256S: Params = set("SLH-DSA-SHA2-256s", Family::Sha2, [32, 64, 8, 14, 22, 47]);
/// SLH-DSA-SHAKE-256s.
pub const SHAKE_256S: Params = set("SLH-DSA-SHAKE-256s", Family::Shake, [32, 64, 8, 14, 22, 47]);
/// SLH-DSA-SHA2-256f.
pub const SHA2_256F: Params = set("SLH-DSA-SHA2-256f", Family::Sha2, [32, 68, 17, 9, 35, 49]);
/// SLH-DSA-SHAKE-256f.
pub const SHAKE_256F: Params = set("SLH-DSA-SHAKE-256f", Family::Shake, [32, 68, 17, 9, 35, 49]);

/// Every approved set, in FIPS 205 Table 2 order.
pub const ALL: [Params; 12] = [
    SHA2_128S, SHAKE_128S, SHA2_128F, SHAKE_128F, SHA2_192S, SHAKE_192S, SHA2_192F, SHAKE_192F,
    SHA2_256S, SHAKE_256S, SHA2_256F, SHAKE_256F,
];

/// The set named `name` (FIPS 205 spelling, e.g. `"SLH-DSA-SHA2-128s"`).
pub fn by_name(name: &str) -> Option<Params> {
    ALL.iter().find(|p| p.name == name).copied()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_2_sizes() {
        // FIPS 205 Table 2: pk and signature bytes.
        let want = [
            (32, 7856),
            (32, 7856),
            (32, 17088),
            (32, 17088),
            (48, 16224),
            (48, 16224),
            (48, 35664),
            (48, 35664),
            (64, 29792),
            (64, 29792),
            (64, 49856),
            (64, 49856),
        ];
        for (p, (pk, sig)) in ALL.iter().zip(want) {
            assert_eq!((p.pk_len(), p.sig_len()), (pk, sig), "{}", p.name);
            assert_eq!(p.hp * p.d, p.h);
            // m = ⌈k·a/8⌉ + ⌈(h − h′)/8⌉ + ⌈h′/8⌉.
            let m = (p.k * p.a).div_ceil(8) + (p.h - p.hp).div_ceil(8) + p.hp.div_ceil(8);
            assert_eq!(p.m, m, "{}", p.name);
        }
        assert_eq!(
            (SHA2_128S.len1(), SHA2_128S.len2(), SHA2_128S.wots_len()),
            (32, 3, 35)
        );
        assert_eq!(SHA2_192S.wots_len(), 51);
        assert_eq!(SHA2_256S.wots_len(), 67);
    }
}
