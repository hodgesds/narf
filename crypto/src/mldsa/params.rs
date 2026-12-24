// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): lib/crypto/mldsa.c, include/crypto/mldsa.h
// (the parameter table and the MLDSA*_PUBLIC_KEY_SIZE / _SIGNATURE_SIZE
// constants).
// Linux kernel credits: see LICENSES.md.

//! The three parameter sets (FIPS 204 §4, Table 1) and the object
//! sizes they imply (Table 2).

use super::poly::Q;

/// An ML-DSA parameter set.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum ParamSet {
    /// ML-DSA-44 (security category 2).
    MlDsa44,
    /// ML-DSA-65 (category 3): NARF's default for module signatures.
    MlDsa65,
    /// ML-DSA-87 (category 5): NARF's long-term identity keys.
    MlDsa87,
}

/// Table 1 values for one set.
#[derive(Debug)]
pub(crate) struct Params {
    /// Rows of `A`.
    pub(crate) k: usize,
    /// Columns of `A`.
    pub(crate) l: usize,
    /// Private-key coefficient range `η`.
    pub(crate) eta: i32,
    /// Number of ±1s in the challenge `τ`.
    pub(crate) tau: usize,
    /// `β = τ·η`.
    pub(crate) beta: i32,
    /// Coefficient range of `y`, `γ1`.
    pub(crate) gamma1: i32,
    /// Low-order rounding range `γ2`.
    pub(crate) gamma2: i32,
    /// Maximum number of 1s in the hint `ω`.
    pub(crate) omega: usize,
    /// Commitment-hash length `λ/4` bytes.
    pub(crate) ctilde_len: usize,
}

static ML_DSA_44: Params = Params {
    k: 4,
    l: 4,
    eta: 2,
    tau: 39,
    beta: 78,
    gamma1: 1 << 17,
    gamma2: (Q - 1) / 88,
    omega: 80,
    ctilde_len: 32,
};

static ML_DSA_65: Params = Params {
    k: 6,
    l: 5,
    eta: 4,
    tau: 49,
    beta: 196,
    gamma1: 1 << 19,
    gamma2: (Q - 1) / 32,
    omega: 55,
    ctilde_len: 48,
};

static ML_DSA_87: Params = Params {
    k: 8,
    l: 7,
    eta: 2,
    tau: 60,
    beta: 120,
    gamma1: 1 << 19,
    gamma2: (Q - 1) / 32,
    omega: 75,
    ctilde_len: 64,
};

impl Params {
    /// `bitlen(2η)`: bits per packed `s1` / `s2` coefficient.
    pub(crate) const fn eta_bits(&self) -> u32 {
        if self.eta == 2 {
            3
        } else {
            4
        }
    }

    /// `1 + bitlen(γ1 − 1)`: bits per packed `z` coefficient.
    pub(crate) const fn z_bits(&self) -> u32 {
        if self.gamma1 == 1 << 17 {
            18
        } else {
            20
        }
    }

    /// `bitlen((q − 1)/(2γ2) − 1)`: bits per `w1` coefficient.
    pub(crate) const fn w1_bits(&self) -> u32 {
        if self.gamma2 == (Q - 1) / 88 {
            6
        } else {
            4
        }
    }

    pub(crate) const fn pk_len(&self) -> usize {
        32 + 32 * self.k * super::encode::T1_BITS as usize
    }

    pub(crate) const fn sk_len(&self) -> usize {
        128 + 32
            * ((self.k + self.l) * self.eta_bits() as usize
                + self.k * super::encode::T0_BITS as usize)
    }

    pub(crate) const fn sig_len(&self) -> usize {
        self.ctilde_len + self.l * 32 * self.z_bits() as usize + self.omega + self.k
    }
}

impl ParamSet {
    /// All three sets, smallest first.
    pub const ALL: [ParamSet; 3] = [ParamSet::MlDsa44, ParamSet::MlDsa65, ParamSet::MlDsa87];

    pub(crate) const fn params(self) -> &'static Params {
        match self {
            ParamSet::MlDsa44 => &ML_DSA_44,
            ParamSet::MlDsa65 => &ML_DSA_65,
            ParamSet::MlDsa87 => &ML_DSA_87,
        }
    }

    /// Encoded public-key length (1312 / 1952 / 2592).
    pub const fn public_key_len(self) -> usize {
        self.params().pk_len()
    }

    /// Expanded (`skEncode`) private-key length (2560 / 4032 / 4896).
    pub const fn private_key_len(self) -> usize {
        self.params().sk_len()
    }

    /// Signature length (2420 / 3309 / 4627).
    pub const fn signature_len(self) -> usize {
        self.params().sig_len()
    }

    /// The FIPS 204 name, `"ML-DSA-65"`.
    pub const fn name(self) -> &'static str {
        match self {
            ParamSet::MlDsa44 => "ML-DSA-44",
            ParamSet::MlDsa65 => "ML-DSA-65",
            ParamSet::MlDsa87 => "ML-DSA-87",
        }
    }

    /// Linux's crypto-API name, `"mldsa65"` (`crypto/mldsa.c`).
    pub const fn linux_name(self) -> &'static str {
        match self {
            ParamSet::MlDsa44 => "mldsa44",
            ParamSet::MlDsa65 => "mldsa65",
            ParamSet::MlDsa87 => "mldsa87",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_2_sizes() {
        // FIPS 204 Table 2 and Linux include/crypto/mldsa.h.
        let sizes: [(usize, usize, usize); 3] =
            [(1312, 2560, 2420), (1952, 4032, 3309), (2592, 4896, 4627)];
        for (ps, want) in ParamSet::ALL.iter().zip(sizes) {
            assert_eq!(
                (
                    ps.public_key_len(),
                    ps.private_key_len(),
                    ps.signature_len()
                ),
                want
            );
            let p = ps.params();
            assert_eq!(p.beta, p.tau as i32 * p.eta);
        }
    }
}
