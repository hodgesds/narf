// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): lib/crypto/x86/sha1.h,
// lib/crypto/x86/sha256.h, lib/crypto/x86/sha512.h, crypto/sha1.c,
// crypto/sha256.c, crypto/sha512.c; driver names and priorities as in
// arch/x86/crypto/sha*_ssse3_glue.c before the v6.16 move to lib/crypto.
// Linux kernel credits: see LICENSES.md.

//! Crypto API drivers for the x86 SHA and BLAKE2s paths.
//!
//! Linux v7.3 registers one `sha*-lib` driver per name and dispatches
//! inside the library; NARF registers each instruction-set variant under
//! the driver name Linux used before that move (`sha256-ni`,
//! `sha256-avx2`, …), so every variant is self-tested, fuzzed against the
//! generic driver and selectable by driver name, and `/proc/crypto` shows
//! which one serves each name. Priorities rank them like Linux did (SSSE3
//! below AVX below AVX2 below SHA-NI), from `api::PRIORITY_CPU` up.
//! The plain library types (`crate::sha256::Sha256`, `crate::sha512::Sha512`,
//! `crate::pbkdf2_sha1::Sha1`) and PBKDF2 dispatch to the same code
//! through `lib_blocks` in each algorithm module.

#[cfg(feature = "kernel")]
use alloc::string::String;
#[cfg(feature = "kernel")]
use alloc::sync::Arc;
#[cfg(feature = "kernel")]
use alloc::vec::Vec;

/// Which instruction set a SHA path uses.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Isa {
    /// Legacy-SSE encodings up to SSSE3 (message schedule).
    Ssse3,
    /// VEX-128 (message schedule).
    Avx,
    /// VEX-256, two blocks' schedules at once.
    Avx2,
    /// The SHA instructions: SHA-NI for SHA-1/SHA-256, the SHA512
    /// extension for SHA-384/512.
    Ni,
}

impl Isa {
    /// Linux's driver-name suffix.
    pub(crate) const fn suffix(self) -> &'static str {
        match self {
            Isa::Ssse3 => "ssse3",
            Isa::Avx => "avx",
            Isa::Avx2 => "avx2",
            Isa::Ni => "ni",
        }
    }

    /// Priority above `api::PRIORITY_CPU`, in Linux's order.
    #[cfg(feature = "kernel")]
    const fn rank(self) -> u32 {
        match self {
            Isa::Ssse3 => 0,
            Isa::Avx => 10,
            Isa::Avx2 => 20,
            Isa::Ni => 50,
        }
    }

    /// Every variant, slowest first.
    pub(crate) const ALL: [Isa; 4] = [Isa::Ssse3, Isa::Avx, Isa::Avx2, Isa::Ni];
}

/// Merkle-Damgård padding (FIPS 180-4 §5.1) of the `rest.len() < B`
/// trailing bytes of a `total`-byte message, with an `L`-byte length
/// field: one or two blocks in `out`, and how many.
pub(crate) fn md_pad<const B: usize, const L: usize>(
    rest: &[u8],
    total: u64,
    out: &mut [[u8; B]; 2],
) -> usize {
    let flat = out.as_flattened_mut();
    flat.fill(0);
    flat[..rest.len()].copy_from_slice(rest);
    flat[rest.len()] = 0x80;
    let n = if rest.len() < B - L { 1 } else { 2 };
    let bits = (u128::from(total) * 8).to_be_bytes();
    flat[n * B - L..n * B].copy_from_slice(&bits[16 - L..]);
    n
}

#[cfg(feature = "kernel")]
mod drivers {
    use alloc::vec::Vec;

    use zeroize::Zeroize;

    use super::{md_pad, Isa};
    use crate::api::{ready, CryptoError, CryptoFuture, HashImpl};

    /// FIPS 180-4 §5.3.2: SHA-224 initial hash value.
    const SHA224_IV: [u32; 8] = [
        0xc1059ed8, 0x367cd507, 0x3070dd17, 0xf70e5939, 0xffc00b31, 0x68581511, 0x64f98fa7,
        0xbefa4fa4,
    ];
    /// FIPS 180-4 §5.3.4: SHA-384 initial hash value.
    const SHA384_IV: [u64; 8] = [
        0xcbbb9d5dc1059ed8,
        0x629a292a367cd507,
        0x9159015a3070dd17,
        0x152fecd8f70e5939,
        0x67332667ffc00b31,
        0x8eb44a8768581511,
        0xdb0c2e0d64f98fa7,
        0x47b5481dbefa4fa4,
    ];
    const SHA1_IV: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];

    pub(super) struct Sha1(pub(super) Isa);

    impl HashImpl for Sha1 {
        fn digest(&self, _key: &[u8], data: Vec<u8>) -> CryptoFuture {
            let mut st = SHA1_IV;
            let (blocks, rest) = crate::as_blocks::<64>(&data);
            let mut tail = [[0u8; 64]; 2];
            let n = md_pad::<64, 8>(rest, data.len() as u64, &mut tail);
            let ok = super::super::sha1::blocks(self.0, &mut st, blocks)
                && super::super::sha1::blocks(self.0, &mut st, &tail[..n]);
            tail.as_flattened_mut().zeroize();
            if !ok {
                return ready(Err(CryptoError::Hardware));
            }
            ready(Ok(st.iter().flat_map(|w| w.to_be_bytes()).collect()))
        }
    }

    /// SHA-224 (`out == 28`) or SHA-256.
    pub(super) struct Sha256 {
        pub(super) isa: Isa,
        pub(super) out: usize,
    }

    impl HashImpl for Sha256 {
        fn digest(&self, _key: &[u8], data: Vec<u8>) -> CryptoFuture {
            let mut st = if self.out == 28 {
                SHA224_IV
            } else {
                crate::sha256::H0
            };
            let (blocks, rest) = crate::as_blocks::<64>(&data);
            let mut tail = [[0u8; 64]; 2];
            let n = md_pad::<64, 8>(rest, data.len() as u64, &mut tail);
            let ok = super::super::sha256::blocks(self.isa, &mut st, blocks)
                && super::super::sha256::blocks(self.isa, &mut st, &tail[..n]);
            tail.as_flattened_mut().zeroize();
            if !ok {
                return ready(Err(CryptoError::Hardware));
            }
            let mut out: Vec<u8> = st.iter().flat_map(|w| w.to_be_bytes()).collect();
            out.truncate(self.out);
            ready(Ok(out))
        }
    }

    /// BLAKE2s with an `out`-byte digest on one x86 path.
    pub(super) struct Blake2s {
        pub(super) isa: super::super::blake2s::B2sIsa,
        pub(super) out: usize,
    }

    impl HashImpl for Blake2s {
        fn digest(&self, key: &[u8], data: Vec<u8>) -> CryptoFuture {
            if key.len() > crate::blake2::BLAKE2S_OUT_MAX {
                return ready(Err(CryptoError::BadKey));
            }
            let isa = self.isa;
            let mut ok = true;
            let mut out = alloc::vec![0u8; self.out];
            crate::blake2::api::blake2s_with(&mut out, &data, key, |h, t, f0, b, inc| {
                if !super::super::blake2s::compress(isa, h, t, f0, b, inc) {
                    ok = false;
                }
            });
            if !ok {
                return ready(Err(CryptoError::Hardware));
            }
            ready(Ok(out))
        }
    }

    /// SHA-384 (`out == 48`) or SHA-512.
    pub(super) struct Sha512 {
        pub(super) isa: Isa,
        pub(super) out: usize,
    }

    impl HashImpl for Sha512 {
        fn digest(&self, _key: &[u8], data: Vec<u8>) -> CryptoFuture {
            let mut st = if self.out == 48 {
                SHA384_IV
            } else {
                crate::sha512::H0
            };
            let (blocks, rest) = crate::as_blocks::<128>(&data);
            let mut tail = [[0u8; 128]; 2];
            let n = md_pad::<128, 16>(rest, data.len() as u64, &mut tail);
            let ok = super::super::sha512::blocks(self.isa, &mut st, blocks)
                && super::super::sha512::blocks(self.isa, &mut st, &tail[..n]);
            tail.as_flattened_mut().zeroize();
            if !ok {
                return ready(Err(CryptoError::Hardware));
            }
            let mut out: Vec<u8> = st.iter().flat_map(|w| w.to_be_bytes()).collect();
            out.truncate(self.out);
            ready(Ok(out))
        }
    }
}

#[cfg(feature = "kernel")]
fn hash_info(name: &str, isa: Isa, block: usize, out: usize) -> crate::api::AlgInfo {
    crate::api::AlgInfo {
        name: String::from(name),
        driver: alloc::format!("{name}-{}", isa.suffix()),
        priority: crate::api::PRIORITY_CPU + isa.rank(),
        kind: crate::api::Kind::Hash,
        block_size: block,
        out_size: out,
        iv_size: 0,
        key_sizes: Vec::new(),
        offload: false,
    }
}

/// Register the SHA-1/224/256/384/512 variants this CPU supports. Driver
/// names: `sha1-{ssse3,avx,avx2,ni}`, `sha224-…`, `sha256-…`,
/// `sha384-{ssse3,avx,avx2,ni}`, `sha512-…` (`-ni` is the SHA512
/// extension there, registered only once [`super::sha512::ext_verified`]
/// passed).
#[cfg(feature = "kernel")]
pub(crate) fn register_hashes(failed: &mut Vec<String>) {
    use crate::api::{HashImpl, Imp};
    use crate::arch::register_cpu;

    for isa in Isa::ALL {
        if super::sha1::supported(isa) {
            let imp: Arc<dyn HashImpl> = Arc::new(drivers::Sha1(isa));
            register_cpu(hash_info("sha1", isa, 64, 20), Imp::Hash(imp), failed);
        }
        if super::sha256::supported(isa) {
            for (name, out) in [("sha224", 28), ("sha256", 32)] {
                let imp: Arc<dyn HashImpl> = Arc::new(drivers::Sha256 { isa, out });
                register_cpu(hash_info(name, isa, 64, out), Imp::Hash(imp), failed);
            }
        }
        let sha512_ok =
            super::sha512::supported(isa) && (isa != Isa::Ni || super::sha512::ext_verified());
        if sha512_ok {
            for (name, out) in [("sha384", 48), ("sha512", 64)] {
                let imp: Arc<dyn HashImpl> = Arc::new(drivers::Sha512 { isa, out });
                register_cpu(hash_info(name, isa, 128, out), Imp::Hash(imp), failed);
            }
        }
    }
    register_blake2s(failed);
}

/// `blake2s-{128,160,224,256}-{ssse3,avx512}` (Linux's library paths in
/// `lib/crypto/x86/blake2s.h`; v5.x registered them as `blake2s-*-x86`).
#[cfg(feature = "kernel")]
fn register_blake2s(failed: &mut Vec<String>) {
    use super::blake2s::{supported, B2sIsa};
    use crate::api::{AlgInfo, HashImpl, Imp, Kind};
    use crate::arch::register_cpu;

    for (isa, suffix, rank) in [(B2sIsa::Ssse3, "ssse3", 0), (B2sIsa::Avx512, "avx512", 30)] {
        if !supported(isa) || (isa == B2sIsa::Avx512 && !super::blake2s::avx512_verified()) {
            continue;
        }
        for out in [16usize, 20, 28, 32] {
            let name = alloc::format!("blake2s-{}", out * 8);
            let info = AlgInfo {
                driver: alloc::format!("{name}-{suffix}"),
                name,
                priority: crate::api::PRIORITY_CPU + rank,
                kind: Kind::Hash,
                block_size: 64,
                out_size: out,
                iv_size: 0,
                key_sizes: (0..=32).collect(),
                offload: false,
            };
            let imp: Arc<dyn HashImpl> = Arc::new(drivers::Blake2s { isa, out });
            register_cpu(info, Imp::Hash(imp), failed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::md_pad;

    #[test]
    fn padding_boundaries() {
        let mut out = [[0u8; 64]; 2];
        assert_eq!(md_pad::<64, 8>(&[0u8; 55], 55, &mut out), 1);
        assert_eq!(out[0][55], 0x80);
        assert_eq!(&out[0][56..], &(55u64 * 8).to_be_bytes());
        assert_eq!(md_pad::<64, 8>(&[0u8; 56], 120, &mut out), 2);
        assert_eq!(out[0][56], 0x80);
        assert_eq!(&out[1][56..], &(120u64 * 8).to_be_bytes());
        let mut out = [[0u8; 128]; 2];
        assert_eq!(md_pad::<128, 16>(&[], 128, &mut out), 1);
        assert_eq!(out[0][0], 0x80);
        assert_eq!(&out[0][112..], &(1024u128).to_be_bytes());
        assert_eq!(md_pad::<128, 16>(&[1u8; 112], 112, &mut out), 2);
    }
}
