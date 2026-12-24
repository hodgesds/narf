// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): crypto/chacha.c (the chacha20 /
// xchacha20 / xchacha12 skcipher IV layouts), crypto/chacha20poly1305.c
// (rfc7539), lib/crypto/x86/chacha.h, lib/crypto/x86/poly1305.h.
// Linux kernel credits: see LICENSES.md.

//! Crypto API drivers for the x86 ChaCha paths:
//! `chacha20-{ssse3,avx2,avx512vl}`, `xchacha20-*`, `xchacha12-*` and
//! `rfc7539-chacha20-poly1305-*` (ChaCha on the named instruction set,
//! Poly1305 in radix 2^64).
//!
//! The skcipher IVs follow Linux `crypto/chacha.c`: `chacha20` takes 16
//! bytes, state words 12..15 (word 12 the 32-bit block counter);
//! `xchacha*` take 32, the first 16 HChaCha's nonce, then the stream
//! position (bytes 24..32) and the rest of the nonce (16..24) as words
//! 12..15 under the derived key.
//!
//! The plain `chacha20` / `xchacha*` names have generic drivers and
//! vectors from the arm64 lane; until those are merged these
//! registrations are refused as duplicates of an unknown name, which
//! [`crate::arch::register_cpu`] ignores.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use zeroize::{Zeroize, Zeroizing};

use super::chacha::{hchacha, supported, xor, xor_portable, ChaIsa};
use super::poly1305::Poly64;
use crate::api::{
    ready, AeadImpl, AlgInfo, CryptoError, CryptoFuture, Dir, Imp, Kind, SkcipherImpl,
};
use crate::arch::register_cpu;

const SIGMA: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

/// `consts ‖ key ‖ words` as a ChaCha state.
fn state(key: &[u32; 8], words: [u32; 4]) -> [u32; 16] {
    let mut s = [0u32; 16];
    s[..4].copy_from_slice(&SIGMA);
    s[4..12].copy_from_slice(key);
    s[12..].copy_from_slice(&words);
    s
}

fn key_words(key: &[u8]) -> [u32; 8] {
    core::array::from_fn(|i| le32(&key[4 * i..]))
}

/// The skcipher flavours.
#[derive(Copy, Clone, PartialEq, Eq)]
enum Flavour {
    /// `chacha20`: 16-byte IV.
    ChaCha20,
    /// `xchacha20` / `xchacha12`: 32-byte IV, HChaCha subkey.
    XChaCha(u32),
}

struct ChaChaSk {
    isa: ChaIsa,
    flavour: Flavour,
}

impl SkcipherImpl for ChaChaSk {
    fn crypt(&self, key: &[u8], iv: &[u8], mut data: Vec<u8>, _dir: Dir) -> CryptoFuture {
        if key.len() != 32 {
            return ready(Err(CryptoError::BadKey));
        }
        let mut k = Zeroizing::new(key_words(key));
        let (mut st, rounds) = match self.flavour {
            Flavour::ChaCha20 => {
                if iv.len() != 16 {
                    return ready(Err(CryptoError::BadIv));
                }
                (state(&k, core::array::from_fn(|i| le32(&iv[4 * i..]))), 20)
            }
            Flavour::XChaCha(rounds) => {
                if iv.len() != 32 {
                    return ready(Err(CryptoError::BadIv));
                }
                let mut h = state(&k, core::array::from_fn(|i| le32(&iv[4 * i..])));
                *k = hchacha(&h, rounds);
                h.zeroize();
                let words = [
                    le32(&iv[24..]),
                    le32(&iv[28..]),
                    le32(&iv[16..]),
                    le32(&iv[20..]),
                ];
                (state(&k, words), rounds)
            }
        };
        let ok = xor(self.isa, &mut st, &mut data, rounds);
        st.zeroize();
        if !ok {
            data.zeroize();
            return ready(Err(CryptoError::Hardware));
        }
        ready(Ok(data))
    }
}

/// RFC 8439 §2.8 ChaCha20-Poly1305 with ChaCha on `isa`.
struct ChaPoly {
    isa: ChaIsa,
}

/// The tag over `aad` and `ct` (RFC 8439 §2.8 layout) under `otk`.
fn tag(otk: &[u8; 32], aad: &[u8], ct: &[u8]) -> [u8; 16] {
    let pad = [0u8; 16];
    let mut p = Poly64::new(otk);
    p.update(aad);
    p.update(&pad[..aad.len().wrapping_neg() & 15]);
    p.update(ct);
    p.update(&pad[..ct.len().wrapping_neg() & 15]);
    p.update(&(aad.len() as u64).to_le_bytes());
    p.update(&(ct.len() as u64).to_le_bytes());
    p.finalize()
}

impl AeadImpl for ChaPoly {
    fn tag_ok(&self, tag_len: usize) -> bool {
        tag_len == 16
    }

    fn crypt(
        &self,
        key: &[u8],
        nonce: &[u8],
        aad: Vec<u8>,
        mut data: Vec<u8>,
        _tag_len: usize,
        dir: Dir,
    ) -> CryptoFuture {
        if key.len() != 32 {
            return ready(Err(CryptoError::BadKey));
        }
        if nonce.len() != 12 {
            return ready(Err(CryptoError::BadIv));
        }
        if !supported(self.isa) {
            return ready(Err(CryptoError::Hardware));
        }
        let k = Zeroizing::new(key_words(key));
        let mut st = state(
            &k,
            [0, le32(&nonce[0..]), le32(&nonce[4..]), le32(&nonce[8..])],
        );
        // Block 0 is the one-time Poly1305 key; the payload starts at 1.
        let mut otk = Zeroizing::new([0u8; 64]);
        xor_portable(&mut st, &mut otk[..], 20);
        let otk32: &[u8; 32] = otk[..32].try_into().unwrap_or_else(|_| unreachable!());
        let r = match dir {
            Dir::Encrypt => {
                let ok = xor(self.isa, &mut st, &mut data, 20);
                if ok {
                    let t = tag(otk32, &aad, &data);
                    data.extend_from_slice(&t);
                    Ok(data)
                } else {
                    data.zeroize();
                    Err(CryptoError::Hardware)
                }
            }
            Dir::Decrypt => match data.len().checked_sub(16) {
                None => Err(CryptoError::BadLength),
                Some(split) => {
                    let got = data.split_off(split);
                    let want = tag(otk32, &aad, &data);
                    let diff = want.iter().zip(&got).fold(0u8, |d, (a, b)| d | (a ^ b));
                    if diff != 0 {
                        Err(CryptoError::Auth)
                    } else if xor(self.isa, &mut st, &mut data, 20) {
                        Ok(data)
                    } else {
                        data.zeroize();
                        Err(CryptoError::Hardware)
                    }
                }
            },
        };
        st.zeroize();
        ready(r)
    }
}

fn info(name: &str, driver: String, kind: Kind, rank: u32, out: usize, iv: usize) -> AlgInfo {
    AlgInfo {
        name: String::from(name),
        driver,
        priority: crate::api::PRIORITY_CPU + rank,
        kind,
        block_size: 1,
        out_size: out,
        iv_size: iv,
        key_sizes: alloc::vec![32],
        offload: false,
    }
}

/// Register the ChaCha drivers this CPU supports.
pub(crate) fn register(failed: &mut Vec<String>) {
    for (isa, rank) in [(ChaIsa::Ssse3, 0), (ChaIsa::Avx2, 20), (ChaIsa::Avx512, 30)] {
        if !supported(isa) {
            continue;
        }
        let sfx = isa.suffix();
        for (name, flavour, iv) in [
            ("chacha20", Flavour::ChaCha20, 16),
            ("xchacha20", Flavour::XChaCha(20), 32),
            ("xchacha12", Flavour::XChaCha(12), 32),
        ] {
            let imp: Arc<dyn SkcipherImpl> = Arc::new(ChaChaSk { isa, flavour });
            register_cpu(
                info(name, format!("{name}-{sfx}"), Kind::Skcipher, rank, 0, iv),
                Imp::Skcipher(imp),
                failed,
            );
        }
        let imp: Arc<dyn AeadImpl> = Arc::new(ChaPoly { isa });
        register_cpu(
            info(
                "rfc7539(chacha20,poly1305)",
                format!("rfc7539-chacha20-poly1305-{sfx}"),
                Kind::Aead,
                rank,
                16,
                12,
            ),
            Imp::Aead(imp),
            failed,
        );
    }
}
