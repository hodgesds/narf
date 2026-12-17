// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): lib/crypto/aes.c, lib/crypto/x86/aes.h,
// lib/crypto/arm64/aes.h (the library AES cipher and its per-architecture
// dispatch; this file is written from FIPS 197 and NIST SP 800-38A).
// Linux kernel credits: see LICENSES.md.

//! The AES block cipher as a library primitive, on the CPU paths where
//! the machine has them: Linux's `aes_encrypt` / `aes_decrypt` with
//! `aes_preparekey` (`lib/crypto/aes.c`), which dispatch to AES-NI on
//! x86 and to the Crypto Extensions on arm64.
//!
//! [`Aes`] is for the code that runs AES one block at a time or over a
//! handful of blocks: RFC 3394 key wrap, the SP 800-90A CTR_DRBG and its
//! derivation function, Adiantum's middle block. It takes its engine
//! from the library dispatch in [`crate::arch`]:
//!
//! - x86_64: the AES-NI key of `arch::x86_64::modes` at
//!   `arch::x86_64::lib_isa` (every block runs inside a SIMD section).
//! - aarch64: `arch::aarch64::Engine::serial` / `serial_decrypt` (the
//!   Crypto Extensions, else the NEON-table AES on cores without FEAT_AES),
//!   and for [`Aes::new_bulk`] `Engine::new`, which also takes the
//!   bit-sliced NEON cipher on cores without FEAT_AES — eight blocks a
//!   pass, so worth it only for bulk CTR.
//! - elsewhere, in a loadable module, without the instructions or under
//!   [`crate::simd::force_portable_for_test`]: the RustCrypto `aes`
//!   fixsliced software cipher.
//!
//! Every engine is constant time; none indexes memory with key or data.
//! Schedules are zeroed on drop.

use alloc::boxed::Box;

use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use zeroize::Zeroize;

/// The portable cipher (RustCrypto `aes`, `zeroize` on drop).
enum Soft {
    K128(Box<aes::Aes128>),
    K192(Box<aes::Aes192>),
    K256(Box<aes::Aes256>),
}

impl Soft {
    fn new(key: &[u8]) -> Option<Self> {
        Some(match key.len() {
            16 => Soft::K128(Box::new(aes::Aes128::new(GenericArray::from_slice(key)))),
            24 => Soft::K192(Box::new(aes::Aes192::new(GenericArray::from_slice(key)))),
            32 => Soft::K256(Box::new(aes::Aes256::new(GenericArray::from_slice(key)))),
            _ => return None,
        })
    }

    fn encrypt(&self, b: &mut [u8; 16]) {
        let b = GenericArray::from_mut_slice(&mut b[..]);
        match self {
            Soft::K128(c) => c.encrypt_block(b),
            Soft::K192(c) => c.encrypt_block(b),
            Soft::K256(c) => c.encrypt_block(b),
        }
    }

    fn decrypt(&self, b: &mut [u8; 16]) {
        let b = GenericArray::from_mut_slice(&mut b[..]);
        match self {
            Soft::K128(c) => c.decrypt_block(b),
            Soft::K192(c) => c.decrypt_block(b),
            Soft::K256(c) => c.decrypt_block(b),
        }
    }
}

enum Imp {
    #[cfg(all(target_arch = "x86_64", any(test, feature = "kernel")))]
    Ni(
        crate::arch::x86_64::Isa,
        Box<crate::arch::x86_64::aesni::AesKey>,
    ),
    #[cfg(target_arch = "aarch64")]
    Arm(Box<crate::arch::aarch64::Engine>),
    Soft(Soft),
}

/// An expanded AES-128, -192 or -256 key on the library's engine.
pub(crate) struct Aes(Imp);

impl core::fmt::Debug for Aes {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let engine = match &self.0 {
            #[cfg(all(target_arch = "x86_64", any(test, feature = "kernel")))]
            Imp::Ni(..) => "aes-ni",
            #[cfg(target_arch = "aarch64")]
            Imp::Arm(e) if matches!(**e, crate::arch::aarch64::Engine::Ce(_)) => "aes-ce",
            #[cfg(target_arch = "aarch64")]
            Imp::Arm(_) => "aes-neon",
            Imp::Soft(_) => "aes-generic",
        };
        f.debug_struct("aes_lib::Aes")
            .field("engine", &engine)
            .finish_non_exhaustive()
    }
}

impl Aes {
    /// Expand `key` (16, 24 or 32 bytes) for one-block-at-a-time use
    /// (encryption only). `None` for another length.
    pub(crate) fn new(key: &[u8]) -> Option<Self> {
        Self::with(key, false, false)
    }

    /// [`Aes::new`] that can also decrypt.
    pub(crate) fn new_decrypt(key: &[u8]) -> Option<Self> {
        Self::with(key, true, false)
    }

    /// Expand `key` for bulk [`Aes::ctr128`] / [`Aes::encrypt_blocks`]:
    /// on aarch64 without FEAT_AES this is the bit-sliced NEON cipher,
    /// which is slower than the portable one for a single block.
    pub(crate) fn new_bulk(key: &[u8]) -> Option<Self> {
        Self::with(key, false, true)
    }

    /// The portable cipher regardless of the CPU (the reference the
    /// CPU paths are tested against).
    #[allow(dead_code)]
    pub(crate) fn portable(key: &[u8]) -> Option<Self> {
        Soft::new(key).map(|s| Aes(Imp::Soft(s)))
    }

    #[allow(unused_variables)]
    fn with(key: &[u8], decrypt: bool, bulk: bool) -> Option<Self> {
        if !matches!(key.len(), 16 | 24 | 32) {
            return None;
        }
        #[cfg(all(target_arch = "x86_64", any(test, feature = "kernel")))]
        if let Some(isa) = crate::arch::x86_64::lib_isa() {
            if let Some(k) = crate::arch::x86_64::modes::new_key(isa, key) {
                return Some(Aes(Imp::Ni(isa, k)));
            }
        }
        #[cfg(target_arch = "aarch64")]
        {
            use crate::arch::aarch64::Engine;
            let e = if bulk {
                Engine::new(key, decrypt)
            } else if decrypt {
                Engine::serial_decrypt(key)
            } else {
                Engine::serial(key)
            };
            if let Some(e) = e {
                return Some(Aes(Imp::Arm(Box::new(e))));
            }
        }
        Self::portable(key)
    }

    /// Whether this key runs on a CPU engine rather than the portable
    /// cipher (tests).
    #[allow(dead_code)]
    pub(crate) fn accelerated(&self) -> bool {
        !matches!(self.0, Imp::Soft(_))
    }

    /// Encrypt one block in place.
    pub(crate) fn encrypt_block(&self, b: &mut [u8; 16]) {
        match &self.0 {
            #[cfg(all(target_arch = "x86_64", any(test, feature = "kernel")))]
            Imp::Ni(isa, k) => crate::arch::x86_64::modes::enc1(*isa, k, b),
            #[cfg(target_arch = "aarch64")]
            Imp::Arm(e) => {
                crate::arch::aarch64::modes::BlockCipher::encrypt_blocks(&**e, &mut b[..])
            }
            Imp::Soft(s) => s.encrypt(b),
        }
    }

    /// Decrypt one block in place. The key must come from
    /// [`Aes::new_decrypt`] or [`Aes::portable`].
    pub(crate) fn decrypt_block(&self, b: &mut [u8; 16]) {
        match &self.0 {
            #[cfg(all(target_arch = "x86_64", any(test, feature = "kernel")))]
            Imp::Ni(isa, k) => crate::arch::x86_64::modes::dec1(*isa, k, b),
            #[cfg(target_arch = "aarch64")]
            Imp::Arm(e) => {
                crate::arch::aarch64::modes::BlockCipher::decrypt_blocks(&**e, &mut b[..])
            }
            Imp::Soft(s) => s.decrypt(b),
        }
    }

    /// ECB-encrypt the whole 16-byte blocks of `data` in place (a
    /// trailing partial block is left alone).
    #[allow(dead_code)]
    pub(crate) fn encrypt_blocks(&self, data: &mut [u8]) {
        let whole = data.len() & !15;
        let data = &mut data[..whole];
        match &self.0 {
            #[cfg(all(target_arch = "x86_64", any(test, feature = "kernel")))]
            Imp::Ni(isa, k) => crate::arch::x86_64::modes::ecb(*isa, k, data, true),
            #[cfg(target_arch = "aarch64")]
            Imp::Arm(e) => crate::arch::aarch64::modes::BlockCipher::encrypt_blocks(&**e, data),
            Imp::Soft(s) => {
                for c in data.chunks_exact_mut(16) {
                    let mut b = [0u8; 16];
                    b.copy_from_slice(c);
                    s.encrypt(&mut b);
                    c.copy_from_slice(&b);
                    b.zeroize();
                }
            }
        }
    }

    /// CBC-MAC update (SP 800-38B/C's chaining, BCC of SP 800-90A
    /// §10.3.3): `state = E(state ^ block)` over the whole blocks of
    /// `data` (a trailing partial block is ignored).
    pub(crate) fn cbcmac_blocks(&self, state: &mut [u8; 16], data: &[u8]) {
        let whole = data.len() & !15;
        let data = &data[..whole];
        match &self.0 {
            #[cfg(all(target_arch = "x86_64", any(test, feature = "kernel")))]
            Imp::Ni(isa, k) => {
                let mut m = crate::arch::x86_64::modes::CbcMac::new(*isa, k);
                *m.x = *state;
                m.update(data);
                *state = *m.x;
            }
            #[cfg(target_arch = "aarch64")]
            Imp::Arm(e) => {
                crate::arch::aarch64::modes::BlockCipher::cbcmac_blocks(&**e, state, data)
            }
            Imp::Soft(s) => {
                for c in data.chunks_exact(16) {
                    for (x, d) in state.iter_mut().zip(c) {
                        *x ^= d;
                    }
                    s.encrypt(state);
                }
            }
        }
    }

    /// CTR mode with the 128-bit big-endian counter `ctr` (SP 800-38A
    /// §6.5): XOR the keystream `E(ctr) ‖ E(ctr + 1) ‖ …` into `data`
    /// (any length); `ctr` ends advanced by one per block used, a
    /// partial last block included.
    pub(crate) fn ctr128(&self, ctr: &mut [u8; 16], data: &mut [u8]) {
        match &self.0 {
            #[cfg(all(target_arch = "x86_64", any(test, feature = "kernel")))]
            Imp::Ni(isa, k) => crate::arch::x86_64::modes::ctr_be(*isa, k, ctr, data),
            #[cfg(target_arch = "aarch64")]
            Imp::Arm(e) => crate::arch::aarch64::modes::BlockCipher::ctr128(&**e, ctr, data),
            Imp::Soft(s) => {
                let mut ks = [0u8; 16];
                for chunk in data.chunks_mut(16) {
                    ks = *ctr;
                    s.encrypt(&mut ks);
                    for (d, k) in chunk.iter_mut().zip(ks.iter()) {
                        *d ^= k;
                    }
                    *ctr = u128::from_be_bytes(*ctr).wrapping_add(1).to_be_bytes();
                }
                ks.zeroize();
            }
        }
    }
}

#[path = "aes_lib_tests.rs"]
mod tests;
