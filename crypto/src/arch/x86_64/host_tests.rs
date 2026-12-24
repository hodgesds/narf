// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): crypto/testmgr.c (the vector and
// differential-fuzz model these tests follow).
// Linux kernel credits: see LICENSES.md.

//! Host unit tests for the x86 AES family. They run on the build
//! machine's CPU: AES-NI and PCLMULQDQ are required (a CPU without them
//! skips), the VAES levels run where the CPU has them.

extern crate std;

use alloc::vec::Vec;

use aes::cipher::{BlockEncrypt, KeyInit};

use super::aesni::{AesKey, CtrKind};
use super::modes;
use super::{Isa, Level};

const LEVELS: [Level; 3] = [Level::Ni, Level::Avx2, Level::Avx512];

fn bytes(seed: u64, n: usize) -> Vec<u8> {
    let mut x = seed | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn key(isa: Isa, k: &[u8]) -> alloc::boxed::Box<AesKey> {
    modes::new_key(isa, k).expect("key length")
}

/// FIPS 197 Appendix C.1-C.3: both schedules for every key size.
#[test]
fn fips197_appendix_c() {
    let Some(isa) = Isa::new(Level::Ni) else {
        std::eprintln!("no AES-NI; skipped");
        return;
    };
    let pt = hex("00112233445566778899aabbccddeeff");
    for (klen, ct) in [
        (16, "69c4e0d86a7b0430d8cdb78070b4c55a"),
        (24, "dda97ca4864cdfe06eaf70a0ec0d7191"),
        (32, "8ea2b7ca516745bfeafc49904b496089"),
    ] {
        let k: Vec<u8> = (0..klen as u8).collect();
        let k = key(isa, &k);
        let mut b: [u8; 16] = pt[..].try_into().unwrap();
        modes::enc1(isa, &k, &mut b);
        assert_eq!(b[..], hex(ct)[..], "AES-{} encrypt", klen * 8);
        modes::dec1(isa, &k, &mut b);
        assert_eq!(b[..], pt[..], "AES-{} decrypt", klen * 8);
        let mut many = Vec::new();
        for _ in 0..19 {
            many.extend_from_slice(&pt);
        }
        modes::ecb(isa, &k, &mut many, true);
        assert!(many.chunks(16).all(|c| c == &hex(ct)[..]));
        modes::ecb(isa, &k, &mut many, false);
        assert!(many.chunks(16).all(|c| c == &pt[..]));
    }
    let k = [0u8; 15];
    assert!(modes::new_key(isa, &k).is_none());
}

/// Every driver this CPU runs: its algorithm's vectors, then 2000
/// requests against the generic implementation.
#[test]
fn drivers_pass_vectors_and_fuzz() {
    let generic = crate::api::generic::algorithms();
    let mut ran = 0;
    for e in super::drivers::DRIVERS {
        let Some((info, imp)) = super::drivers::build(e) else {
            std::eprintln!("{}: CPU lacks the level; skipped", e.1);
            continue;
        };
        assert!(
            crate::api::testmgr::run(&info, &imp),
            "{}: vectors",
            info.driver
        );
        let (_, reference) = generic.iter().find(|(i, _)| i.name == info.name).unwrap();
        assert!(
            crate::api::testmgr::fuzz(&info, &imp, reference, 2000),
            "{}: fuzz",
            info.driver
        );
        ran += 1;
    }
    std::eprintln!("{ran} drivers checked");
}

/// The counter kinds at every level against a scalar model, with
/// counters about to wrap (the 64-bit split of `ctr(aes)`, the 32-bit
/// wrap of GCM's `inc32`) and lengths around the group sizes and the
/// section chunk.
#[test]
fn counters_match_scalar_model() {
    let lens = [
        0usize,
        1,
        15,
        16,
        17,
        127,
        128,
        129,
        255,
        256,
        257,
        1000,
        4096 + 7,
        3 * modes::CHUNK + 33,
    ];
    let kb = bytes(7, 16);
    let soft = aes::Aes128::new_from_slice(&kb).unwrap();
    let iv: [u8; 16] = bytes(9, 16).try_into().unwrap();
    for level in LEVELS {
        let Some(isa) = Isa::new(level) else {
            continue;
        };
        let k = key(isa, &kb);
        for kind in [CtrKind::Be128, CtrKind::Inc32, CtrKind::Xctr] {
            for start in [0u128, 5, (1 << 32) - 3, (1 << 64) - 3, u128::MAX - 2] {
                // XCTR's block index starts at 1 and never reaches 2^64.
                if kind == CtrKind::Xctr && start >= (1 << 64) - 1000 {
                    continue;
                }
                for &len in &lens {
                    let data = bytes(len as u64 ^ start as u64, len);
                    let mut img = start.to_le_bytes();
                    let mut got = data.clone();
                    modes::ctr(isa, kind, &k, &mut img, &iv, &mut got);
                    let mut want = data.clone();
                    for (i, b) in want.chunks_mut(16).enumerate() {
                        let i = i as u128;
                        let block = match kind {
                            CtrKind::Be128 => start.wrapping_add(i).to_be_bytes(),
                            CtrKind::Inc32 => {
                                let lo = (start as u32).wrapping_add(i as u32);
                                ((start & !0xffff_ffff) | u128::from(lo)).to_be_bytes()
                            }
                            CtrKind::Xctr => {
                                let c = start.wrapping_add(i).to_le_bytes();
                                core::array::from_fn(|j| c[j] ^ iv[j])
                            }
                        };
                        let mut ks = aes::Block::from(block);
                        soft.encrypt_block(&mut ks);
                        b.iter_mut().zip(ks.iter()).for_each(|(x, y)| *x ^= y);
                    }
                    assert!(got == want, "{level:?} {kind:?} start={start:#x} len={len}");
                    let blocks = len.div_ceil(16) as u128;
                    let next = match kind {
                        CtrKind::Inc32 => {
                            let lo = (start as u32).wrapping_add(blocks as u32);
                            (start & !0xffff_ffff) | u128::from(lo)
                        }
                        _ => start.wrapping_add(blocks),
                    };
                    assert_eq!(u128::from_le_bytes(img), next, "{level:?} {kind:?} counter");
                }
            }
        }
    }
}

/// XTS at every level against RustCrypto `xts-mode`, every key size,
/// lengths with stealing tails and past one section.
#[test]
fn xts_levels_match_reference() {
    use xts_mode::Xts128;
    for level in LEVELS {
        let Some(isa) = Isa::new(level) else {
            continue;
        };
        for klen in [32usize, 48, 64] {
            let keys = bytes(klen as u64, klen);
            let (a, b) = keys.split_at(klen / 2);
            for len in (16..300).chain([511, 512, 1000, 4096 + 13, 2 * modes::CHUNK + 17]) {
                let plain = bytes(len as u64, len);
                let tweak: [u8; 16] = bytes(len as u64 + 1, 16).try_into().unwrap();
                let mut want = plain.clone();
                macro_rules! reference {
                    ($c:ty) => {{
                        let x = Xts128::new(
                            <$c>::new_from_slice(a).unwrap(),
                            <$c>::new_from_slice(b).unwrap(),
                        );
                        x.encrypt_sector(&mut want, tweak);
                    }};
                }
                match klen {
                    32 => reference!(aes::Aes128),
                    48 => reference!(aes::Aes192),
                    _ => reference!(aes::Aes256),
                }
                let mut got = plain.clone();
                assert!(modes::xts_request(isa, &keys, &tweak, &mut got, true));
                assert!(got == want, "{level:?} enc key={klen} len={len}");
                assert!(modes::xts_request(isa, &keys, &tweak, &mut got, false));
                assert!(got == plain, "{level:?} dec key={klen} len={len}");
            }
        }
        // The dm-crypt units path at this level.
        let keys = bytes(3, 64);
        let plain = bytes(4, 4096 * 3);
        let mut got = plain.clone();
        assert!(modes::xts_units(
            isa,
            true,
            &keys,
            0xffff_ffff,
            4096,
            &mut got
        ));
        let x = Xts128::new(
            aes::Aes256::new_from_slice(&keys[..32]).unwrap(),
            aes::Aes256::new_from_slice(&keys[32..]).unwrap(),
        );
        let mut want = plain.clone();
        x.encrypt_area(
            &mut want,
            4096,
            0xffff_ffffu128,
            xts_mode::get_tweak_default,
        );
        assert!(got == want, "{level:?} units");
    }
}

/// GHASH and POLYVAL at every level against RustCrypto, around the
/// aggregation group sizes.
#[test]
fn universal_hashes_match_reference() {
    use ghash::universal_hash::{KeyInit as _, UniversalHash as _};
    let h: [u8; 16] = bytes(11, 16).try_into().unwrap();
    for level in LEVELS {
        let Some(isa) = Isa::new(level) else {
            continue;
        };
        for len in (0..600)
            .step_by(7)
            .chain([4096, modes::CHUNK + 40, 3 * modes::CHUNK])
        {
            let data = bytes(len as u64, len);
            let mut g = ghash::GHash::new(&h.into());
            g.update_padded(&data);
            let got = modes::universal_hash(isa, super::clmul::Hash::Ghash, &h, &data);
            assert_eq!(got[..], g.finalize()[..], "{level:?} ghash len={len}");
            let mut p = polyval::Polyval::new(&h.into());
            p.update_padded(&data);
            let got = modes::universal_hash(isa, super::clmul::Hash::Polyval, &h, &data);
            assert_eq!(got[..], p.finalize()[..], "{level:?} polyval len={len}");
        }
    }
}

/// The library fast paths (whatever level [`super::lib_isa`] picks)
/// against the RustCrypto crates and the generic drivers.
#[test]
fn library_paths_match_reference() {
    use aes_gcm::aead::AeadInPlace;
    if Isa::new(Level::Ni).is_none() {
        return;
    }
    for len in [0usize, 1, 16, 31, 255, 256, 1500, 9000] {
        let data = bytes(len as u64, len);
        let aad = bytes(len as u64 + 5, len % 37);
        let nonce: [u8; 12] = bytes(2, 12).try_into().unwrap();
        // GCM, both key sizes, full and truncated tags.
        for klen in [16usize, 32] {
            let k = bytes(klen as u64, klen);
            let mut want = data.clone();
            let tag_ref = if klen == 16 {
                aes_gcm::Aes128Gcm::new_from_slice(&k)
                    .unwrap()
                    .encrypt_in_place_detached(&nonce.into(), &aad, &mut want)
                    .unwrap()
            } else {
                aes_gcm::Aes256Gcm::new_from_slice(&k)
                    .unwrap()
                    .encrypt_in_place_detached(&nonce.into(), &aad, &mut want)
                    .unwrap()
            };
            let mut body = data.clone();
            let tag = super::gcm_seal(&k, &nonce, &aad, &mut body).expect("fast path");
            assert!(body == want && tag[..] == tag_ref[..], "gcm seal len={len}");
            let tag2 = crate::gcm::seal(&k, &nonce, &aad, &mut data.clone()).unwrap();
            assert_eq!(tag2, tag);
            let mut bad = tag;
            bad[3] ^= 1;
            assert_eq!(
                super::gcm_open(&k, &nonce, &aad, &mut body, &bad),
                Some(false)
            );
            assert!(body == want, "a failed open leaves the ciphertext");
            assert_eq!(
                super::gcm_open(&k, &nonce, &aad, &mut body, &tag[..12]),
                Some(true)
            );
            assert!(body == data);
            let key = crate::gcm::Key::new(&k, 12).unwrap();
            let mut body = data.clone();
            let mut t12 = [0u8; 12];
            key.seal(&nonce, &aad, &mut body, &mut t12).unwrap();
            assert_eq!(t12[..], tag[..12]);
            key.open(&nonce, &aad, &mut body, &t12).unwrap();
            assert!(body == data);
        }
        // CTR.
        let k: [u8; 16] = bytes(21, 16).try_into().unwrap();
        let mut iv = [0xffu8; 16];
        iv[0] = 0x12;
        let mut counter = crate::aes_ctr::Counter::new(iv);
        let mut got = data.clone();
        crate::aes_ctr::apply_keystream(&k, &mut counter, &mut got);
        let soft = aes::Aes128::new_from_slice(&k).unwrap();
        let mut want = data.clone();
        let mut c = u128::from_be_bytes(iv);
        for b in want.chunks_mut(16) {
            let mut ks = aes::Block::from(c.to_be_bytes());
            soft.encrypt_block(&mut ks);
            b.iter_mut().zip(ks.iter()).for_each(|(x, y)| *x ^= y);
            c = c.wrapping_add(1);
        }
        assert!(got == want, "ctr len={len}");
        assert_eq!(counter.0, c.to_be_bytes());
        // CCMP against the generic `ccm(aes)`.
        let nonce13: [u8; 13] = bytes(31, 13).try_into().unwrap();
        let mut body = data.clone();
        let tag: [u8; 8] = super::ccmp_seal(&k, &nonce13, &aad, &mut body, 8).unwrap()[..8]
            .try_into()
            .unwrap();
        let generic = crate::api::generic::algorithms();
        let (_, crate::api::Imp::Aead(ccm)) =
            generic.iter().find(|(i, _)| i.name == "ccm(aes)").unwrap()
        else {
            panic!("ccm(aes) is an AEAD");
        };
        let mut iv16 = alloc::vec![1u8];
        iv16.extend_from_slice(&nonce13);
        iv16.extend_from_slice(&[0, 0]);
        let want = crate::api::run_sync(ccm.crypt(
            &k,
            &iv16,
            aad.clone(),
            data.clone(),
            8,
            crate::api::Dir::Encrypt,
        ))
        .unwrap();
        assert!(
            body[..] == want[..len] && tag[..] == want[len..],
            "ccmp len={len}"
        );
        let mut bad = tag;
        bad[0] ^= 0x80;
        assert_eq!(
            super::ccmp_open(&k, &nonce13, &aad, &mut body, &bad),
            Some(false)
        );
        assert!(body[..] == want[..len]);
        assert_eq!(
            super::ccmp_open(&k, &nonce13, &aad, &mut body, &tag),
            Some(true)
        );
        assert!(body == data);
        assert_eq!(
            crate::aes_ccm::seal(&k, &nonce13, &aad, &mut data.clone()),
            Ok(tag)
        );
        // CMAC, both key sizes, against the generic `cmac(aes)`.
        let (_, crate::api::Imp::Hash(cm)) =
            generic.iter().find(|(i, _)| i.name == "cmac(aes)").unwrap()
        else {
            panic!("cmac(aes) is a hash");
        };
        let k32: [u8; 32] = bytes(41, 32).try_into().unwrap();
        let want = crate::api::run_sync(cm.digest(&k, data.clone())).unwrap();
        assert_eq!(crate::cmac_aes128::cmac_aes128(&k, &data)[..], want[..]);
        assert_eq!(super::cmac(&k, None, &data).unwrap()[..], want[..]);
        let want = crate::api::run_sync(cm.digest(&k32, data.clone())).unwrap();
        assert_eq!(crate::cmac_aes256::cmac_aes256(&k32, &data)[..], want[..]);
    }
}
