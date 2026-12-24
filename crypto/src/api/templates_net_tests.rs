// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): crypto/authenc.c, crypto/authencesn.c,
// crypto/seqiv.c, crypto/echainiv.c, crypto/testmgr.c.
// Linux kernel credits: see LICENSES.md.

//! Smokes for the network templates (subsystem `crypto/templates`):
//! the known answers through the registry's handles, tag truncation,
//! key-blob parsing, the ESN MAC layout, the IV generators (fixed-salt
//! vectors and live instances) and the fuzz hooks. Names whose inner
//! algorithm another lane registers (`rfc4106(gcm(aes))`,
//! `rfc4309(ccm(aes))`) are exercised once it exists and skipped
//! before.

use alloc::vec;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, kt_assert_ne, TestResult};

use super::super::{
    alloc_aead, alloc_aead_sync, alloc_hash, alloc_skcipher, list, AlgInfo, CryptoError, Imp, Kind,
};
use super::*;

/// Every AEAD name with vectors in [`vectors::aead`].
const AEAD_NAMES: &[&str] = &[
    "authenc(hmac(sha1),cbc(aes))",
    "authenc(hmac(sha256),cbc(aes))",
    "authenc(hmac(sha384),cbc(aes))",
    "authenc(hmac(sha512),cbc(aes))",
    "authenc(hmac(sha1),ctr(aes))",
    "authenc(hmac(sha256),ctr(aes))",
    "authenc(hmac(sha384),ctr(aes))",
    "authenc(hmac(sha512),ctr(aes))",
    "authenc(hmac(sha1),rfc3686(ctr(aes)))",
    "authenc(hmac(sha256),rfc3686(ctr(aes)))",
    "authenc(hmac(sha384),rfc3686(ctr(aes)))",
    "authenc(hmac(sha512),rfc3686(ctr(aes)))",
    "authencesn(hmac(sha1),cbc(aes))",
    "authencesn(hmac(sha256),cbc(aes))",
    "authencesn(hmac(sha384),cbc(aes))",
    "authencesn(hmac(sha512),cbc(aes))",
    "authencesn(hmac(sha1),rfc3686(ctr(aes)))",
    "authencesn(hmac(sha256),rfc3686(ctr(aes)))",
    "authencesn(hmac(sha384),rfc3686(ctr(aes)))",
    "authencesn(hmac(sha512),rfc3686(ctr(aes)))",
    "rfc7539esp(chacha20,poly1305)",
];

/// IV generators whose inners the generic set (and this module) give.
const GENIV_NOW: &[&str] = &[
    "seqiv(rfc7539esp(chacha20,poly1305))",
    "seqiv(authenc(hmac(sha1),rfc3686(ctr(aes))))",
    "echainiv(authenc(hmac(sha256),cbc(aes)))",
    "echainiv(authencesn(hmac(sha1),cbc(aes)))",
];

/// IV generators over AEADs the CPU lanes register.
const GENIV_PENDING: &[&str] = &["seqiv(rfc4106(gcm(aes)))", "seqiv(rfc4309(ccm(aes)))"];

/// Run `vecs` through a registry handle for `name`.
fn run_handle_vectors(name: &str, vecs: &[AeadVec]) -> Result<usize, &'static str> {
    let mut tfm = alloc_aead(name).map_err(|_| "alloc_aead")?;
    let mut ran = 0;
    for v in vecs {
        let (key, iv, aad, pt, ct) = (
            unhex(v.key),
            unhex(v.iv),
            unhex(v.aad),
            unhex(v.pt),
            unhex(v.ct),
        );
        tfm.setkey(&key).map_err(|_| "setkey")?;
        if tfm.seal_sync(&iv, &aad, &pt).ok() != Some(ct.clone()) {
            return Err("seal differs from the vector");
        }
        if tfm.open_sync(&iv, &aad, &ct).ok() != Some(pt.clone()) {
            return Err("open differs from the vector");
        }
        let mut bad = ct.clone();
        bad[0] ^= 0x80;
        if tfm.open_sync(&iv, &aad, &bad) != Err(CryptoError::Auth) {
            return Err("a corrupted ciphertext opened");
        }
        let mut bad_aad = aad.clone();
        bad_aad.push(0);
        if tfm.open_sync(&iv, &bad_aad, &ct) != Err(CryptoError::Auth) {
            return Err("a changed AAD opened");
        }
        ran += 1;
    }
    Ok(ran)
}

fn smoke_templates_aead_known_answers() -> TestResult {
    for name in AEAD_NAMES {
        let Some(vecs) = vectors::aead(name) else {
            return TestResult::Fail("a listed name has no vectors");
        };
        match run_handle_vectors(name, vecs) {
            Ok(n) => kt_assert_eq!(n, vecs.len()),
            Err(e) => return TestResult::Fail(e),
        }
        let Ok(tfm) = alloc_aead(name) else {
            return TestResult::Fail("alloc_aead");
        };
        let outer = name.split('(').next().unwrap_or("");
        kt_assert!(tfm.info().driver.starts_with(outer));
        kt_assert_eq!(tfm.info().kind, Kind::Aead);
    }
    // The instances are listed (`/proc/crypto`) and selected.
    let listed = list();
    kt_assert!(AEAD_NAMES
        .iter()
        .all(|n| listed.iter().any(|r| r.info.name == *n && r.selected)));
    TestResult::Pass
}
kernel_test_in!("crypto/templates", smoke_templates_aead_known_answers);

fn smoke_templates_rfc3686_known_answers() -> TestResult {
    let Ok(mut tfm) = alloc_skcipher("rfc3686(ctr(aes))") else {
        return TestResult::Fail("alloc rfc3686(ctr(aes))");
    };
    kt_assert_eq!(tfm.info().iv_size, 8);
    let Some(vecs) = vectors::sk("rfc3686(ctr(aes))") else {
        return TestResult::Fail("vectors");
    };
    let Ok(mut ctr) = alloc_skcipher("ctr(aes)") else {
        return TestResult::Fail("alloc ctr(aes)");
    };
    for v in vecs {
        let (key, iv, pt, ct) = (unhex(v.key), unhex(v.iv), unhex(v.pt), unhex(v.ct));
        kt_assert!(tfm.setkey(&key).is_ok());
        kt_assert_eq!(tfm.encrypt_sync(&iv, &pt), Ok(ct.clone()));
        kt_assert_eq!(tfm.decrypt_sync(&iv, &ct), Ok(pt.clone()));
        // RFC 3686 §4: the counter block is nonce ‖ IV ‖ 1.
        let split = key.len() - 4;
        let mut block = key[split..].to_vec();
        block.extend_from_slice(&iv);
        block.extend_from_slice(&[0, 0, 0, 1]);
        kt_assert!(ctr.setkey(&key[..split]).is_ok());
        kt_assert_eq!(ctr.encrypt_sync(&block, &pt), Ok(ct));
    }
    // A key without its nonce is refused.
    kt_assert_eq!(tfm.setkey(&[0u8; 16]), Err(CryptoError::BadKey));
    TestResult::Pass
}
kernel_test_in!("crypto/templates", smoke_templates_rfc3686_known_answers);

fn smoke_templates_authenc_tags_and_key_blob() -> TestResult {
    let name = "authenc(hmac(sha256),cbc(aes))";
    let Ok(mut tfm) = alloc_aead(name) else {
        return TestResult::Fail("alloc");
    };
    kt_assert_eq!(tfm.tag_len(), 32);
    let ak = [0x0bu8; 32];
    let ek = [0x2bu8; 16];
    let blob = authenc_key_blob(&ak, &ek);
    kt_assert_eq!(
        authenc_extract_keys(&blob),
        Ok(AuthencKeys {
            auth: &ak[..],
            enc: &ek[..]
        })
    );
    kt_assert!(tfm.setkey(&blob).is_ok());
    let iv = [7u8; 16];
    let aad = [1u8, 2, 3, 4, 0, 0, 0, 9];
    let pt = [0x42u8; 48];
    let Ok(full) = tfm.seal_sync(&iv, &aad, &pt) else {
        return TestResult::Fail("seal");
    };
    // IPsec's truncated ICVs: a prefix of the full MAC.
    for t in [12usize, 16, 24] {
        kt_assert!(tfm.set_tag_len(t).is_ok());
        let Ok(short) = tfm.seal_sync(&iv, &aad, &pt) else {
            return TestResult::Fail("seal truncated");
        };
        kt_assert_eq!(short.as_slice(), &full[..48 + t]);
        kt_assert_eq!(tfm.open_sync(&iv, &aad, &short), Ok(pt.to_vec()));
    }
    kt_assert!(tfm.set_tag_len(0).is_err());
    kt_assert!(tfm.set_tag_len(33).is_err());
    kt_assert!(tfm.set_tag_len(32).is_ok());
    // The tag is HMAC(authkey, AAD ‖ ciphertext).
    let Ok(mut mac) = alloc_hash("hmac(sha256)") else {
        return TestResult::Fail("hmac");
    };
    kt_assert!(mac.setkey(&ak).is_ok());
    let mut covered = aad.to_vec();
    covered.extend_from_slice(&full[..48]);
    kt_assert_eq!(mac.digest_sync(&covered).ok().as_deref(), Some(&full[48..]));
    // CBC refuses a partial block.
    kt_assert_eq!(
        tfm.seal_sync(&iv, &aad, &pt[..47]),
        Err(CryptoError::BadLength)
    );
    // Malformed blobs (crypto_authenc_extractkeys's -EINVAL cases) and
    // a cipher key the inner cipher does not take.
    let mut wrong_type = blob.to_vec();
    wrong_type[2..4].copy_from_slice(&2u16.to_ne_bytes());
    let mut long_rta = blob.to_vec();
    long_rta[0..2].copy_from_slice(&12u16.to_ne_bytes());
    let mut too_long = blob.to_vec();
    too_long[4..8].copy_from_slice(&1000u32.to_be_bytes());
    let odd_cipher_key = authenc_key_blob(&ak, &[0u8; 17]);
    let bad: [&[u8]; 5] = [
        &blob[..3],
        &wrong_type,
        &long_rta,
        &too_long,
        &odd_cipher_key,
    ];
    for b in bad.iter().take(4) {
        kt_assert_eq!(authenc_extract_keys(b), Err(CryptoError::BadKey));
    }
    for b in bad {
        kt_assert!(tfm.setkey(b).is_ok());
        kt_assert_eq!(tfm.seal_sync(&iv, &aad, &pt), Err(CryptoError::BadKey));
    }
    // An empty MAC key is a valid blob (HMAC takes any length).
    kt_assert!(authenc_extract_keys(&authenc_key_blob(&[], &ek)).is_ok());
    // A packet path's allocation: the template over synchronous inners.
    kt_assert!(alloc_aead_sync(name).is_ok_and(|t| !t.info().offload));
    TestResult::Pass
}
kernel_test_in!(
    "crypto/templates",
    smoke_templates_authenc_tags_and_key_blob
);

fn smoke_templates_authencesn_layout() -> TestResult {
    let (Ok(mut esn), Ok(mut plain), Ok(mut cbc), Ok(mut mac)) = (
        alloc_aead("authencesn(hmac(sha256),cbc(aes))"),
        alloc_aead("authenc(hmac(sha256),cbc(aes))"),
        alloc_skcipher("cbc(aes)"),
        alloc_hash("hmac(sha256)"),
    ) else {
        return TestResult::Fail("alloc");
    };
    let (ak, ek, iv) = ([0x11u8; 32], [0x22u8; 16], [0x33u8; 16]);
    let blob = authenc_key_blob(&ak, &ek);
    kt_assert!(esn.setkey(&blob).is_ok() && plain.setkey(&blob).is_ok());
    kt_assert!(cbc.setkey(&ek).is_ok() && mac.setkey(&ak).is_ok());
    // ESP header with ESN: SPI ‖ seq_hi ‖ seq_lo, then the IV.
    let mut aad = vec![0xde, 0xad, 0xbe, 0xef, 0, 0, 0, 5, 0, 0, 0, 9];
    aad.extend_from_slice(&iv);
    let pt = [0x5au8; 32];
    let (Ok(sealed), Ok(other)) = (
        esn.seal_sync(&iv, &aad, &pt),
        plain.seal_sync(&iv, &aad, &pt),
    ) else {
        return TestResult::Fail("seal");
    };
    let Ok(ct) = cbc.encrypt_sync(&iv, &pt) else {
        return TestResult::Fail("cbc");
    };
    kt_assert_eq!(&sealed[..32], ct.as_slice());
    // RFC 4303 §3.3.2.1: SPI ‖ seq_lo ‖ IV ‖ ciphertext ‖ seq_hi.
    let mut covered = aad[..4].to_vec();
    covered.extend_from_slice(&aad[8..]);
    covered.extend_from_slice(&ct);
    covered.extend_from_slice(&aad[4..8]);
    kt_assert_eq!(
        mac.digest_sync(&covered).ok().as_deref(),
        Some(&sealed[32..])
    );
    kt_assert_ne!(sealed, other);
    kt_assert_eq!(esn.open_sync(&iv, &aad, &sealed), Ok(pt.to_vec()));
    // A wrong high half fails, and ESN needs SPI ‖ seq_hi at least.
    let mut wrong_hi = aad.clone();
    wrong_hi[7] ^= 1;
    kt_assert_eq!(
        esn.open_sync(&iv, &wrong_hi, &sealed),
        Err(CryptoError::Auth)
    );
    kt_assert_eq!(
        esn.seal_sync(&iv, &aad[..7], &pt),
        Err(CryptoError::BadLength)
    );
    TestResult::Pass
}
kernel_test_in!("crypto/templates", smoke_templates_authencesn_layout);

/// Run the fixed-salt vectors of `name` on a twin; `Ok(false)` when the
/// inner algorithm is not registered.
fn geniv_twin(name: &str) -> Result<bool, &'static str> {
    let Some((t, args)) = classify(name) else {
        return Err("not a template name");
    };
    let vecs = vectors::geniv(name).ok_or("no vectors")?;
    match build_geniv(name, t, args[0], Some(GENIV_TEST_SALT)) {
        Ok((info, twin)) => {
            if aead_vectors_ok(&info, twin.as_ref(), vecs) {
                Ok(true)
            } else {
                Err("fixed-salt vector mismatch")
            }
        }
        Err(CryptoError::NotFound) if super::super::lookup(args[0], Kind::Aead).is_err() => {
            Ok(false)
        }
        Err(_) => Err("build"),
    }
}

fn smoke_templates_geniv_known_answers() -> TestResult {
    for name in GENIV_NOW {
        match geniv_twin(name) {
            Ok(true) => {}
            Ok(false) => return TestResult::Fail("inner missing"),
            Err(e) => return TestResult::Fail(e),
        }
    }
    TestResult::Pass
}
kernel_test_in!("crypto/templates", smoke_templates_geniv_known_answers);

/// The IV generators over `rfc4106(gcm(aes))` / `rfc4309(ccm(aes))`:
/// skipped until those inner names are registered.
fn smoke_templates_geniv_pending_inners() -> TestResult {
    let mut ran = 0;
    for name in GENIV_PENDING {
        match geniv_twin(name) {
            Ok(true) => {
                kt_assert!(alloc_aead(name).is_ok());
                ran += 1;
            }
            Ok(false) => {}
            Err(e) => return TestResult::Fail(e),
        }
    }
    if ran == 0 {
        return TestResult::Skip("rfc4106(gcm(aes)) / rfc4309(ccm(aes)) not registered");
    }
    TestResult::Pass
}
kernel_test_in!("crypto/templates", smoke_templates_geniv_pending_inners);

fn smoke_templates_geniv_instances() -> TestResult {
    for name in GENIV_NOW {
        let Ok(mut tfm) = alloc_aead(name) else {
            return TestResult::Fail("alloc_aead");
        };
        let Some((t, args)) = classify(name) else {
            return TestResult::Fail("classify");
        };
        let Ok(mut inner) = alloc_aead(args[0]) else {
            return TestResult::Fail("inner");
        };
        let Some(key) = test_key(inner.info()) else {
            return TestResult::Fail("test key");
        };
        kt_assert!(tfm.setkey(&key).is_ok() && inner.setkey(&key).is_ok());
        let ivsize = tfm.info().iv_size;
        let tag = tfm.tag_len();
        let aad = [0x43u8, 0x21, 0xa5, 0xf8, 0, 0, 0, 1, 0, 0, 0, 7];
        let pt: Vec<u8> = (0u8..64).collect();
        let mut ivs = Vec::new();
        for seq in [7u64, 8, 1 << 40] {
            let nonce = seq_iv(ivsize, seq);
            let Ok(out) = tfm.seal_sync(&nonce, &aad, &pt) else {
                return TestResult::Fail("seal");
            };
            kt_assert_eq!(out.len(), ivsize + pt.len() + tag);
            let (iv, rest) = out.split_at(ivsize);
            // An ESP receiver opens it with the inner AEAD.
            let mut inner_aad = aad.to_vec();
            if iv_in_aad(args[0]) {
                inner_aad.extend_from_slice(iv);
            }
            kt_assert_eq!(inner.open_sync(iv, &inner_aad, rest), Ok(pt.clone()));
            // The generator's open ignores the request IV.
            kt_assert_eq!(
                tfm.open_sync(&[0u8; 16][..ivsize], &aad, &out),
                Ok(pt.clone())
            );
            let mut forged = out.clone();
            forged[1] ^= 4;
            kt_assert_eq!(tfm.open_sync(&nonce, &aad, &forged), Err(CryptoError::Auth));
            ivs.push((seq, iv.to_vec()));
        }
        if t == Tmpl::Seqiv {
            // seq ⊕ IV is the instance's constant salt.
            let salt = |i: usize| -> Vec<u8> {
                let s = seq_iv(ivsize, ivs[i].0);
                ivs[i].1.iter().zip(s.iter()).map(|(a, b)| a ^ b).collect()
            };
            kt_assert!(salt(0) == salt(1) && salt(1) == salt(2));
        } else {
            kt_assert!(ivs[0].1 != ivs[1].1 && ivs[1].1 != ivs[2].1 && ivs[0].1 != ivs[2].1);
        }
    }
    // Inners an IV generator cannot run over.
    for name in [
        "seqiv(authenc(hmac(sha256),cbc(aes)))",
        "echainiv(rfc7539esp(chacha20,poly1305))",
        "echainiv(authenc(hmac(sha256),ctr(aes)))",
        "echainiv(authenc(hmac(sha1),rfc3686(ctr(aes))))",
        "authenc(hmac(md5),cbc(aes))",
        "authenc(sha256,cbc(aes))",
        "authenc(hmac(sha256),cbc(aes)",
    ] {
        kt_assert!(alloc_aead(name).is_err());
    }
    TestResult::Pass
}
kernel_test_in!("crypto/templates", smoke_templates_geniv_instances);

/// Two independently built instances of `name`, for the fuzz hook.
fn pair(name: &str) -> Option<(AlgInfo, Imp, Imp)> {
    let (t, args) = classify(name)?;
    let (info, a) = build(name, t, &args).ok()?;
    let (_, b) = build(name, t, &args).ok()?;
    Some((info, a, b))
}

fn smoke_templates_fuzz_hooks() -> TestResult {
    for name in [
        "authenc(hmac(sha1),cbc(aes))",
        "authencesn(hmac(sha512),rfc3686(ctr(aes)))",
        "seqiv(authenc(hmac(sha1),rfc3686(ctr(aes))))",
        "echainiv(authencesn(hmac(sha1),cbc(aes)))",
    ] {
        let Some((info, a, b)) = pair(name) else {
            return TestResult::Fail("build");
        };
        kt_assert_eq!(fuzz(&info, &a, &b, 12), Some(true));
        kt_assert!(super::super::testmgr::fuzz(&info, &a, &b, 12));
    }
    // A generator that leaves the IV out of authenc's AAD makes packets
    // a correct one cannot open: the hook must see it.
    let name = "seqiv(authenc(hmac(sha1),rfc3686(ctr(aes))))";
    let Some((info, good, _)) = pair(name) else {
        return TestResult::Fail("build");
    };
    let Ok(inner) = super::super::lookup("authenc(hmac(sha1),rfc3686(ctr(aes)))", Kind::Aead)
    else {
        return TestResult::Fail("inner");
    };
    let Ok(inner_imp) = aead_of(&inner) else {
        return TestResult::Fail("inner imp");
    };
    let broken = Imp::Aead(alloc::sync::Arc::new(Geniv {
        echain: false,
        inner: inner_imp,
        iv_in_aad: false,
        ivsize: 8,
        salt: zeroize::Zeroizing::new([9u8; 16]),
    }));
    kt_assert_eq!(fuzz(&info, &broken, &good, 4), Some(false));
    kt_assert_eq!(self_test(&info, &broken), Some(false));
    kt_assert_eq!(self_test(&info, &good), Some(true));
    // Names that are not templates fall through to the generic paths.
    kt_assert_eq!(classify("gcm(aes)").map(|(t, _)| t), None);
    TestResult::Pass
}
kernel_test_in!("crypto/templates", smoke_templates_fuzz_hooks);
