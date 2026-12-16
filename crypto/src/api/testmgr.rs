// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.4-rc5): crypto/testmgr.c, crypto/testmgr.h.
//   https://github.com/torvalds/linux/blob/v7.4-rc5/crypto/testmgr.c
// Linux kernel credits: see LICENSES.md.

//! Known-answer self-tests run on every registration (Linux
//! `alg_test`). An algorithm name with no vectors here cannot be
//! registered, so an offload driver can never be selected for a
//! name nobody has checked it against.
//!
//! Vectors are from FIPS 180-4 / RFC 1321 ("abc"), RFC 4231 and
//! RFC 2202 ("Jefe"), SP 800-38A/38B (`2b7e1516…`), FIPS-197 C.1,
//! IEEE 1619 and the GCM specification test cases 2 and 4 (short
//! form). Each was rechecked against an independent implementation
//! when this table was written. Skciphers are checked in both
//! directions, AEADs also for rejecting a corrupted tag.
//!
//! The asymmetric and generator kinds have their own vector shapes
//! ([`SigVector`], [`KppVector`], [`AkVector`], [`RngVector`],
//! [`KemVector`]). An expected output too long to carry in full (an
//! ML-DSA signature, an ML-KEM ciphertext) may be written as
//! `"sha3-256:<hex>"`: the SHA3-256 of the expected bytes.
//!
//! [`fuzz`] is the second gate an accelerated implementation passes:
//! pseudorandom keys, IVs, lengths and data, compared against the
//! generic implementation of the same name (Linux's
//! `CONFIG_CRYPTO_SELFTESTS_FULL` comparison against the generic
//! driver, `crypto/testmgr.c`).

use alloc::vec;
use alloc::vec::Vec;

use super::{run_sync, AlgInfo, CryptoError, Dir, Imp};

/// One known-answer vector. All fields are hex.
struct Vector {
    key: &'static str,
    iv: &'static str,
    aad: &'static str,
    input: &'static str,
    output: &'static str,
}

const fn v(
    key: &'static str,
    iv: &'static str,
    input: &'static str,
    output: &'static str,
) -> Vector {
    Vector {
        key,
        iv,
        aad: "",
        input,
        output,
    }
}

const ABC: &str = "616263";
const JEFE: &str = "4a656665";
const JEFE_MSG: &str = "7768617420646f2079612077616e7420666f72206e6f7468696e673f";
const NIST_KEY: &str = "2b7e151628aed2a6abf7158809cf4f3c";
const NIST_MSG: &str = "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51";
const SEQ16: &str = "000102030405060708090a0b0c0d0e0f";

static MD5: &[Vector] = &[v("", "", ABC, "900150983cd24fb0d6963f7d28e17f72")];
static SHA1: &[Vector] = &[v("", "", ABC, "a9993e364706816aba3e25717850c26c9cd0d89d")];
static SHA224: &[Vector] = &[v(
    "",
    "",
    ABC,
    "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7",
)];
static SHA256: &[Vector] = &[v(
    "",
    "",
    ABC,
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
)];
static SHA384: &[Vector] = &[v(
    "",
    "",
    ABC,
    "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
)];
static SHA512: &[Vector] = &[v(
    "",
    "",
    ABC,
    "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
     2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
)];
static HMAC_MD5: &[Vector] = &[v(JEFE, "", JEFE_MSG, "750c783e6ab0b503eaa86e310a5db738")];
static HMAC_SHA1: &[Vector] = &[v(
    JEFE,
    "",
    JEFE_MSG,
    "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79",
)];
static HMAC_SHA224: &[Vector] = &[v(
    JEFE,
    "",
    JEFE_MSG,
    "a30e01098bc6dbbf45690f3a7e9e6d0f8bbea2a39e6148008fd05e44",
)];
static HMAC_SHA256: &[Vector] = &[
    v(
        JEFE,
        "",
        JEFE_MSG,
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
    ),
    // RFC 4231 case 6: a key longer than the block is hashed first.
    v(
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\
         aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\
         aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\
         aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\
         aaaaaa",
        "",
        "54657374205573696e67204c6172676572205468616e20426c6f636b2d53697a\
         65204b6579202d2048617368204b6579204669727374",
        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
    ),
];
static HMAC_SHA384: &[Vector] = &[v(
    JEFE,
    "",
    JEFE_MSG,
    "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649",
)];
static HMAC_SHA512: &[Vector] = &[v(
    JEFE,
    "",
    JEFE_MSG,
    "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554\
     9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737",
)];
static CMAC_AES: &[Vector] = &[
    v(
        NIST_KEY,
        "",
        "6bc1bee22e409f96e93d7e117393172a",
        "070a16b46b4d4144f79bdd9dd04a287c",
    ),
    v(
        "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
        "",
        "6bc1bee22e409f96e93d7e117393172a",
        "28a7023f452e8f82bd4bf28d8c37c35c",
    ),
];
static ECB_AES: &[Vector] = &[v(
    SEQ16,
    "",
    "00112233445566778899aabbccddeeff",
    "69c4e0d86a7b0430d8cdb78070b4c55a",
)];
static CBC_AES: &[Vector] = &[
    v(
        NIST_KEY,
        SEQ16,
        NIST_MSG,
        "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2",
    ),
    v(
        "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
        SEQ16,
        NIST_MSG,
        "4f021db243bc633d7178183a9fa071e8b4d9ada9ad7dedf4e5e738763f69145a",
    ),
];
static CTR_AES: &[Vector] = &[
    // A partial final block.
    v(
        NIST_KEY,
        "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
        "6bc1bee22e409f96e93d7e117393172aae2d8a57",
        "874d6191b620e3261bef6864990db6ce9806f66b",
    ),
    // The 128-bit counter carries out of every byte.
    v(
        NIST_KEY,
        "ffffffffffffffffffffffffffffffff",
        NIST_MSG,
        "e13338e36cb71962e00d020b4cedbd86d3dae15b04bb352fa0f59febfcb4da3e",
    ),
];
const XTS_KEY: &str = "1111111111111111111111111111111122222222222222222222222222222222";
const XTS_TWEAK: &str = "33333333330000000000000000000000";
static XTS_AES: &[Vector] = &[
    v(
        XTS_KEY,
        XTS_TWEAK,
        "4444444444444444444444444444444444444444444444444444444444444444",
        "c454185e6a16936e39334038acef838bfb186fff7480adc4289382ecd6d394f0",
    ),
    // Ciphertext stealing: 20 bytes.
    v(
        XTS_KEY,
        XTS_TWEAK,
        "000102030405060708090a0b0c0d0e0f10111213",
        "10642b8913b24313b8e37842cf08951c58f8279a",
    ),
];
static GCM_AES: &[Vector] = &[
    v(
        "00000000000000000000000000000000",
        "000000000000000000000000",
        "00000000000000000000000000000000",
        "0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf",
    ),
    Vector {
        key: "feffe9928665731c6d6a8f9467308308",
        iv: "cafebabefacedbaddecaf888",
        aad: "feedfacedeadbeef",
        input: "d9313225f88406e5a55909c5aff5269a",
        output: "42831ec2217774244b7221b784d0d49ce363fba551dfa93a595384bfdad5b98a",
    },
];
static CHACHAPOLY: &[Vector] = &[Vector {
    key: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    iv: "000102030405060708090a0b",
    aad: "61616421",
    input: "6e6172662063727970746f206170692073656c662d74657374",
    output: "e79a7a660974d739c7f750d3f96d6743ba15de817c00c8ca92b9da30f71f8165dec99255ebff7e0241",
}];

/// Signature vector. `sk` empty: a verify-only vector (then `pk` and
/// `sig` must be full hex). With `sk`, the public key is derived and
/// compared with `pk` (when given), and when the implementation can
/// sign, `sign(sk, msg, ctx, rnd)` must produce `sig` (`rnd` empty
/// selects the deterministic variant). Then `sig` must verify, and
/// neither a corrupted signature nor a corrupted message may.
pub(crate) struct SigVector {
    pub sk: &'static str,
    pub pk: &'static str,
    pub msg: &'static str,
    pub ctx: &'static str,
    pub rnd: &'static str,
    pub sig: &'static str,
}

/// Key-agreement vector: `public_key(secret) == public` (when
/// given) and `shared_secret(secret, peer) == shared`.
pub(crate) struct KppVector {
    pub secret: &'static str,
    pub public: &'static str,
    pub peer: &'static str,
    pub shared: &'static str,
}

/// Raw public-key encryption vector: `encrypt(pk, msg) == ct` and
/// `decrypt(sk, ct) == msg`. With `randomized` (PKCS #1 v1.5 padding)
/// encryption cannot reproduce `ct`; its output must instead be
/// `ct`-sized and decrypt to `msg`.
pub(crate) struct AkVector {
    pub pk: &'static str,
    pub sk: &'static str,
    pub msg: &'static str,
    pub ct: &'static str,
    pub randomized: bool,
}

/// DRBG vector in the CAVS no-prediction-resistance shape:
/// instantiate(`seed`, `pers`); reseed(`reseed`, "") when given;
/// generate(`addtl1`); generate(`addtl2`) must return `out`.
pub(crate) struct RngVector {
    pub seed: &'static str,
    pub pers: &'static str,
    pub reseed: &'static str,
    pub addtl1: &'static str,
    pub addtl2: &'static str,
    pub out: &'static str,
}

/// KEM vector: keygen(`seed`) gives an encapsulation key matching
/// `ek`; encaps(ek, `m`) gives `ct` and `ss`; decaps of that `ct`
/// gives `ss` and of a corrupted one something else (implicit
/// rejection).
pub(crate) struct KemVector {
    pub seed: &'static str,
    pub m: &'static str,
    pub ek: &'static str,
    pub ct: &'static str,
    pub ss: &'static str,
}

fn sig_vectors(name: &str) -> Option<&'static [SigVector]> {
    super::generic::sig_kat(name).or_else(|| super::asym_kat::sig_kat(name))
}

fn kpp_vectors(name: &str) -> Option<&'static [KppVector]> {
    super::generic::kpp_kat(name).or_else(|| super::asym_kat::kpp_kat(name))
}

fn ak_vectors(name: &str) -> Option<&'static [AkVector]> {
    super::asym_kat::ak_kat(name)
}

fn rng_vectors(name: &str) -> Option<&'static [RngVector]> {
    let _ = name;
    None
}

fn kem_vectors(name: &str) -> Option<&'static [KemVector]> {
    let _ = name;
    None
}

fn vectors(name: &str) -> Option<&'static [Vector]> {
    Some(match name {
        "md5" => MD5,
        "sha1" => SHA1,
        "sha224" => SHA224,
        "sha256" => SHA256,
        "sha384" => SHA384,
        "sha512" => SHA512,
        "hmac(md5)" => HMAC_MD5,
        "hmac(sha1)" => HMAC_SHA1,
        "hmac(sha224)" => HMAC_SHA224,
        "hmac(sha256)" => HMAC_SHA256,
        "hmac(sha384)" => HMAC_SHA384,
        "hmac(sha512)" => HMAC_SHA512,
        "cmac(aes)" => CMAC_AES,
        "ecb(aes)" => ECB_AES,
        "cbc(aes)" => CBC_AES,
        "ctr(aes)" => CTR_AES,
        "xts(aes)" => XTS_AES,
        "gcm(aes)" => GCM_AES,
        "rfc7539(chacha20,poly1305)" => CHACHAPOLY,
        "sha3-224" => SHA3_224,
        "sha3-256" => SHA3_256,
        "sha3-384" => SHA3_384,
        "sha3-512" => SHA3_512,
        "hmac(sha3-224)" => HMAC_SHA3_224,
        "hmac(sha3-256)" => HMAC_SHA3_256,
        "hmac(sha3-384)" => HMAC_SHA3_384,
        "hmac(sha3-512)" => HMAC_SHA3_512,
        _ => return None,
    })
}

// FIPS 202 "abc" digests and HMAC-SHA3 over RFC 2202's "Jefe" case,
// computed with OpenSSL 3.5 (Python `hashlib` / `hmac`).
static SHA3_224: &[Vector] = &[v(
    "",
    "",
    ABC,
    "e642824c3f8cf24ad09234ee7d3c766fc9a3a5168d0c94ad73b46fdf",
)];
static SHA3_256: &[Vector] = &[v(
    "",
    "",
    ABC,
    "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
)];
static SHA3_384: &[Vector] = &[v(
    "",
    "",
    ABC,
    "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b2\
     98d88cea927ac7f539f1edf228376d25",
)];
static SHA3_512: &[Vector] = &[v(
    "",
    "",
    ABC,
    "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e\
     10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0",
)];
static HMAC_SHA3_224: &[Vector] = &[v(
    JEFE,
    "",
    JEFE_MSG,
    "7fdb8dd88bd2f60d1b798634ad386811c2cfc85bfaf5d52bbace5e66",
)];
static HMAC_SHA3_256: &[Vector] = &[v(
    JEFE,
    "",
    JEFE_MSG,
    "c7d4072e788877ae3596bbb0da73b887c9171f93095b294ae857fbe2645e1ba5",
)];
static HMAC_SHA3_384: &[Vector] = &[v(
    JEFE,
    "",
    JEFE_MSG,
    "f1101f8cbf9766fd6764d2ed61903f21ca9b18f57cf3e1a23ca13508a93243ce\
     48c045dc007f26a21b3f5e0e9df4c20a",
)];
static HMAC_SHA3_512: &[Vector] = &[v(
    JEFE,
    "",
    JEFE_MSG,
    "5a4bfeab6166427c7a3647b747292b8384537cdb89afb3bf5665e4c5e709350b\
     287baec921fd7ca0ee7a0c31d022a95e1fc92ba9d77df883960275beb4e62024",
)];

/// Whether `name` has self-test vectors (and so may be registered).
pub fn has_vectors(name: &str) -> bool {
    vectors(name).is_some()
        || sig_vectors(name).is_some()
        || kpp_vectors(name).is_some()
        || ak_vectors(name).is_some()
        || rng_vectors(name).is_some()
        || kem_vectors(name).is_some()
}

/// Names that have vectors, for documentation and tests.
pub fn names() -> &'static [&'static str] {
    &[
        "md5",
        "sha1",
        "sha224",
        "sha256",
        "sha384",
        "sha512",
        "hmac(md5)",
        "hmac(sha1)",
        "hmac(sha224)",
        "hmac(sha256)",
        "hmac(sha384)",
        "hmac(sha512)",
        "cmac(aes)",
        "ecb(aes)",
        "cbc(aes)",
        "ctr(aes)",
        "xts(aes)",
        "gcm(aes)",
        "rfc7539(chacha20,poly1305)",
        "sha3-224",
        "sha3-256",
        "sha3-384",
        "sha3-512",
        "hmac(sha3-224)",
        "hmac(sha3-256)",
        "hmac(sha3-384)",
        "hmac(sha3-512)",
    ]
}

fn unhex(s: &str) -> Vec<u8> {
    let digit = |c: u8| match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => 0xff,
    };
    let b: Vec<u8> = s.bytes().filter(|c| !c.is_ascii_whitespace()).collect();
    b.chunks(2)
        .map(|p| (digit(p[0]) << 4) | digit(p[1]))
        .collect()
}

/// Whether this vector's key length is one the implementation
/// declares (an engine may take only some AES key sizes).
fn key_fits(info: &AlgInfo, key: &[u8]) -> bool {
    info.key_sizes.is_empty() || info.key_sizes.contains(&key.len())
}

/// Compare `got` with an expectation written as hex or as
/// `"sha3-256:<hex>"`.
fn expect_eq(expect: &str, got: &[u8]) -> bool {
    match expect.strip_prefix("sha3-256:") {
        Some(d) => crate::sha3::sha3_256(got).as_slice() == unhex(d).as_slice(),
        None => unhex(expect) == got,
    }
}

fn is_digest_form(s: &str) -> bool {
    s.starts_with("sha3-256:")
}

fn flip(mut b: Vec<u8>) -> Vec<u8> {
    let i = b.len() / 2;
    if let Some(x) = b.get_mut(i) {
        *x ^= 0x01;
    }
    b
}

fn sig_ok(s: &dyn super::SigImpl, t: &SigVector) -> bool {
    let msg = unhex(t.msg);
    let ctx = unhex(t.ctx);
    let mut pk = if is_digest_form(t.pk) {
        Vec::new()
    } else {
        unhex(t.pk)
    };
    let mut signed = None;
    if !t.sk.is_empty() {
        let sk = unhex(t.sk);
        let Ok(derived) = run_sync(s.public_key(&sk)) else {
            return false;
        };
        if !t.pk.is_empty() && !expect_eq(t.pk, &derived) {
            return false;
        }
        pk = derived;
        if s.can_sign() && !t.sig.is_empty() {
            let rnd = unhex(t.rnd);
            let Ok(sig) = run_sync(s.sign(&sk, msg.clone(), &ctx, &rnd)) else {
                return false;
            };
            if !expect_eq(t.sig, &sig) {
                return false;
            }
            signed = Some(sig);
        }
    }
    let sig = match signed {
        Some(sig) => sig,
        None if is_digest_form(t.sig) || t.sig.is_empty() => return !t.sk.is_empty(),
        None => unhex(t.sig),
    };
    if pk.is_empty() {
        return false;
    }
    run_sync(s.verify(&pk, msg.clone(), &ctx, sig.clone())).is_ok()
        && run_sync(s.verify(&pk, msg.clone(), &ctx, flip(sig.clone()))) == Err(CryptoError::Auth)
        && run_sync(s.verify(&pk, flip_or_extend(msg), &ctx, sig)) == Err(CryptoError::Auth)
}

/// A different message: one bit flipped, or a byte appended to an
/// empty one.
fn flip_or_extend(m: Vec<u8>) -> Vec<u8> {
    if m.is_empty() {
        vec![0]
    } else {
        flip(m)
    }
}

fn kpp_ok(k: &dyn super::KppImpl, t: &KppVector) -> bool {
    let secret = unhex(t.secret);
    if !t.public.is_empty() {
        match run_sync(k.public_key(&secret)) {
            Ok(p) if expect_eq(t.public, &p) => {}
            _ => return false,
        }
    }
    run_sync(k.shared_secret(&secret, unhex(t.peer))).is_ok_and(|z| expect_eq(t.shared, &z))
}

fn ak_ok(a: &dyn super::AkcipherImpl, t: &AkVector) -> bool {
    let (pk, sk, msg, ct) = (unhex(t.pk), unhex(t.sk), unhex(t.msg), unhex(t.ct));
    let enc_ok = match run_sync(a.encrypt(&pk, msg.clone())) {
        Ok(c) if !t.randomized => c == ct,
        Ok(c) => c.len() == ct.len() && run_sync(a.decrypt(&sk, c)).is_ok_and(|m| m == msg),
        Err(_) => false,
    };
    enc_ok && run_sync(a.decrypt(&sk, ct)).is_ok_and(|m| m == msg)
}

fn rng_ok(r: &dyn super::RngImpl, t: &RngVector) -> bool {
    let out = unhex(t.out);
    let Ok(mut st) = r.instantiate(&unhex(t.seed), &unhex(t.pers)) else {
        return false;
    };
    if !t.reseed.is_empty() && st.reseed(&unhex(t.reseed), &[]).is_err() {
        return false;
    }
    let mut buf = vec![0u8; out.len()];
    st.generate(&unhex(t.addtl1), &mut buf).is_ok()
        && st.generate(&unhex(t.addtl2), &mut buf).is_ok()
        && buf == out
}

fn kem_ok(k: &dyn super::KemImpl, t: &KemVector) -> bool {
    let sz = k.sizes();
    let Ok(both) = run_sync(k.keygen(&unhex(t.seed))) else {
        return false;
    };
    if both.len() != sz.ek + sz.dk || !expect_eq(t.ek, &both[..sz.ek]) {
        return false;
    }
    let (ek, dk) = both.split_at(sz.ek);
    let Ok(enc) = run_sync(k.encaps(ek, &unhex(t.m))) else {
        return false;
    };
    if enc.len() != sz.ct + sz.ss {
        return false;
    }
    let (ct, ss) = enc.split_at(sz.ct);
    expect_eq(t.ct, ct)
        && expect_eq(t.ss, ss)
        && run_sync(k.decaps(dk, ct.to_vec())).is_ok_and(|z| z == ss)
        && run_sync(k.decaps(dk, flip(ct.to_vec()))).is_ok_and(|z| z != ss)
}

/// Run `n` vectors through `ok`; true when there was at least one and
/// all passed.
fn all<T>(vecs: Option<&'static [T]>, ok: impl Fn(&T) -> bool) -> bool {
    match vecs {
        Some(v) if !v.is_empty() => v.iter().all(ok),
        _ => false,
    }
}

/// Run `name`'s vectors against `imp`. True only when at least one
/// vector applied and every applicable one matched.
pub fn run(info: &AlgInfo, imp: &Imp) -> bool {
    match imp {
        Imp::Sig(s) => return all(sig_vectors(&info.name), |t| sig_ok(s.as_ref(), t)),
        Imp::Kpp(k) => return all(kpp_vectors(&info.name), |t| kpp_ok(k.as_ref(), t)),
        Imp::Akcipher(a) => return all(ak_vectors(&info.name), |t| ak_ok(a.as_ref(), t)),
        Imp::Rng(r) => return all(rng_vectors(&info.name), |t| rng_ok(r.as_ref(), t)),
        Imp::Kem(k) => return all(kem_vectors(&info.name), |t| kem_ok(k.as_ref(), t)),
        Imp::Hash(_) | Imp::Skcipher(_) | Imp::Aead(_) => {}
    }
    let Some(vecs) = vectors(&info.name) else {
        return false;
    };
    let mut ran = 0usize;
    for t in vecs {
        let key = unhex(t.key);
        if !key_fits(info, &key) {
            continue;
        }
        let (iv, aad, input, output) = (unhex(t.iv), unhex(t.aad), unhex(t.input), unhex(t.output));
        let ok = match imp {
            Imp::Hash(h) => run_sync(h.digest(&key, input)).is_ok_and(|d| d == output),
            Imp::Skcipher(s) => {
                run_sync(s.crypt(&key, &iv, input.clone(), Dir::Encrypt)).is_ok_and(|c| c == output)
                    && run_sync(s.crypt(&key, &iv, output, Dir::Decrypt)).is_ok_and(|p| p == input)
            }
            Imp::Aead(a) => aead_ok(a.as_ref(), info, &key, &iv, &aad, &input, &output),
            _ => false,
        };
        if !ok {
            return false;
        }
        ran += 1;
    }
    ran > 0
}

fn aead_ok(
    a: &dyn super::AeadImpl,
    info: &AlgInfo,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    input: &[u8],
    output: &[u8],
) -> bool {
    let tag = info.out_size;
    if !a.tag_ok(tag) || output.len() != input.len() + tag {
        return false;
    }
    let sealed = run_sync(a.crypt(key, nonce, aad.to_vec(), input.to_vec(), tag, Dir::Encrypt));
    if sealed.as_deref() != Ok(output) {
        return false;
    }
    let opened = run_sync(a.crypt(key, nonce, aad.to_vec(), output.to_vec(), tag, Dir::Decrypt));
    if opened.as_deref() != Ok(input) {
        return false;
    }
    let mut bad = output.to_vec();
    if let Some(last) = bad.last_mut() {
        *last ^= 1;
    }
    run_sync(a.crypt(key, nonce, aad.to_vec(), bad, tag, Dir::Decrypt)) == Err(CryptoError::Auth)
}

// ── Differential fuzzing against the generic implementation ────────

/// Iterations [`super::register`] runs for an implementation above
/// the generic priority. Kernel tests of accelerated paths run more
/// through [`super::fuzz_driver`].
pub const REGISTER_FUZZ_ITERS: usize = 24;

/// SplitMix64: a deterministic stream, seeded per driver, so a
/// failure reproduces.
struct Prng(u64);

impl Prng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

fn seed_of(driver: &str) -> u64 {
    // FNV-1a.
    driver.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    })
}

/// Lengths that sit on the edges SIMD paths branch on (one block,
/// the 4/8/16-block strides of the AES-NI, VAES and NEON loops, the
/// SHA block, a page), with random lengths in between.
const EDGES: &[usize] = &[
    0, 1, 3, 15, 16, 17, 31, 32, 33, 47, 48, 63, 64, 65, 112, 127, 128, 129, 191, 192, 255, 256,
    257, 383, 384, 511, 512, 513, 1023, 1024, 1025, 2047, 4095, 4096, 4097,
];

fn pick_len(rng: &mut Prng, min: usize, step: usize) -> usize {
    let raw = if rng.below(2) == 0 {
        EDGES[rng.below(EDGES.len())]
    } else {
        rng.below(4200)
    };
    let raw = raw.max(min);
    if step > 1 {
        (raw / step).max(1) * step
    } else {
        raw
    }
}

fn pick_key(rng: &mut Prng, info: &AlgInfo) -> Vec<u8> {
    if !info.key_sizes.is_empty() {
        let n = info.key_sizes[rng.below(info.key_sizes.len())];
        return rng.bytes(n);
    }
    if info.name.starts_with("hmac(") {
        let n = rng.below(2 * info.block_size + 8);
        return rng.bytes(n);
    }
    Vec::new()
}

/// Cross-check `imp` against `reference` (the generic implementation
/// of the same algorithm) on `iters` pseudorandom requests. Hashes,
/// skciphers and AEADs are compared output for output (AEADs also
/// for opening their own output and refusing a corrupted tag), a
/// deterministic akcipher (raw RSA) on [`AKCIPHER_FUZZ_ITERS`] random
/// values under its vector key in both directions; other kinds rely on
/// their known-answer vectors and return true.
pub fn fuzz(info: &AlgInfo, imp: &Imp, reference: &Imp, iters: usize) -> bool {
    let mut rng = Prng(seed_of(&info.driver));
    for done in 0..iters {
        let key = pick_key(&mut rng, info);
        let ok = match (imp, reference) {
            (Imp::Hash(a), Imp::Hash(b)) => {
                let data = {
                    let n = pick_len(&mut rng, 0, 1);
                    rng.bytes(n)
                };
                let x = run_sync(a.digest(&key, data.clone()));
                let y = run_sync(b.digest(&key, data));
                x.is_ok() && x == y
            }
            (Imp::Skcipher(a), Imp::Skcipher(b)) => {
                let mut iv = rng.bytes(info.iv_size);
                // A quarter of the IVs end in all-ones, so counter
                // carries past 32 and 64 bits are exercised.
                if rng.below(4) == 0 {
                    let tail = iv.len().min(8);
                    let at = iv.len() - tail;
                    iv[at..].iter_mut().for_each(|x| *x = 0xff);
                }
                let stealing = info.name.starts_with("xts(") || info.name.starts_with("cts(");
                let (min, step) = if info.block_size > 1 && stealing {
                    (info.block_size, 1)
                } else if info.block_size > 1 {
                    (info.block_size, info.block_size)
                } else {
                    (0, 1)
                };
                let n = pick_len(&mut rng, min, step);
                let data = rng.bytes(n);
                let dir = if rng.below(2) == 0 {
                    Dir::Encrypt
                } else {
                    Dir::Decrypt
                };
                let x = run_sync(a.crypt(&key, &iv, data.clone(), dir));
                let y = run_sync(b.crypt(&key, &iv, data, dir));
                x.is_ok() && x == y
            }
            (Imp::Aead(a), Imp::Aead(b)) => {
                let nonce = rng.bytes(info.iv_size);
                let aad = {
                    let n = if rng.below(3) == 0 {
                        pick_len(&mut rng, 0, 1)
                    } else {
                        rng.below(48)
                    };
                    rng.bytes(n)
                };
                let data = {
                    let n = pick_len(&mut rng, 0, 1);
                    rng.bytes(n)
                };
                let tag = info.out_size;
                let x =
                    run_sync(a.crypt(&key, &nonce, aad.clone(), data.clone(), tag, Dir::Encrypt));
                let y =
                    run_sync(b.crypt(&key, &nonce, aad.clone(), data.clone(), tag, Dir::Encrypt));
                match (x, y) {
                    (Ok(x), Ok(y)) if x == y => {
                        run_sync(a.crypt(&key, &nonce, aad.clone(), x.clone(), tag, Dir::Decrypt))
                            .is_ok_and(|p| p == data)
                            && run_sync(a.crypt(&key, &nonce, aad, flip(x), tag, Dir::Decrypt))
                                == Err(CryptoError::Auth)
                    }
                    _ => false,
                }
            }
            (Imp::Akcipher(a), Imp::Akcipher(b)) => {
                let Some(t) = ak_vectors(&info.name).and_then(|v| v.iter().find(|t| !t.randomized))
                else {
                    return true;
                };
                if done >= AKCIPHER_FUZZ_ITERS {
                    return true;
                }
                let (pk, sk) = (unhex(t.pk), unhex(t.sk));
                // A leading zero byte keeps x below n; a set bit in the
                // next keeps it above 1.
                let mut x = rng.bytes(unhex(t.ct).len());
                x[0] = 0;
                x[1] |= 1;
                let e = run_sync(a.encrypt(&pk, x.clone()));
                let d = run_sync(a.decrypt(&sk, x.clone()));
                e.is_ok()
                    && d.is_ok()
                    && e == run_sync(b.encrypt(&pk, x.clone()))
                    && d == run_sync(b.decrypt(&sk, x))
            }
            _ => return true,
        };
        if !ok {
            return false;
        }
    }
    true
}

/// Akcipher iterations of [`fuzz`]: each is a private operation on
/// both implementations, far dearer than a hash.
pub const AKCIPHER_FUZZ_ITERS: usize = 4;
