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
        _ => return None,
    })
}

/// Whether `name` has self-test vectors (and so may be registered).
pub fn has_vectors(name: &str) -> bool {
    vectors(name).is_some()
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

/// Run `name`'s vectors against `imp`. True only when at least one
/// vector applied and every applicable one matched.
pub fn run(info: &AlgInfo, imp: &Imp) -> bool {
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
