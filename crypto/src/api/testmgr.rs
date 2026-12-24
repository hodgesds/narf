// SPDX-License-Identifier: GPL-2.0-or-later AND MIT AND ISC
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 2002 James Morris <jmorris@intercode.com.au>
// Copyright (c) 2002 Jean-Francois Dive <jef@linuxbe.org>
// Copyright (c) 2007 Nokia Siemens Networks
// Copyright (c) 2008 Herbert Xu <herbert@gondor.apana.org.au>
// Copyright (c) 2019 Google LLC
// Copyright (c) 2010, Intel Corporation.
// Copyright (c) 2018 Google LLC (Adiantum and NHPoly1305 test vectors)
// Copyright (c) 2013-2026 Frank Denis (libsodium XChaCha20 test vectors)
// Related Linux source (v7.4-rc5): crypto/testmgr.c, crypto/testmgr.h.
//   https://github.com/torvalds/linux/blob/v7.4-rc5/crypto/testmgr.c
// Linux sources for portions of this file:
// - crypto/testmgr.h (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/crypto/testmgr.h
//   Original authors: James Morris, Jean-Francois Dive, Herbert Xu,
//   Aidan O'Mahony, Adrian Hoban, Gabriele Paoloni, Tadeusz Struk
//   (RFC 4106 AES-GCM vectors, Intel Corporation), and the contributors
//   of the RFC 4309 / 4543 ESP and the XCTR / HCTR2 vectors (Google LLC,
//   from the HCTR2 reference implementation).
//   Used here: the rfc4106(gcm(aes)), rfc4309(ccm(aes)),
//   rfc4543(gcm(aes)), xctr(aes) and hctr2(aes) vectors as testmgr.h
//   carries them, and the ecb(des3_ede) and cbc(des3_ede) vectors
//   (des3_ede_tv_template, des3_ede_cbc_tv_template; OpenSSL-derived,
//   as testmgr.h notes), the lrw(aes) vectors (aes_lrw_tv_template, the
//   IEEE P1619 LRW-32-AES vectors), and the chacha20, xchacha20,
//   xchacha12, adiantum, crc32c and crc32 vectors.
// - crypto/testmgr.h at v6.17 (GPL-2.0-or-later): the nhpoly1305 vectors
//   (nhpoly1305_tv_template, removed in v6.18)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.17/crypto/testmgr.h
//   Original authors: as for v7.3-rc4 above
// Other sources for portions of this file:
// - https://github.com/google/adiantum (MIT): the Adiantum and NHPoly1305
//   vectors, which testmgr.h took from that reference implementation
//   Original authors: Google LLC
// - libsodium test/default/xchacha20.c (ISC): XChaCha20 vectors 0 and 1,
//   and the inputs of XChaCha12 vectors 0 and 1
//   Original authors: Frank Denis
// Modified for NARF. Attribution updated 2026-12-16.
// Linux kernel credits: see LICENSES.md.

//! Known-answer self-tests run on every registration (Linux
//! `alg_test`). An algorithm name with no vectors here cannot be
//! registered, so an offload driver can never be selected for a
//! name nobody has checked it against.
//!
//! Vectors are from FIPS 180-4 / RFC 1321 ("abc"), RFC 4231 and
//! RFC 2202 ("Jefe"), SP 800-38A/38B (`2b7e1516…`), FIPS-197 C.1,
//! IEEE 1619 and the GCM specification test cases 2 and 4 (short
//! form), 9 and 18; SP 800-38B D.1/D.2, SP 800-38C C.1-C.3, RFC 3610,
//! RFC 3566, RFC 3962, RFC 8452 Appendix A, and the HCTR2 reference
//! implementation's XCTR and HCTR2 vectors and the RFC 4106 / 4309 /
//! 4543 ESP vectors as Linux's `crypto/testmgr.h` carries them, and
//! for TDEA the OpenSSL-derived vectors `testmgr.h` carries
//! (`des3_ede_tv_template`, `des3_ede_cbc_tv_template`); FIPS 197
//! Appendix C, FIPS 81 Appendices B and C (DES ECB and CBC), SP 800-38B
//! D.4 (TDEA CMAC) and the IEEE P1619 LRW-AES vectors `testmgr.h`
//! carries; NARF's own DES / TDEA CTR vectors. Each was
//! rechecked against an independent implementation (OpenSSL 3.5 for
//! TDEA) when this table was written. Skciphers are checked in both directions, AEADs also
//! for rejecting a corrupted tag.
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

/// One known-answer vector. All fields are hex. `tag` is an AEAD
/// vector's tag length when it is not the algorithm's maximum
/// (`AlgInfo::out_size`); 0 means the maximum.
struct Vector {
    key: &'static str,
    iv: &'static str,
    aad: &'static str,
    input: &'static str,
    output: &'static str,
    tag: usize,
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
        tag: 0,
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
    // SP 800-38B D.1 examples 1 and 4, D.2 example 2 (AES-192).
    v(
        "2b7e151628aed2a6abf7158809cf4f3c",
        "",
        "",
        "bb1d6929e95937287fa37d129b756746",
    ),
    v(
        "2b7e151628aed2a6abf7158809cf4f3c",
        "",
        "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51\
         30c81c46a35ce411",
        "dfa66747de9ae63030ca32611497c827",
    ),
    v(
        "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
        "",
        "6bc1bee22e409f96e93d7e117393172a",
        "9e99a7bf31e710900662f65e617c5184",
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
        tag: 0,
    },
    // GCM specification test case 9 (AES-192), and test case 18
    // (AES-256 with AAD) with its tag truncated to 96 bits.
    Vector {
        key: "feffe9928665731c6d6a8f9467308308feffe9928665731c",
        iv: "cafebabefacedbaddecaf888",
        aad: "",
        input: "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
            1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255",
        output: "3980ca0b3c00e841eb06fac4872a2757859e1ceaa6efd984628593b40ca1e19c\
            7d773d00c144c525ac619d18c84a3f4718e2448b2fe324d9ccda2710acade256\
            9924a7c8587336bfb118024db8674a14",
        tag: 16,
    },
    Vector {
        key: "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
        iv: "cafebabefacedbaddecaf888",
        aad: "feedfacedeadbeeffeedfacedeadbeefabaddad2",
        input: "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
            1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
        output: "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa\
            8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f66276fc6ece\
            0f4e1768cddf8853",
        tag: 12,
    },
];
// Linux crypto/testmgr.h des3_ede_tv_template[0..3] (GPL-2.0-or-later;
// holders in this file's header; the template credits OpenSSL).
static ECB_DES3_EDE: &[Vector] = &[
    v(
        "0123456789abcdef5555555555555555fedcba9876543210",
        "",
        "736f6d6564617461",
        "18d748e563620572",
    ),
    v(
        "0352020767208217860287665908219864056abdfea93457",
        "",
        "7371756967676c65",
        "c07d2a0fa566fa30",
    ),
    v(
        "10461034899880209107d0158919010119079210981a0101",
        "",
        "0000000000000000",
        "e1ef62c332fe825b",
    ),
];
// Linux crypto/testmgr.h des3_ede_cbc_tv_template[0], first four blocks
// (GPL-2.0-or-later; holders in this file's header).
static CBC_DES3_EDE: &[Vector] = &[v(
    "e9c0ff2e760b6424444d995a12d640c0eac284e81495dbe8",
    "7d3388930f93b242",
    "6f54206f614d796e532063656572737454206f6f4d206e612079655372637465",
    "0e2db6973c5633f4671721c76e8ad54974b34905c51cd0ed12565c5396b6007d",
)];

// ── Single-block ciphers, the null algorithms, and names only a
// template serves ─────────────────────────────────────────────────

/// FIPS 197 Appendix C.1-C.3 (`aes`, one block per key size).
static AES: &[Vector] = &[
    v(
        SEQ16,
        "",
        "00112233445566778899aabbccddeeff",
        "69c4e0d86a7b0430d8cdb78070b4c55a",
    ),
    v(
        "000102030405060708090a0b0c0d0e0f1011121314151617",
        "",
        "00112233445566778899aabbccddeeff",
        "dda97ca4864cdfe06eaf70a0ec0d7191",
    ),
    v(
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        "",
        "00112233445566778899aabbccddeeff",
        "8ea2b7ca516745bfeafc49904b496089",
    ),
];
/// FIPS 81 Appendix B Table B1 (ECB) and Appendix C Table C1 (CBC):
/// "Now is the time for all " under `0123456789abcdef`.
const FIPS81_KEY: &str = "0123456789abcdef";
const FIPS81_MSG: &str = "4e6f77206973207468652074696d6520666f7220616c6c20";
static DES: &[Vector] = &[v(
    FIPS81_KEY,
    "",
    FIPS81_MSG,
    "3fa40e8a984d48156a271787ab8883f9893d51ec4b563b53",
)];
static CBC_DES: &[Vector] = &[v(
    FIPS81_KEY,
    "1234567890abcdef",
    FIPS81_MSG,
    "e5c7cdde872bf27c43e934008c389c0f683788499a7c05f6",
)];
/// NARF's own CTR vectors for the 8-byte-block ciphers (Linux's `ctr`
/// template: the whole block is a big-endian counter), computed with
/// OpenSSL 3.5's DES and TDEA block functions: the FIPS 81 message and
/// "!!" (a partial last block), from an IV and from one that carries
/// out of the 64-bit counter.
const CTR8_MSG: &str = "4e6f77206973207468652074696d6520666f7220616c6c202121";
const TDEA_KEY: &str = "0123456789abcdef23456789abcdef01456789abcdef0123";
static CTR_DES: &[Vector] = &[
    v(
        FIPS81_KEY,
        "1234567890abcdef",
        CTR8_MSG,
        "f3096249c7f46e51163a8ca0ffc94c27fa2f80f480b86f751e83",
    ),
    v(
        FIPS81_KEY,
        "fffffffffffffffe",
        CTR8_MSG,
        "f2201e6b2ca51527311603229a02bb26b3bb3dd74104512dd1ad",
    ),
];
static CTR_DES3_EDE: &[Vector] = &[
    v(
        TDEA_KEY,
        "1234567890abcdef",
        CTR8_MSG,
        "ee7ec75c1a101301e26ace7f785967472f3afe4f43d328c59486",
    ),
    v(
        TDEA_KEY,
        "fffffffffffffffe",
        CTR8_MSG,
        "5f29d4dd7c6acecc95c0c1df4949d70928d501bcf8e7a7407f9f",
    ),
];
/// SP 800-38B Appendix D.4 (three-key TDEA CMAC; the corrected
/// examples NIST later published, as `testmgr.h` carries them).
const CMAC_TDEA_KEY: &str = "8aa83bf8cbda10620bc1bf19fbb6cd58bc313d4a371ca8b5";
static CMAC_DES3_EDE: &[Vector] = &[
    v(CMAC_TDEA_KEY, "", "", "b7a688e122ffaf95"),
    v(CMAC_TDEA_KEY, "", "6bc1bee22e409f96", "8e8f293136283797"),
    v(
        CMAC_TDEA_KEY,
        "",
        "6bc1bee22e409f96e93d7e117393172aae2d8a57",
        "743ddbe0ce2dc2ed",
    ),
    v(
        CMAC_TDEA_KEY,
        "",
        "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51",
        "33e6b1092400eae5",
    ),
];
// Linux crypto/testmgr.h aes_lrw_tv_template (the IEEE P1619 LRW-32-AES
// vectors 1, 4 and 6, the AES-192 and AES-256 ones, one with the block
// index past bit 32, and the three-block wrap of the 128-bit index;
// GPL-2.0-or-later; holders in this file's header).
const LRW_MSG: &str = "30313233343536373839414243444546";
static LRW_AES: &[Vector] = &[
    v(
        "4562ac25f828176d4c268414b5680185258e2a05e73e9d03ee5a830ccc094c87",
        "00000000000000000000000000000001",
        LRW_MSG,
        "f1b273cd65a3df5fe95d489254634eb8",
    ),
    v(
        "d82a9134b26a565030fe69e2377f9847cdf90b160c648fb6b00d0d1bae85871f",
        "00000000000000000000000200000000",
        LRW_MSG,
        "76322183ed8ff182f9596203690e5e01",
    ),
    v(
        "0f6aeff8d3d2bb152583f73c1f012874cac6bc354d4a655490ae61cf7baebdccade494c54a29ae70",
        "00000000000000000000000000000001",
        LRW_MSG,
        "9c0f152f55a2d8f0d67b8f9e2822bc41",
    ),
    v(
        "f8d476ffd646ee6c2384cb1c77d6195dfef1a9f37bbc8d21a79c21f8cb900289a845348ec8c5b5f126f50e76fefd1b1e",
        "00000000000000000000000000000001",
        LRW_MSG,
        "bd06b8e1db98899ec498e491cf1c702b",
    ),
    v(
        "4562ac25f828176d4c268414b5680185258e2a05e73e9d03ee5a830ccc094c87",
        "ffffffffffffffffffffffffffffffff",
        "303132333435363738394142434445463031323334353637383941424344454630313233343536373839414243444546",
        "479050f6f48d5c7f84c783952da202c0da7fa3c0882a0a50fbc1780339fe1de5f1b273cd65a3df5fe95d489254634eb8",
    ),
];
/// The null algorithms (Linux `crypto/crypto_null.c`): the identity and
/// the empty digest.
static CIPHER_NULL: &[Vector] = &[v("", "", "00112233445566778899", "00112233445566778899")];
static DIGEST_NULL: &[Vector] = &[v("", "", ABC, "")];

static CHACHAPOLY: &[Vector] = &[Vector {
    key: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    iv: "000102030405060708090a0b",
    aad: "61616421",
    input: "6e6172662063727970746f206170692073656c662d74657374",
    output: "e79a7a660974d739c7f750d3f96d6743ba15de817c00c8ca92b9da30f71f8165dec99255ebff7e0241",
    tag: 0,
}];

// RFC 3566 §4.6 test cases 1-6.
static XCBC_AES: &[Vector] = &[
    v(
        "000102030405060708090a0b0c0d0e0f",
        "",
        "",
        "75f0251d528ac01c4573dfd584d79f29",
    ),
    v(
        "000102030405060708090a0b0c0d0e0f",
        "",
        "000102",
        "5b376580ae2f19afe7219ceef172756f",
    ),
    v(
        "000102030405060708090a0b0c0d0e0f",
        "",
        "000102030405060708090a0b0c0d0e0f",
        "d2a246fa349b68a79998a4394ff7a263",
    ),
    v(
        "000102030405060708090a0b0c0d0e0f",
        "",
        "000102030405060708090a0b0c0d0e0f10111213",
        "47f51b4564966215b8985c63055ed308",
    ),
    v(
        "000102030405060708090a0b0c0d0e0f",
        "",
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        "f54f0ec8d2b9f3d36807734bd5283fd4",
    ),
    v(
        "000102030405060708090a0b0c0d0e0f",
        "",
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
         2021",
        "becbb3bccdb518a30677d5481fb6b4d8",
    ),
];

// Raw CBC-MAC (Linux `cbcmac(aes)`): the empty message, and Linux
// testmgr's NIST-key vectors, rechecked with an independent CBC-MAC
// over OpenSSL AES.
static CBCMAC_AES: &[Vector] = &[
    v(
        "2b7e151628aed2a6abf7158809cf4f3c",
        "",
        "",
        "00000000000000000000000000000000",
    ),
    v(
        "2b7e151628aed2a6abf7158809cf4f3c",
        "",
        "6bc1bee22e409f96e93d7e117393172a",
        "3ad77bb40d7a3660a89ecaf32466ef97",
    ),
    v(
        "2b7e151628aed2a6abf7158809cf4f3c",
        "",
        "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51\
         30",
        "9d0dd063fbcb2443f8f27603ac39b09d",
    ),
    v(
        "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
        "",
        "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51\
         30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710\
         1c",
        "6a4edb214751df4fa84d4c103b727dd6",
    ),
];

// GHASH from the GCM specification test cases 2 and 4: the hash
// subkey, `A ‖ C ‖ len(A) ‖ len(C)`, and GHASH (checked as the tag
// XOR E(K, J0) of OpenSSL's GCM); then a partial final block.
static GHASH: &[Vector] = &[
    v(
        "66e94bd4ef8a2c3b884cfa59ca342b2e",
        "",
        "0388dace60b6a392f328c2b971b2fe7800000000000000000000000000000080",
        "f38cbb1ad69223dcc3457ae5b6b0f885",
    ),
    v(
        "b83b533708bf535d0aa6e52980d53b78",
        "",
        "feedfacedeadbeeffeedfacedeadbeefabaddad2000000000000000000000000\
         42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e\
         21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e09100000000\
         00000000000000a000000000000001e0",
        "698e57f70e6ecc7fd9463b7260a9ae5f",
    ),
    v(
        "25629347589242761d31f826ba4b757b",
        "",
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
         2021222324",
        "24339cf36a75a1ca81ef3b81f2fcc487",
    ),
];

// RFC 8452 Appendix A, then a zero-padded partial input (checked
// through the RFC 8452 Appendix A identity with GHASH).
static POLYVAL: &[Vector] = &[
    v(
        "25629347589242761d31f826ba4b757b",
        "",
        "4f4f95668c83dfb6401762bb2d01a262d1a24ddd2721d006bbe45f20d3c9f362",
        "f7a3b47b846119fae5b7866cf5e5b77e",
    ),
    v(
        "d9b360279694941ac5dbc6987ada7377",
        "",
        "6465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f80818283\
         8485868788898a8b8c8d8e8f909192939495969798999a",
        "12a0516778995b60da88074681539b62",
    ),
];

// XCTR vectors from the HCTR2 reference implementation (as carried
// by Linux testmgr), rechecked with an independent XCTR over OpenSSL
// AES.
static XCTR_AES: &[Vector] = &[
    v(
        "9c8dc4bd7136dc827ca1caa3235adba4",
        "8de7a56a958642debaea6e690333860f",
        "bd",
        "b9",
    ),
    v(
        "4403bf4c30f0a7d6bd54bb668ea60e8a",
        "e6f726df8c3caa88cec1bd433b0962ad",
        "3ce346b98f9d3f8deff253ab24e22908f87e1da66d867d60976393297194b4",
        "d4a3c6b8c16f701a520ced4caf5156234845071034c5ba71e5f81ed8cba6e7",
    ),
    v(
        "c8a02767043feda5b40c51912d277733a5fc2a9f78d81c68",
        "83991ae284caa9168dc42d1b67c88621",
        "d62285b85d7e262ebe049d0c0391454a36",
        "0f44a96272ec12263ac68326625eb71305",
    ),
    v(
        "775cc0739a6497912feee020c204592e97d2a770b3b0216b8fbfb851a8ea0f62",
        "318e1fcdfd23eb7f8a1f1b23532744e5",
        "cdff8c9b945a513f409356936639631fbfe6a4fabe799303f5667416fce4ce",
        "8bd3c3ce66f8664cadd6f50fd8995a75a13cab0b213657728829e9ea4a8de9",
    ),
    v(
        "fbf5b73da69542bfd2946c740fbc5a28353c515884fb7d11161e00973708b716",
        "9b535740e6d9a72778d49bd2291d24a9",
        "8b02600a3eb71059c3acd52a7581f2db55ca658644fbfe9126bb45b246223e08\
         a2bf46cb687d457ba16a3c6e25ebed317a8b47f9deec3d8709202efaba8b9bc5\
         6c259c9d2ae8ab903f86ee611321d4dee10c95fc5c8a6e0a73cf0869444ede25\
         afaa5604c4b360443b8b3deeae424bd29a6ca08e5206b2d15d38306d279b1ad8",
        "a37833789595970753a3a15b183227f70912537083b56a9f266d100de01ce62b\
         7000dca160ef1beec5a55117aeccf2edc46007dfd57ae9903c9f965d72655def\
         d09432c4859078a12e64f6ee8e743f202f123b3dd5398e5af98fce945d821866\
         14af4cfee091c34a85cfe7e8f7cbf031887dc95b719d5fd2faeda624dabbb184",
    ),
];

// HCTR2 vectors from the HCTR2 reference implementation (as carried
// by Linux testmgr), rechecked with an independent implementation of
// the paper's algorithm over OpenSSL AES.
static HCTR2_AES: &[Vector] = &[
    v(
        "e115663c8dc63affef41d747a2cc8aba",
        "c3be2acbb53986f191ad6cf4de7445635c7ad5cc8b76ef0ecf2c606937fd0796",
        "6575aed3e2bc435cb31ad805c3d05629",
        "1191ea7458ccd5a2d0559e3dfe7fc8fe",
    ),
    v(
        "e7d17748760bcd342a2de774ca119cae",
        "711c4962d95b505e6887bcf689ffed30e4e5bdb6104f9f6628065af42735cde5",
        "87038f06a86154da0145d401ef4a22cf78159fbd64bd2cb9401d72ae5363a5",
        "4ea10527b845e4a1bb30b4a6127463d617c9cc2f1864e0060aa0ff72107b22",
    ),
    v(
        "59653b1d435ec0aeb89d9bdd2203bfca",
        "ec95fa5acf5ed293a3b5e5bef3017b01d1ca6c0682f0bd67d96ca4dcb4380f74",
        "45df7587bc72ce55c9facbfc9f40822bc64f4f5b8b3b6d67a69362898c19f4e3\
         08929cc9472c6ed0a3022bdb2cf28d46cdb09d26634c406b7943e5ce42a8ec3b\
         5bd0eaa4e6db66557a76ecab7d2a2bbda9ab22641aa1ae84867967e9b250be12\
         2fb214f0db71d8a7418a88a06a6e9d2afa11374032094c47410731853da8f764",
        "2d4b9f93ca5a482601cc54e4315012f049ff594268bd878f9e6296cdb92457a4\
         0b7bf52e0ea86507ab05d5cae79c6c345d4234a462e975483d9e8ffa42e97508\
         4e54912bbd110f8ef082f524f1c4fcae42547fce15a8b233c086b62be844ce1f\
         685766946eadebf330f811bd6000c6d54c81f1202b4a5b99793bc95c7423e65d",
    ),
    v(
        "24f6e162e5af99da84ec41b0a30bd5a8a03e7ba6dd6c8fa8",
        "7f80246232ddab66f2872924ecd24b9f0c3352d9e0cc6ee490854397c4621433",
        "ef58e77fa9d9b8d7a2919707279ebae8aa",
        "d7c38191f24017733e3b1c2a8e119c17f1",
    ),
    v(
        "93fa7ee20e67c439e7ca4795689d5e5a7c2619abc6ca6a4c45a69642ae6cffe7",
        "ea8247953b22a13a6aca244c507e23cd0e50e541b66529d8302300d254a7d656",
        "db1f1fecad836e5d19a5f63bb4935a576f",
        "f1466e9db301f06bc2ac5788486d407268",
    ),
];

// RFC 3962 Appendix B (AES-128 CTS, key "chicken teriyaki", zero IV).
static CTS_CBC_AES: &[Vector] = &[
    v(
        "636869636b656e207465726979616b69",
        "00000000000000000000000000000000",
        "4920776f756c64206c696b652074686520",
        "c6353568f2bf8cb4d8a580362da7ff7f97",
    ),
    v(
        "636869636b656e207465726979616b69",
        "00000000000000000000000000000000",
        "4920776f756c64206c696b65207468652047656e6572616c20476175277320",
        "fc00783e0efdb2c1d445d4c8eff7ed2297687268d6ecccc0c07b25e25ecfe5",
    ),
    v(
        "636869636b656e207465726979616b69",
        "00000000000000000000000000000000",
        "4920776f756c64206c696b65207468652047656e6572616c2047617527732043",
        "39312523a78662d5be7fcbcc98ebf5a897687268d6ecccc0c07b25e25ecfe584",
    ),
    v(
        "636869636b656e207465726979616b69",
        "00000000000000000000000000000000",
        "4920776f756c64206c696b65207468652047656e6572616c2047617527732043\
         6869636b656e2c20706c656173652c",
        "97687268d6ecccc0c07b25e25ecfe584b3fffd940c16a18c1b5549d2f838029e\
         39312523a78662d5be7fcbcc98ebf5",
    ),
    v(
        "636869636b656e207465726979616b69",
        "00000000000000000000000000000000",
        "4920776f756c64206c696b65207468652047656e6572616c2047617527732043\
         6869636b656e2c20706c656173652c20",
        "97687268d6ecccc0c07b25e25ecfe5849dad8bbb96c4cdc03bc103e1a194bbd8\
         39312523a78662d5be7fcbcc98ebf5a8",
    ),
    v(
        "636869636b656e207465726979616b69",
        "00000000000000000000000000000000",
        "4920776f756c64206c696b65207468652047656e6572616c2047617527732043\
         6869636b656e2c20706c656173652c20616e6420776f6e746f6e20736f75702e",
        "97687268d6ecccc0c07b25e25ecfe58439312523a78662d5be7fcbcc98ebf5a8\
         4807efe836ee89a526730dbc2f7bc8409dad8bbb96c4cdc03bc103e1a194bbd8",
    ),
];

// ESSIV (Linux testmgr), rechecked as CBC under AES-256(SHA-256(K), IV).
static ESSIV_CBC_AES: &[Vector] = &[
    v(
        "06a9214036b8a15b512e03d534120006",
        "3dafba429d9eb4300000000000000000",
        "53696e676c6520626c6f636b206d7367",
        "fa59e75f415665c336ca6b72109f8cd4",
    ),
    v(
        "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
        "00010203040506070000000000000000",
        "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51\
         30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710",
        "966da97a42e601c717fca741d3380be55148f77e5e26a9fe45721cd9deabf34d\
         3947c54f973a55638029644c33e8218a6aef6b6a8f43c0cbf0f36e7454449244",
    ),
    v(
        "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
        "00010203040506070000000000000000",
        "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51\
         30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710",
        "2452f14874d0a793759b6346c01c1e174ddc5b3a27932a63f7f1c7b354565b50\
         a331a58bd6fdb63c8bf6f245050cc8bb320b261ce98b02c0b26f37a75ba8a942",
    ),
];

// RFC 4106 ESP vectors (Linux testmgr), `aad` without the trailing
// IV, rechecked with OpenSSL GCM over salt ‖ IV.
static RFC4106_GCM_AES: &[Vector] = &[
    Vector {
        key: "feffe9928665731c6d6a8f946730830800000000",
        iv: "0000000000000001",
        aad: "0000000000000000",
        input: "00000000000000000000000000000000",
        output: "c00d8b420f8f341888b1c5bcc5b6d6286a9ddf115efe5e9d2f704492f7f2e3ef",
        tag: 16,
    },
    Vector {
        key: "feffe9928665731c6d6a8f946730830800000000",
        iv: "0000000000000001",
        aad: "0101010101010101",
        input: "0101010101010101010101010101010101010101010101010101010101010101\
            0101010101010101010101010101010101010101010101010101010101010101",
        output: "c10c8a430e8e351989b0c4bdc4b7d7299814a1423780fd90681201a89189b983\
            5b1177129bff2489945f1812ba27093999967642151ccdcbdcd3da6573af80cd\
            d2b6c24a76c29285bdcf62985814e5bd",
        tag: 16,
    },
    Vector {
        key: "abbccddef00112233445566778899aababbccddef00112233445566778899aab\
            11223344",
        iv: "0102030405060708",
        aad: "4a2cbfe300000002",
        input: "4500003069a6400080062690c0a801029389155e0a9e008b2dc57ee000000000\
            7002400020bf0000020405b40101040201020201",
        output: "ff425c9b724599df7a3bcd510194e00d6a78107f1b0b1cbf06efae9d65a5d763\
            748a637985771d347f0545659f14e99def842d8eb335f4eecfdbf831824b4c49\
            15956c96",
        tag: 16,
    },
    Vector {
        key: "feffe9928665731c6d6a8f9467308308feffe9928665731ccafebabe",
        iv: "facedbaddecaf888",
        aad: "0000a5f80000000a",
        input: "45000028a4ad4000400678800a01038f0a010612802306b8cb712602dd6bb03e\
            501016d075680001",
        output: "a5b1f8066029aea40e598b8122de02420938b3ab33f828e687b8858b5bfbdbd0\
            315b27452144cc7795457b9652037f5318027b5b4cd7a636",
        tag: 16,
    },
];

// draft-mcgrew-gcm-test-01 GMAC ESP vector (Linux testmgr), then an
// AES-256 one; both checked as OpenSSL GMAC over AAD ‖ IV ‖ payload.
static RFC4543_GCM_AES: &[Vector] = &[
    Vector {
        key: "4c80cdefbb5d10da906ac73c3613a63422433c64",
        iv: "0000000000000000",
        aad: "0000432100000007",
        input: "45000030da3a00008001df3bc0a80005c0a800010800c6cd0200070061626364\
            65666768696a6b6c6d6e6f707172737401020201",
        output: "45000030da3a00008001df3bc0a80005c0a800010800c6cd0200070061626364\
            65666768696a6b6c6d6e6f707172737401020201f2a9a836e155106aa8dcd618\
            e4099aaa",
        tag: 16,
    },
    Vector {
        key: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
            0a0b0c0d",
        iv: "0102030405060708",
        aad: "00000100deadbeef",
        input: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
            202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f\
            404142434445",
        output: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
            202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f\
            4041424344455f900c922efd2eeaadbe1d274c326d5f",
        tag: 16,
    },
];

// SP 800-38C C.1-C.3 (4-, 6- and 8-byte tags), RFC 3610 packet 1, and
// an AES-256 16-byte-tag case from OpenSSL. The IV is Linux's:
// `L - 1 ‖ nonce ‖ zero counter`.
static CCM_AES: &[Vector] = &[
    Vector {
        key: "404142434445464748494a4b4c4d4e4f",
        iv: "07101112131415160000000000000000",
        aad: "0001020304050607",
        input: "20212223",
        output: "7162015b4dac255d",
        tag: 4,
    },
    Vector {
        key: "404142434445464748494a4b4c4d4e4f",
        iv: "06101112131415161700000000000000",
        aad: "000102030405060708090a0b0c0d0e0f",
        input: "202122232425262728292a2b2c2d2e2f",
        output: "d2a1f0e051ea5f62081a7792073d593d1fc64fbfaccd",
        tag: 6,
    },
    Vector {
        key: "404142434445464748494a4b4c4d4e4f",
        iv: "02101112131415161718191a1b000000",
        aad: "000102030405060708090a0b0c0d0e0f10111213",
        input: "202122232425262728292a2b2c2d2e2f3031323334353637",
        output: "e3b201a9f5b71a7a9b1ceaeccd97e70b6176aad9a4428aa5484392fbc1b09951",
        tag: 8,
    },
    Vector {
        key: "c0c1c2c3c4c5c6c7c8c9cacbcccdcecf",
        iv: "0100000003020100a0a1a2a3a4a50000",
        aad: "0001020304050607",
        input: "08090a0b0c0d0e0f101112131415161718191a1b1c1d1e",
        output: "588c979a61c663d2f066d0c2c0f989806d5f6b61dac38417e8d12cfdf926e0",
        tag: 8,
    },
    Vector {
        key: "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f",
        iv: "03a0a1a2a3a4a5a6a7a8a9aa00000000",
        aad: "000102030405060708090a0b0c",
        input: "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f\
            a0a1a2a3a4a5a6a7a8a9aaabac",
        output: "abd7be70bd7148234e514ccbca980845eb5df300846b0d70baf700358b00584c\
            b0a3adda2285c26b76ef69be40d783e111063525dbe2bf85726a677833",
        tag: 16,
    },
];

// RFC 4309 ESP vectors (Linux testmgr), `aad` without the trailing
// IV, rechecked with OpenSSL CCM over salt ‖ IV.
static RFC4309_CCM_AES: &[Vector] = &[
    Vector {
        key: "feffe9928665731c6d6a8f9467308308000000",
        iv: "0000000000000001",
        aad: "0000000000000000",
        input: "00000000000000000000000000000000",
        output: "cfb99917c8860e7f7e76f8e6f8cc1f176ae0539f4b737eda08094ec41eadc6b0",
        tag: 16,
    },
    Vector {
        key: "abbccddef00112233445566778899aababbccddef00112233445566778899aab\
            112233",
        iv: "0102030405060708",
        aad: "4a2cbfe300000002",
        input: "4500003069a6400080062690c0a801029389155e0a9e008b2dc57ee000000000\
            7002400020bf0000020405b40101040201020201",
        output: "d6310d2b3d6fbd2f58417eff9a9e09b41af7f64231cdbfad270e2cf2db10df55\
            8f0dd7ac23bd4210d0b2afd837ac6b0b11d40b12ecb4b19223a610b026d6d926\
            5a486a3e",
        tag: 16,
    },
    Vector {
        key: "feffe9928665731c6d6a8f9467308308feffe9928665731ccafeba",
        iv: "facedbaddecaf888",
        aad: "0000a5f80000000a",
        input: "45000028a4ad4000400678800a01038f0a010612802306b8cb712602dd6bb03e\
            501016d075680001",
        output: "052215d152568504a85c5d6d7e6ef5faea163750f3df843b2f321857342a8c23\
            67df6d357b540dfb34a59f6c48301e22feb12217178ab95b",
        tag: 16,
    },
];

// Linux crypto/testmgr.h (v7.3-rc4) chacha20_tv_template, xchacha20_tv_template,
// xchacha12_tv_template, adiantum_xchacha{12,20}_aes_tv_template,
// crc32c_tv_template and crc32_tv_template entries, each rechecked against an
// independent Python model (`cryptography` ChaCha20 and AES, big-integer
// Poly1305, bitwise CRC). Sources as testmgr.h gives them:
// - chacha20 0-2: RFC 8439 (was RFC 7539) Appendix A.2 test vectors 1-3.
// - xchacha20 0-1: libsodium test/default/xchacha20.c; 2: a ChaCha20 vector
//   extended by the Linux authors; 6 (the last here): draft-arciszewski-
//   xchacha-02 Appendix A.3.2.
// - xchacha12: the same inputs, ciphertext recomputed by the Linux authors
//   with XChaCha12.
// - adiantum: the google/adiantum reference vectors.
// - crc32c, crc32: the Linux authors'.
static CHACHA20: &[Vector] = &[
    v(
        "0000000000000000000000000000000000000000000000000000000000000000",
        "00000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000000\
            0000000000000000000000000000000000000000000000000000000000000000",
        "76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7\
            da41597c5157488d7724e03fb8d84a376a43b8f41518a11cc387b669b2ee6586",
    ),
    v(
        "0000000000000000000000000000000000000000000000000000000000000001",
        "01000000000000000000000000000002",
        "416e79207375626d697373696f6e20746f20746865204945544620696e74656e\
            6465642062792074686520436f6e7472696275746f7220666f72207075626c69\
            636174696f6e20617320616c6c206f722070617274206f6620616e2049455446\
            20496e7465726e65742d4472616674206f722052464320616e6420616e792073\
            746174656d656e74206d6164652077697468696e2074686520636f6e74657874\
            206f6620616e204945544620616374697669747920697320636f6e7369646572\
            656420616e20224945544620436f6e747269627574696f6e222e205375636820\
            73746174656d656e747320696e636c756465206f72616c2073746174656d656e\
            747320696e20494554462073657373696f6e732c2061732077656c6c20617320\
            7772697474656e20616e6420656c656374726f6e696320636f6d6d756e696361\
            74696f6e73206d61646520617420616e792074696d65206f7220706c6163652c\
            207768696368206172652061646472657373656420746f",
        "a3fbf07df3fa2fde4f376ca23e82737041605d9f4f4f57bd8cff2c1d4b7955ec\
            2a97948bd3722915c8f3d337f7d370050e9e96d647b7c39f56e031ca5eb6250d\
            4042e02785ececfa4b4bb5e8ead0440e20b6e8db09d881a7c6132f420e527950\
            42bdfa7773d8a9051447b3291ce1411c680465552aa6c405b7764d5e87bea85a\
            d00f8449ed8f72d0d662ab052691ca66424bc86d2df80ea41f43abf937d3259d\
            c4b2d0dfb48a6c9139ddd7f76966e928e635553ba76c5c879d7b35d49eb2e62b\
            0871cdac638939e25e8a1e0ef9d5280fa8ca328b351c3c765989cbcf3daa8b6c\
            cc3aaf9f3979c92b3720fc88dc95ed84a1be059c6499b9fda236e7e818b04b0b\
            c39c1e876b193bfe5569753f88128cc08aaa9b63d1a16f80ef2554d7189c411f\
            5869ca52c5b83fa36ff216b9c1d30062bebcfd2dc5bce0911934fda79a86f6e6\
            98ced759c3ff9b6477338f3da4f9cd8514ea9982ccafb341b2384dd902f3d1ab\
            7ac61dd29c6f21ba5b862f3730e37cfdc4fd806c22f221",
    ),
    v(
        "1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0",
        "2a000000000000000000000000000002",
        "2754776173206272696c6c69672c20616e642074686520736c6974687920746f\
            7665730a446964206779726520616e642067696d626c6520696e207468652077\
            6162653a0a416c6c206d696d737920776572652074686520626f726f676f7665\
            732c0a416e6420746865206d6f6d65207261746873206f757467726162652e",
        "62e6347f95ed87a45ffae7426f27a1df5fb69110044c0d73118effa95b01e5cf\
            166d3df2d721caf9b21e5fb14c616871fd84c54f9d65b283196c7fe4f60553eb\
            f39c6402c42234e32a356b3e764312a61a5532055716ead6962568f87d3f3f77\
            04c6a8d1bcd1bf4d50d6154b6da731b187b58dfd728afa36757a797ac188d1",
    ),
];
static XCHACHA20: &[Vector] = &[
    v(
        "79c99798ac67300bbb2704c95c341e3245f3dcb21761b98e52ff45b24f304fc4",
        "b33ffd3096479bcfbc9aee49417688a0a2554f8d953894190000000000000000",
        "0000000000000000000000000000000000000000000000000000000000",
        "c6e9758160083ac604ef90e712ce6e75d7797590744e0cf060f013739c",
    ),
    v(
        "9d23bd4149cb979ccf3c5c94dd217e9808cb0e50cd0f67812235eaaf601d6232",
        "c047548266b7c370d33566a2425cbf30d82d1eaf5294109e0000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000000\
            0000000000000000000000000000000000000000000000000000000000000000\
            000000000000000000000000000000000000000000000000000000",
        "a21209096594de8c5667b1d13ad93f744106d054df210e4782cd396fec692d35\
            15a20bf351eec011a92c367888bc464c32f0807acd6c203a247e0db854148468\
            e9f96bee4cf718d68d5f637cbd5a376457788e6fae90fc31097cfc",
    ),
    v(
        "0000000000000000000000000000000000000000000000000000000000000000",
        "00000000000000000000000067c6697351ff4aec29cdbaab0000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000000\
            0000000000000000000000000000000000000000000000000000000000000000",
        "9c492ae78a2f93c7b3336f8217d8c41ead8011111d4c161807739b4fdb7ccb47\
            fdef5974fa3fe54c9bd0eabcba56ad3203dcf82bc1e17567237be6fcd4038654",
    ),
    v(
        "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
        "404142434445464748494a4b4c4d4e4f50515253545556580000000000000000",
        "5468652064686f6c65202870726f6e6f756e6365642022646f6c652229206973\
            20616c736f206b6e6f776e2061732074686520417369617469632077696c6420\
            646f672c2072656420646f672c20616e642077686973746c696e6720646f672e\
            2049742069732061626f7574207468652073697a65206f662061204765726d61\
            6e20736865706865726420627574206c6f6f6b73206d6f7265206c696b652061\
            206c6f6e672d6c656767656420666f782e205468697320686967686c7920656c\
            757369766520616e6420736b696c6c6564206a756d70657220697320636c6173\
            736966696564207769746820776f6c7665732c20636f796f7465732c206a6163\
            6b616c732c20616e6420666f78657320696e20746865207461786f6e6f6d6963\
            2066616d696c792043616e696461652e",
        "4559abba4e48c16102e8bb2c05e6947f50a786de162f9b0b7e592a9b53d0d4e9\
            8d8d6410d540a1a6375b26d80dace4fab52384c731acbf16a5923c0c48d3575d\
            4d0d2c673b666faa731061277701093a6bf7a158a8864292a41c48e3a9b4c0da\
            ece0f8d98d0d7e05b37a307bbb66333164ec9e1b24ea0d6c3ffddcec4f68e744\
            3056193a03c810e11344ca06d8ed8a2bfb1e8d48cfa6bc0eb4e2464b74814240\
            7c9f431aee769960e15ba8b96890466ef2457599852385c661f752ce20f9da0c\
            09ab6b19df74e76a95967446f8d0fd415e7bee2a12a114c20eb5292ae7a349ae\
            577820d5520a1f3fb62a17ce6a7e68fa7c79111d8860920bc048ef43fe84486c\
            cb87c25f0ae045f0cce1e7989a9aa220a28bdd4827e751a24a6d5c62d790a663\
            93b93111c1a55dd7421a10184974c7c5",
    ),
];
static XCHACHA12: &[Vector] = &[
    v(
        "79c99798ac67300bbb2704c95c341e3245f3dcb21761b98e52ff45b24f304fc4",
        "b33ffd3096479bcfbc9aee49417688a0a2554f8d953894190000000000000000",
        "0000000000000000000000000000000000000000000000000000000000",
        "1b787fd7a14168ab3d3fd17b6956b2d543ceebaf36f0299d3afb18ae1b",
    ),
    v(
        "9d23bd4149cb979ccf3c5c94dd217e9808cb0e50cd0f67812235eaaf601d6232",
        "c047548266b7c370d33566a2425cbf30d82d1eaf5294109e0000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000000\
            0000000000000000000000000000000000000000000000000000000000000000\
            000000000000000000000000000000000000000000000000000000",
        "fb32091d8305ae4c131f1271f2cab2eb5b83147d83f657772e401f922cf9ec35\
            341f93dffb30d735030578c1203b7ae362a389dc111145a88289a0f14ec70f11\
            69dd0c842b895cdcf0de01efc56579238767d650d98dd992545b0e",
    ),
    v(
        "0000000000000000000000000000000000000000000000000000000000000000",
        "00000000000000000000000067c6697351ff4aec29cdbaab0000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000000\
            0000000000000000000000000000000000000000000000000000000000000000",
        "df2dc6212a9da1bbc277660c5c46efa7791bb9df55e2f9614c7ba45224afa2da\
            d18f8fa29e534dc4b85598087c08d418678fef50b15fa5774c25e7862642ca44",
    ),
    v(
        "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
        "404142434445464748494a4b4c4d4e4f50515253545556580000000000000000",
        "5468652064686f6c65202870726f6e6f756e6365642022646f6c652229206973\
            20616c736f206b6e6f776e2061732074686520417369617469632077696c6420\
            646f672c2072656420646f672c20616e642077686973746c696e6720646f672e\
            2049742069732061626f7574207468652073697a65206f662061204765726d61\
            6e20736865706865726420627574206c6f6f6b73206d6f7265206c696b652061\
            206c6f6e672d6c656767656420666f782e205468697320686967686c7920656c\
            757369766520616e6420736b696c6c6564206a756d70657220697320636c6173\
            736966696564207769746820776f6c7665732c20636f796f7465732c206a6163\
            6b616c732c20616e6420666f78657320696e20746865207461786f6e6f6d6963\
            2066616d696c792043616e696461652e",
        "9f1aab8a95f47ecdee34c039d6234394f601c17f6091a5234a8ae6b1148bd758\
            ee02adabce1e7ddff9492769d08d0c206e17c4ae877ac66191e28e0a1d61cc38\
            02644349c6b2595942e79d83006090d2b9cd976ec79571bc23315807b3b4ac0b\
            876456e5e3ec63a1718c084833202981ea012520c3dae6ee6a03f6684d26a091\
            9e44b8c1c08f5a6ac0cdbf245e4066d24224b5bfc1eb126056beb1a6c40ffc49\
            699fcc065ce326d752c042e8b476c3eeb297e33761295ab58ee88cc538cccbec\
            641aa9125ff779df64ca774ebdf983a013273f3103633026270b3eb32313610b\
            701dd4ad851ebfdfc68e4d08cc7e77bd1e1877383afec05d16fcf0a92fe917c7\
            d3231718a3e654776f1bbe8a6e7eca9708053676af127a42f77ac235c3b49340\
            541490a04d651c37507044296d6e6268",
    ),
];
static ADIANTUM_XCHACHA12: &[Vector] = &[
    v(
        "9eebb2493c1cf5f46a99c2c4dfb1f4dd752057ea2c4fcdb2a53d7b491eabfd0f",
        "df63d4abd249f3d8338137607dfa7308d8496d80e82f6254eb0ea9395b457f8a",
        "67c9f23084418e43fbf3b33e79367fe8",
        "6d32861867860f3f967c9d280d53ec9f",
    ),
    v(
        "362b5797f85dcd995f1a5a441d920f27cc16d72b856399d3ba96a1dbd26068da",
        "ef5869b12c5e9a4724c1b169e112938f433d6d00db5ed8d9129afed9ff2daac4",
        "5ea8681985981223260accdb0a04b9df4db3487bb0e3c819435a4606942df2",
        "c7c6f1738fc4ff4a39be78be8d28c8894663e70c7d87e84ec9187bbe186050",
    ),
    v(
        "a52824341a3cd8f705918fee851f357f803dfc9b94f6fc9e190900a904314f11",
        "a1ba4995ff346db8cd875d5efdea85db8a7b5eb25d57dd62aca98c41429475b7",
        "69b4e88c37e86782f1ec5d04e5149113dff2871b69811d71709e9c3bde497011\
            a0a3db0d544f6669d7db80a7709268ce81042cc6abaee56015e96fefaa8fa7a7\
            638ff2f077f1a8eae1b71f9eab9e4b3f07875b6fcda8afb9fa700b52b8a8a79e\
            075fa60eb39b791379c33e8d1c2c68c8511d3c7b7d79772a5665c5542328b003",
        "9e16abed4ba7425ac6fb4e76ffbe03a00fe3adbae4982b0e2148a0b865482748\
            845454b29a947be64b29e9cf0591801a3af34196851d9f74515663fa7c288549\
            f72ff9f21846f53380a33cceb25793f5aebda9f57b30c49366e0307716e4a031\
            ba70bc6813f5b09ac1fc7efe55805c4874a6aaa3acdcc2f58dde34867860758d",
    ),
    v(
        "d381721823ff6f4a2574290d518a0e13c1535d308dee750d14d669c915a90c60",
        "659bd4a87d291df4c4d69b6a28ab64e2628197c581aaf944c1725982af16c82c",
        "c76b526a10f0cc09c1121d6d21a678f505a3696091369857ba0c14ccf32d7303\
            c6b25fc81627375dd00b87b250947b5804f4e07f6e578ec94184c1b17e4b9112\
            3a8b5d50827bcbd99ad94e1806239ed4a52098efb5dae5c08a6a837715841eae\
            78949ddfb7d1ea67aab01415fa672184d3412aceba4b4ae89562a955f080adbd\
            abafdd4fa57c1336ed5e4f72ad4bf1d0884eec2c88105eea12c0160129a3a055\
            aa68f3e99d3b0d3b6decf8a02df0908d1ce288d42471f9b3c19fc5d67670c52e\
            9cacdb90bd8372ba6eb5a55383a9a5bf7d060e3c2ad204b51e19380916d2821f\
            751856b8960ba6f9cf62d9325da9d71dece4df1bbef136eee37bb52feef8533d\
            6ab770a9fc9c5725f28910d3b8a88c30ae234f0e13664fe1b6c0e4f8ef93bd6e\
            15856be360811d68d731878909abd5961df36d6780ca07315da7e4fb3ef29b33\
            5218c830fe2dca1e79927a605cb65887a436a267928ba4b7f186dfdcc07e8f63\
            d2a2dc78eb4fd89647cab891f9f794215f9a9f5bb840414b66696a72d0cb70b7\
            93b5379605374fe58ca75a4e8bb784eac7fc196e1f5aa1ac187d523bb3346299\
            e49e31043fc08d84177c25485267112767bb5a85ca56b25ce6ecd5963d15fcfb\
            2225f413e5934b9a77f15218fa165e490345a808fab34192795033cad0d74255\
            c39a0c4ed9a43c86809f53d1a42ed1bcf1546e93a465998edf29c0646307bbea",
        "1597d08618039c51c51136621392e6732979dea1003e0864171abcd5fe330e0c\
            7c94a7c63cbeaca289e6bcdf0c33274246732fba4ea6468fe4ee39634265a388\
            7aad3323a9a7207f0be66ac360da9eb4d6078a7726d1ab449955035eed8d7bbd\
            c821b721303fc0b5c8ec6c23a6a36df1300ad0a6a92869ae2ae654ac829d6a95\
            6f0644c55a776eecf8f863b2e6aabd8e0e8a620003c884dd474ac355bab7e7df\
            08bf62f5e8bcb611e4cbd0667432cfd4f8518039140512db8793e226309c3a21\
            e5d038578015e4085805497de6927770fb1e2d6a8400c868f71addf07b381ed8\
            2c787861cfe3de691fd503d51ab4cf03c87a706835b4f6be9062b2289986f544\
            99eb31cfcadfd021d660f70f40b480b7abe19b45ba66daeedd04124098e169e5\
            2b9c5980e77bcc63a6c03aa9fe8af9621134619435fef299fdee19ea95b612bf\
            1bdf021acc3e7e6578741050296328ea6babd4064d152431c70ac916b648f0bf\
            49db6871318f87e2130564d6220cf83684243e695eb89e16736c831ee09f9eba\
            e55921331ba926c2c7d93073b6a6738219fa444d408b69049474ea6eb3094701\
            2ab978344311edd68c95651b8567a540ac9c054b574aa9960fdd4fa1e0cf6ec7\
            1beda2b4568c096ea665d75581b7ed119b4075a86b56af168b3df4cbfed51d3d\
            85c2c0de43394a96ba8897c0d6000e2721b02152baa737aaccbf95a8f4d091f6",
    ),
];
static ADIANTUM_XCHACHA20: &[Vector] = &[
    v(
        "9eebb2493c1cf5f46a99c2c4dfb1f4dd752057ea2c4fcdb2a53d7b491eabfd0f",
        "df63d4abd249f3d8338137607dfa7308d8496d80e82f6254eb0ea9395b457f8a",
        "67c9f23084418e43fbf3b33e79367fe8",
        "f67897d6aa9401272e4d83e06e649adf",
    ),
    v(
        "362b5797f85dcd995f1a5a441d920f27cc16d72b856399d3ba96a1dbd26068da",
        "ef5869b12c5e9a4724c1b169e112938f433d6d00db5ed8d9129afed9ff2daac4",
        "5ea8681985981223260accdb0a04b9df4db3487bb0e3c819435a4606942df2",
        "4bb89010df7f64080e14425f007409365772b5fdb55db8280c04911491e937",
    ),
    v(
        "a52824341a3cd8f705918fee851f357f803dfc9b94f6fc9e190900a904314f11",
        "a1ba4995ff346db8cd875d5efdea85db8a7b5eb25d57dd62aca98c41429475b7",
        "69b4e88c37e86782f1ec5d04e5149113dff2871b69811d71709e9c3bde497011\
            a0a3db0d544f6669d7db80a7709268ce81042cc6abaee56015e96fefaa8fa7a7\
            638ff2f077f1a8eae1b71f9eab9e4b3f07875b6fcda8afb9fa700b52b8a8a79e\
            075fa60eb39b791379c33e8d1c2c68c8511d3c7b7d79772a5665c5542328b003",
        "b18ba00577a84d591b8e21fc3a49fad4eb36f3c4dfdcae67073f700ee966f50c\
            304d66c9a42f739c13c84944cc0a909d7cdd193fea728d58abe7092cecb544d2\
            caa62d7a5c9c2b15ec2aa66991f9f313f772c1c140d5e194f429a13e2502a83e\
            94c19114a114cbbe674cb938fea7aa3229620db2f63c5857c1d55abbd6a62ae5",
    ),
    v(
        "d381721823ff6f4a2574290d518a0e13c1535d308dee750d14d669c915a90c60",
        "659bd4a87d291df4c4d69b6a28ab64e2628197c581aaf944c1725982af16c82c",
        "c76b526a10f0cc09c1121d6d21a678f505a3696091369857ba0c14ccf32d7303\
            c6b25fc81627375dd00b87b250947b5804f4e07f6e578ec94184c1b17e4b9112\
            3a8b5d50827bcbd99ad94e1806239ed4a52098efb5dae5c08a6a837715841eae\
            78949ddfb7d1ea67aab01415fa672184d3412aceba4b4ae89562a955f080adbd\
            abafdd4fa57c1336ed5e4f72ad4bf1d0884eec2c88105eea12c0160129a3a055\
            aa68f3e99d3b0d3b6decf8a02df0908d1ce288d42471f9b3c19fc5d67670c52e\
            9cacdb90bd8372ba6eb5a55383a9a5bf7d060e3c2ad204b51e19380916d2821f\
            751856b8960ba6f9cf62d9325da9d71dece4df1bbef136eee37bb52feef8533d\
            6ab770a9fc9c5725f28910d3b8a88c30ae234f0e13664fe1b6c0e4f8ef93bd6e\
            15856be360811d68d731878909abd5961df36d6780ca07315da7e4fb3ef29b33\
            5218c830fe2dca1e79927a605cb65887a436a267928ba4b7f186dfdcc07e8f63\
            d2a2dc78eb4fd89647cab891f9f794215f9a9f5bb840414b66696a72d0cb70b7\
            93b5379605374fe58ca75a4e8bb784eac7fc196e1f5aa1ac187d523bb3346299\
            e49e31043fc08d84177c25485267112767bb5a85ca56b25ce6ecd5963d15fcfb\
            2225f413e5934b9a77f15218fa165e490345a808fab34192795033cad0d74255\
            c39a0c4ed9a43c86809f53d1a42ed1bcf1546e93a465998edf29c0646307bbea",
        "e033f6e0b4a5dd2bddcefc121efc2df28bc7ebc1c42ae8440f3d97192e6da238\
            9da6aae196b908e80b70485cedb59bcb8b40887e6973f71671bb5bfca3475da6\
            ae3a64c4e7b8a8e7b13219dbe301b8f0a486b44cc2de5cd26c77d2e818b70ac9\
            3d53b5c45cf08c06dc90e074471b0bf6d2716bc4f197002d6357441f8cf4e69b\
            e07addec327342327f3567600dcf10526122538d8ebb337659d910cedfefc041\
            d533296ada46a451f0993d9631ddb5cb3e2a1fc75c79d3c520a1b1391bc60a70\
            26399507ad7ac969fe81c7880838afad9e8dfbe8240d22b80eedbe37537ca6c6\
            7862eca359d9c69db80e6977842d6a4cc5d9b2a02ba880cce91e9c5ac4a1b237\
            069b303267f7e7d242c7df4ed4cba01294a1348593504b0a3c7d492501416b96\
            a912bb0bc0d7d0931f7038b821eef6a7eeebe781a413b487fac1b0b5378b74a2\
            4ec7c2ad3d623ff83442e5ae451363fefc2a174661a9d31c4caff0096226661e\
            74cfd6683d7dd8b7e7e6f8f00820f7471c52aa0f3e21a3f2bf2f9516a8c8c88c\
            990f5dfbfa2b588a7ed6740260f0d05b65a8acea8d684634269d4fb19a8ec01a\
            f1edc67a83fd8a57f2e6e4bafcc63cad5b19502f3acc064604513f9197f0d207\
            e793897eb5320f03e5589e7472ebc238000c917269ed7d6dc871f0ecff80d91c\
            9ed2fa15fc6c4ebcb1a6bdbd7040ca20b878d2a3c6f3799cc727e16a29ada403",
    ),
];
static CRC32C: &[Vector] = &[
    v("87a9cbed", "", "", "78563412"),
    v(
        "ffffffff",
        "",
        "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20\
            2122232425262728",
        "7f152c0e",
    ),
    v(
        "ffffffff",
        "",
        "292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748\
            494a4b4c4d4e4f50",
        "f6eb80e9",
    ),
    v(
        "ffffffff",
        "",
        "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20\
            2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40\
            4142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f60\
            6162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f80\
            8182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0\
            a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0\
            c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0\
            e1e2e3e4e5e6e7e8e9eaebecedeeeff0",
        "75d3c524",
    ),
];
static CRC32: &[Vector] = &[
    v("87a9cbed", "", "", "87a9cbed"),
    v(
        "ffffffff",
        "",
        "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20\
            2122232425262728",
        "3adf4bb0",
    ),
    v(
        "ffffffff",
        "",
        "292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748\
            494a4b4c4d4e4f50",
        "a97a7f7b",
    ),
    v(
        "ffffffff",
        "",
        "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20\
            2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40\
            4142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f60\
            6162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f80\
            8182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0\
            a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0\
            c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0\
            e1e2e3e4e5e6e7e8e9eaebecedeeeff0",
        "6cc656de",
    ),
];
// Linux v6.17 crypto/testmgr.h nhpoly1305_tv_template entries 0, 2 and 4
// (empty, a partial unit, past one NH chunk), which testmgr.h took from the
// google/adiantum reference vectors; Linux v6.18 dropped the template with
// the shash. Rechecked against an independent Python model (bitwise NH,
// big-integer Poly1305).
static NHPOLY1305: &[Vector] = &[
    v(
        "d25d4cdd8d2b7f7ad9be71ecd18352e3e1add75c0a759dec1d137e5d7107c9e4\
            572d4468cfd8d6c539697d3275514f7eb24cc690516ed9d6a58b2df194f9f75e\
            2c847b410f88508930d9a138466cc04fe8dfdc66ab2443419155296586285e45\
            d52db780089ac3d49a770ad4ef3ee63f6f2f9b3a7d121e806c44a225e1f660e9\
            0dafc53ca579ae64bca039a34d10e54dd5e7897a13ee0678dca4dc1427e64938\
            d0e0452536c5f4792e9a9804e42b46527c33cae2565150e2a59aae186a13f8d2\
            21316602e2da8d7e4119b261ee488ff165242e1e68ce05d92acfa53a57dd3591\
            9301ca95fc2b3604e6969728f631fea39df66a1e808ddcecaf6611130288d527\
            33b41acda3f6de318ec00e6cd85a975eddfd606938463f905e97d33276c78249\
            feba065f2fa2fdff800540e43303fb10c0de658cc98d3a9db57b364bb50ccf00\
            9c87e449ad90da4addbdffe23257d67836396cd35b9b88592df046e4130e2b35\
            0d0f738a4f268475883cc55866181ab4645134271ba411c96d918afa32609dd7\
            87e5aa4372f8dad148441361dc8c76170c854ef3dda242d274c1301beb353129\
            5bd74c944635a12350f2a28e7e4f234f51ffe2c9a37d568b41f2d0c5577e59ac\
            bb65f3fef717ef637c6f23dd228eed840e3b09b3f3f48fcd37a8e1a730dbb1a2\
            9ca2df34173e6844d0de0350d1486b20e26345a5ea87c24295034905ede09029\
            1ab8cf9b43cf297a6317419fe0c910fd2c568c0855b4a9270f23b1056a1246c7\
            e1fe289393d72fdc9830db758abe977a02fb8cbabe2509bececba2ef794d0e9d\
            1b9db6393438fa07ece8fc32851df78563c33cc00275d73fb26860666581c6b1\
            42654b4b28d7c7aa9bd2dc1b01e0263901c15214d13fb7e66141c793d2a267c6\
            f711b5f5eadd19fb4d2112d67df110b08907c75a5273702f32ef652b12b2f0f5\
            20e090597e64f14c41b3a59108e65e5f055676b4b0cd705310489cffc2695524\
            87ef84eafba7bfa09104ad4f8b57544bb6e9d1ac372f1d2eaba5a4e8fffbd939\
            2fb7acd1fe0b9a800fb6f436399051e30a2fb6457689cd61fe485f751d130062\
            802447e7bc37d7e315e86822af806f4ba89f01104814c30252d2c7759b526d30\
            ac1385c8f7a3584b49f71c45558c399a996d972727e6abdd2c421b35dd9d73bb\
            6cf364f1fbb9f7e64a3cc092c02eb71abeabb35ae5eab14858135390fdc38e54\
            f9181673e8cb6d390ed7e0feb69f4397e8d08556833e98687fbd95a89a61218f\
            069834a6c8d61df33d43a49a8ce5d35a32a20422a4191a46427e4de5e0e60eca\
            d5589d2cafda335cb0799ec9fccaf02fa8b277eb7aa2dd37358307d6021ab66c\
            24e259080efd3e46ec4093f400264f2aff472feb0292265b5317c28d2ac7a31b\
            cdbca7e8d176e38021ca5d3be49c8fa95b7f297f7cd8ed6d8cb28685e777f285\
            ab38a99dc14ec56433738b5903ad05df259831deef13f19b3c919d7bb1fae6bf\
            5beda555e6ea6c74f4b9e445647281c24c28d4cdace2def9eb5ceb61605ae528",
        "",
        "",
        "00000000000000000000000000000000",
    ),
    v(
        "2e771e2c6376343f71084f5ae33d7456c7984652e58aba0d724111151472508a\
            d5ec6009dd71ccb95981652d9e5018f332f3f1e701821cad88a0210c4b805e62\
            fc81ec52aae4a586c2e60311dc6609863c3bf0590fb3f74424b788c5fcc8779f\
            8c44c41155ce7aa3e0a2b8bfb53d072c32b66cfcb4429595983281c4e7e2d96a\
            87f4f41e747cb5cd5145683851db307411e0aaae198f1555dd474a35b90cb44e\
            a9ce2ffa8fc18a5e5beca5813bb343062481f424e221facb49a8f8bd314a5b2d\
            640a07f080c90d811458542bba2231baef66c9496969830df2f9809d3036fbe3\
            c0722bcc5a812c5d3b5ef82bd3142873f91c70e6d8bbac30f9d9a0e2337c3334\
            a56a776dd5aff4f3c7b30e833dcb01cc81c0f94aae3692f7697b6501c3c8b8ae\
            16d830bbba6d786e0df07d84b787da287a18100b29ec29f3b07ba128bfbc2b2c\
            922c16fb0239f9a6a21505a67210bc624a6eb8b55d59ae3c32d368d78e5acd1b\
            eff6a75e1051154b2ce3ba704f2ca01c7b97d7b2a50517ccf73a296fd54bb824\
            f4659512c086d16481df46550d220677d8ca8dc887c3fab9e19894e67bed6566\
            0ec72515ee4ae67eea1b58ee96a0759aa3009e42c226208c3d221f943e744372\
            e91da6a16ca7b803dfb97aafe9e93bfedf91c101a8ba5d29a5e0989b13e51311\
            7c043ae8447e78fcd696a8bc7dc1893d7564a90e8633fb73f715bc2c9a3f29ce\
            1c9d104e85e1774101e2bc88ec81efc26aed4ff7dfac107194ed71a401d4d6be\
            fe3ec3926af22bb5ab1596b7882cc2e1b00422e73da9c97d2c7c21ff97866b0c\
            2b5be0b648748f24ef8edd0f2a5fff33f48ec5eb9cd72a45f350f1c0918fc7f9\
            97c13c9cf4ed8a23615b401a09ee23a87c7a96e131553d12041f217872f00fa5\
            80587c2f37b567242fcef9f6869fb3340cfe0aaf27e65e0a214468e15d8425ae\
            2c5a94669a3f0e5ad0602ad53a4e2f4087e9273eee92e107224352ed674913dd\
            68d754c276727e75af24985ce822aa350f9a1c4c0b43689945ddbf82a56f0aef\
            449085e7572322412eda2428657f96859f4b0d43b9a8bd84ad0b09cc2c4a0cec\
            7158baf1fc494cca5c5db2770c99ae1cce70055b736b7c283beb213fa371e16a\
            f487d0bf73aa0b0bed70b3d4a3ca763adbfad80895ecac59d07990c2337bcc28\
            65b65f92c4ac2340d120441fd729ab467932c68f79e5aa2ca676703a9e463f8c\
            1a893228615ccf931ede9e98be063023c48bda1cd16746939d41a28c0322bd55\
            7e915113dccf5c1ecb5dfb14161a44562777fded7dbdd1497f0dc359486b3c02\
            6bb5d083d58129e7e0c936238d413377ff5f54de4d3fd24eb64ddd85f89b207d\
            39276863d38e6139fae1c30474275a347fec592dc56e5423f57b4bbe582bf281\
            9363cc13d990bb6a41038d95ebbb5d06384c0ed6a95b84973e6472e996070f73\
            6ec63b32beac1314d00a175fb99c3e34d9ecd68f89bf1ed3da80b229ff2896b3\
            46505b158097ee1f6cd8e8e0bd09e7208c238ed9bb92fa82aa0fb5f8786011f0",
        "",
        "0bb2312dadfecef9ec5d3d645f3f7543055b97",
        "5f02ae656c132167779ec4435868de8f",
    ),
    v(
        "1b822e1b1723b96ddc9cda9907e35fd8d2f843808d867d801ad0cc13b911053f\
            7ecf7e800ed825488baa638392d072f54f677e501825a4d1e07e1ebad8a76edb\
            1acc0dfe9f6d2235e1e6e0a87b9cb166a3f8ff4d908428bcdc19c79149fcf633\
            c96e657f286f682edf1a75e9c20c96b93122c407c60a2ffd36065f5cc5b13af4\
            5e48a4452b88a7eea98b52cc99d92fb8a4580a13eb715afae55ebef264ad75bc\
            0b5b34133b23139a69301e9ab803b88b3e46186d38d9b3d8bff1d028e6515780\
            5e99fbd0ce1e83f7e9075a63a9efcea5fb3f3717fc0b370ebb4b2162b7830ea9\
            9eb0c4ad47be35e751b2f2ac2b657b48e33f5fb609040c58ce99a9152f4ec1f2\
            2448c0d86cd37617835de6e3fd018ef742a5042930dff9004adc71221a3315b6\
            d772fb9ab8eb2b38eaa861a890119d732e6cce81545a9fcdcfd5bd265d66dbfb\
            dc1e7c10fe588210162401ce675551d1dd6b44a3208ea9a606a829776e00385b\
            de4d58d81f34dff92cac3eadfb920d7239a4ac4410c043c4a4773bfcc40d37d3\
            0584da5371f880d33444db09b42b8ee30075509e4322000b7c70abd441f193cd\
            252d8474b5f292cd0a28ea9a490296cb859e2f3303861ddc1d31d5fc9daac5e9\
            9ac457f535edf44b3d34c229138636425dbf90861377e5c362b4fe0b70393565\
            02eaf6ce570cbb7429e3fd6090fd1038d54e86bd3770f097a6ab3b836452ca66\
            2ff9a4ca3a556bb0e83a34db9e48502f3beffd082d5fc1375dbe73e4d8e9acca\
            8aaa487c5cf4a6965ffa70a6b78b50cba6f5a9bd7b754c220b19402ec9393932\
            8303a8a498e68e16b9de08c5fcbfad39a8c7936c6f23afc1abe1dfbb39ae9329\
            0e7d808d3e65f3fd96066590a128644b69f9a8842750fc87f7bf558e5613587b\
            85b46a720f40f14f83811f76de15647a7a80e4c75e630191d76bea0b9ba2993b\
            6c88d8fd593c8d228656beaba137080150856929ee9fdf213e2020f5b0bb6bd0\
            9c4138ec546f2dbd0fe1bdf12b6e605629e57a701ce2fc97826867d93d1ffbd8\
            079fbf9674ba6a0e104820d8131eb544f2ccb18bfbbbecd737701f7c55d24bb9\
            fd705ea39173635213475a06fb0167a5c0d0491956669a7764af8c259152870e\
            18f35f97fd7113f805a539cc65d3cc635bdb5f7e5f6eadc4f4a0c5c22b4d9738\
            4fbcfa3317b447b94324158dd2ed806884db0480ca5e6a352c2ce7c5035f54b0\
            5e4f1d40543d789aacda80274d154c1a6e80c9c43b840ed92e93018cc3c8914b\
            b3aa0704685b93a5e7c49de707eef53b4089cc60349db4061bef92e6c12a7d0f\
            81aa56e3d7eda7d4a73a49c4ad815c83558e9154b77d65a50616d59a16c1b0a2\
            06d89847737e73a0b823b152bf68745d0bcbfa8c46e324e6abd4698d8cf28a59\
            be4846508c9ae8e331550a06ed4ff8b74fe3851730bdd520e75bb232cf6b1644\
            d2f57ed7d12fee643e9d10ef2735436467fb7a7be062319a4ddfa5abc020bb01\
            e97b54f1deb279506c4b91db7fbb50c15544389ae09fe8296f15f84ea6eca060",
        "",
        "15689e2fad1552dff04262242a2deabfc7f3b41af5edb20815601c0077bf0b0e\
            b72ccf323ac70177efa675d029c76820b29225bf1234e9a4fd327b3f7cbda502\
            3841dec9c109d9fc6e78228318f7508d8f9c2d02a530acffea632e803783b058\
            da2fef2155ba7bb1b6edf5d24daa8ca9dddb0fb4cec19ab1c1dcbdab86c2df0b\
            e12cf9bef6d8da6272dd980952c0c4b67b175cf5d84b88d66bbf844a3ff54dd2\
            94e29cffc73cd9c83738bc8cf3e7b7d01d78c43907c85e79b65a905b6e97c9d4\
            829cf3837ae797fc1dbbefdbcee082adca076c54626f81e67a5a966e803aa237\
            6fc6a429c39e19949fb03e38fb3c2b7daab874da542351124b96368f914f1937\
            83c9ddc71a322dabc789e207476ce8a6706b8e0cda5c6a5927330ee1e120e8c8\
            aedcd0e36da8a60641b4d4d4cf913e06b09af7f1aaa623921086f094d17c2e07\
            30fbc5d8f312a9e8221c971aad96b0a1726a6bb4fdf7e8fae274d8658d35174b\
            00235c8c70ad71a2cac56c59bfb4c06d86983e195a9092b166576a91687cbcf3\
            f1db94f848f136d878ac1ca9ccd627ba915422f5e6053fccc28f2c3b2bc32b2b\
            3bb8b629b72f94b67bfc943ed07a41597b1f9a09a6ed4a829d341cbd4e1c3a66\
            80740e9a4f55544716ba2a0a033599a35c638da2728b1715683973ebecf2e8f5\
            953227d6c4feb051d50c50c5cd6d16b3a31e9569ad789506b946f26d245a9976\
            736a91a6ac12e12879bc084e97009863071c4ed168f3b381a8a65ff101c9c1af\
            3a96f99db55a5f8f7ec17e770a40c88efc0eede10db0e55e5e6ff57fab337dcd\
            f0094bb21137dc65973262713a2954b9c7a4bf750ff940a98dd78ba7e09abe15\
            c6dad80014691aaf5f79c3f5bb6c2a9ddd3c5f9721e13a03846ae976111fd3d5\
            f054204dc291c3a43625be1b2a06b7f3d1d05529814c83a3a6841e5cd1d06c90\
            a411f0d7636a4805bc481853cdb08ddbdcfe55115c51b3abab633e315a8b9363\
            34a9ba2b691ac0e3cb41bcd7f57f823e01a33c72f4fedfbeb167172b37600dca\
            6fc3942cd2926d9d751877aa293896ed0e207092d5d0b400c031f2c9430e751d\
            4b64f21ff2296c7b7fec597d8c0dd4d3ac534ca3de4292956da34fd0e63de7ec\
            7a4d68f1fe6766098322b198438cabb845e66ddf5e5071cef54e40932bfa860e\
            e830bd82cc1c9c5fadfd0831be52e7e6f206016225159974335152573f578761\
            b97f293dcd925ea65c3bf1ed5feb82ed567b61e7fd02470e2a15a4ce43869be1\
            2b4c2ad94297f79ae5474648d3556f4dd9eb4bdd7b212fb3a83628dfcaf1f6d9\
            10f61cfd2e0c27e001b3ff6d47084dd40025ee554ae9e85bd8f75612d450b2e5\
            516f346369d24e964ebc79bf18aec613809277b0b40f29946f4cbb531136c39f\
            428e968a91c8e9fcfebf7c2d6ff9b844891b09530a2a92c3547a3af9e2e47587\
            a05e4b037a0d8af45559942b63960ef5",
        "b5b908b3243e03f0d60b57bc0a6d8959",
    ),
];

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

/// DRBG vector in the CAVS shape (Linux `struct drbg_testvec`):
/// instantiate(`seed`, `pers`); test entropy `entpr1`; reseed
/// (`reseed`, `reseed_addtl`) when given; generate(`addtl1`); test
/// entropy `entpr2`; generate(`addtl2`) must return `out`. A
/// prediction-resistant DRBG reseeds from the test entropy before
/// each generate; others leave `entpr*` empty.
pub(crate) struct RngVector {
    pub seed: &'static str,
    pub pers: &'static str,
    pub reseed: &'static str,
    pub reseed_addtl: &'static str,
    pub addtl1: &'static str,
    pub addtl2: &'static str,
    pub entpr1: &'static str,
    pub entpr2: &'static str,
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
    super::generic::sig_kat(name)
        .or_else(|| crate::slhdsa::api::sig_kat(name))
        .or_else(|| super::asym_kat::sig_kat(name))
}

fn kpp_vectors(name: &str) -> Option<&'static [KppVector]> {
    super::generic::kpp_kat(name)
        .or_else(|| crate::x25519::api::kpp_kat(name))
        .or_else(|| super::asym_kat::kpp_kat(name))
}

fn ak_vectors(name: &str) -> Option<&'static [AkVector]> {
    super::asym_kat::ak_kat(name)
}

fn rng_vectors(name: &str) -> Option<&'static [RngVector]> {
    super::drbg::kat(name)
}

/// Generators tested only for instantiating (Linux `alg_test_null`):
/// a noise source has no known answer.
fn null_tested(name: &str) -> bool {
    name == "jitterentropy_rng"
}

fn kem_vectors(name: &str) -> Option<&'static [KemVector]> {
    crate::mlkem::api::kem_kat(name).or_else(|| crate::hybrid::api::kem_kat(name))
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
        "ecb(des3_ede)" => ECB_DES3_EDE,
        "cbc(des3_ede)" => CBC_DES3_EDE,
        "aes" => AES,
        "des" | "ecb(des)" => DES,
        "des3_ede" => ECB_DES3_EDE,
        "cbc(des)" => CBC_DES,
        "ctr(des)" => CTR_DES,
        "ctr(des3_ede)" => CTR_DES3_EDE,
        "cmac(des3_ede)" => CMAC_DES3_EDE,
        "lrw(aes)" => LRW_AES,
        "cipher_null" | "ecb(cipher_null)" => CIPHER_NULL,
        "digest_null" => DIGEST_NULL,
        "rfc7539(chacha20,poly1305)" => CHACHAPOLY,
        "sha3-224" => SHA3_224,
        "sha3-256" => SHA3_256,
        "sha3-384" => SHA3_384,
        "sha3-512" => SHA3_512,
        "hmac(sha3-224)" => HMAC_SHA3_224,
        "hmac(sha3-256)" => HMAC_SHA3_256,
        "hmac(sha3-384)" => HMAC_SHA3_384,
        "hmac(sha3-512)" => HMAC_SHA3_512,
        "xctr(aes)" => XCTR_AES,
        "cts(cbc(aes))" => CTS_CBC_AES,
        "hctr2(aes)" => HCTR2_AES,
        "essiv(cbc(aes),sha256)" => ESSIV_CBC_AES,
        "ccm(aes)" => CCM_AES,
        "rfc4309(ccm(aes))" => RFC4309_CCM_AES,
        "rfc4106(gcm(aes))" => RFC4106_GCM_AES,
        "rfc4543(gcm(aes))" => RFC4543_GCM_AES,
        "xcbc(aes)" => XCBC_AES,
        "cbcmac(aes)" => CBCMAC_AES,
        "ghash" => GHASH,
        "polyval" => POLYVAL,
        "chacha20" => CHACHA20,
        "xchacha20" => XCHACHA20,
        "xchacha12" => XCHACHA12,
        "adiantum(xchacha12,aes)" => ADIANTUM_XCHACHA12,
        "adiantum(xchacha20,aes)" => ADIANTUM_XCHACHA20,
        "crc32c" => CRC32C,
        "crc32" => CRC32,
        "nhpoly1305" => NHPOLY1305,
        "blake2b-160" => BLAKE2B_160,
        "blake2b-256" => BLAKE2B_256,
        "blake2b-384" => BLAKE2B_384,
        "blake2b-512" => BLAKE2B_512,
        "blake2s-128" => BLAKE2S_128,
        "blake2s-160" => BLAKE2S_160,
        "blake2s-224" => BLAKE2S_224,
        "blake2s-256" => BLAKE2S_256,
        _ => return None,
    })
}

// BLAKE2 (RFC 7693): the empty message, "abc" keyed with "Jefe", and a
// 255-byte message 00..fe unkeyed (and, for the 512/256-bit names, keyed
// with 00..3f / 00..1f). Generated for NARF with Python 3's
// `hashlib.blake2b` / `hashlib.blake2s`. The keyed 255-byte inputs have
// the pattern of the BLAKE2 reference KATs (github.com/BLAKE2/BLAKE2,
// testvectors/; CC0-1.0; Aumasson, Neves, Wilcox-O'Hearn, Winnerlein),
// whose matching entries give the same digests; nothing was copied from
// them. "abc" unkeyed at full length is RFC 7693 Appendix A / B.
const SEQ255: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
     202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f\
     404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f\
     606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f\
     808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f\
     a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf\
     c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf\
     e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfe";
const KEY64: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
     202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f";
const KEY32: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
static BLAKE2B_160: &[Vector] = &[
    v("", "", "", "3345524abf6bbe1809449224b5972c41790b6cf2"),
    v(JEFE, "", ABC, "c54f0157a473365614e6e6838971e4e20c4ceeaa"),
    v("", "", SEQ255, "db5a3ce0593548c3931b518da2f02c0550694841"),
];
static BLAKE2B_256: &[Vector] = &[
    v(
        "",
        "",
        "",
        "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8",
    ),
    v(
        JEFE,
        "",
        ABC,
        "1793e0eb540d233d2406fd93a8298ea97f3b2ed662e1e8ee4ade871ad110b028",
    ),
    v(
        "",
        "",
        SEQ255,
        "1d0850ee9bca0abc9601e9deabe1418fedec2fb6ac4150bd5302d2430f9be943",
    ),
];
static BLAKE2B_384: &[Vector] = &[
    v(
        "",
        "",
        "",
        "b32811423377f52d7862286ee1a72ee540524380fda1724a6f25d7978c6fd324\
         4a6caf0498812673c5e05ef583825100",
    ),
    v(
        JEFE,
        "",
        ABC,
        "f9f30972bfcd20077dbaf9ae602414c254070613b25dd7ca8270e9153d847732\
         4bd580eee83c897b83eed3a3f806045a",
    ),
    v(
        "",
        "",
        SEQ255,
        "cbc5a8273028ce5cf0ebe5651c5910ecf16b6f18e4dd28749a72c0dcf2110dca\
         0a7bea48512a9ee96277ab0f8a12a3cb",
    ),
];
static BLAKE2B_512: &[Vector] = &[
    v(
        "",
        "",
        ABC,
        "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1\
         7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923",
    ),
    v(
        JEFE,
        "",
        ABC,
        "e3273144bfa7f9fccd57a52f2b7e3b1a91207a669233c8e67ae06d8ddf45050e\
         0e87162c463c402bbbe654a562b1abd5ba5477ed2501578099bd722b1911b5b3",
    ),
    v(
        KEY64,
        "",
        SEQ255,
        "142709d62e28fcccd0af97fad0f8465b971e82201dc51070faa0372aa43e9248\
         4be1c1e73ba10906d5d1853db6a4106e0a7bf9800d373d6dee2d46d62ef2a461",
    ),
];
static BLAKE2S_128: &[Vector] = &[
    v("", "", "", "64550d6ffe2c0a01a14aba1eade0200c"),
    v(JEFE, "", ABC, "684772f90e8af04e9bc631bd79ab122c"),
    v("", "", SEQ255, "b504e782a6ba7a75eca305c265cf3633"),
];
static BLAKE2S_160: &[Vector] = &[
    v("", "", "", "354c9c33f735962418bdacb9479873429c34916f"),
    v(JEFE, "", ABC, "1ba240b674d6129c0101d1bb2e37642659cb75ea"),
    v("", "", SEQ255, "2163455c5083ae10c0b7e9ca01e57d633e5c9e6e"),
];
static BLAKE2S_224: &[Vector] = &[
    v(
        "",
        "",
        "",
        "1fa1291e65248b37b3433475b2a0dd63d54a11ecc4e3e034e7bc1ef4",
    ),
    v(
        JEFE,
        "",
        ABC,
        "47bb7f4e3d582de02a710d5495d89653edc4220ecea86e190c2fd973",
    ),
    v(
        "",
        "",
        SEQ255,
        "970d27de72e52a60dfeea96a2e3a6c848b93d6998fca9e171e3004bf",
    ),
];
static BLAKE2S_256: &[Vector] = &[
    v(
        "",
        "",
        ABC,
        "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982",
    ),
    v(
        JEFE,
        "",
        ABC,
        "c4fad4f19a99ab0ad11e04dbc24047cda8c394c1c7e9720c3c9742b9c1565a1b",
    ),
    v(
        KEY32,
        "",
        SEQ255,
        "3fb735061abc519dfe979e54c1ee5bfad0a9d858b3315bad34bde999efd724dd",
    ),
];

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
        || null_tested(name)
        || kem_vectors(name).is_some()
        || super::templates_net::has_vectors(name)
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
        "ecb(des3_ede)",
        "cbc(des3_ede)",
        "aes",
        "des",
        "des3_ede",
        "cipher_null",
        "digest_null",
        "rfc7539(chacha20,poly1305)",
        "sha3-224",
        "sha3-256",
        "sha3-384",
        "sha3-512",
        "hmac(sha3-224)",
        "hmac(sha3-256)",
        "hmac(sha3-384)",
        "hmac(sha3-512)",
        "xctr(aes)",
        "cts(cbc(aes))",
        "hctr2(aes)",
        "essiv(cbc(aes),sha256)",
        "ccm(aes)",
        "rfc4309(ccm(aes))",
        "rfc4106(gcm(aes))",
        "rfc4543(gcm(aes))",
        "xcbc(aes)",
        "cbcmac(aes)",
        "ghash",
        "polyval",
        "chacha20",
        "xchacha20",
        "xchacha12",
        "adiantum(xchacha12,aes)",
        "adiantum(xchacha20,aes)",
        "crc32c",
        "crc32",
        "nhpoly1305",
        "blake2b-160",
        "blake2b-256",
        "blake2b-384",
        "blake2b-512",
        "blake2s-128",
        "blake2s-160",
        "blake2s-224",
        "blake2s-256",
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
    st.set_entropy(&unhex(t.entpr1));
    if !t.reseed.is_empty() && st.reseed(&unhex(t.reseed), &unhex(t.reseed_addtl)).is_err() {
        return false;
    }
    let mut buf = vec![0u8; out.len()];
    if st.generate(&unhex(t.addtl1), &mut buf).is_err() {
        return false;
    }
    st.set_entropy(&unhex(t.entpr2));
    st.generate(&unhex(t.addtl2), &mut buf).is_ok() && buf == out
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
    if let Some(passed) = super::templates_net::self_test(info, imp) {
        return passed;
    }
    match imp {
        Imp::Sig(s) => return all(sig_vectors(&info.name), |t| sig_ok(s.as_ref(), t)),
        Imp::Kpp(k) => return all(kpp_vectors(&info.name), |t| kpp_ok(k.as_ref(), t)),
        Imp::Akcipher(a) => return all(ak_vectors(&info.name), |t| ak_ok(a.as_ref(), t)),
        Imp::Rng(r) => {
            if null_tested(&info.name) {
                return r.instantiate_fresh(0, &[]).is_ok();
            }
            let vecs = rng_vectors(&info.driver).or_else(|| rng_vectors(&info.name));
            return all(vecs, |t| rng_ok(r.as_ref(), t));
        }
        Imp::Kem(k) => return all(kem_vectors(&info.name), |t| kem_ok(k.as_ref(), t)),
        Imp::Hash(_) | Imp::Skcipher(_) | Imp::Aead(_) | Imp::Cipher(_) => {}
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
            Imp::Aead(a) => {
                let tag = if t.tag == 0 { info.out_size } else { t.tag };
                aead_ok(a.as_ref(), tag, &key, &iv, &aad, &input, &output)
            }
            Imp::Cipher(c) => cipher_ok(c.as_ref(), info, &key, &input, &output),
            _ => false,
        };
        if !ok {
            return false;
        }
        ran += 1;
    }
    ran > 0
}

/// A single-block cipher vector: each block of `input` encrypts to the
/// matching block of `output` and back.
fn cipher_ok(
    c: &dyn super::CipherImpl,
    info: &AlgInfo,
    key: &[u8],
    input: &[u8],
    output: &[u8],
) -> bool {
    if input.len() != output.len() || input.len() % info.block_size.max(1) != 0 {
        return false;
    }
    let Ok(k) = c.expand(key) else {
        return false;
    };
    let mut buf = input.to_vec();
    k.encrypt(&mut buf);
    if buf != output {
        return false;
    }
    k.decrypt(&mut buf);
    buf == input
}

fn aead_ok(
    a: &dyn super::AeadImpl,
    tag: usize,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    input: &[u8],
    output: &[u8],
) -> bool {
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
    if let Some(agreed) = super::templates_net::fuzz(info, imp, reference, iters) {
        return agreed;
    }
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
                // Modes that take any length of at least one block.
                let stealing = info.name.starts_with("xts(")
                    || info.name.starts_with("cts(")
                    || info.name.starts_with("hctr2(");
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
                let mut nonce = rng.bytes(info.iv_size);
                // `ccm(...)` takes Linux's IV, whose first byte is
                // `L - 1` and must be 1..=7.
                if info.name.starts_with("ccm(") {
                    if let Some(l) = nonce.first_mut() {
                        *l = 1 + rng.below(7) as u8;
                    }
                }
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
            (Imp::Cipher(a), Imp::Cipher(b)) => {
                let bs = info.block_size.max(1);
                let blocks = 1 + rng.below(16);
                let data = rng.bytes(bs * blocks);
                match (a.expand(&key), b.expand(&key)) {
                    (Ok(ka), Ok(kb)) => {
                        let (mut x, mut y) = (data.clone(), data.clone());
                        ka.encrypt(&mut x);
                        kb.encrypt(&mut y);
                        let enc = x == y;
                        ka.decrypt(&mut x);
                        kb.decrypt(&mut y);
                        enc && x == data && y == data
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
