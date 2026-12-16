// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 2002 James Morris <jmorris@intercode.com.au>
// Copyright (c) 2002 Jean-Francois Dive <jef@linuxbe.org>
// Copyright (c) 2007 Nokia Siemens Networks
// Copyright (c) 2008 Herbert Xu <herbert@gondor.apana.org.au>
// Copyright (c) 2019 Google LLC
// Copyright (c) 2010, Intel Corporation.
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
//   as testmgr.h notes).
// Modified for NARF. Attribution updated 2026-12-15.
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
//! (`des3_ede_tv_template`, `des3_ede_cbc_tv_template`). Each was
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
            Imp::Aead(a) => {
                let tag = if t.tag == 0 { info.out_size } else { t.tag };
                aead_ok(a.as_ref(), tag, &key, &iv, &aad, &input, &output)
            }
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
