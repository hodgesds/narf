// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 2002 James Morris <jmorris@intercode.com.au>
// Copyright (c) 2002 Jean-Francois Dive <jef@linuxbe.org>
// Copyright (c) 2007 Nokia Siemens Networks
// Copyright (c) 2008 Herbert Xu <herbert@gondor.apana.org.au>
// Copyright (c) 2019 Google LLC
// Copyright (c) 2010, Intel Corporation (RFC 4106 AES-GCM test update:
//   Aidan O'Mahony, Adrian Hoban, Gabriele Paoloni)
// Linux sources for portions of this file:
// - crypto/testmgr.h (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/crypto/testmgr.h
//   Original authors: James Morris, Jean-Francois Dive, Nokia Siemens
//   Networks, Herbert Xu, Google LLC, Intel Corporation
// Modified for NARF, 2026-12-15. The vectors marked "testmgr.h" below are
// copied from that file (`rfc7539esp` with the IV moved out of the
// associated data); the vectors marked "NARF" are NARF's own, produced as
// each comment says.
// Related Linux source (v7.3-rc4): crypto/testmgr.c.
// Linux kernel credits: see LICENSES.md.

//! Known-answer vectors for the network templates ([`super`]).
//!
//! The `authenc(hmac(sha*),cbc(aes))` and `rfc3686(ctr(aes))` entries
//! are Linux `testmgr.h`'s (`hmac_sha*_aes_cbc_tv_temp`,
//! `hmac_sha*_aes_ctr_rfc3686_tv_temp`, `aes_ctr_rfc3686_tv_template`,
//! RFC 3602 / RFC 3686 cases), and `rfc7539esp` is its
//! `rfc7539esp_tv_template` (RFC 7539 A.5) with the IV dropped from the
//! associated data, NARF's convention for the ESP AEADs. Linux has none
//! for `authenc(...,ctr(aes))`, `authencesn` or the IV generators; those
//! were computed from RFC 4303 §3.3.2.1 (the ESN layout), RFC 3686, RFC
//! 4106, RFC 4309, RFC 7634 and Linux's `seqiv` / `echainiv` IV
//! definitions with [`super::GENIV_TEST_SALT`]. Every vector was
//! recomputed with Python `cryptography` (OpenSSL 3.5) when this table
//! was written. Keys of the `authenc` family are
//! `crypto_authenc_extractkeys` blobs in little-endian rtattr order.

/// AEAD vector; `ct` is ciphertext ‖ the full tag (for an IV generator:
/// the generated IV ‖ ciphertext ‖ tag), `iv` the request IV.
pub(super) struct AeadVec {
    pub(super) key: &'static str,
    pub(super) iv: &'static str,
    pub(super) aad: &'static str,
    pub(super) pt: &'static str,
    pub(super) ct: &'static str,
}

/// Skcipher vector.
pub(super) struct SkVec {
    pub(super) key: &'static str,
    pub(super) iv: &'static str,
    pub(super) pt: &'static str,
    pub(super) ct: &'static str,
}

// authenc(hmac(sha1),cbc(aes))
static AUTHENC_HMAC_SHA1_CBC_AES: &[AeadVec] = &[
    // testmgr.h hmac_sha1_aes_cbc_tv_temp, "RFC 3602 Case 1" (RFC 3602 §4
    // case #1 inputs, HMAC added by Linux).
    AeadVec {
        key: "0800010000000010000000000000000000000000000000000000000006a92140\
              36b8a15b512e03d534120006",
        iv: "3dafba429d9eb430b422da802c9fac41",
        aad: "3dafba429d9eb430b422da802c9fac41",
        pt: "53696e676c6520626c6f636b206d7367",
        ct: "e353779c1079aeb82708942dbe77181a1b13cbaf895ee12c13c52ea3cceddcb5\
              0371a206",
    },
    // testmgr.h hmac_sha1_aes_cbc_tv_temp, "RFC 3602 Case 5" (RFC 3602 §4
    // case #5 inputs, HMAC added by Linux).
    AeadVec {
        key: "0800010000000010112233445566778899aabbccddeeff112233445590d382b4\
              10eeba7ad938c46cec1a82bf",
        iv: "e96e8c08ab465763fd098d45dd3ff893",
        aad: "0000432100000001e96e8c08ab465763fd098d45dd3ff893",
        pt: "08000ebda70a00008e9c083db95b070008090a0b0c0d0e0f1011121314151617\
              18191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f3031323334353637\
              0102030405060708090a0b0c0d0e0e01",
        ct: "f663c25d325c18c6a9453e194e120849a4870b66cc6b9965330013b4898dc856\
              a4699e523a55db080b59ec3a8e4b7e52775b07d1db34ed9c538ab50c551b874a\
              a269add047ad2d5913ac19b7cfbad4a658c68475e4e96b0ce1c50b734d8255a8\
              85e159f7",
    },
    // testmgr.h hmac_sha1_aes_cbc_tv_temp, "NIST SP800-38A F.2.5
    // CBC-AES256.Encrypt" (SP 800-38A F.2.5 inputs, HMAC added by Linux).
    AeadVec {
        key: "0800010000000020112233445566778899aabbccddeeff1122334455603deb10\
              15ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
        iv: "000102030405060708090a0b0c0d0e0f",
        aad: "000102030405060708090a0b0c0d0e0f",
        pt: "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51\
              30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710",
        ct: "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d\
              39f23369a9d9bacfa530e26304231461b2eb05e2c39be9fcda6c19078c6a9d1b\
              a3e89b17e3f47fde1b9fc68126434a8751eed64e",
    },
];
// authenc(hmac(sha1),rfc3686(ctr(aes)))
static AUTHENC_HMAC_SHA1_RFC3686_CTR_AES: &[AeadVec] = &[
    // testmgr.h hmac_sha1_aes_ctr_rfc3686_tv_temp, "RFC 3686 Case 1"
    // (RFC 3686 §6 inputs, HMAC added by Linux).
    AeadVec {
        key: "08000100000000140000000000000000000000000000000000000000ae6852f8\
              121067cc4bf7a5765577f39e00000030",
        iv: "0000000000000000",
        aad: "0000000000000000",
        pt: "53696e676c6520626c6f636b206d7367",
        ct: "e4095d4fb7a7b3792d6175a3261311b870dc6b6243a12f08f1ec937d69b28e1f\
              0a973986",
    },
    // testmgr.h hmac_sha1_aes_ctr_rfc3686_tv_temp, "RFC 3686 Case 3"
    // (RFC 3686 §6 inputs, HMAC added by Linux).
    AeadVec {
        key: "0800010000000014112233445566778899aabbccddeeff11223344557691be03\
              5e5020a8ac6e618529f9a0dc00e0017b",
        iv: "27777f3f4a1786f0",
        aad: "27777f3f4a1786f0",
        pt: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
              20212223",
        ct: "c1cf48a89f2ffdd9cf4652e9efdb72d74540a42bde6d7836d59a5ceaaef31053\
              25b2072f2c86a0908ec1021d51dcd621c730cc3238554764",
    },
    // testmgr.h hmac_sha1_aes_ctr_rfc3686_tv_temp, "RFC 3686 Case 7"
    // (RFC 3686 §6 inputs, HMAC added by Linux).
    AeadVec {
        key: "08000100000000240000000000000000000000000000000000000000776beff2\
              851db06f4c8a0542c8696f6c6a81af1eec96b4d37fc1d689e6c1c10400000060",
        iv: "db5672c97aa8f0b2",
        aad: "db5672c97aa8f0b2",
        pt: "53696e676c6520626c6f636b206d7367",
        ct: "145ad01dbf824ec7560863dc71e3e0c03d6c2327da0e7f29fd8d3c1bf77a63d9\
              7e0fe9f6",
    },
];
// authenc(hmac(sha1),ctr(aes))
static AUTHENC_HMAC_SHA1_CTR_AES: &[AeadVec] = &[
    // NARF: testmgr.h hmac_sha1_aes_ctr_rfc3686_tv_temp "RFC 3686 Case 1"
    // restated for ctr(aes): the cipher key without its nonce, the IV the
    // full counter block nonce || IV || 1. Same ciphertext; recomputed with
    // Python `cryptography`.
    AeadVec {
        key: "08000100000000100000000000000000000000000000000000000000ae6852f8\
              121067cc4bf7a5765577f39e",
        iv: "00000030000000000000000000000001",
        aad: "0000000000000000",
        pt: "53696e676c6520626c6f636b206d7367",
        ct: "e4095d4fb7a7b3792d6175a3261311b870dc6b6243a12f08f1ec937d69b28e1f\
              0a973986",
    },
    // NARF: testmgr.h hmac_sha1_aes_ctr_rfc3686_tv_temp "RFC 3686 Case 7"
    // restated for ctr(aes): the cipher key without its nonce, the IV the
    // full counter block nonce || IV || 1. Same ciphertext; recomputed with
    // Python `cryptography`.
    AeadVec {
        key: "08000100000000200000000000000000000000000000000000000000776beff2\
              851db06f4c8a0542c8696f6c6a81af1eec96b4d37fc1d689e6c1c104",
        iv: "00000060db5672c97aa8f0b200000001",
        aad: "db5672c97aa8f0b2",
        pt: "53696e676c6520626c6f636b206d7367",
        ct: "145ad01dbf824ec7560863dc71e3e0c03d6c2327da0e7f29fd8d3c1bf77a63d9\
              7e0fe9f6",
    },
    // NARF: Python `cryptography` AES-CTR + HMAC over a counter block of
    // all ones (the 128-bit carry); cipher key from SP 800-38A F.5.1, MAC
    // key 40 41 42 ..., AAD SPI || seq.
    AeadVec {
        key: "0800010000000010404142434445464748494a4b4c4d4e4f505152532b7e1516\
              28aed2a6abf7158809cf4f3c",
        iv: "ffffffffffffffffffffffffffffffff",
        aad: "0000a5f800000001",
        pt: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
              2021222324252627",
        ct: "8af3840246f280f3013976113373a4a36de6791f0ead8fa4265bea5ca5064a70\
              77335f6310949898b79c9d3879f4bf8874a35be73e1613605329e405",
    },
];
// authencesn(hmac(sha1),cbc(aes))
static AUTHENCESN_HMAC_SHA1_CBC_AES: &[AeadVec] = &[
    // NARF: the authencesn MAC layout (RFC 4303 §3.3.2.1) computed with
    // Python `cryptography` over the keys, IV and plaintext of testmgr.h
    // "RFC 3602 Case 2"; AAD SPI || seq_hi || seq_lo || IV.
    AeadVec {
        key: "0800010000000010202122232425262728292a2b2c2d2e2f30313233c286696d\
              887c9aa0611bbb3e2025a45a",
        iv: "562e17996d093d28ddb3ba695a2e6f58",
        aad: "4321a5f8000000020000000a562e17996d093d28ddb3ba695a2e6f58",
        pt: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        ct: "d296cd94c2cccf8a3a863028b5e1dc0a7586602d253cfff91b8266bea6d61ab1\
              4106684ce5c0f8c8fd6402d5869121a3cfb345bc",
    },
];
// authencesn(hmac(sha1),rfc3686(ctr(aes)))
static AUTHENCESN_HMAC_SHA1_RFC3686_CTR_AES: &[AeadVec] = &[
    // NARF: the authencesn MAC layout (RFC 4303 §3.3.2.1) computed with
    // Python `cryptography` over the keys, IV and plaintext of testmgr.h
    // "RFC 3686 Case 2"; AAD SPI || seq_hi || seq_lo || IV.
    AeadVec {
        key: "0800010000000014202122232425262728292a2b2c2d2e2f303132337e240678\
              17fae0d743d6ce1f32539163006cb6db",
        iv: "c0543b59da48d90b",
        aad: "4321a5f8000000020000000ac0543b59da48d90b",
        pt: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        ct: "5104a106168a72d9790d41ee8edad388eb2e1efc46da57c8fce630df9141be28\
              6719c89039679e05f2fa5d1a5c46e988363a377b",
    },
];
// authenc(hmac(sha256),cbc(aes))
static AUTHENC_HMAC_SHA256_CBC_AES: &[AeadVec] = &[
    // testmgr.h hmac_sha256_aes_cbc_tv_temp, "RFC 3602 Case 1" (RFC 3602 §4
    // case #1 inputs, HMAC added by Linux).
    AeadVec {
        key: "0800010000000010000000000000000000000000000000000000000000000000\
              000000000000000006a9214036b8a15b512e03d534120006",
        iv: "3dafba429d9eb430b422da802c9fac41",
        aad: "3dafba429d9eb430b422da802c9fac41",
        pt: "53696e676c6520626c6f636b206d7367",
        ct: "e353779c1079aeb82708942dbe77181accde2d6aaef10bcc38063851b4b8f35b\
              5c34a6a36e0b05e56a6d44aa26a844a5",
    },
    // testmgr.h hmac_sha256_aes_cbc_tv_temp, "RFC 3602 Case 5" (RFC 3602 §4
    // case #5 inputs, HMAC added by Linux).
    AeadVec {
        key: "0800010000000010112233445566778899aabbccddeeff112233445566778899\
              aabbccddeeff112290d382b410eeba7ad938c46cec1a82bf",
        iv: "e96e8c08ab465763fd098d45dd3ff893",
        aad: "0000432100000001e96e8c08ab465763fd098d45dd3ff893",
        pt: "08000ebda70a00008e9c083db95b070008090a0b0c0d0e0f1011121314151617\
              18191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f3031323334353637\
              0102030405060708090a0b0c0d0e0e01",
        ct: "f663c25d325c18c6a9453e194e120849a4870b66cc6b9965330013b4898dc856\
              a4699e523a55db080b59ec3a8e4b7e52775b07d1db34ed9c538ab50c551b874a\
              a269add047ad2d5913ac19b7cfbad4a6bbd40fbea33b4cb83ad2e10386a559b7\
              73c346202cb1ef68bb8a327e128c69cf",
    },
    // testmgr.h hmac_sha256_aes_cbc_tv_temp, "NIST SP800-38A F.2.5
    // CBC-AES256.Encrypt" (SP 800-38A F.2.5 inputs, HMAC added by Linux).
    AeadVec {
        key: "0800010000000020112233445566778899aabbccddeeff112233445566778899\
              aabbccddeeff1122603deb1015ca71be2b73aef0857d77811f352c073b6108d7\
              2d9810a30914dff4",
        iv: "000102030405060708090a0b0c0d0e0f",
        aad: "000102030405060708090a0b0c0d0e0f",
        pt: "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51\
              30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710",
        ct: "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d\
              39f23369a9d9bacfa530e26304231461b2eb05e2c39be9fcda6c19078c6a9d1b\
              2429edc23149dbb18f74bd179203be8ff361de1ce9dbcdd0cccee98557cf6f5f",
    },
];
// authenc(hmac(sha256),rfc3686(ctr(aes)))
static AUTHENC_HMAC_SHA256_RFC3686_CTR_AES: &[AeadVec] = &[
    // testmgr.h hmac_sha256_aes_ctr_rfc3686_tv_temp, "RFC 3686 Case 1"
    // (RFC 3686 §6 inputs, HMAC added by Linux).
    AeadVec {
        key: "0800010000000014000000000000000000000000000000000000000000000000\
              0000000000000000ae6852f8121067cc4bf7a5765577f39e00000030",
        iv: "0000000000000000",
        aad: "0000000000000000",
        pt: "53696e676c6520626c6f636b206d7367",
        ct: "e4095d4fb7a7b3792d6175a3261311b89ba23462e5b3e82d6ddb9364a5082e77\
              721f2194c7be14a6cdea96a1298f30c3",
    },
    // testmgr.h hmac_sha256_aes_ctr_rfc3686_tv_temp, "RFC 3686 Case 3"
    // (RFC 3686 §6 inputs, HMAC added by Linux).
    AeadVec {
        key: "0800010000000014112233445566778899aabbccddeeff112233445566778899\
              aabbccddeeff11227691be035e5020a8ac6e618529f9a0dc00e0017b",
        iv: "27777f3f4a1786f0",
        aad: "27777f3f4a1786f0",
        pt: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
              20212223",
        ct: "c1cf48a89f2ffdd9cf4652e9efdb72d74540a42bde6d7836d59a5ceaaef31053\
              25b2072f1d055f773b4f5c2129eaf1a871497b0b660dff188163fcc391b638c8\
              cd2d3983",
    },
    // testmgr.h hmac_sha256_aes_ctr_rfc3686_tv_temp, "RFC 3686 Case 7"
    // (RFC 3686 §6 inputs, HMAC added by Linux).
    AeadVec {
        key: "0800010000000024000000000000000000000000000000000000000000000000\
              0000000000000000776beff2851db06f4c8a0542c8696f6c6a81af1eec96b4d3\
              7fc1d689e6c1c10400000060",
        iv: "db5672c97aa8f0b2",
        aad: "db5672c97aa8f0b2",
        pt: "53696e676c6520626c6f636b206d7367",
        ct: "145ad01dbf824ec7560863dc71e3e0c0c3b45fb0bff51bff7cf179006350dd77\
              c04abacddc47052a5d852d8344ca792c",
    },
];
// authenc(hmac(sha256),ctr(aes))
static AUTHENC_HMAC_SHA256_CTR_AES: &[AeadVec] = &[
    // NARF: testmgr.h hmac_sha256_aes_ctr_rfc3686_tv_temp "RFC 3686 Case 1"
    // restated for ctr(aes): the cipher key without its nonce, the IV the
    // full counter block nonce || IV || 1. Same ciphertext; recomputed with
    // Python `cryptography`.
    AeadVec {
        key: "0800010000000010000000000000000000000000000000000000000000000000\
              0000000000000000ae6852f8121067cc4bf7a5765577f39e",
        iv: "00000030000000000000000000000001",
        aad: "0000000000000000",
        pt: "53696e676c6520626c6f636b206d7367",
        ct: "e4095d4fb7a7b3792d6175a3261311b89ba23462e5b3e82d6ddb9364a5082e77\
              721f2194c7be14a6cdea96a1298f30c3",
    },
    // NARF: testmgr.h hmac_sha256_aes_ctr_rfc3686_tv_temp "RFC 3686 Case 7"
    // restated for ctr(aes): the cipher key without its nonce, the IV the
    // full counter block nonce || IV || 1. Same ciphertext; recomputed with
    // Python `cryptography`.
    AeadVec {
        key: "0800010000000020000000000000000000000000000000000000000000000000\
              0000000000000000776beff2851db06f4c8a0542c8696f6c6a81af1eec96b4d3\
              7fc1d689e6c1c104",
        iv: "00000060db5672c97aa8f0b200000001",
        aad: "db5672c97aa8f0b2",
        pt: "53696e676c6520626c6f636b206d7367",
        ct: "145ad01dbf824ec7560863dc71e3e0c0c3b45fb0bff51bff7cf179006350dd77\
              c04abacddc47052a5d852d8344ca792c",
    },
    // NARF: Python `cryptography` AES-CTR + HMAC over a counter block of
    // all ones (the 128-bit carry); cipher key from SP 800-38A F.5.1, MAC
    // key 40 41 42 ..., AAD SPI || seq.
    AeadVec {
        key: "0800010000000010404142434445464748494a4b4c4d4e4f5051525354555657\
              58595a5b5c5d5e5f2b7e151628aed2a6abf7158809cf4f3c",
        iv: "ffffffffffffffffffffffffffffffff",
        aad: "0000a5f800000001",
        pt: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
              2021222324252627",
        ct: "8af3840246f280f3013976113373a4a36de6791f0ead8fa4265bea5ca5064a70\
              77335f63109498981c90d7e286e7a577835a7d3e0e6820a70af30f6f37e4bc1d\
              84339fe48e4c5af2",
    },
];
// authencesn(hmac(sha256),cbc(aes))
static AUTHENCESN_HMAC_SHA256_CBC_AES: &[AeadVec] = &[
    // NARF: the authencesn MAC layout (RFC 4303 §3.3.2.1) computed with
    // Python `cryptography` over the keys, IV and plaintext of testmgr.h
    // "RFC 3602 Case 2"; AAD SPI || seq_hi || seq_lo || IV.
    AeadVec {
        key: "0800010000000010202122232425262728292a2b2c2d2e2f3031323334353637\
              38393a3b3c3d3e3fc286696d887c9aa0611bbb3e2025a45a",
        iv: "562e17996d093d28ddb3ba695a2e6f58",
        aad: "4321a5f8000000020000000a562e17996d093d28ddb3ba695a2e6f58",
        pt: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        ct: "d296cd94c2cccf8a3a863028b5e1dc0a7586602d253cfff91b8266bea6d61ab1\
              c7c8c947d1af4681ce7b2cbdf8c750afb6b396c75321c637af6b14ea16c656ed",
    },
];
// authencesn(hmac(sha256),rfc3686(ctr(aes)))
static AUTHENCESN_HMAC_SHA256_RFC3686_CTR_AES: &[AeadVec] = &[
    // NARF: the authencesn MAC layout (RFC 4303 §3.3.2.1) computed with
    // Python `cryptography` over the keys, IV and plaintext of testmgr.h
    // "RFC 3686 Case 2"; AAD SPI || seq_hi || seq_lo || IV.
    AeadVec {
        key: "0800010000000014202122232425262728292a2b2c2d2e2f3031323334353637\
              38393a3b3c3d3e3f7e24067817fae0d743d6ce1f32539163006cb6db",
        iv: "c0543b59da48d90b",
        aad: "4321a5f8000000020000000ac0543b59da48d90b",
        pt: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        ct: "5104a106168a72d9790d41ee8edad388eb2e1efc46da57c8fce630df9141be28\
              258d9d6998c1002582f05cb9b7bffa3c258485395001cb27892eb5d8caf4e6d9",
    },
];
// authenc(hmac(sha384),cbc(aes))
static AUTHENC_HMAC_SHA384_CBC_AES: &[AeadVec] = &[
    // testmgr.h hmac_sha384_aes_cbc_tv_temp, "RFC 3602 Case 1" (RFC 3602 §4
    // case #1 inputs, HMAC added by Linux).
    AeadVec {
        key: "0800010000000010000000000000000000000000000000000000000000000000\
              00000000000000000000000000000000000000000000000006a9214036b8a15b\
              512e03d534120006",
        iv: "3dafba429d9eb430b422da802c9fac41",
        aad: "3dafba429d9eb430b422da802c9fac41",
        pt: "53696e676c6520626c6f636b206d7367",
        ct: "e353779c1079aeb82708942dbe77181a791cf1229580e0607ff9926083bd609c\
              f6628ba97d56e2af8043bc414a630ba01625e2fe0a96f6a56c0bc253b427d942",
    },
    // testmgr.h hmac_sha384_aes_cbc_tv_temp, "RFC 3602 Case 5" (RFC 3602 §4
    // case #5 inputs, HMAC added by Linux).
    AeadVec {
        key: "0800010000000010112233445566778899aabbccddeeff112233445566778899\
              aabbccddeeff112233445566778899aabbccddeeff11223390d382b410eeba7a\
              d938c46cec1a82bf",
        iv: "e96e8c08ab465763fd098d45dd3ff893",
        aad: "0000432100000001e96e8c08ab465763fd098d45dd3ff893",
        pt: "08000ebda70a00008e9c083db95b070008090a0b0c0d0e0f1011121314151617\
              18191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f3031323334353637\
              0102030405060708090a0b0c0d0e0e01",
        ct: "f663c25d325c18c6a9453e194e120849a4870b66cc6b9965330013b4898dc856\
              a4699e523a55db080b59ec3a8e4b7e52775b07d1db34ed9c538ab50c551b874a\
              a269add047ad2d5913ac19b7cfbad4a6575fb4d7746f1897b7defcf34e0d294d\
              a0ff399e2dbf27ac54b98a3eab3bacd3364374fcc264818a2c1572df3f9d5ba4",
    },
    // testmgr.h hmac_sha384_aes_cbc_tv_temp, "NIST SP800-38A F.2.5
    // CBC-AES256.Encrypt" (SP 800-38A F.2.5 inputs, HMAC added by Linux).
    AeadVec {
        key: "0800010000000020112233445566778899aabbccddeeff112233445566778899\
              aabbccddeeff112233445566778899aabbccddeeff112233603deb1015ca71be\
              2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
        iv: "000102030405060708090a0b0c0d0e0f",
        aad: "000102030405060708090a0b0c0d0e0f",
        pt: "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51\
              30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710",
        ct: "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d\
              39f23369a9d9bacfa530e26304231461b2eb05e2c39be9fcda6c19078c6a9d1b\
              9f50ce64d9a3c97a153a3d469a90f30622adc5247750b8febe371686345faf97\
              009d86c8324f722f4897adb6b97733bc",
    },
];
// authenc(hmac(sha384),rfc3686(ctr(aes)))
static AUTHENC_HMAC_SHA384_RFC3686_CTR_AES: &[AeadVec] = &[
    // testmgr.h hmac_sha384_aes_ctr_rfc3686_tv_temp, "RFC 3686 Case 1"
    // (RFC 3686 §6 inputs, HMAC added by Linux).
    AeadVec {
        key: "0800010000000014000000000000000000000000000000000000000000000000\
              000000000000000000000000000000000000000000000000ae6852f8121067cc\
              4bf7a5765577f39e00000030",
        iv: "0000000000000000",
        aad: "0000000000000000",
        pt: "53696e676c6520626c6f636b206d7367",
        ct: "e4095d4fb7a7b3792d6175a3261311b84551597216d3c615251ee8922e4752cc\
              919c24ef11b2530010204306e235889e18325a797d737e89fea1daa486c42a04",
    },
    // testmgr.h hmac_sha384_aes_ctr_rfc3686_tv_temp, "RFC 3686 Case 3"
    // (RFC 3686 §6 inputs, HMAC added by Linux).
    AeadVec {
        key: "0800010000000014112233445566778899aabbccddeeff112233445566778899\
              aabbccddeeff112233445566778899aabbccddeeff1122337691be035e5020a8\
              ac6e618529f9a0dc00e0017b",
        iv: "27777f3f4a1786f0",
        aad: "27777f3f4a1786f0",
        pt: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
              20212223",
        ct: "c1cf48a89f2ffdd9cf4652e9efdb72d74540a42bde6d7836d59a5ceaaef31053\
              25b2072f4aaaad3b3bb69abaa17bc6ce96c3ff67f30c3357f0512408ed4f6a9c\
              2242bd189774683600f1693a187740f056babae0",
    },
    // testmgr.h hmac_sha384_aes_ctr_rfc3686_tv_temp, "RFC 3686 Case 7"
    // (RFC 3686 §6 inputs, HMAC added by Linux).
    AeadVec {
        key: "0800010000000024000000000000000000000000000000000000000000000000\
              000000000000000000000000000000000000000000000000776beff2851db06f\
              4c8a0542c8696f6c6a81af1eec96b4d37fc1d689e6c1c10400000060",
        iv: "db5672c97aa8f0b2",
        aad: "db5672c97aa8f0b2",
        pt: "53696e676c6520626c6f636b206d7367",
        ct: "145ad01dbf824ec7560863dc71e3e0c0b17bb1ecca9455c43f2bb1700491f59d\
              1ac0e12a935f962a12853836e1b2e9f0f26e5d81cc49079c5b88c8ccc4214f32",
    },
];
// authenc(hmac(sha384),ctr(aes))
static AUTHENC_HMAC_SHA384_CTR_AES: &[AeadVec] = &[
    // NARF: testmgr.h hmac_sha384_aes_ctr_rfc3686_tv_temp "RFC 3686 Case 1"
    // restated for ctr(aes): the cipher key without its nonce, the IV the
    // full counter block nonce || IV || 1. Same ciphertext; recomputed with
    // Python `cryptography`.
    AeadVec {
        key: "0800010000000010000000000000000000000000000000000000000000000000\
              000000000000000000000000000000000000000000000000ae6852f8121067cc\
              4bf7a5765577f39e",
        iv: "00000030000000000000000000000001",
        aad: "0000000000000000",
        pt: "53696e676c6520626c6f636b206d7367",
        ct: "e4095d4fb7a7b3792d6175a3261311b84551597216d3c615251ee8922e4752cc\
              919c24ef11b2530010204306e235889e18325a797d737e89fea1daa486c42a04",
    },
    // NARF: testmgr.h hmac_sha384_aes_ctr_rfc3686_tv_temp "RFC 3686 Case 7"
    // restated for ctr(aes): the cipher key without its nonce, the IV the
    // full counter block nonce || IV || 1. Same ciphertext; recomputed with
    // Python `cryptography`.
    AeadVec {
        key: "0800010000000020000000000000000000000000000000000000000000000000\
              000000000000000000000000000000000000000000000000776beff2851db06f\
              4c8a0542c8696f6c6a81af1eec96b4d37fc1d689e6c1c104",
        iv: "00000060db5672c97aa8f0b200000001",
        aad: "db5672c97aa8f0b2",
        pt: "53696e676c6520626c6f636b206d7367",
        ct: "145ad01dbf824ec7560863dc71e3e0c0b17bb1ecca9455c43f2bb1700491f59d\
              1ac0e12a935f962a12853836e1b2e9f0f26e5d81cc49079c5b88c8ccc4214f32",
    },
    // NARF: Python `cryptography` AES-CTR + HMAC over a counter block of
    // all ones (the 128-bit carry); cipher key from SP 800-38A F.5.1, MAC
    // key 40 41 42 ..., AAD SPI || seq.
    AeadVec {
        key: "0800010000000010404142434445464748494a4b4c4d4e4f5051525354555657\
              58595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f2b7e151628aed2a6\
              abf7158809cf4f3c",
        iv: "ffffffffffffffffffffffffffffffff",
        aad: "0000a5f800000001",
        pt: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
              2021222324252627",
        ct: "8af3840246f280f3013976113373a4a36de6791f0ead8fa4265bea5ca5064a70\
              77335f631094989836f6ad09948c36ae1ff6c9cc6cae9fd62a2fdb8be027118e\
              cc0b445f368293e3c4f19caca5d857a5aa475ba702768a5c",
    },
];
// authencesn(hmac(sha384),cbc(aes))
static AUTHENCESN_HMAC_SHA384_CBC_AES: &[AeadVec] = &[
    // NARF: the authencesn MAC layout (RFC 4303 §3.3.2.1) computed with
    // Python `cryptography` over the keys, IV and plaintext of testmgr.h
    // "RFC 3602 Case 2"; AAD SPI || seq_hi || seq_lo || IV.
    AeadVec {
        key: "0800010000000010202122232425262728292a2b2c2d2e2f3031323334353637\
              38393a3b3c3d3e3f404142434445464748494a4b4c4d4e4fc286696d887c9aa0\
              611bbb3e2025a45a",
        iv: "562e17996d093d28ddb3ba695a2e6f58",
        aad: "4321a5f8000000020000000a562e17996d093d28ddb3ba695a2e6f58",
        pt: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        ct: "d296cd94c2cccf8a3a863028b5e1dc0a7586602d253cfff91b8266bea6d61ab1\
              3934e73e7d8be60bc9fc0fb4b623e991013d87a2e7cf2907f17936ab891bb50f\
              92300062598ec859bd7fa271d8ca7fd1",
    },
];
// authencesn(hmac(sha384),rfc3686(ctr(aes)))
static AUTHENCESN_HMAC_SHA384_RFC3686_CTR_AES: &[AeadVec] = &[
    // NARF: the authencesn MAC layout (RFC 4303 §3.3.2.1) computed with
    // Python `cryptography` over the keys, IV and plaintext of testmgr.h
    // "RFC 3686 Case 2"; AAD SPI || seq_hi || seq_lo || IV.
    AeadVec {
        key: "0800010000000014202122232425262728292a2b2c2d2e2f3031323334353637\
              38393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f7e24067817fae0d7\
              43d6ce1f32539163006cb6db",
        iv: "c0543b59da48d90b",
        aad: "4321a5f8000000020000000ac0543b59da48d90b",
        pt: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        ct: "5104a106168a72d9790d41ee8edad388eb2e1efc46da57c8fce630df9141be28\
              ecf8b02c0a6963ad90cb031168ccccb693b1049f12537a541f77507c6dfe6dcc\
              a771373076513050d833918f01f2cd94",
    },
];
// authenc(hmac(sha512),cbc(aes))
static AUTHENC_HMAC_SHA512_CBC_AES: &[AeadVec] = &[
    // testmgr.h hmac_sha512_aes_cbc_tv_temp, "RFC 3602 Case 1" (RFC 3602 §4
    // case #1 inputs, HMAC added by Linux).
    AeadVec {
        key: "0800010000000010000000000000000000000000000000000000000000000000\
              0000000000000000000000000000000000000000000000000000000000000000\
              000000000000000006a9214036b8a15b512e03d534120006",
        iv: "3dafba429d9eb430b422da802c9fac41",
        aad: "3dafba429d9eb430b422da802c9fac41",
        pt: "53696e676c6520626c6f636b206d7367",
        ct: "e353779c1079aeb82708942dbe77181a3fdcad9003635e68c313dda45c4d54a7\
              196e03752ba162cee0c69675b214ca96ecbd500807641a49e89a7c063dcbffb2\
              fa2089dd9cac9e16188aa06d016ca33a",
    },
    // testmgr.h hmac_sha512_aes_cbc_tv_temp, "RFC 3602 Case 5" (RFC 3602 §4
    // case #5 inputs, HMAC added by Linux).
    AeadVec {
        key: "0800010000000010112233445566778899aabbccddeeff112233445566778899\
              aabbccddeeff112233445566778899aabbccddeeff112233445566778899aabb\
              ccddeeff1122334490d382b410eeba7ad938c46cec1a82bf",
        iv: "e96e8c08ab465763fd098d45dd3ff893",
        aad: "0000432100000001e96e8c08ab465763fd098d45dd3ff893",
        pt: "08000ebda70a00008e9c083db95b070008090a0b0c0d0e0f1011121314151617\
              18191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f3031323334353637\
              0102030405060708090a0b0c0d0e0e01",
        ct: "f663c25d325c18c6a9453e194e120849a4870b66cc6b9965330013b4898dc856\
              a4699e523a55db080b59ec3a8e4b7e52775b07d1db34ed9c538ab50c551b874a\
              a269add047ad2d5913ac19b7cfbad4a6748494e2d77af9bf008aa2d5b7f360cf\
              a047df4e09f4b17f14d93d538e12b3004c0a4e32404388ce9226c1762011ebba\
              624f9a6225c37580b70a17f5d794b414",
    },
    // testmgr.h hmac_sha512_aes_cbc_tv_temp, "NIST SP800-38A F.2.5
    // CBC-AES256.Encrypt" (SP 800-38A F.2.5 inputs, HMAC added by Linux).
    AeadVec {
        key: "0800010000000020112233445566778899aabbccddeeff112233445566778899\
              aabbccddeeff112233445566778899aabbccddeeff112233445566778899aabb\
              ccddeeff11223344603deb1015ca71be2b73aef0857d77811f352c073b6108d7\
              2d9810a30914dff4",
        iv: "000102030405060708090a0b0c0d0e0f",
        aad: "000102030405060708090a0b0c0d0e0f",
        pt: "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51\
              30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710",
        ct: "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d\
              39f23369a9d9bacfa530e26304231461b2eb05e2c39be9fcda6c19078c6a9d1b\
              b227697f4564792bb7b84cd4759468402aea91c73f7ced7b952c9ba8f5e5528d\
              6be1aef174fa0d0ce38d64c38dff7c8cdbbfa0b401a2a8a22cb1622c10caf121",
    },
];
// authenc(hmac(sha512),rfc3686(ctr(aes)))
static AUTHENC_HMAC_SHA512_RFC3686_CTR_AES: &[AeadVec] = &[
    // testmgr.h hmac_sha512_aes_ctr_rfc3686_tv_temp, "RFC 3686 Case 1"
    // (RFC 3686 §6 inputs, HMAC added by Linux).
    AeadVec {
        key: "0800010000000014000000000000000000000000000000000000000000000000\
              0000000000000000000000000000000000000000000000000000000000000000\
              0000000000000000ae6852f8121067cc4bf7a5765577f39e00000030",
        iv: "0000000000000000",
        aad: "0000000000000000",
        pt: "53696e676c6520626c6f636b206d7367",
        ct: "e4095d4fb7a7b3792d6175a3261311b8a4453a449ce51cd91043512e765ef89d\
              03121a31003310b4944b70846cdab14624b63b2aecd567b865a2bdac18e2f855\
              c691b092842d7444a7eec344a0070e62",
    },
    // testmgr.h hmac_sha512_aes_ctr_rfc3686_tv_temp, "RFC 3686 Case 3"
    // (RFC 3686 §6 inputs, HMAC added by Linux).
    AeadVec {
        key: "0800010000000014112233445566778899aabbccddeeff112233445566778899\
              aabbccddeeff112233445566778899aabbccddeeff112233445566778899aabb\
              ccddeeff112233447691be035e5020a8ac6e618529f9a0dc00e0017b",
        iv: "27777f3f4a1786f0",
        aad: "27777f3f4a1786f0",
        pt: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
              20212223",
        ct: "c1cf48a89f2ffdd9cf4652e9efdb72d74540a42bde6d7836d59a5ceaaef31053\
              25b2072f6f90b6a3354359ff1e32d6fefa33f9f0312f032d881dabbf0e1916d9\
              f3983edd0cecfee889139115f661655c1b7ddec0e4ba6d27e28923241582373d\
              48d3c932",
    },
    // testmgr.h hmac_sha512_aes_ctr_rfc3686_tv_temp, "RFC 3686 Case 7"
    // (RFC 3686 §6 inputs, HMAC added by Linux).
    AeadVec {
        key: "0800010000000024000000000000000000000000000000000000000000000000\
              0000000000000000000000000000000000000000000000000000000000000000\
              0000000000000000776beff2851db06f4c8a0542c8696f6c6a81af1eec96b4d3\
              7fc1d689e6c1c10400000060",
        iv: "db5672c97aa8f0b2",
        aad: "db5672c97aa8f0b2",
        pt: "53696e676c6520626c6f636b206d7367",
        ct: "145ad01dbf824ec7560863dc71e3e0c06b680b999a4dc8b935eacd563f40a2b6\
              68da59d8a089cd52b16eedc14210a50f880b80cec467f0455db29ede1c79520d\
              ff7536d50f528ee53185cf1d31f86267",
    },
];
// authenc(hmac(sha512),ctr(aes))
static AUTHENC_HMAC_SHA512_CTR_AES: &[AeadVec] = &[
    // NARF: testmgr.h hmac_sha512_aes_ctr_rfc3686_tv_temp "RFC 3686 Case 1"
    // restated for ctr(aes): the cipher key without its nonce, the IV the
    // full counter block nonce || IV || 1. Same ciphertext; recomputed with
    // Python `cryptography`.
    AeadVec {
        key: "0800010000000010000000000000000000000000000000000000000000000000\
              0000000000000000000000000000000000000000000000000000000000000000\
              0000000000000000ae6852f8121067cc4bf7a5765577f39e",
        iv: "00000030000000000000000000000001",
        aad: "0000000000000000",
        pt: "53696e676c6520626c6f636b206d7367",
        ct: "e4095d4fb7a7b3792d6175a3261311b8a4453a449ce51cd91043512e765ef89d\
              03121a31003310b4944b70846cdab14624b63b2aecd567b865a2bdac18e2f855\
              c691b092842d7444a7eec344a0070e62",
    },
    // NARF: testmgr.h hmac_sha512_aes_ctr_rfc3686_tv_temp "RFC 3686 Case 7"
    // restated for ctr(aes): the cipher key without its nonce, the IV the
    // full counter block nonce || IV || 1. Same ciphertext; recomputed with
    // Python `cryptography`.
    AeadVec {
        key: "0800010000000020000000000000000000000000000000000000000000000000\
              0000000000000000000000000000000000000000000000000000000000000000\
              0000000000000000776beff2851db06f4c8a0542c8696f6c6a81af1eec96b4d3\
              7fc1d689e6c1c104",
        iv: "00000060db5672c97aa8f0b200000001",
        aad: "db5672c97aa8f0b2",
        pt: "53696e676c6520626c6f636b206d7367",
        ct: "145ad01dbf824ec7560863dc71e3e0c06b680b999a4dc8b935eacd563f40a2b6\
              68da59d8a089cd52b16eedc14210a50f880b80cec467f0455db29ede1c79520d\
              ff7536d50f528ee53185cf1d31f86267",
    },
    // NARF: Python `cryptography` AES-CTR + HMAC over a counter block of
    // all ones (the 128-bit carry); cipher key from SP 800-38A F.5.1, MAC
    // key 40 41 42 ..., AAD SPI || seq.
    AeadVec {
        key: "0800010000000010404142434445464748494a4b4c4d4e4f5051525354555657\
              58595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f7071727374757677\
              78797a7b7c7d7e7f2b7e151628aed2a6abf7158809cf4f3c",
        iv: "ffffffffffffffffffffffffffffffff",
        aad: "0000a5f800000001",
        pt: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
              2021222324252627",
        ct: "8af3840246f280f3013976113373a4a36de6791f0ead8fa4265bea5ca5064a70\
              77335f631094989892a7adcdd74754c9369891660ce1c721bd1f3528c04086f3\
              092899297c7deefeebb06d55307cf56d5d58c867195e8e6913ccb0bcb998d19d\
              6f67f7c7243a85d2",
    },
];
// authencesn(hmac(sha512),cbc(aes))
static AUTHENCESN_HMAC_SHA512_CBC_AES: &[AeadVec] = &[
    // NARF: the authencesn MAC layout (RFC 4303 §3.3.2.1) computed with
    // Python `cryptography` over the keys, IV and plaintext of testmgr.h
    // "RFC 3602 Case 2"; AAD SPI || seq_hi || seq_lo || IV.
    AeadVec {
        key: "0800010000000010202122232425262728292a2b2c2d2e2f3031323334353637\
              38393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f5051525354555657\
              58595a5b5c5d5e5fc286696d887c9aa0611bbb3e2025a45a",
        iv: "562e17996d093d28ddb3ba695a2e6f58",
        aad: "4321a5f8000000020000000a562e17996d093d28ddb3ba695a2e6f58",
        pt: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        ct: "d296cd94c2cccf8a3a863028b5e1dc0a7586602d253cfff91b8266bea6d61ab1\
              2f9304f7ec22ce8ab309d47093b0ae0e7cdf93297c13900d7f3f1cb18851be46\
              7fec571a93edf5be2aad135daee7734b0c651e072dd1c3da4d5bbcc1960594fc",
    },
];
// authencesn(hmac(sha512),rfc3686(ctr(aes)))
static AUTHENCESN_HMAC_SHA512_RFC3686_CTR_AES: &[AeadVec] = &[
    // NARF: the authencesn MAC layout (RFC 4303 §3.3.2.1) computed with
    // Python `cryptography` over the keys, IV and plaintext of testmgr.h
    // "RFC 3686 Case 2"; AAD SPI || seq_hi || seq_lo || IV.
    AeadVec {
        key: "0800010000000014202122232425262728292a2b2c2d2e2f3031323334353637\
              38393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f5051525354555657\
              58595a5b5c5d5e5f7e24067817fae0d743d6ce1f32539163006cb6db",
        iv: "c0543b59da48d90b",
        aad: "4321a5f8000000020000000ac0543b59da48d90b",
        pt: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        ct: "5104a106168a72d9790d41ee8edad388eb2e1efc46da57c8fce630df9141be28\
              64af894493c133bf97c06bcc9f7f45fb27f2a0d3284f1f2f3ae14493605c619c\
              e4fbe6b7a269dbc8f183aa7f105c17db4f9b89b11be15eb75a6068b3ccffcfb0",
    },
];
// rfc3686(ctr(aes))
static RFC3686_CTR_AES: &[SkVec] = &[
    // testmgr.h aes_ctr_rfc3686_tv_template[0] (RFC 3686 §6 Test Vector #1).
    SkVec {
        key: "ae6852f8121067cc4bf7a5765577f39e00000030",
        iv: "0000000000000000",
        pt: "53696e676c6520626c6f636b206d7367",
        ct: "e4095d4fb7a7b3792d6175a3261311b8",
    },
    // testmgr.h aes_ctr_rfc3686_tv_template[3] (RFC 3686 §6 Test Vector #5).
    SkVec {
        key: "7c5cb2401b3dc33c19e7340819e0f69c678c3db8e6f6a91a0096b03b",
        iv: "020c6eadc2cb500d",
        pt: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        ct: "453243fc609b23327edfaafa7131cd9f8490701c5ad4a79cfc1fe0ff42f4fb00",
    },
    // testmgr.h aes_ctr_rfc3686_tv_template[5] (RFC 3686 §6 Test Vector #8).
    SkVec {
        key: "f6d66d6bd52d59bb0796365879eff886c66dd51a5b6a99744b50590c87a23884\
              00faac24",
        iv: "c1585ef15a43d875",
        pt: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        ct: "f05e231b3894612c49ee000b804eb2a9b8306b508f839d6a5530831d9344af1c",
    },
];
// rfc7539esp(chacha20,poly1305)
static RFC7539ESP_CHACHA20_POLY1305: &[AeadVec] = &[
    // testmgr.h rfc7539esp_tv_template[0] (RFC 7539 A.5); NARF adaptation:
    // the IV removed from the AAD, ciphertext unchanged.
    AeadVec {
        key: "1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0\
              00000000",
        iv: "0102030405060708",
        aad: "f33388860000000000004e91",
        pt: "496e7465726e65742d4472616674732061726520647261667420646f63756d65\
              6e74732076616c696420666f722061206d6178696d756d206f6620736978206d\
              6f6e74687320616e64206d617920626520757064617465642c207265706c6163\
              65642c206f72206f62736f6c65746564206279206f7468657220646f63756d65\
              6e747320617420616e792074696d652e20497420697320696e617070726f7072\
              6961746520746f2075736520496e7465726e65742d4472616674732061732072\
              65666572656e6365206d6174657269616c206f7220746f206369746520746865\
              6d206f74686572207468616e206173202fe2809c776f726b20696e2070726f67\
              726573732e2fe2809d",
        ct: "64a0861575861af460f062c79be643bd5e805cfd345cf389f108670ac76c8cb2\
              4c6cfc18755d43eea09ee94e382d26b0bdb7b73c321b0100d4f03b7f355894cf\
              332f830e710b97ce98c8a84abd0b948114ad176e008d33bd60f982b1ff37c855\
              9797a06ef4f0ef61c186324e2b3506383606907b6a7c02b0f9f6157b53c867e4\
              b9166c767b804d46a59b5216cde7a4e99040c5a40433225ee282a1b0a06c523e\
              af4534d7f83fa1155b0047718cbc546a0d072b04b3564eea1b422273f548271a\
              0bb2316053fa76991955ebd63159434ecebb4e466dae5a1073a6727627097a10\
              49e617d91d361094fa68f0ff77987130305beaba2eda04df997b714d6c6f2c29\
              a6ad5cb4022b02709beead9d67890cbb22392336fea1851f38",
    },
];
// seqiv(rfc4106(gcm(aes)))
static SEQIV_RFC4106_GCM_AES: &[AeadVec] = &[
    // NARF: Python `cryptography` AES-GCM with IV = seq ^ GENIV_TEST_SALT[..8]
    // (seqiv). AES key from the GCM specification (McGrew and Viega) test
    // case 3, salt cafebabe from the same.
    AeadVec {
        key: "feffe9928665731c6d6a8f9467308308cafebabe",
        iv: "0000000100000002",
        aad: "4321a5f800000002",
        pt: "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f\
              4041424344",
        ct: "0f1e2d3d4b5a697ab47b54d162144b428a6a3538a13e62ae33d005ba9d555363\
              41496ce3cf34ee5a02a806708f3dbe5e74fd1cd4ee6ef35da2ccb6d656",
    },
];
// seqiv(rfc4309(ccm(aes)))
static SEQIV_RFC4309_CCM_AES: &[AeadVec] = &[
    // NARF: Python `cryptography` AES-CCM (16-byte tag), IV = seq ^ salt
    // (seqiv). AES key c0..cf as in RFC 3610 §8, salt a0a1a2.
    AeadVec {
        key: "c0c1c2c3c4c5c6c7c8c9cacbcccdcecfa0a1a2",
        iv: "0000000100000002",
        aad: "4321a5f800000002",
        pt: "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f\
              4041424344",
        ct: "0f1e2d3d4b5a697ab07078d7b00b40355364987613b3616bdd01bde2e45787d4\
              32a3fc3c03f486f80d2b265a7cd3dcb07fc2cd2cf3a0a85ee95d7fe9ce",
    },
];
// seqiv(rfc7539esp(chacha20,poly1305))
static SEQIV_RFC7539ESP_CHACHA20_POLY1305: &[AeadVec] = &[
    // NARF: Python `cryptography` ChaCha20-Poly1305, IV = seq ^ salt
    // (seqiv). Key from RFC 8439 §2.8.2, salt 07000000 (its nonce constant).
    AeadVec {
        key: "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f\
              07000000",
        iv: "0000000100000002",
        aad: "4321a5f800000002",
        pt: "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f\
              4041424344",
        ct: "0f1e2d3d4b5a697a2a7c9baf798a7fdc39dd791070b520031443d08bbd0d8513\
              003db8a73c77ffab3d0478c2a2afdf2262ab7402c6bf0f7c5f347bc2e0",
    },
];
// seqiv(authenc(hmac(sha1),rfc3686(ctr(aes))))
static SEQIV_AUTHENC_HMAC_SHA1_RFC3686_CTR_AES: &[AeadVec] = &[
    // NARF: Python `cryptography` AES-CTR + HMAC-SHA-1 with IV = seq ^ salt
    // (seqiv), the IV appended to the AAD. Cipher key and nonce from RFC
    // 3686 §6 Test Vector #2, MAC key 00 01 02 ....
    AeadVec {
        key: "0800010000000014000102030405060708090a0b0c0d0e0f101112137e240678\
              17fae0d743d6ce1f32539163006cb6db",
        iv: "0000000100000002",
        aad: "4321a5f800000002",
        pt: "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f\
              4041424344",
        ct: "0f1e2d3d4b5a697a60f25af0b579c801126e3abfecf0db1f9ef42f301fcf7489\
              70586a8d2a4673c0958547113064c411dee14c4076feba33a9aadc2c2e646dcf\
              73",
    },
];
// echainiv(authenc(hmac(sha256),cbc(aes)))
static ECHAINIV_AUTHENC_HMAC_SHA256_CBC_AES: &[AeadVec] = &[
    // NARF: Python `cryptography` AES-CBC + HMAC-SHA-256 over a zero block
    // and the payload under the echainiv IV ((salt | 1) * seq); the first
    // ciphertext block is the IV sent. Cipher key from SP 800-38A F.2.1, MAC
    // key 10 11 12 ....
    AeadVec {
        key: "0800010000000010101112131415161718191a1b1c1d1e1f2021222324252627\
              28292a2b2c2d2e2f2b7e151628aed2a6abf7158809cf4f3c",
        iv: "00000000000000000000000100000002",
        aad: "4321a5f800000002",
        pt: "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f",
        ct: "adacbfc95c5ba38f57e6a93287d7f9f573a25bc1657fe293cead045ccd937674\
              55d51d5c755463d84b1d4c19926a3e388326387524d498896fbd53bbbcf7eefb\
              fe207e98ba75de3a57c67248a1953b56",
    },
];
// echainiv(authencesn(hmac(sha1),cbc(aes)))
static ECHAINIV_AUTHENCESN_HMAC_SHA1_CBC_AES: &[AeadVec] = &[
    // NARF: as the vector above with authencesn (AAD SPI || seq_hi ||
    // seq_lo) and HMAC-SHA-1, MAC key 60 61 62 ....
    AeadVec {
        key: "0800010000000010606162636465666768696a6b6c6d6e6f707172732b7e1516\
              28aed2a6abf7158809cf4f3c",
        iv: "00000000000000000000000100000002",
        aad: "4321a5f80000000100000002",
        pt: "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f",
        ct: "adacbfc95c5ba38f57e6a93287d7f9f573a25bc1657fe293cead045ccd937674\
              55d51d5c755463d84b1d4c19926a3e38503465d8d2b5704ad8694a8cfeffb56c\
              ed1d73b9",
    },
];

/// AEAD vectors by algorithm name.
pub(super) fn aead(name: &str) -> Option<&'static [AeadVec]> {
    Some(match name {
        "authenc(hmac(sha1),cbc(aes))" => AUTHENC_HMAC_SHA1_CBC_AES,
        "authenc(hmac(sha1),rfc3686(ctr(aes)))" => AUTHENC_HMAC_SHA1_RFC3686_CTR_AES,
        "authenc(hmac(sha1),ctr(aes))" => AUTHENC_HMAC_SHA1_CTR_AES,
        "authencesn(hmac(sha1),cbc(aes))" => AUTHENCESN_HMAC_SHA1_CBC_AES,
        "authencesn(hmac(sha1),rfc3686(ctr(aes)))" => AUTHENCESN_HMAC_SHA1_RFC3686_CTR_AES,
        "authenc(hmac(sha256),cbc(aes))" => AUTHENC_HMAC_SHA256_CBC_AES,
        "authenc(hmac(sha256),rfc3686(ctr(aes)))" => AUTHENC_HMAC_SHA256_RFC3686_CTR_AES,
        "authenc(hmac(sha256),ctr(aes))" => AUTHENC_HMAC_SHA256_CTR_AES,
        "authencesn(hmac(sha256),cbc(aes))" => AUTHENCESN_HMAC_SHA256_CBC_AES,
        "authencesn(hmac(sha256),rfc3686(ctr(aes)))" => AUTHENCESN_HMAC_SHA256_RFC3686_CTR_AES,
        "authenc(hmac(sha384),cbc(aes))" => AUTHENC_HMAC_SHA384_CBC_AES,
        "authenc(hmac(sha384),rfc3686(ctr(aes)))" => AUTHENC_HMAC_SHA384_RFC3686_CTR_AES,
        "authenc(hmac(sha384),ctr(aes))" => AUTHENC_HMAC_SHA384_CTR_AES,
        "authencesn(hmac(sha384),cbc(aes))" => AUTHENCESN_HMAC_SHA384_CBC_AES,
        "authencesn(hmac(sha384),rfc3686(ctr(aes)))" => AUTHENCESN_HMAC_SHA384_RFC3686_CTR_AES,
        "authenc(hmac(sha512),cbc(aes))" => AUTHENC_HMAC_SHA512_CBC_AES,
        "authenc(hmac(sha512),rfc3686(ctr(aes)))" => AUTHENC_HMAC_SHA512_RFC3686_CTR_AES,
        "authenc(hmac(sha512),ctr(aes))" => AUTHENC_HMAC_SHA512_CTR_AES,
        "authencesn(hmac(sha512),cbc(aes))" => AUTHENCESN_HMAC_SHA512_CBC_AES,
        "authencesn(hmac(sha512),rfc3686(ctr(aes)))" => AUTHENCESN_HMAC_SHA512_RFC3686_CTR_AES,
        "rfc7539esp(chacha20,poly1305)" => RFC7539ESP_CHACHA20_POLY1305,
        _ => return None,
    })
}

/// Fixed-salt IV-generator vectors by algorithm name ([`GENIV_TEST_SALT`]).
pub(super) fn geniv(name: &str) -> Option<&'static [AeadVec]> {
    Some(match name {
        "seqiv(rfc4106(gcm(aes)))" => SEQIV_RFC4106_GCM_AES,
        "seqiv(rfc4309(ccm(aes)))" => SEQIV_RFC4309_CCM_AES,
        "seqiv(rfc7539esp(chacha20,poly1305))" => SEQIV_RFC7539ESP_CHACHA20_POLY1305,
        "seqiv(authenc(hmac(sha1),rfc3686(ctr(aes))))" => SEQIV_AUTHENC_HMAC_SHA1_RFC3686_CTR_AES,
        "echainiv(authenc(hmac(sha256),cbc(aes)))" => ECHAINIV_AUTHENC_HMAC_SHA256_CBC_AES,
        "echainiv(authencesn(hmac(sha1),cbc(aes)))" => ECHAINIV_AUTHENCESN_HMAC_SHA1_CBC_AES,
        _ => return None,
    })
}

/// Skcipher vectors by algorithm name.
pub(super) fn sk(name: &str) -> Option<&'static [SkVec]> {
    Some(match name {
        "rfc3686(ctr(aes))" => RFC3686_CTR_AES,
        _ => return None,
    })
}
