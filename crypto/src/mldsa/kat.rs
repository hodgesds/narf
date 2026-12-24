// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): crypto/testmgr.c, crypto/testmgr.h (the
// self-test-before-use rule these vectors serve).
// Linux kernel credits: see LICENSES.md.

//! Compact ML-DSA and HashML-DSA known-answer vectors for the crypto
//! API's self-tests (`api::testmgr`) and the host tests.
//!
//! Generated with OpenSSL 3.5 (an implementation independent of this
//! one): keys from the 32-byte seed (`genpkey -pkeyopt hexseed:`),
//! pure ML-DSA signatures with `pkeyutl -sign -rawin` (deterministic,
//! or with `hextest-entropy:` as `rnd`) and a context string;
//! HashML-DSA signatures by signing the Algorithm 4 message
//! `M' = 1 ‖ |ctx| ‖ ctx ‖ OID ‖ PH(M)` through the internal interface
//! (`message-encoding:0`) with `PH(M)` of `"abc"`. Long outputs are
//! given as `"sha3-256:<hex>"`, the form `testmgr` accepts. For the
//! HashML-DSA names `msg` is the digest `PH(M)`, which is what those
//! registrations sign.

/// One vector, in `api::testmgr::SigVector`'s shape plus the name it
/// belongs to.
#[derive(Copy, Clone, Debug)]
pub(crate) struct Kat {
    pub(crate) name: &'static str,
    pub(crate) sk: &'static str,
    pub(crate) pk: &'static str,
    pub(crate) msg: &'static str,
    pub(crate) ctx: &'static str,
    pub(crate) rnd: &'static str,
    pub(crate) sig: &'static str,
}

pub(crate) const KATS: [Kat; 18] = [
    Kat {
        name: "mldsa44",
        sk: "2c333a41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe05",
        pk: "sha3-256:3a047b3097dbeb0ad2b6c571ba2ba0c552eab4a5129df55e727514c9d0737365",
        msg: "6e6172662063727970746f20617069206d6c2d6473612073656c662d74657374",
        ctx: "",
        rnd: "",
        sig: "sha3-256:cf7a7910362de20477920693c1e82e0eadd27aa6eb91ac67b8b192b1e6f96c46",
    },
    Kat {
        name: "mldsa44",
        sk: "2c333a41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe05",
        pk: "sha3-256:3a047b3097dbeb0ad2b6c571ba2ba0c552eab4a5129df55e727514c9d0737365",
        msg: "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f\
             60",
        ctx: "6e6172662f637478",
        rnd: "a5a4a7a6a1a0a3a2adacafaea9a8abaab5b4b7b6b1b0b3b2bdbcbfbeb9b8bbba",
        sig: "sha3-256:53fd615be215a3add75e4ef5b8b47aa5421f2ecde09da82bb53147da8ff7afcb",
    },
    Kat {
        name: "hashmldsa44(sha256)",
        sk: "2c333a41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe05",
        pk: "sha3-256:3a047b3097dbeb0ad2b6c571ba2ba0c552eab4a5129df55e727514c9d0737365",
        msg: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        ctx: "6e6172662d68617368",
        rnd: "",
        sig: "sha3-256:2fd52902732aa8939aa99cf04f4fcc8957843781b4122572c421ebb35214f025",
    },
    Kat {
        name: "hashmldsa44(sha512)",
        sk: "2c333a41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe05",
        pk: "sha3-256:3a047b3097dbeb0ad2b6c571ba2ba0c552eab4a5129df55e727514c9d0737365",
        msg: "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        ctx: "6e6172662d68617368",
        rnd: "",
        sig: "sha3-256:510b4166780303488a5caeee68b8f15f641b9a423f36d82b7a93c239c7fa8019",
    },
    Kat {
        name: "hashmldsa44(shake128)",
        sk: "2c333a41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe05",
        pk: "sha3-256:3a047b3097dbeb0ad2b6c571ba2ba0c552eab4a5129df55e727514c9d0737365",
        msg: "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8",
        ctx: "6e6172662d68617368",
        rnd: "",
        sig: "sha3-256:f5da53e7433603de151d536c0cb2764c975e131ddca169bc7094fa43118d30e7",
    },
    Kat {
        name: "hashmldsa44(shake256)",
        sk: "2c333a41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe05",
        pk: "sha3-256:3a047b3097dbeb0ad2b6c571ba2ba0c552eab4a5129df55e727514c9d0737365",
        msg: "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739\
             d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4",
        ctx: "6e6172662d68617368",
        rnd: "",
        sig: "sha3-256:65bb78021610ac018543f9106bf7c05ad087597f1f020702ab8629a575124bcf",
    },
    Kat {
        name: "mldsa65",
        sk: "41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a",
        pk: "sha3-256:a9ca7d9919b125cc204778bce448b0dfed9bda03e77fcf7ad21947d6ffe02d39",
        msg: "6e6172662063727970746f20617069206d6c2d6473612073656c662d74657374",
        ctx: "",
        rnd: "",
        sig: "sha3-256:f66b714e378682c38a0ff03aa1f0ddbefdc0e73f1bbb11456c766044bbee6b10",
    },
    Kat {
        name: "mldsa65",
        sk: "41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a",
        pk: "sha3-256:a9ca7d9919b125cc204778bce448b0dfed9bda03e77fcf7ad21947d6ffe02d39",
        msg: "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f\
             60",
        ctx: "6e6172662f637478",
        rnd: "a5a4a7a6a1a0a3a2adacafaea9a8abaab5b4b7b6b1b0b3b2bdbcbfbeb9b8bbba",
        sig: "sha3-256:a88e847d2a21c67483c46708a4b90d09b1a087b35fcaab43f50e567429366e05",
    },
    Kat {
        name: "hashmldsa65(sha256)",
        sk: "41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a",
        pk: "sha3-256:a9ca7d9919b125cc204778bce448b0dfed9bda03e77fcf7ad21947d6ffe02d39",
        msg: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        ctx: "6e6172662d68617368",
        rnd: "",
        sig: "sha3-256:491c25573876807684ee266614e7637cd22b977e121bde4de91c03eab4120ab0",
    },
    Kat {
        name: "hashmldsa65(sha512)",
        sk: "41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a",
        pk: "sha3-256:a9ca7d9919b125cc204778bce448b0dfed9bda03e77fcf7ad21947d6ffe02d39",
        msg: "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        ctx: "6e6172662d68617368",
        rnd: "",
        sig: "sha3-256:cfc36adbbeca3f2be5bc4a8d63e5d6e3b702b6b64cf9e29a51bf968f293b4b6d",
    },
    Kat {
        name: "hashmldsa65(shake128)",
        sk: "41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a",
        pk: "sha3-256:a9ca7d9919b125cc204778bce448b0dfed9bda03e77fcf7ad21947d6ffe02d39",
        msg: "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8",
        ctx: "6e6172662d68617368",
        rnd: "",
        sig: "sha3-256:1f66c08946b796c5e2c4de488bc3c09a59df06c7e7f0bd2cf14bf08d752c2421",
    },
    Kat {
        name: "hashmldsa65(shake256)",
        sk: "41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a",
        pk: "sha3-256:a9ca7d9919b125cc204778bce448b0dfed9bda03e77fcf7ad21947d6ffe02d39",
        msg: "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739\
             d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4",
        ctx: "6e6172662d68617368",
        rnd: "",
        sig: "sha3-256:c92f4448f2ad297536ac60f520ed56a2531fb24a3b403ca6bff0d54e7aa02df3",
    },
    Kat {
        name: "mldsa87",
        sk: "575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930",
        pk: "sha3-256:70c1c3aefbb1ea0cc385dd4f38d100709277bb011b49f4d8f99b19eb12bc9101",
        msg: "6e6172662063727970746f20617069206d6c2d6473612073656c662d74657374",
        ctx: "",
        rnd: "",
        sig: "sha3-256:47332fe097eb3f03cee144ccef02f0524dd937106e5fdf334a9617a01febdfbf",
    },
    Kat {
        name: "mldsa87",
        sk: "575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930",
        pk: "sha3-256:70c1c3aefbb1ea0cc385dd4f38d100709277bb011b49f4d8f99b19eb12bc9101",
        msg: "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f\
             60",
        ctx: "6e6172662f637478",
        rnd: "a5a4a7a6a1a0a3a2adacafaea9a8abaab5b4b7b6b1b0b3b2bdbcbfbeb9b8bbba",
        sig: "sha3-256:3882a4bc58702111980121ee03e59528ab4f5f4ca4cfd171f20e79dcb6f02bdc",
    },
    Kat {
        name: "hashmldsa87(sha256)",
        sk: "575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930",
        pk: "sha3-256:70c1c3aefbb1ea0cc385dd4f38d100709277bb011b49f4d8f99b19eb12bc9101",
        msg: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        ctx: "6e6172662d68617368",
        rnd: "",
        sig: "sha3-256:31cd490d8de4a1c76404813560c32d352e8df83e9304e120bd1c0dc0d696d471",
    },
    Kat {
        name: "hashmldsa87(sha512)",
        sk: "575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930",
        pk: "sha3-256:70c1c3aefbb1ea0cc385dd4f38d100709277bb011b49f4d8f99b19eb12bc9101",
        msg: "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        ctx: "6e6172662d68617368",
        rnd: "",
        sig: "sha3-256:a72182a2233f33895eaee31c2855e5a9c88ce2c788ce18ce454861a5ee603781",
    },
    Kat {
        name: "hashmldsa87(shake128)",
        sk: "575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930",
        pk: "sha3-256:70c1c3aefbb1ea0cc385dd4f38d100709277bb011b49f4d8f99b19eb12bc9101",
        msg: "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8",
        ctx: "6e6172662d68617368",
        rnd: "",
        sig: "sha3-256:2d936ebf0ff388e2b9e43758170a309b6020041b08bb447390b368eb77bef8d7",
    },
    Kat {
        name: "hashmldsa87(shake256)",
        sk: "575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930",
        pk: "sha3-256:70c1c3aefbb1ea0cc385dd4f38d100709277bb011b49f4d8f99b19eb12bc9101",
        msg: "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739\
             d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4",
        ctx: "6e6172662d68617368",
        rnd: "",
        sig: "sha3-256:342929fc345f46800ced930275bc2adee74c075214717132d8a8cd0746680914",
    },
];
