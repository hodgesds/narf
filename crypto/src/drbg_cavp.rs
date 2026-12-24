// SPDX-License-Identifier: GPL-2.0-or-later AND NIST-Software
// SPDX-FileCopyrightText: NARF contributors
// SPDX-FileCopyrightText: National Institute of Standards and Technology
// Related Linux source (v7.3-rc4): crypto/testmgr.h (drbg_*_tv_template).
// Linux kernel credits: see LICENSES.md.
//
// Test data: NIST CAVP DRBG test vectors (CAVS 14.3, drbgtestvectors.zip:
// drbgvectors_no_reseed, drbgvectors_pr_false, drbgvectors_pr_true),
// NIST-developed and distributed under the NIST-Software terms
// (LICENSES/NIST-Software.txt).
//   <https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/random-number-generators>
// Modified for NARF 2026-12-15: COUNT = 0 of the first group of each
// parameter combination (entropy, nonce, personalization, additional
// input and output lengths) for SHA-256/384/512 HMAC_DRBG and
// Hash_DRBG and AES-128/192/256 CTR_DRBG with the derivation function,
// selected and re-encoded as Rust string constants.

//! NIST CAVP DRBG vectors for the host unit tests (`drbg_tests.rs`).

use super::super::Mech;

/// One CAVP vector: instantiate(`entropy ‖ nonce`, `pers`); reseed
/// (`reseed`, `reseed_addtl`) when `reseed` is given; two generates,
/// each with prediction resistance (reseed with `entpr[i]` and
/// `addtl[i]`, then generate) when `pr`, else with `addtl[i]`; the
/// second's output is `out`.
pub(super) struct Cavp {
    pub mech: Mech,
    pub pr: bool,
    pub entropy: &'static str,
    pub nonce: &'static str,
    pub pers: &'static str,
    pub reseed: &'static str,
    pub reseed_addtl: &'static str,
    pub addtl: [&'static str; 2],
    pub entpr: [&'static str; 2],
    pub out: &'static str,
}

pub(super) static CAVP: &[Cavp] = &[
    Cavp {
        mech: Mech::HmacSha256,
        pr: false,
        entropy: "ca851911349384bffe89de1cbdc46e6831e44d34a4fb935ee285dd14b71a7488",
        nonce: "659ba96c601dc69fc902940805ec0ca8",
        pers: "",
        reseed: "",
        reseed_addtl: "",
        addtl: ["", ""],
        entpr: ["", ""],
        out: "e528e9abf2dece54d47c7e75e5fe302149f817ea9fb4bee6f4199697d04d5b89\
         d54fbb978a15b5c443c9ec21036d2460b6f73ebad0dc2aba6e624abf07745bc1\
         07694bb7547bb0995f70de25d6b29e2d3011bb19d27676c07162c8b5ccde0668\
         961df86803482cb37ed6d5c0bb8d50cf1f50d476aa0458bdaba806f48be9dcb8",
    },
    Cavp {
        mech: Mech::HmacSha256,
        pr: false,
        entropy: "d3cc4d1acf3dde0c4bd2290d262337042dc632948223d3a2eaab87da44295fbd",
        nonce: "0109b0e729f457328aa18569a9224921",
        pers: "",
        reseed: "",
        reseed_addtl: "",
        addtl: [
            "3c311848183c9a212a26f27f8c6647e40375e466a0857cc39c4e47575d53f1f6",
            "fcb9abd19ccfbccef88c9c39bfb3dd7b1c12266c9808992e305bc3cff566e4e4",
        ],
        entpr: ["", ""],
        out: "9c7b758b212cd0fcecd5daa489821712e3cdea4467b560ef5ddc24ab47749a1f\
         1ffdbbb118f4e62fcfca3371b8fbfc5b0646b83e06bfbbab5fac30ea09ea2bc7\
         6f1ea568c9be0444b2cc90517b20ca825f2d0eccd88e7175538b85d90ab39018\
         3ca6395535d34473af6b5a5b88f5a59ee7561573337ea819da0dcc3573a22974",
    },
    Cavp {
        mech: Mech::HmacSha256,
        pr: false,
        entropy: "5cacc68165a2e2ee20812f35ec73a79dbf30fd475476ac0c44fc6174cdac2b55",
        nonce: "6f885496c1e63af620becd9e71ecb824",
        pers: "e72dd8590d4ed5295515c35ed6199e9d211b8f069b3058caa6670b96ef1208d0",
        reseed: "",
        reseed_addtl: "",
        addtl: ["", ""],
        entpr: ["", ""],
        out: "f1012cf543f94533df27fedfbf58e5b79a3dc517a9c402bdbfc9a0c0f721f9d5\
         3faf4aafdc4b8f7a1b580fcaa52338d4bd95f58966a243cdcd3f446ed4bc546d\
         9f607b190dd69954450d16cd0e2d6437067d8b44d19a6af7a7cfa8794e5fbd72\
         8e8fb2f2e8db5dd4ff1aa275f35886098e80ff844886060da8b1e7137846b23b",
    },
    Cavp {
        mech: Mech::HmacSha256,
        pr: false,
        entropy: "5d3286bc53a258a53ba781e2c4dcd79a790e43bbe0e89fb3eed39086be34174b",
        nonce: "c5422294b7318952ace7055ab7570abf",
        pers: "2dba094d008e150d51c4135bb2f03dcde9cbf3468a12908a1b025c120c985b9d",
        reseed: "",
        reseed_addtl: "",
        addtl: [
            "793a7ef8f6f0482beac542bb785c10f8b7b406a4de92667ab168ecc2cf7573c6",
            "2238cdb4e23d629fe0c2a83dd8d5144ce1a6229ef41dabe2a99ff722e510b530",
        ],
        entpr: ["", ""],
        out: "d04678198ae7e1aeb435b45291458ffde0891560748b43330eaf866b5a6385e7\
         4c6fa5a5a44bdb284d436e98d244018d6acedcdfa2e9f499d8089e4db86ae89a\
         6ab2d19cb705e2f048f97fb597f04106a1fa6a1416ad3d859118e079a0c319eb\
         95686f4cbcce3b5101c7a0b010ef029c4ef6d06cdfac97efb9773891688c37cf",
    },
    Cavp {
        mech: Mech::HmacSha384,
        pr: false,
        entropy: "a1dc2dfeda4f3a1124e0e75ebfbe5f98cac11018221dda3fdcf8f9125d68447a",
        nonce: "bae5ea27166540515268a493a96b5187",
        pers: "",
        reseed: "",
        reseed_addtl: "",
        addtl: ["", ""],
        entpr: ["", ""],
        out: "228293e59b1e4545a4ff9f232616fc5108a1128debd0f7c20ace837ca105cbf2\
         4c0dac1f9847dafd0d0500721ffad3c684a992d110a549a264d14a8911c50be8\
         cd6a7e8fac783ad95b24f64fd8cc4c8b649eac2b15b363e30df79541a6b8a1ca\
         ac238949b46643694c85e1d5fcbcd9aaae6260acee660b8a79bea48e079ceb6a\
         5eaf4993a82c3f1b758d7c53e3094eeac63dc255be6dcdcc2b51e5ca45d2b206\
         84a5a8fa5806b96f8461ebf51bc515a7dd8c5475c0e70f2fd0faf7869a99ab6c",
    },
    Cavp {
        mech: Mech::HmacSha384,
        pr: false,
        entropy: "5e919d353357671566d2c6ab6e1acd46f47d0c878fe36114d7fea9fecb88a3a2",
        nonce: "7efca9e3d1e1b09d7f16832f3af75141",
        pers: "",
        reseed: "",
        reseed_addtl: "",
        addtl: [
            "442f17cb3cb1482a19729bfd58f46f6ef16285554892c01b0718968d6e011082",
            "f9557c93eb841bfd7b5d4b71da928efcbe3f55e1870493ef90d16eb238380d65",
        ],
        entpr: ["", ""],
        out: "36902134f1989cfe7eb518a56c06aada98997d9bacd04aee21f879a57b515ca3\
         b5e0c2d5fed05ca1a8b054e8c46b389d9d9186feb0abe8e2e60b3a267281cc5b\
         4b7341116ced35a0e07bc2b0330bbfd8b07f07248fa6d8fc5c9df13445324162\
         bdfa22a91ba71453ab123c92f91c70b8bd540b3b180b11ab45ae2c59e57c7c43\
         dab7576594959a96eb502d182267c86576b1846ccee1a694cabdfb42e0c82141\
         92efb502926fa3c27eed020b7cc8866a5af9d838a57e78bf7acd230e1f4d8361",
    },
    Cavp {
        mech: Mech::HmacSha384,
        pr: false,
        entropy: "2cd968bacda2bc314d2fb41fe43354fb761134eb19eec60431e2f36755b85126",
        nonce: "e3dedf2af9382a1e652143e952212d39",
        pers: "59fa8235108821accbd3c14eaf76856d6a07f43383db4cc6038040b18810d53c",
        reseed: "",
        reseed_addtl: "",
        addtl: ["", ""],
        entpr: ["", ""],
        out: "06051ce6b2f1c34378e08caf8fe836201ff7ec2db8fc5a2519add2524d904701\
         94b247af3a34a673298e57070b256f59fd098632768e2d55137d6c17b1a53fe4\
         5d6ed0e31d49e64820db145014e2f038b69b7220e042a8efc98985706ab96354\
         51230a128aee801d4e3718ff59511c3f3ff1b20f109774a8ddc1fadf41afcc13\
         d40096d997948857a894d0ef8b3235c3213ba85c50c2f3d61b0d104eccfcf36c\
         35fe5e49e7602cb1533de12f0bec613a0ed9633821957e5b7cb32f60b7c02fa4",
    },
    Cavp {
        mech: Mech::HmacSha384,
        pr: false,
        entropy: "c2feb900032f2cca98d3f60536f563d8ac9af5fb2e90dba36c371c0a1c58cf5e",
        nonce: "4a60f2be0fa13b8266b715be8aad128c",
        pers: "8e6f9be0c692648072d19c750804b10e2ec313c8013abd363de7a467787859f2",
        reseed: "",
        reseed_addtl: "",
        addtl: [
            "72f54ba3f8e71ad69a040bb8493283acfc8815f17dbcea220ecd68372a2dffae",
            "adce8157ef60482841dd2ac5ac512bf7649120c1dba81ea75f2a70b7512bb6f3",
        ],
        entpr: ["", ""],
        out: "e76e4326ac69ddbc6b2408c529b05a96425c65cc65671601191238e9434d2a01\
         47f3a25ce9b6818774f5263c92459bca421d2b492f9a9c2971359baaa1426d6e\
         2c36d8924f39d02ee2fb5502c4e0b206dbe9aeeacd508abe6c055d547b5f9f35\
         de4fdc9c05a2c63ad699a3a7e265598b8f40a8a295d7376b88c49af9edc790b8\
         a5ee221e19877616678e2a5135d7b3756109200439d9ec8bfe0cc5f3c334ca9c\
         022ab9192d5d554dc7ae76af1dc06d814427f46a7cfa2dcc62f4777d07ebde7d",
    },
    Cavp {
        mech: Mech::HmacSha512,
        pr: false,
        entropy: "35049f389a33c0ecb1293238fd951f8ffd517dfde06041d32945b3e26914ba15",
        nonce: "f7328760be6168e6aa9fb54784989a11",
        pers: "",
        reseed: "",
        reseed_addtl: "",
        addtl: ["", ""],
        entpr: ["", ""],
        out: "e76491b0260aacfded01ad39fbf1a66a88284caa5123368a2ad9330ee48335e3\
         c9c9ba90e6cbc9429962d60c1a6661edcfaa31d972b8264b9d4562cf18494128\
         a092c17a8da6f3113e8a7edfcd4427082bd390675e9662408144971717303d8d\
         c352c9e8b95e7f35fa2ac9f549b292bc7c4bc7f01ee0a577859ef6e82d79ef23\
         892d167c140d22aac32b64ccdfeee2730528a38763b24227f91ac3ffe47fb115\
         38e435307e77481802b0f613f370ffb0dbeab774fe1efbb1a80d01154a9459e7\
         3ad361108bbc86b0914f095136cbe634555ce0bb263618dc5c367291ce082551\
         8987154fe9ecb052b3f0a256fcc30cc14572531c9628973639beda456f2bddf6",
    },
    Cavp {
        mech: Mech::HmacSha512,
        pr: false,
        entropy: "a3da06bc88e2f2ea5181292c194a10b3db38a11d02ac2f9c65951d0c71f63e36",
        nonce: "c74e5e3d7ba0193bcd6839e9ae93d70d",
        pers: "",
        reseed: "",
        reseed_addtl: "",
        addtl: [
            "dbb7270760d8d262557807ce746ff314fd06598143611ab69bfc7e10ca5784b3",
            "8cdea882f894e5fdc5f0a0b16b7d9ac8cde35ed17bcaf2665564d4ee74059e29",
        ],
        entpr: ["", ""],
        out: "cb706b90e88380e5c1864458454027821b571dfeba0da83f712efb107b875209\
         9514ef87b4488fbfa3508a00954bb03090766d2bbd399e71c86c7967a4e8ded5\
         7095a29d4cfa01f8d28c97e81a4cd4fc5be7fb32a0d6c230cb8760e656b74fa7\
         e18e2063ebee5787958b272fc5de93f0d6837e55f0c360dc593c88fff30a428c\
         ae37ded52f825646e04133a19790c304e4b1f040e10439c5edf454e6f71b23ee\
         b43cdbe7b0634b8e283a97806073f7f28a43de2d0d969b3eda380c185b785b91\
         01dc905025c9cdb499e594de0f0d3eb41922c20994fe2c403dd5bf01e4b2c3ee\
         6654d6ab9cca7d4d5ae59525a796119547eae6a3cbf8ad0e9b1de3c4d5a804e4",
    },
    Cavp {
        mech: Mech::HmacSha512,
        pr: false,
        entropy: "73529bba71a3d4b4fcf9a7edeed269dbdc3748b90df68c0d00e245de54698c77",
        nonce: "22e2d6e24501212b6f058e7c54138007",
        pers: "e2cc19e31595d0e4de9e8bd3b236dec2d4b032c3dd5bf9891c284cd1bac67bdb",
        reseed: "",
        reseed_addtl: "",
        addtl: ["", ""],
        entpr: ["", ""],
        out: "1a73d58b7342c3c933e3ba15eedd8270988691c3794b45aa358570391571881c\
         0d9c4289e5b198db5534c3cb8466ab48250fa67f24cb19b7038e46af56687bab\
         7e5de3c82fa7312f54dc0f1dc93f5b03fcaa6003cae28d3d4707368c144a7aa4\
         6091822da292f97f32caf90ae3dd3e48e808ae12e633aa0410106e1ab56bc0a0\
         d80f438e9b3492e4a3bc88d73a3904f7dd060c48ae8d7b12bf89a19551b53b3f\
         55a511d2820e941640c845a8a0466432c5850c5b61bec5272602521125addf67\
         7e949b96782bc01a904491df08089bed004ad56e12f8ea1a200883ad72b3b9fa\
         e12b4eb65d5c2bacb3ce46c7c48464c9c29142fb35e7bc267ce852296ac042f9",
    },
    Cavp {
        mech: Mech::HmacSha512,
        pr: false,
        entropy: "e97a4631d0a08d549cde8af9a1aae058e3e9585575a726c76a27bc62bed18a4b",
        nonce: "227221d5fe5a5db9810f9afe56a3ee78",
        pers: "94084b11d55e0f9c2ef577741753af66ad7a25b28524b50ea970105c3545e97d",
        reseed: "",
        reseed_addtl: "",
        addtl: [
            "24c81d4773938371b906cf4801957ac22f87432b9c8a84bc5ac04ad5b1cc3f57",
            "c8c878451e2b76577c36393ca253888c1038885bbfdacd8539615a611e2ac00b",
        ],
        entpr: ["", ""],
        out: "761422dea283262998c0ffffefc77de2d395c818b9cf1ac2bcd1153235e0d8b6\
         3199c51e195135a75f1f87b454484ecc560c532c7ba5923c9490a423c1774534\
         59d81efc38ce2939226043cb733062eae303a009b48ee0cf3c7e40abe2b57a70\
         a6062c669a9fbff20b4c94b4ecbc5f744a80d7be8134359581d441da921737b1\
         329470b214f3e679fb7ad48baf046bac59a36b5770806cdef28cc4a8fd0e049b\
         924c3c9216e00ba63c2ff771d66b7520dd33a85382a84b622717e594e447c919\
         926a5b2e94d490ee626da9df587fed674067917963fd51d383e55730c17a1245\
         55e2e46e1395c9920d07dae4d67ffee5c759b6a326eec6d7b3ba6dee012e4807",
    },
    Cavp {
        mech: Mech::HashSha256,
        pr: false,
        entropy: "a65ad0f345db4e0effe875c3a2e71f42c7129d620ff5c119a9ef55f05185e0fb",
        nonce: "8581f9317517276e06e9607ddbcbcc2e",
        pers: "",
        reseed: "",
        reseed_addtl: "",
        addtl: ["", ""],
        entpr: ["", ""],
        out: "d3e160c35b99f340b2628264d1751060e0045da383ff57a57d73a673d2b8d80d\
         aaf6a6c35a91bb4579d73fd0c8fed111b0391306828adfed528f018121b3febd\
         c343e797b87dbb63db1333ded9d1ece177cfa6b71fe8ab1da46624ed6415e51c\
         cde2c7ca86e283990eeaeb91120415528b2295910281b02dd431f4c9f70427df",
    },
    Cavp {
        mech: Mech::HashSha256,
        pr: false,
        entropy: "9b6d88373841458da926cc51f83922d363f0f80f90a2f5505c04033824ef7385",
        nonce: "82b21ff47bb5e1b33288b22f3856886b",
        pers: "",
        reseed: "",
        reseed_addtl: "",
        addtl: [
            "45d21d94ae1ea460857b50b5b240d943d42160e4c12377e0f817b79e92530bc1",
            "ea432e31cc94c20d66fb13d1ef42a5f62b024134fc635aa1279a6179204731ca",
        ],
        entpr: ["", ""],
        out: "3d23d0fc03936766a1e1330393e8ff6211149f3d0758db038da1c833ca8e5265\
         c2a9ff6c8e0836904c5fcd3e61b1c77d613dc6bdaf6437573a618e3e75e45533\
         8a7f9a41300da8fd2da408cf095ff7eae1686d60ce9c2f547d0515da91600201\
         c8374b7af8a5f49a6381aaca394c65d451341a0ae1546cd57e0d9167a6b5397d",
    },
    Cavp {
        mech: Mech::HashSha256,
        pr: false,
        entropy: "dfeabab904bfe93a37bb5b1ea4a696f881ab5ab4be87ffbf2d4e8cdfaabb37fd",
        nonce: "a2d458b475053a0346b57fc518849ba1",
        pers: "d15d5d9a4a3a41877b4ea98dbda5079ee393f6ab24105dbd70f5bf145772b15c",
        reseed: "",
        reseed_addtl: "",
        addtl: ["", ""],
        entpr: ["", ""],
        out: "86d8c63ed4a8a19f3429b4dd57ede5ca573e861712e631400645ceee763c37cf\
         950bdcc4d9c886ead3f0f1bf46a63bf22bd2eb39b2dac61d2e8c8f29e26045b3\
         db56b2265adc8152d4f736c09ee90364a1e265eb5e77b0c5988c8fa52717fd33\
         b6da760e78f2a7c27065227c47ac2134b95b7dadbf96e4ea2dad78ef200e174b",
    },
    Cavp {
        mech: Mech::HashSha256,
        pr: false,
        entropy: "68c43a008fe46a823d260a9d7fa388fb9e401f0197e7e758a744b4babb3f4651",
        nonce: "eb6825777856331884aaf3751b3e4006",
        pers: "23ce0d32cbf2d26467f0d62acff1a3acbaa6d2746dc3ee7aa9d32c880788afc8",
        reseed: "",
        reseed_addtl: "",
        addtl: [
            "a31b9f13b58d4fa2f8d8ac42b62a207ff647339a146bd8b268b33d4aff57adbd",
            "d34fc6504eca4b568193c75357b0d3821a48c77ff80d6dbd21c6cf045ff489cf",
        ],
        entpr: ["", ""],
        out: "abb4ecbacd4e8fa943c7221aed433861c3b203232657ec4c417d021f905d911d\
         b1058ff1e11e272232482ec96bae7cb4efc135502dbe41724077077f6de79b71\
         3670c385d04644e1281c3e582e0016255abbe5f8c06d0de57160559f0c08f7fb\
         5be3563c649966190f8d3261364447537de2c7371c6e8c308933d27145bf90ab",
    },
    Cavp {
        mech: Mech::HashSha384,
        pr: false,
        entropy: "9ef0b00381d6c8c54d08fcadc6f5ef331134bb986373f65c6a14f553bcb6c55d",
        nonce: "9fce26ada7b1de39590312bd9d81c4f5",
        pers: "",
        reseed: "",
        reseed_addtl: "",
        addtl: ["", ""],
        entpr: ["", ""],
        out: "663ffb625e62c4eb67d7177a6abb808a9f68c2d5840f19992c11ea3a635d05b5\
         37fae1f1746c1314e1a75e141c2e094187d17b9daae1442e41d3a0d1fea94d8e\
         f9d840111379a52e6c7ffafa7ee83b244ced129613d5b8bb089e7ea25de1c298\
         97735cf95695043a648a2ef6fd4aa74ce8328a5550da8ddb51f98adcdc108e45\
         5603f6f18f5a50016f3e8ebcb244a16bc6b6e554a7546153c12f522c75ca5f10\
         17e01da36650e6203f30ed5c3da3b6078736465eecb400eeaaa2c876e37564d8",
    },
    Cavp {
        mech: Mech::HashSha384,
        pr: false,
        entropy: "88e60bdc0216ffda724d75a78929a362e6d15ec340f4cb52822660da777e5420",
        nonce: "38643e37dd376ba886262ae8b7130d93",
        pers: "",
        reseed: "",
        reseed_addtl: "",
        addtl: [
            "78860ac12d6f1779bd54383ec65f2594ae87f290a3fa3df29f11aba212ef469f",
            "a074df12db9ecb372949dc73a02a7cafca80440824b8e6ccdb0cfa817c89fe23",
        ],
        entpr: ["", ""],
        out: "56b45cdf36fb6d47cd26b8e6f02677ba42cf43dea896ddb9e9e724a741e4112d\
         f6d396dbcd47672c6f85f9b2aa672645f6e0cb01ea13609fbbcd16978d741357\
         f3e7211c07ca90e42b5639cb5e3227b549972a6a7ae5602f5b400de64c0a578a\
         c59a133b7ebd97febf50002b3317b7b7d02f664d1e1254ef3c5c7043fe0bb7cc\
         0ec20fec6b908ce697dd084a4c21fd1327014f95ce5f1842e07f69691c6d978a\
         0a10c645827553045c7b54e22d38a17b5b0ed491b1b65505ab2be58940cc0d6a",
    },
    Cavp {
        mech: Mech::HashSha384,
        pr: false,
        entropy: "d1b31487d6de11389313b9fcb6d47a80068e27e7dd4f5d19bcdbb5ba7737e433",
        nonce: "97c18a1c1bd7ef912be91521be7309dd",
        pers: "a7a2a558852c4b63be3502e8e636ee918d6d4689a647c91d50e3bf0b219f71ce",
        reseed: "",
        reseed_addtl: "",
        addtl: ["", ""],
        entpr: ["", ""],
        out: "e28462f6504456bfb2e6b96dd6a6a4d07feecb3eeb2ae93f6f12e0edc476caa9\
         407d0ea113553038ee14077d368a589a20328a9ca3900c5b7b55fcbbfee5955e\
         66aab957ecda339bc06372e152f7a150069404c20ac3829ac83559eec8c47e4c\
         d297d091611b9c836d143c228726a8a9db34183c5a88ce18ea0f26c0aa166aa3\
         f0d20e2612217d6d1088b28e09e4560970206a381bfcb1fcb2d623b0adc6e409\
         0b3f85631281a37e755cb8b0f03eb9e0b6436034885919933d24cf8987b03d1c",
    },
    Cavp {
        mech: Mech::HashSha384,
        pr: false,
        entropy: "2e154070573312bc5ea0fa00e589b85dd559797a47c7e5ac731fea50531771a1",
        nonce: "8443504d05af55a2c5091f077b1edf22",
        pers: "35679c78e75c78bd6eff67b7d62a9fef1fad39a049debd1efb09be9acc62260d",
        reseed: "",
        reseed_addtl: "",
        addtl: [
            "f4bf0561b3e91f0eab5a801388b04b43eee57887d43516a1f332c7c503ab53d6",
            "77371fdee3485a12e55d5029d70b9536aabbb28ac1ef9ca761633bec9058bc04",
        ],
        entpr: ["", ""],
        out: "c6a7ee27596c28ed32d6d0a3dc5b7255448c873b2246d2bd5dbecb1a3d32de95\
         ecd780e3e61974a84b374a1c0b32258ef8dd41371c5af762aaec6555fd1359ef\
         a5051f24bfdbadf9be8c101198fbf6fa97ef58c1ab2865a913f1b1e08019bb25\
         f0e17ff5f7543cc1fd35e7baa042916d12d29ac6a52202082f4224a45932772d\
         ec149a34da4b3912c30903b7681e89e1530c7d8569eef281d165ea99da653df0\
         728c74c809dc4a0ec8b754193ccfef2ab725db8890f84b1aa19bed96ed1c6927",
    },
    Cavp {
        mech: Mech::HashSha512,
        pr: false,
        entropy: "6b50a7d8f8a55d7a3df8bb40bcc3b722d8708de67fda010b03c4c84d72096f8c",
        nonce: "3ec649cc6256d9fa31db7a2904aaf025",
        pers: "",
        reseed: "",
        reseed_addtl: "",
        addtl: ["", ""],
        entpr: ["", ""],
        out: "95b7f17e9802d3577392c6a9c08083b67dd1292265b5f42d237f1c55bb9b10bf\
         cfd82c77a378b8266a0099143b3c2d64611eeeb69acdc055957c139e8b190c7a\
         06955f2c797c2778de940396a501f40e91396acf8d7e45ebdbb53bbf8c975230\
         d2f0ff9106c76119ae498e7fbc03d90f8e4c51627aed5c8d4263d5d2b978873a\
         0de596ee6dc7f7c29e37eee8b34c90dd1cf6a9ddb22b4cbd086b14b35de93da2\
         d5cb1806698cbd7bbb67bfe3d31fd2d1dbd2a1e058a3eb99d7e51f1a938eed5e\
         1c1de23a6b4345d3191409f92f39b3670d8dbfb635d8e6a36932d81033d1448d\
         63b403ddf88e121b6e819ac381226c1321e4b08644f6727c368c5a9f7a4b3ee2",
    },
    Cavp {
        mech: Mech::HashSha512,
        pr: false,
        entropy: "9c96a34f68689b8aa8d9c1f6cd0fa7c6f96071caf1bf5556f45bdbf48c6cf0c6",
        nonce: "885c2539046afb1401eb7a5c84dbd9c2",
        pers: "",
        reseed: "",
        reseed_addtl: "",
        addtl: [
            "cb61c4f75c01b578aa233a0bae4881c0a11527c22fe7b34fb6ae62eebcfe6085",
            "c066fd2eb8e4aea2e7145eda0cfc8bef5eedcc367b1cb4de7eb2c2759fa75bf7",
        ],
        entpr: ["", ""],
        out: "782c208ed58044e78b5bbbd8772a3caf25b47d36afeb0d3493c43e01cc66a0ca\
         2faced2ab186bc46825d989cf8ee7c95f8c0b0d2b76e6c8590e72834d4c52445\
         aeceeb7bf5f5d9ac44a12cbd3fa7f4462f856452dc4a929182d2388aa7635b96\
         98a912585df7f560adc5080d53b82bbd7e9e480b00d1da5bb2d480cae2ba8c67\
         d4bf3bfd146a91d6aab39faae1600af2ce3204cabf4c1caee4cfd5e6f8db1902\
         033f7f8d33bc6e0e5d32a320ba735d091f30867b7cb7880c2e3ce6aada796641\
         91df360d35fe9ae7babca41485b06ab49dff528782fbe6f2b0e74996e9ce9272\
         d1ef392be5c17cc62c74be504e6a8731dd9548b0db27e0b7db4886f537883623",
    },
    Cavp {
        mech: Mech::HashSha512,
        pr: false,
        entropy: "67d492360c69fd41aca0ac52f5e2ba1820a5e73fb5fe5dbcd00bb9ea05af0523",
        nonce: "5e7d69e187577b0433eee8eab9f77731",
        pers: "22e4e18124ef50ae514d5146479d83f0be23c5c4df4ba208e5e5b3506d3e104e",
        reseed: "",
        reseed_addtl: "",
        addtl: ["", ""],
        entpr: ["", ""],
        out: "f7aa49abb823c6c41e99e782d098821b9f4029790c701d015b356a1b7c655ff1\
         553180e20cdda09c82864933a079cb81ef033d356ed011ad2777dcca17666127\
         c230198c89f1f372fddb307614d062187f0b4099101617d5c2e1b4792b1d91bf\
         5eec60ba1dbf20e7b070379c3a097a98a043a583718101c052f29dc281d1f666\
         494e11d5f80cded4e6a9385143d0bf33e7d687f8204cc97f57d9f0ddfc205a8e\
         fe2787e8f49575ebf83fabf585840212dc6fce1c54df92608b01e7d36538d9ef\
         2b8a6b8910daa3c8ccc72f284cc2f2573412085d232e29eabbe61b27eaa2ed48\
         5059198d0ae57bb35a7fa66492c12e782c5774e1abeb202e0744e9d766f2f133",
    },
    Cavp {
        mech: Mech::HashSha512,
        pr: false,
        entropy: "31e8d6fbdc9026b0708405c20b558fcc0a107f3fdc836fe056f020df30d9dc57",
        nonce: "2b8bbab9b486abb659c4ae8ff5978e22",
        pers: "949eb753762869aa5ea0ce725523595f9bc9b219735113e71feab228d0872c38",
        reseed: "",
        reseed_addtl: "",
        addtl: [
            "88f1180d4ef564315280a9692f107ed9c0639d79bb7040dfc3b7d58bf24ef8f5",
            "f4fc8a26e0ad181838f1399fe5b8a4b86670e92ab92b2c4daf3913470724d3f2",
        ],
        entpr: ["", ""],
        out: "10509641332a4d72a3c5936512c37cb9ab9874693902ee4c76e963675627ef86\
         aa2e7d7029a152b800072fc53eeb6b41d12f481cde99b467dac3486836f6e146\
         e9a79d3fb90d9b26f213ddbfac590ca083ed83fde4924395d25b645b96a6983e\
         65fd662cae66112ebfa990f09b86b01270b7f0ef35f183eb01ffcbd7d5ec6adc\
         4839cf3814dac858e013c6d79528ef273dd83724ccdc82b73dc63698fcf8ef09\
         24f27b6a49d6d38f0ce261aa5a0a88779e47a413c29e1d7d20e4ab914bbabd5e\
         6e0241cf53263a8efa321b4a632eb062b255c0ce5a0833114161dd073dd03796\
         7a1f03daf2dd7e927b801b40e62f26c0872ea100132807650232126aa8f29d70",
    },
    Cavp {
        mech: Mech::CtrAes128,
        pr: false,
        entropy: "890eb067acf7382eff80b0c73bc872c6",
        nonce: "aad471ef3ef1d203",
        pers: "",
        reseed: "",
        reseed_addtl: "",
        addtl: ["", ""],
        entpr: ["", ""],
        out: "a5514ed7095f64f3d0d3a5760394ab42062f373a25072a6ea6bcfd8489e94af6\
         cf18659fea22ed1ca0a9e33f718b115ee536b12809c31b72b08ddd8be1910fa3",
    },
    Cavp {
        mech: Mech::CtrAes128,
        pr: false,
        entropy: "b408cefb5bc7157d3f26cb95a8b1d7ac",
        nonce: "026c768fd577b92a",
        pers: "",
        reseed: "",
        reseed_addtl: "",
        addtl: [
            "5737ef81dee365b6dadb3feebf5d1084",
            "3368a516b3431a3daaa60dc8743c8297",
        ],
        entpr: ["", ""],
        out: "4e909ebb24147a0004063a5e47ee044fead610d62324bd0f963f756fb91361e8\
         b87e3a76a398143fe88130fe1b547b661a6480c711b739f18a9df3ae51d41bc9",
    },
    Cavp {
        mech: Mech::CtrAes128,
        pr: false,
        entropy: "e10bc28a0bfddfe93e7f5186e0ca0b3b",
        nonce: "9ff477c18673840d",
        pers: "c980dedf9882ed4464a674967868f143",
        reseed: "",
        reseed_addtl: "",
        addtl: ["", ""],
        entpr: ["", ""],
        out: "35b00df6269b6641fd4ccb354d56d851de7a77527e034d60c9e1a9e1525a30ed\
         361fded89d3dccb978d4e7a9e100ebf63062735b52831c6f0a1d3e1bdc5ebc72",
    },
    Cavp {
        mech: Mech::CtrAes128,
        pr: false,
        entropy: "cae48dd80d298103ef1ec0bf1bb96270",
        nonce: "d827f91613e0b47f",
        pers: "cc928f3d2df31a29f4e444f3df08be21",
        reseed: "",
        reseed_addtl: "",
        addtl: [
            "7eaa1bbec79393a7f4a8227b691ecb68",
            "6869c6c7b9e6653b3977f0789e94478a",
        ],
        entpr: ["", ""],
        out: "920132cd284695b868b5bc4b703afea4d996624a8f57e9fbf5e793b509cb15b4\
         beaf702dac28712d249ae75090a91fd35775294bf24ddebfd24e45d13f4a1748",
    },
    Cavp {
        mech: Mech::CtrAes192,
        pr: false,
        entropy: "c35c2fa2a89d52a11fa32aa96c95b8f1c9a8f9cb245a8b40",
        nonce: "f3a6e5a7fbd9d3c68e277ba9ac9bbb00",
        pers: "",
        reseed: "",
        reseed_addtl: "",
        addtl: ["", ""],
        entpr: ["", ""],
        out: "8c2e72abfd9bb8284db79e17a43a3146cd7694e35249fc3383914a7117f41368\
         e6d4f148ff49bf29076b5015c59f457945662e3d3503843f4aa5a3df9a9df10d",
    },
    Cavp {
        mech: Mech::CtrAes192,
        pr: false,
        entropy: "89d32f3de167debedfc143e4da789a5f83312a9d420c29d4",
        nonce: "9ae3bab2d965dbe996a6c4c0de280501",
        pers: "",
        reseed: "",
        reseed_addtl: "",
        addtl: [
            "d5165fbf8850e2ecfb4687af79dc62361e7557707051a13680471ee129f284f9",
            "852256de3479dc86a3b4d404c2647b74f5f8a1c01b681f1d8efdfedc54c10c07",
        ],
        entpr: ["", ""],
        out: "b0397eda1daf4544104f730401cbd1be29989cd28797de2c13cdbf184f86c637\
         8f8dfa394e08d9a71de1f1633b5b28363df21659ce58b12592e8ee4f55cb81ac",
    },
    Cavp {
        mech: Mech::CtrAes192,
        pr: false,
        entropy: "eb4553f7141bc10882f0a3741780a42df8bc38a7121d3b7e",
        nonce: "6f347f9c1de84fd5341625ae8d6bf50c",
        pers: "5e2e73b86ca2f3150d53d23d590acbeedaaf91638bdc3f9d588e945af4bb6ea2",
        reseed: "",
        reseed_addtl: "",
        addtl: ["", ""],
        entpr: ["", ""],
        out: "a1deb9a5aad608a587d61ce5e0d7c7dd449b8c87898354ad1add6e05853873d2\
         79ebe4132fc236a42d8ff0dc3ace95d2cdf9d0b057117cb119ee7550ce03085c",
    },
    Cavp {
        mech: Mech::CtrAes192,
        pr: false,
        entropy: "d5973b5c9105cbf67e978f419924790d83023e86a8b5dd6b",
        nonce: "358af1ae9a842c6e03f88dfa2a311161",
        pers: "294d7d35f53a5d7ddef5ca4100f3547112c93e41251257dc0a19b6dfaa4a60a4",
        reseed: "",
        reseed_addtl: "",
        addtl: [
            "0805f31446c51d5d9d27b7cbb16e840b9e8b0dfe6fb4b69792bc8de9e3bd6d92",
            "934d7fd5e716376342607123ea113d6b20170ccda53fc86541407a156cd94904",
        ],
        entpr: ["", ""],
        out: "cb95459d1735cb9bce8a75bf097a099c9f7c70bad43e3e431f2d3829d7ca9d06\
         17b9a99337af5248d4741cb5a60dff6f8c5221e23f3cb524a94ffdd2190bfb3b",
    },
    Cavp {
        mech: Mech::CtrAes256,
        pr: false,
        entropy: "36401940fa8b1fba91a1661f211d78a0b9389a74e5bccfece8d766af1a6d3b14",
        nonce: "496f25b0f1301b4f501be30380a137eb",
        pers: "",
        reseed: "",
        reseed_addtl: "",
        addtl: ["", ""],
        entpr: ["", ""],
        out: "5862eb38bd558dd978a696e6df164782ddd887e7e9a6c9f3f1fbafb78941b535\
         a64912dfd224c6dc7454e5250b3d97165e16260c2faf1cc7735cb75fb4f07e1d",
    },
    Cavp {
        mech: Mech::CtrAes256,
        pr: false,
        entropy: "8148d65d86513ce7d38923ec2f26b9e7c677dcc8997e325b7372619e753ed944",
        nonce: "41c71a24d17d974190982bb7515ce7f5",
        pers: "",
        reseed: "",
        reseed_addtl: "",
        addtl: [
            "55b446046c2d14bdd0cdba4b71873fd4762650695a11507949462da8d964ab6a",
            "91468f1a097d99ee339462ca916cb4a10f63d53850a4f17f598eac490299b02e",
        ],
        entpr: ["", ""],
        out: "54603d1a506132bbfa05b153a04f22a1d516cc46323cef15111af221f030f38d\
         6841d4670518b4914a4631af682e7421dffaac986a38e94d92bfa758e2eb101f",
    },
    Cavp {
        mech: Mech::CtrAes256,
        pr: false,
        entropy: "5416e77b5e1d872d4ff91973b1be66bc07f4a99e30db7d0006da006fcfb082db",
        nonce: "7a811ce62b9fd34af186b2b3e50eaf5d",
        pers: "71ee0c7699ac0e805632f2058de38bf872b8340f89998f7a8a2ad4ac045ae6ef",
        reseed: "",
        reseed_addtl: "",
        addtl: ["", ""],
        entpr: ["", ""],
        out: "68f5859cf76f94c445d9fcd34fc17ac224c3d7d7c2fc38faaf3c24be6cd3cd93\
         b7f9d8a6146f5ac83ac1d7b1b2b7e7ecbc1a2e38760ef86a577d402d85990d9b",
    },
    Cavp {
        mech: Mech::CtrAes256,
        pr: false,
        entropy: "87b56e964eba227154724bb9484b812d3e2c0c43b3d17f6098d9526e16e6d0ef",
        nonce: "9bea6a7ff2358df142e6c23e2157fb83",
        pers: "9860b432edd58d1ccbfeecbce99ffaee7d935a614860d4e965bd67041403096b",
        reseed: "",
        reseed_addtl: "",
        addtl: [
            "99a5cc87924e8ea65a596f81fd17d63f5b4542fe6e8e1511b5d35c835dfadb0b",
            "9a8dec54734a34582a2332f3452e82313524c3e0dfb485faeac6ca5fc0ff504d",
        ],
        entpr: ["", ""],
        out: "dbc6a2330b19b5cddd8cd6392ec1fb508678c805e87d1aca07ac265007632503\
         044a00610c79d98375afa7ab4cca1a90989cbfe7c674af5d823ced11c47e9af6",
    },
    Cavp {
        mech: Mech::HmacSha256,
        pr: false,
        entropy: "06032cd5eed33f39265f49ecb142c511da9aff2af71203bffaf34a9ca5bd9c0d",
        nonce: "0e66f71edc43e42a45ad3c6fc6cdc4df",
        pers: "",
        reseed: "01920a4e669ed3a85ae8a33b35a74ad7fb2a6bb4cf395ce00334a9c9a5a5d552",
        reseed_addtl: "",
        addtl: ["", ""],
        entpr: ["", ""],
        out: "76fc79fe9b50beccc991a11b5635783a83536add03c157fb30645e611c2898bb\
         2b1bc215000209208cd506cb28da2a51bdb03826aaf2bd2335d576d519160842\
         e7158ad0949d1a9ec3e66ea1b1a064b005de914eac2e9d4f2d72a8616a802254\
         22918250ff66a41bd2f864a6a38cc5b6499dc43f7f2bd09e1e0f8f5885935124",
    },
    Cavp {
        mech: Mech::HmacSha256,
        pr: false,
        entropy: "05ac9fc4c62a02e3f90840da5616218c6de5743d66b8e0fbf833759c5928b53d",
        nonce: "2b89a17904922ed8f017a63044848545",
        pers: "",
        reseed: "2791126b8b52ee1fd9392a0a13e0083bed4186dc649b739607ac70ec8dcecf9b",
        reseed_addtl: "43bac13bae715092cf7eb280a2e10a962faf7233c41412f69bc74a35a584e54c",
        addtl: [
            "3f2fed4b68d506ecefa21f3f5bb907beb0f17dbc30f6ffbba5e5861408c53a1e",
            "529030df50f410985fde068df82b935ec23d839cb4b269414c0ede6cffea5b68",
        ],
        entpr: ["", ""],
        out: "02ddff5173da2fcffa10215b030d660d61179e61ecc22609b1151a75f1cbcbb4\
         363c3a89299b4b63aca5e581e73c860491010aa35de3337cc6c09ebec8c91a62\
         87586f3a74d9694b462d2720ea2e11bbd02af33adefb4a16e6b370fa0effd57d\
         607547bdcfbb7831f54de7073ad2a7da987a0016a82fa958779a168674b56524",
    },
    Cavp {
        mech: Mech::HmacSha256,
        pr: false,
        entropy: "fa0ee1fe39c7c390aa94159d0de97564342b591777f3e5f6a4ba2aea342ec840",
        nonce: "dd0820655cb2ffdb0da9e9310a67c9e5",
        pers: "f2e58fe60a3afc59dad37595415ffd318ccf69d67780f6fa0797dc9aa43e144c",
        reseed: "e0629b6d7975ddfa96a399648740e60f1f9557dc58b3d7415f9ba9d4dbb501f6",
        reseed_addtl: "",
        addtl: ["", ""],
        entpr: ["", ""],
        out: "f92d4cf99a535b20222a52a68db04c5af6f5ffc7b66a473a37a256bd8d298f9b\
         4aa4af7e8d181e02367903f93bdb744c6c2f3f3472626b40ce9bd6a70e7b8f93\
         992a16a76fab6b5f162568e08ee6c3e804aefd952ddd3acb791c50f2ad69e9a0\
         4028a06a9c01d3a62aca2aaf6efe69ed97a016213a2dd642b4886764072d9cbe",
    },
    Cavp {
        mech: Mech::HmacSha256,
        pr: false,
        entropy: "cdb0d9117cc6dbc9ef9dcb06a97579841d72dc18b2d46a1cb61e314012bdf416",
        nonce: "d0c0d01d156016d0eb6b7e9c7c3c8da8",
        pers: "6f0fb9eab3f9ea7ab0a719bfa879bf0aaed683307fda0c6d73ce018b6e34faaa",
        reseed: "8ec6f7d5a8e2e88f43986f70b86e050d07c84b931bcf18e601c5a3eee3064c82",
        reseed_addtl: "1ab4ca9014fa98a55938316de8ba5a68c629b0741bdd058c4d70c91cda5099b3",
        addtl: [
            "16e2d0721b58d839a122852abd3bf2c942a31c84d82fca74211871880d7162ff",
            "53686f042a7b087d5d2eca0d2a96de131f275ed7151189f7ca52deaa78b79fb2",
        ],
        entpr: ["", ""],
        out: "dda04a2ca7b8147af1548f5d086591ca4fd951a345ce52b3cd49d47e84aa31a1\
         83e31fbc42a1ff1d95afec7143c8008c97bc2a9c091df0a763848391f68cb4a3\
         66ad89857ac725a53b303ddea767be8dc5f605b1b95f6d24c9f06be65a973a08\
         9320b3cc42569dcfd4b92b62a993785b0301b3fc452445656fce22664827b88f",
    },
    Cavp {
        mech: Mech::HmacSha384,
        pr: false,
        entropy: "096349506f3a7653d54db7ec1d09e93413edd175b6ddbeb00e56752a520ac8ff",
        nonce: "fc7983b918acadaa71a67e1624f1b502",
        pers: "",
        reseed: "4260a0495fdaba58aae41df82505012d480c8e4f751fd7ebc39f9becd694b2a3",
        reseed_addtl: "",
        addtl: ["", ""],
        entpr: ["", ""],
        out: "f4c7bec0c26cf3892d214549ac6f3d82f34c6966d4295099ee56166e879a70ec\
         ae130251facda351e903d877b6c5eab5153ce87ba6c7cf8bcc61cbd14cfbe34c\
         f1ed43678aee69cd87b60e6bcb6ff48ebd44ce9e31982d8fe20aec34fa51d625\
         f845f61056575969bf785c2ffab4dcc754f13de63423e94bad8d5e166d96a62a\
         602d3ee4045df162028b89cac45e6207d9097f2b3ac0ab17729251985f276f12\
         87f5c56cc9ba1a79fbdbb291f3a945fbfdbd63cf13b82ec91f7b1085b33279e3",
    },
    Cavp {
        mech: Mech::HmacSha384,
        pr: false,
        entropy: "a0c341ddf73d9404177a5fde32cbe21319c318f35cc9afca9ad41a3b06e13491",
        nonce: "e843cc6afdf2bcd00ce77ff06ce3d8a5",
        pers: "",
        reseed: "4772c46baf142e569ecd9131d6185af3575bb62a41cb646bdcae8a7a9fe60cc5",
        reseed_addtl: "b83491ec1bd89f3fc84acf1aad6fbeb8ef6ab949f41adc6d0dedc53722c171fe",
        addtl: [
            "b76cec3d6300ecc4a02e810296c7e70bd9b4e7121fc5e971cbb94337980fddbd",
            "2a25cb0ecf913749ad46b585c76097739a14ca7b59f1f3ce4f79bc8a4afd1378",
        ],
        entpr: ["", ""],
        out: "98c01d4527fd131cc327e9632104d9eee10407cd73ab607228d37b9b72ca2c98\
         7aa794804d505d072561ccd5016bd4189ac9e3db9187822877dd533347b5d207\
         1818bb7683312e1e8806e9b73b021777f7f878bb7d304ec58ce92e5e36d3d05a\
         7383dc77f3fe6eb84b615f3f290bf8a43c34ef5478a30a6ad616157c9d7dd046\
         aa66b522bcef61c9d19382c32425d38ed3fc049e73035af1e8b97388de22c4dc\
         ba0bdc09fd36ab7eb3f67659cbd92b8d7f6d74b56fc8daf17068c65fb016e29f",
    },
    Cavp {
        mech: Mech::HmacSha384,
        pr: false,
        entropy: "4d95f31b9606a5f6d04dff1d89b50becfd0882e6cf51c1c5d24ad843bc12d977",
        nonce: "eba4582c39d793a63eadb63f292568c7",
        pers: "43bf6f32b3b5f580b54179e4102d063536e7c47681d6de3cfe88fd8ec66e4873",
        reseed: "fc4270e6c9aec83186a20819a7d35e7f1155ea108794302d593c53ce9d25422b",
        reseed_addtl: "",
        addtl: ["", ""],
        entpr: ["", ""],
        out: "e991d000b24ebdf838ba11f9849591b0029feff33604bc4d71acd94301f8d045\
         eeb1f81f3a101a297403a35859113c099939638680d481c86067f54762892f82\
         146f61cce7bc2c85d395348f3ea2aba6bb3e59dbcf8e41a81918b6cab304d44e\
         a1e32573cd6936f38cdc11d3c2f96290cc27b0dfa3bbbafa9394acdf2f443517\
         0b428563427c4b02ed25924226edf8d5a5eca4eec4aecf98ef2e6f75caa70bdd\
         84877df2e637b7fad621c6170ca5bd86e21d0bb01cc90fe2e76353a9d5687bea",
    },
    Cavp {
        mech: Mech::HmacSha384,
        pr: false,
        entropy: "c4868db5c46fde0a10008838b5be62c349209fded42fab461b01e11723c8242a",
        nonce: "618faba54acba1e0afd4b27cbd731ed9",
        pers: "135132cf2b8a57554bdc13c68e90dc434353e4f65a4d5ca07c3e0a13c62e7265",
        reseed: "d30016b5827dc2bfe4034c6654d69775fe98432b19e3da373213d939d391f54a",
        reseed_addtl: "a0bbd02f6aa71a06d1642ca2cc7cdc5e8857e431b176bcf1ecd20f041467bd2d",
        addtl: [
            "93ee30a9e7a0e244aa91da62f2215c7233bdfc415740d2770780cbbad61b9ba2",
            "36d922cacca00ae89db8f0c1cae5a47d2de8e61ae09357ca431c28a07907fce1",
        ],
        entpr: ["", ""],
        out: "2aac4cebed080c68ef0dcff348506eca568180f7370c020deda1a4c9050ce94d\
         4db90fd827165846d6dd6cb2031eec1634b0e7f3e0e89504e34d248e23a8fb31\
         cd32ff39a486946b2940f54c968f96cfc508cd871c84e68458ca7dccabc6dcfb\
         1e9fbef9a47caae14c5239c28686e0fc0942b0c847c9d8d987970c1c5f5f06ea\
         a8385575dacb1e925c0ed85e13edbb9922083f9bbbb79405411ff5dfe7061568\
         5df1f1e49867d0b6ed69afe8ac5e76ffab6ff3d71b4dae998faf8c7d5bc6ae4d",
    },
    Cavp {
        mech: Mech::HmacSha512,
        pr: false,
        entropy: "48c121b18733af15c27e1dd9ba66a9a81a5579cdba0f5b657ec53c2b9e90bbf6",
        nonce: "bbb7c777428068fad9970891f879b1af",
        pers: "",
        reseed: "e0ffefdadb9ccf990504d568bdb4d862cbe17ccce6e22dfcab8b4804fd21421a",
        reseed_addtl: "",
        addtl: ["", ""],
        entpr: ["", ""],
        out: "05da6aac7d980da038f65f392841476d37fe70fbd3e369d1f80196e66e54b8fa\
         db1d60e1a0f3d4dc173769d75fc3410549d7a843270a54a068b4fe767d7d9a59\
         604510a875ad1e9731c8afd0fd50b825e2c50d062576175106a9981be37e02ec\
         7c5cd0a69aa0ca65bddaee1b0de532e10cfa1f5bf6a026e47379736a099d6750\
         ab121dbe3622b841baf8bdcbe875c85ba4b586b8b5b57b0fecbec08c12ff2a94\
         53c47c6e32a52103d972c62ab9affb8e728a31fcefbbccc556c0f0a35f4b10ac\
         e2d96b906e36cbb72233201e536d3e13b045187b417d2449cad1edd192e061f1\
         2d22147b0a176ea8d9c4c35404395b6502ef333a813b6586037479e0fa3c6a23",
    },
    Cavp {
        mech: Mech::HmacSha512,
        pr: false,
        entropy: "4686a959e17dfb96c294b09c0f7a60efb386416cfb4c8972bcc55e44a151607a",
        nonce: "5226543b4c89321bbfb0f11f18ee3462",
        pers: "",
        reseed: "5ef50daaf29929047870235c17762f5df5d9ab1af656e0e215fcc6fd9fc0d85d",
        reseed_addtl: "d2383c3e528492269e6c3b3aaa2b54fbf48731f5aa52150ce7fc644679a5e7c6",
        addtl: [
            "c841e7a2d9d13bdb8644cd7f5d91d241a369e12dc6c9c2be50d1ed29484bff98",
            "9054cf9216af66a788d3bf6757b8987e42d4e49b325e728dc645d5e107048245",
        ],
        entpr: ["", ""],
        out: "b60d8803531b2b8583d17bdf3ac7c01f3c65cf9b069862b2d39b9024b34c172b\
         712db0704acb078a1ab1aec0390dbaee2dec9be7b234e63da481fd469a92c77b\
         c7bb2cfca586855520e0f9e9d47dcb9bdf2a2fdfa9f2b4342ef0ea582616b554\
         77717cfd516d46d6383257743656f7cf8b38402ba795a8c9d35a4aa88bec6233\
         13dad6ead689d152b54074f183b2fee556f554db343626cea853718f18d386bc\
         8bebb0c07b3c5e96ceb391ffceece88864dbd3be83a613562c5c417a24807d5f\
         9332974f045e79a9ade36994af6cf9bbeeb71d0025fcb4ad50f121cbc2df7cd1\
         2ff5a50cddfd9a4bbc6d942d743c8b8fbebe00eeccea3d14e07ff8454fa715da",
    },
    Cavp {
        mech: Mech::HmacSha512,
        pr: false,
        entropy: "97aef935ea33717e8e8644bb8c4789f375c48a945ded08771149e828a22dc866",
        nonce: "82580f51070ba1e991d9803f51fd9a6f",
        pers: "212300f93899ff7cb144f20426028b976380a348253bcc3ff42b528cd1972549",
        reseed: "63cd91c1ebb2caa15f2837df8f35cbb6fe96df2674a136990a5976cbbab63bc1",
        reseed_addtl: "",
        addtl: ["", ""],
        entpr: ["", ""],
        out: "0e8533f64b60c23a2655827037db218c2fe9ce430fa4ed6ed9be349c4bdc6f40\
         018b42f486fa04288b3b0c62a12812e76e08c76062a510cc60841f165869efac\
         eef90805bdde2fd66c36c38a2ac9c3cb86bfd30406569e0afd245102f2ea2d49\
         e4ee5f69187227a3f0edfbc1259cb6564a2d4e829b3fc3b6996e37546f1d8a16\
         fcd8201d1ad28661bbb0012daad55d5403e833d8a0068d216c879bcebc054df0\
         c9cba14dad4863ee1f75b78bc488662cb0c91ca4fdfce7df5916b4e62580902c\
         601be706dcc7903858e6b9920735bdaa635add5c06080d82265345b49037a32f\
         cf0a7c9ea6069e3369f9b4aa45493efd7318da2ae9b4fc300498248afaad8d49",
    },
    Cavp {
        mech: Mech::HmacSha512,
        pr: false,
        entropy: "da740cbc36057a8e282ae717fe7dfbb245e9e5d49908a0119c5dbcf0a1f2d5ab",
        nonce: "46561ff612217ba3ff91baa06d4b5440",
        pers: "fc227293523ecb5b1e28c87863626627d958acc558a672b148ce19e2abd2dde4",
        reseed: "1d61d4d8a41c3254b92104fd555adae0569d1835bb52657ec7fbba0fe03579c5",
        reseed_addtl: "b9ed8e35ad018a375b61189c8d365b00507cb1b4510d21cac212356b5bbaa8b2",
        addtl: [
            "b7998998eaf9e5d34e64ff7f03de765b31f407899d20535573e670c1b402c26a",
            "2089d49d63e0c4df58879d0cb1ba998e5b3d1a7786b785e7cf13ca5ea5e33cfd",
        ],
        entpr: ["", ""],
        out: "5b70f3e4da95264233efbab155b828d4e231b67cc92757feca407cc9615a6608\
         71cb07ad1a2e9a99412feda8ee34dc9c57fa08d3f8225b30d29887d20907d123\
         30fffd14d1697ba0756d37491b0a8814106e46c8677d49d9157109c402ad0c24\
         7a2f50cd5d99e538c850b906937a05dbb8888d984bc77f6ca00b0e3bc97b16d6\
         d25814a54aa12143afddd8b2263690565d545f4137e593bb3ca88a37b0aadf79\
         726b95c61906257e6dc47acd5b6b7e4b534243b13c16ad5a0a1163c0099fce43\
         f428cd27c3e6463cf5e9a9621f4b3d0b3d4654316f4707675df39278d5783823\
         049477dcce8c57fdbd576711c91301e9bd6bb0d3e72dc46d480ed8f61fd63811",
    },
    Cavp {
        mech: Mech::HashSha256,
        pr: false,
        entropy: "63363377e41e86468deb0ab4a8ed683f6a134e47e014c700454e81e95358a569",
        nonce: "808aa38f2a72a62359915a9f8a04ca68",
        pers: "",
        reseed: "e62b8a8ee8f141b6980566e3bfe3c04903dad4ac2cdf9f2280010a6739bc83d3",
        reseed_addtl: "",
        addtl: ["", ""],
        entpr: ["", ""],
        out: "04eec63bb231df2c630a1afbe724949d005a587851e1aa795e477347c8b05662\
         1c18bddcdd8d99fc5fc2b92053d8cfacfb0bb8831205fad1ddd6c071318a6018\
         f03b73f5ede4d4d071f9de03fd7aea105d9299b8af99aa075bdb4db9aa28c18d\
         174b56ee2a014d098896ff2282c955a81969e069fa8ce007a180183a07dfae17",
    },
    Cavp {
        mech: Mech::HashSha256,
        pr: false,
        entropy: "9cfb7ad03be487a3b42be06e9ae44f283c2b1458cec801da2ae6532fcb56cc4c",
        nonce: "a20765538e8db31295747ec922c13a69",
        pers: "",
        reseed: "96bc8014f90ebdf690db0e171b59cc46c75e2e9b8e1dc699c65c03ceb2f4d7dc",
        reseed_addtl: "6fea0894052dab3c44d503950c7c72bd7b87de87cb81d3bb51c32a62f742286d",
        addtl: [
            "d3467c78563b74c13db7af36c2a964820f2a9b1b167474906508fdac9b2049a6",
            "5840a11cc9ebf77b963854726a826370ffdb2fc2b3d8479e1df5dcfa3dddd10b",
        ],
        entpr: ["", ""],
        out: "71c1154a2a7a3552413970bf698aa02f14f8ea95e861f801f463be27868b1b14\
         b1b4babd9eba5915a6414ab1104c8979b1918f3094925aeab0d07d2037e613b6\
         3cbd4f79d9f95c84b47ed9b77230a57515c211f48f4af6f5edb2c308b33905db\
         308cf88f552c8912c49b34e66c026e67b302ca65b187928a1aba9a49edbfe190",
    },
    Cavp {
        mech: Mech::HashSha256,
        pr: false,
        entropy: "b87bb4de5c148d964fc0cb612d69295671780b4270fe32bf389b6f49488efe13",
        nonce: "27eb37a0c695c4ee3c9b70b7f6b33492",
        pers: "52321406ac8a9c266b1f8d811bb871269e5824b59a0234f01d358193523bbb7c",
        reseed: "7638267f534c4e6ee22cc6ca6ed824fd5d3d387c00b89dd791eb5ac9766385b8",
        reseed_addtl: "",
        addtl: ["", ""],
        entpr: ["", ""],
        out: "de01c061651bab3cef2fc4ea89a56b6e86e74b2e9fd11ed671c97c813778a06a\
         2c1f41b41e754a5257750c6bde9601da9d67d8d9564f4a8538b92516a2dacc49\
         6dee257b85393f2a01ad59aa3257f1b6da9566e3706d2d6d4a26e511b0c64d7d\
         c223acb24827178afa43ca8d5a66f983d6929dc61564c4c14fc32d85765a23f7",
    },
    Cavp {
        mech: Mech::HashSha256,
        pr: false,
        entropy: "6c623aea73bc8a59e28c6cd9c7c7ec8ca2e75190bd5dcae5978cf0c199c23f4f",
        nonce: "e55db067a0ed537e66886b7cda02f772",
        pers: "1e59d798810083d1ff848e90b25c9927e3dfb55a0888b0339566a9f9ca7542dc",
        reseed: "9ab40164744c7d00c78b4196f6f917ec33d70030a0812cd4606c5a25387568a9",
        reseed_addtl: "4e8bead7cbba7a7bc9ae1e1617222c4139661347599950e7225d1e2faa5d57f5",
        addtl: [
            "dcb22a5d9f149858636f3ede2253e419816fb7b1103194451ed6a573a8fe6271",
            "8f9d5c78cdabc32e71ac3b3c49239caddf96053250f4fd92056efbd0be487d36",
        ],
        entpr: ["", ""],
        out: "6e98a3b1f686f6ffa79355c9d8a5ab7f93312159d52659a2298315f10007c71a\
         dabc0b5ccb4164c0949fbdb221b43acdb62bed3099596f2d7bd5d0048173dd23\
         60a543b234ab61a441ddb9299af84ca45c6e618fd521366dbf509d4ec06174da\
         924361d642b107e5564ac1b32340dd2f3158bf4c00bcb4dcf12c6d67af4b74ee",
    },
    Cavp {
        mech: Mech::HashSha384,
        pr: false,
        entropy: "2d3e072e78b3d5af2d60424b37a1ca56b24ad1b1fb27a9c327db0651cb75341c",
        nonce: "147d214920513cd539ce383f810d9551",
        pers: "",
        reseed: "7597a56fdbaa0cb66cef235ccb6bbb423ef2a2f19e5a65a7b86dd11d0cee6cd4",
        reseed_addtl: "",
        addtl: ["", ""],
        entpr: ["", ""],
        out: "5d3d1c5ea9e8c219d43511288fc65dbc1a2f6284c59b26d4375f156b75d383d0\
         1ac6773cad41bf5b6d9fc41416933c0459f9b6d481412e38e9dde34cec3529a3\
         13d2e7815bc5c29a550dfd6be3365d0f8fbbe3a33bc07b6b96351834462a2e62\
         4d4ffa0bd1bf9adda378f4ddb6d4f6a99f7e3fa2556e52006b40fe9caa30ff4c\
         bed3e574e2b3752680ce7117ab880dd3890be9c19f6442b0e2e04684e05f4fff\
         d90f97112f0766a589ed82c07af7cba239c36a3d2bf52a25df2c84678556cedf",
    },
    Cavp {
        mech: Mech::HashSha384,
        pr: false,
        entropy: "b9096646daf8ff1e539c4e18ff6a5419184d6e72cf2be0e6727765af291b01c0",
        nonce: "63bc9d90cd3f497076b51698802704ef",
        pers: "",
        reseed: "b1f5a39ea5c332e8733e101a1e08f298200bf4462cba56301173d2da3e6dc3b4",
        reseed_addtl: "eee6742ae6b5d0bb669cdea0e33fbea1930577ed82ddaf0fb7ac0d496086d0f5",
        addtl: [
            "a293e23d2c206912ef7e0957c6fc77979786c3eda754f628dc226ab0a8237c46",
            "07bc38ec01ac68a9ba95ffea1101df965b0a7a0f9bbd363c1d293c60d024cd46",
        ],
        entpr: ["", ""],
        out: "a3bc6e5945673964518c18363b2b94882e029f22be9da39e6bbff7c3f59da35f\
         02faaff903b4b9f9021042ad20c8ecb494cf3242ee4208df783cb22914174dc7\
         b0f614580fb67ee4026fc6935155feb338e34d0bc37364328606b91d8fe6690d\
         7190ce094f031340370deee4d1b4fd9da80673ef2a77debb280fa5dbc6f4e31f\
         95809fdeb39555412d115c217cfb9d68aee8739c3e1210519b4e5506b6e059d4\
         5c51aa09ee1d067c3b546e3e83b72ca31c13046f3d5f61b47a4efbca4ebd6226",
    },
    Cavp {
        mech: Mech::HashSha384,
        pr: false,
        entropy: "f5ed3a633230ef9935a1f5ada4d17df903a04fe82e8780d24e4099e192c354bb",
        nonce: "904ce6a59de10f91df5a4c5735d18cb5",
        pers: "69758a0bc5a050ebe8f5a823a1cd1d1e0c28a40392386816a1070140f6683bce",
        reseed: "075792dbee919fca9af14e694bfc2be0402f1312a28873b58f3f9c270eec97f2",
        reseed_addtl: "",
        addtl: ["", ""],
        entpr: ["", ""],
        out: "da8cf54fa4c6a19688211d5ecec28435151b0a136d14661ebeb5e34ef82f615b\
         b784036493939fe462af78dc6f5b5935f043f9c4f21af4d261b8c8de569a2766\
         cb57b818c722f84cd374e8f4cea5218cdb3c4a793c8d3f6dcfed2ce416d2266f\
         eec5216e8fac70971f9ab34fdf0033a64a9d2769fb40568190c8bb80a63f5d4c\
         6b98eb4cd2b6fbc41f7101c8ac776597e5816f9191cb3a4d6ac477c8e2c6ef98\
         1cb37824a70b92dc394f00c9938f84c1e2407086003acdf6b4907fd628681fc8",
    },
    Cavp {
        mech: Mech::HashSha384,
        pr: false,
        entropy: "f411e1feeccf01c0d4bde61ca2384a2640b41e383a055b374e0acfa8170c2f28",
        nonce: "7cf75b960dcd0a0a9d2a4e7e8d5e47d3",
        pers: "25d6dfee3e74d3b6a9f459094203fc76e0e589fa879cc445008c80e3736fc0a9",
        reseed: "d222df563773906b875d55dc1aef90337ff59fc3ca5ed0af5e46d306d630c7e3",
        reseed_addtl: "07a576624662253737789e543734d7c35ded8d74a3b53919b1c28c21a2b5ebc5",
        addtl: [
            "2561c8591281f0682d3811387d0cdc16c137edfcc9527134212701f73550c572",
            "870441d9435f2cbf16f1168f50e32d9b8811be7adc10a5070c5eb993372c5732",
        ],
        entpr: ["", ""],
        out: "9107af002a8bc3e0f0394eb0db3a801ca73844db0600873d1d576ccfbdd88dfc\
         3eaa101e52e4c4ad9958d9d0e5f1eb555cd0d93ad2745a1302dfead60c42ef28\
         e7211740b1dc694fdf72dd066d1d66a58aceeb9a8c6a9c67a75326f97b742b85\
         e7abdc853b01bd799bb9f3e8e6b5f2a41919543b17c0da4e4e25f04e1c2859a5\
         6466689ab85c46cb9f593abff0f058f7d26f2c09e379e5e0b6e123f24fb9bcfb\
         a9a468dcb38a9577d63251d20f09b8d2b4dad74fb52e1e8dbdde6e0436563d66",
    },
    Cavp {
        mech: Mech::HashSha512,
        pr: false,
        entropy: "3144e17a10c856129764f58fd8e4231020546996c0bf6cff8e91c24ee09be333",
        nonce: "b16fcb1cf0c010f31feab733588b8e04",
        pers: "",
        reseed: "a0b3584c2c8412f618406834404d1eb0ce999ba28966054d7e497e0db608b967",
        reseed_addtl: "",
        addtl: ["", ""],
        entpr: ["", ""],
        out: "efa35dd0362adb7626456b36fac74d3c28d01d926420275a28bea9c9dd7547c1\
         5e7931852ac1277076567535239c1f429c7f75cf74c2267deb6a3e596cf32615\
         6c796941283b8d583f171c2f6e3323f7555e1b181ffda30507210cb1f589b23c\
         d71880fd44370cacf43375b0db7e336f12b309bfd4f610bb8f20e1a15e253a4f\
         e511a027968df0b105a1d73aff7c7a826d39f640dfb8f522259ed402282e2c2e\
         9d3a498f51725fe4141b06da5598a42ac1e0494e997d566a1a39b676b96a6003\
         a4c5db84f246584ee65af70ff2160278166da16d91c9b8f2deb02751a1088ad6\
         be4e80ef966eb73e66bc87cad87c77c0b34a21ba1da0ba6d16ca5046dc4abda0",
    },
    Cavp {
        mech: Mech::HashSha512,
        pr: false,
        entropy: "c73a7820f0f53e8bbfc3b7b71d994143cf6e98642e9ea6d8df5dccbc43db8720",
        nonce: "20cc9834b588adcb1bbde64f0d2a34cb",
        pers: "",
        reseed: "12dd2aca8879046d23165c60f8aedc20415783e156d42a94346826aaeb02eacf",
        reseed_addtl: "9b59ff78a34eabe0060c2792ca9b49e9781e6b802badf7dbde27caaed3343706",
        addtl: [
            "dc74a9e480a6ff6f6bce53ab9c7bdde4b13d70fb5196cdd5e3a0555ccf06fe91",
            "8f3f229011209b2f399096afb054bccca6bc46aaee98845838fb1fb78b66f3bd",
        ],
        entpr: ["", ""],
        out: "e6c96442582811ec90e587525f36c555e2fd6361a0c5b0284917a4fa6f6e8ace\
         83f11a1fb26cea6692b225ae7c5be286dd27471f323d7a2e4431722bb337b1ba\
         0e648ea2e9f0918b50e9111f2377636ba69b0e1cb5295078d76c549c8656940e\
         b15ca5aded7adc46e6fa4b86948f212fea3f3befdeece8b20e420ca84c760196\
         ddf0b074df0a9f097a5db8f6125800f5fe746a62df1208042f1255b524465a17\
         efcf6a537612968430e2adcff30f7407a51ed7305334384e512e003642cca175\
         636819f021c76a2f44e89e6fe39cf164477910379cd314f735c357f9379de224\
         95276b401c98ffb09a6dc03e484b355a9464511401eeaa05b4556e73b55227f8",
    },
    Cavp {
        mech: Mech::HashSha512,
        pr: false,
        entropy: "83bff60214370ccb1c8f2142b528ef70e71dcf343a42f149737c43c869886901",
        nonce: "b7dd677ff8891a3a6b3e63920310bd82",
        pers: "84719a3399ed20d47f5912e888623f8a0929492951d65d8b01376150f13fae1d",
        reseed: "aab08d7baa18b6b79e908bd7c48ea5188577988be95c34b6aa952070db27ac4f",
        reseed_addtl: "",
        addtl: ["", ""],
        entpr: ["", ""],
        out: "ae39d5886dcb734d7eda77bcf0f9492672fe771a4a196bd18e547eff62abc3fd\
         bd426b0690092699a28e49fcb64b036cf4a2e51321214ad742edc099bb5bac09\
         8f834d22bd6dacd006f3f9722556d335ff748378ef12c48d1c3ac223554616ec\
         6af318b6357025792dca4ce687534918c8e8c569339fe9282174035c1a74bd45\
         3a84a2458fa58e56e265aa10573e248dacfcb0150d89c60182076111a461b5ac\
         f0201bd0f2206dc24a6c9a846f7c0773f3deed13447f4b89788e681a6fde8085\
         90cec544bc31af29d5164306bb353bc09ca6bc8c95ea14b18189cc4131457ab7\
         34fc02b6a39f2defecfcdfa5fe65b2589800edf6eef92d1399bc9281b05083f4",
    },
    Cavp {
        mech: Mech::HashSha512,
        pr: false,
        entropy: "4b23595b0a3640cfabb0ec34df6a613308b0448488a5d9ff99da4278e072eb34",
        nonce: "8e696bffd9ca3a71d2e2f05e600c8364",
        pers: "010ba93ea68a3d4a200e5145859e299c5b5349b7645fb5bbcad687aba7d67313",
        reseed: "04de4babdbe143bde99aa4452f9aa43b0a164eb927555c0496aa0fc9328a521c",
        reseed_addtl: "2b0c7c3efb36b71b917a44086d168313675b426b17c5ab3d0eb6af753f6040e0",
        addtl: [
            "d0b7d1d12ab15d3bba8f4eba07fee0974838962b247be480683b8e3d4a91033a",
            "66c78ca12e45bdca003b49cb6440b977dd85b167e7c803890ed1a73666eaa869",
        ],
        entpr: ["", ""],
        out: "4008cbd8281dc82fd6c368f650ef2609bb771e80c63d478a77fa938248dcbb8b\
         79e54ead0265f6ff1ebfafe4e387c6e27df9f03e4a5225e86a4436e56ebf03b3\
         be2cfbcb49c89c92ec1dfa5ee445dd4f6f64e02a2423a0b18ebd02eec52f5cc2\
         1bc3565e796b3ded6552f1b5a574a201c3b11018222806f9618d23d77fd02db8\
         79cf87fe24ed7ba11b3b108b559633db1f95c5121b28011aa4dd20399bd4978e\
         1f8b8880c333a47ff1750679bf28d329347b26d347aae90ee562ae8029579cbe\
         0336e066d6b8ba5e0169fec804c30189a4434c1bf8a5b0a249951d3d89554da3\
         8ff0751b8b1fef9ae18a0aa2bc477736d199a06f61d400039a4cc03869bb10ca",
    },
    Cavp {
        mech: Mech::CtrAes128,
        pr: false,
        entropy: "0f65da13dca407999d4773c2b4a11d85",
        nonce: "5209e5b4ed82a234",
        pers: "",
        reseed: "1dea0a12c52bf64339dd291c80d8ca89",
        reseed_addtl: "",
        addtl: ["", ""],
        entpr: ["", ""],
        out: "2859cc468a76b08661ffd23b28547ffd0997ad526a0f51261b99ed3a37bd407b\
         f418dbe6c6c3e26ed0ddefcb7474d899bd99f3655427519fc5b4057bcaf306d4",
    },
    Cavp {
        mech: Mech::CtrAes128,
        pr: false,
        entropy: "285da6cf762552634636bfee3400b156",
        nonce: "8f8bada74820cb43",
        pers: "",
        reseed: "b4699b33354a83bfed115f770f32db0b",
        reseed_addtl: "38bfec9a10e6e40c106841dae48dc3b8",
        addtl: [
            "629ead5bacfac8235711ffeb22f57558",
            "dd8a02ee668ca3e03949b38cb6e6b4df",
        ],
        entpr: ["", ""],
        out: "e555aa4432bde04dcf0f0b03ead187b31df06653d444234b5c1bfc11b224285f\
         2fb2b6cdd5a9ae6f13d99bd02c3c9fe9c3c1be46a600f5f757ab4574af893501",
    },
    Cavp {
        mech: Mech::CtrAes128,
        pr: false,
        entropy: "070d59639873a5452738227b7685d1a9",
        nonce: "74181f3c22f64920",
        pers: "4e6179d4c272a14cf13df65ea3a6e50f",
        reseed: "4a47c2f38516b46f002e71daed169b5c",
        reseed_addtl: "",
        addtl: ["", ""],
        entpr: ["", ""],
        out: "31c99109f8c510133cd396f9bc2c12c07cc1615fa30999afd7f236fd401a8bf2\
         3338ee1d035f83b7a253dcee18fca7f2ee96c6c2cd0cff02767069aa69d13be8",
    },
    Cavp {
        mech: Mech::CtrAes128,
        pr: false,
        entropy: "e14ed7064a97814dd326b9a05bc44543",
        nonce: "876240c1f7de3dba",
        pers: "26ccf56848a048721d0aad87d6fc65f0",
        reseed: "7ec4ac660fa0bbfa66ac3802e511901f",
        reseed_addtl: "8835d28e7f85a4e95087bdd1bb7ad57e",
        addtl: [
            "2a9bd50bbb20fefe24649f5f80eede66",
            "f7ce3d5c6c381e56b25410c6909c1074",
        ],
        entpr: ["", ""],
        out: "d2f3130d309bed1da65545b9d793e035fd2564303d1fdcfb6c7fee019500d9f5\
         d434fab2d3c8d15e39a25f965aaa804c7141407e90c4a86a6c8d303ce83bfb34",
    },
    Cavp {
        mech: Mech::CtrAes192,
        pr: false,
        entropy: "b11d8b104a7ced9b9f37e5d92ad3dfcbb817552b1ae88f6a",
        nonce: "017510f270c66586a51313eadc32b07e",
        pers: "",
        reseed: "6d14cfb36f30c9c1a1ba0e0a32c2f99d1b47f219a3a8ac14",
        reseed_addtl: "",
        addtl: ["", ""],
        entpr: ["", ""],
        out: "53fbba563ae014ebc080767aab8452a9f36ce40bbf68f1a12dc0a6388c870c8d\
         fa4250526cbc8c983fee6449903c6bd7c2c02e327680a66b464267edbc4e6797",
    },
    Cavp {
        mech: Mech::CtrAes192,
        pr: false,
        entropy: "3a09c9cc5e01f152ea2ed3021d49b4d6386aa6f04521ebde",
        nonce: "490bd4ee628cf9615035543e70fce4e2",
        pers: "",
        reseed: "df06e5668d41a6fa7660aef477eff7a0ffc0542c1cd406d5",
        reseed_addtl: "59b8c26626aab69e462752722f19450d12e2c0e959882d4d06ef4177e396855d",
        addtl: [
            "28e57a9128e479985cce391e98127fd126f37ad0f317fd5f97b8c18e762f360b",
            "d488672b52e867816178369f542190685bbe8672720c1943d8a4378cc9b9dd0c",
        ],
        entpr: ["", ""],
        out: "5c233e2850e4981bab0f6513a76ca2c9f9f97b89b7fedd3d9aaffecf305d89fd\
         5306cf24715895ad9ba7dac8c389fd87f95b4973003150871fa281e962f270cb",
    },
    Cavp {
        mech: Mech::CtrAes192,
        pr: false,
        entropy: "35811473d105a6ae332bf72aa98a443ba97da55badb2e3c3",
        nonce: "385bd442b5b7210c2d66109f88ac1ed1",
        pers: "16ed4ee59401550c67cdab99620257e54cfc7aa312c6814f81352123e4a28f11",
        reseed: "a835e0140b52ae14df3343b65b110192baafd17ec2bcb10a",
        reseed_addtl: "",
        addtl: ["", ""],
        entpr: ["", ""],
        out: "4b8afb7c20bf941db7fb2cac02b46a45313334c04034b7e411b3607e19fc921d\
         ca47f19c5877e92086547cc6f1158ca4cfd62001f7e0f3af8a62e3c9888bf9ad",
    },
    Cavp {
        mech: Mech::CtrAes192,
        pr: false,
        entropy: "c4b1e6a99587eacd7ec8517f40f9433ca432cea8686433f0",
        nonce: "d03a29e548e58ca7cbf0ac707b1464e3",
        pers: "0daaead21779b2a428d2b7fb12d9ab8316899edbe26b5460de1549c99e4781c9",
        reseed: "2229144c1b4efb79ab5fe079cda26bc33acbb2a0a87f642c",
        reseed_addtl: "f116a683ca485fda846a598b8d9b079e78c2828286ad530bf01f693cc8af9f84",
        addtl: [
            "7c89de353298935bd26aa18517355313df0630da5f45ea0240e809179363080b",
            "e978b8fe56afc908bed129a46d57a8698d66034d4dbcc7aba3a33d5796fb7559",
        ],
        entpr: ["", ""],
        out: "8ce7e9589c2975fd6989a450aa65da9114e515777c97351da037ccb72d4987eb\
         69c680411724ed602e6ac76cd2d085725616c92777a4664d43a59c3ae9946134",
    },
    Cavp {
        mech: Mech::CtrAes256,
        pr: false,
        entropy: "2d4c9f46b981c6a0b2b5d8c69391e569ff13851437ebc0fc00d616340252fed5",
        nonce: "0bf814b411f65ec4866be1abb59d3c32",
        pers: "",
        reseed: "93500fae4fa32b86033b7a7bac9d37e710dcc67ca266bc8607d665937766d207",
        reseed_addtl: "",
        addtl: ["", ""],
        entpr: ["", ""],
        out: "322dd28670e75c0ea638f3cb68d6a9d6e50ddfd052b772a7b1d78263a7b8978b\
         6740c2b65a9550c3a76325866fa97e16d74006bc96f26249b9f0a90d076f08e5",
    },
    Cavp {
        mech: Mech::CtrAes256,
        pr: false,
        entropy: "6f60f0f9d486bc23e1223b934e61c0c78ae9232fa2e9a87c6dacd447c3f10e9e",
        nonce: "401e3f87762fa8a14ab232ccb8480a2f",
        pers: "",
        reseed: "350be52552a65a804a106543ebb7dd046cffae104e4e8b2f18936d564d3c1950",
        reseed_addtl: "7a3688adb1cfb6c03264e2762ece96bfe4daf9558fabf74d7fff203c08b4dd9f",
        addtl: [
            "67cf4a56d081c53670f257c25557014cd5e8b0e919aa58f23d6861b10b00ea80",
            "648d4a229198b43f33dd7dd8426650be11c5656adcdf913bb3ee5eb49a2a3892",
        ],
        entpr: ["", ""],
        out: "2d819fb9fee38bfc3f15a07ef0e183ff36db5d3184cea1d24e796ba103687415\
         abe6d9f2c59a11931439a3d14f45fc3f4345f331a0675a3477eaf7cd89107e37",
    },
    Cavp {
        mech: Mech::CtrAes256,
        pr: false,
        entropy: "5bb14bec3a2e435acab8b891f075107df387902cb2cd996021b1a1245d4ea2b5",
        nonce: "12ac7f444e247f770d2f4d0a65fdab4e",
        pers: "2e957d53cba5a6b9b8a2ce4369bb885c0931788015b9fe5ac3c01a7ec5eacd70",
        reseed: "19f30c84f6dbf1caf68cbec3d4bb90e5e8f5716eae8c1bbadaba99a2a2bd4eb2",
        reseed_addtl: "",
        addtl: ["", ""],
        entpr: ["", ""],
        out: "b7dd8ac2c5eaa97c779fe46cc793b9b1e7b940c318d3b531744b42856f298264\
         e45f9a0aca5da93e7f34f0ebc0ed0ea32c009e3e03cf01320c9a839807575405",
    },
    Cavp {
        mech: Mech::CtrAes256,
        pr: false,
        entropy: "174b46250051a9e3d80c56ae7163dafe7e54481a56cafd3b8625f99bbb29c442",
        nonce: "98ffd99c466e0e94a45da7e0e82dbc6b",
        pers: "7095268e99938b3e042734b9176c9aa051f00a5f8d2a89ada214b89beef18ebf",
        reseed: "e88be1967c5503f65d23867bbc891bd679db03b4878663f6c877592df25f0d9a",
        reseed_addtl: "cdf6ad549e45b6aa5cd67d024931c33cd133d52d5ae500c3015020beb30da063",
        addtl: [
            "c7228e90c62f896a09e11684530102f926ec90a3255f6c21b857883c75800143",
            "76a94f224178fe4cbf9e2b8acc53c9dc3e50bb613aac8936601453cda3293b17",
        ],
        entpr: ["", ""],
        out: "1a6d8dbd642076d13916e5e23038b60b26061f13dd4e006277e0268698ffb2c8\
         7e453bae1251631ac90c701a9849d933995e8b0221fe9aca1985c546c2079027",
    },
    Cavp {
        mech: Mech::HmacSha256,
        pr: true,
        entropy: "9969e54b4703ff31785b879a7e5c0eae0d3e309559e9fe96b0676d49d591ea4d",
        nonce: "07d20d46d064757d3023cac2376127ab",
        pers: "",
        reseed: "",
        reseed_addtl: "",
        addtl: ["", ""],
        entpr: [
            "c60f2999100f738c10f74792676a3fc4a262d13721798046e29a295181569f54",
            "c11d4524c9071bd3096015fcf7bc24a607f22fa065c937658a2a77a8699089f4",
        ],
        out: "abc015856094803a938dffd20da94843870ef935b82cfec17706b8f551b83850\
         44235dd44b599f94b39be78dd476e0cf11309c995a7334e0a78b37bc95862350\
         86fa3b637ba91cf8fb65efa22a589c137531aa7b2d4e2607aac27292b01c698e\
         6e01ae679eb87c01a89c7422d4372d6d754ababb4bf896fcb1cd09d692d0283f",
    },
    Cavp {
        mech: Mech::HmacSha256,
        pr: true,
        entropy: "2cad88b2b6a06e703de46185ccb2ddcf5e0ee030995ebdf95cc4fbc38441f17f",
        nonce: "32310770e04172c0cf91f6590cce44a4",
        pers: "",
        reseed: "",
        reseed_addtl: "",
        addtl: [
            "ef6da5e6530e0d621749ab192e06327e995c3ac0c3963ab8c8cd2df2839ab5df",
            "44278b31ed853f0a510bd14650ac4b4971d8b426799a43511d016be68dedbb8d",
        ],
        entpr: [
            "448bfbc5ce9e3b9da3e9642daecd994dfe373e75253e8eb585141224eca7ad7b",
            "afb57f69799c0b892b3015990e133698d543aa87829ace868e4a5e9525d62357",
        ],
        out: "4c7dfbe509dc5a3ac26998723c6a44cad20b197fc86117c778d1568ab8289238\
         62885e97198f77a1cb45113f5d78726a0f120aec94afc45f57c8dcc1cb092b34\
         3480012858ef5bc559f57023442209326ec4a54d91ca3a77dfdf9e75f117cef5\
         0e6fd2dc9af6ddce8e6515b4a97357a97b6cd274f68a042fa41bbd7b7261b034",
    },
    Cavp {
        mech: Mech::HmacSha256,
        pr: true,
        entropy: "f7b90c797a4a376cdd9f5c435f5985e77f36ec1df1145a12072cbb2a0da378fc",
        nonce: "d95202986d45896e9f4a65f2f353fa35",
        pers: "61535c5c045e784267fd0d85f2861778fa53c8e8586af67cf5c9f21a28ebb656",
        reseed: "",
        reseed_addtl: "",
        addtl: ["", ""],
        entpr: [
            "130ab64f41a5d49d6a241e0260b4bb8a46a16c6ac9e234c84b5b26cdb518d459",
            "f7670e817ac061ac60439be60982492000dc5da8bc6636bdac8b1cab03198dfd",
        ],
        out: "8df4e349f9ea43cc509ecb2b1124358cda2de1f5cc9315edca63610a413478d6\
         8b8bb49c2814c82ce571f6e0a6780fa21c4b570610ee0c04d3edb92124f580f9\
         62d741330200c19885ca716502223247b728d66fbbeb7c6cc25cfe9866b1450b\
         346227c7663074c8b15d189f1c6edba172a53c733d67c1c69bd7aca7e62013cd",
    },
    Cavp {
        mech: Mech::HmacSha256,
        pr: true,
        entropy: "4294671d493dc085b5184607d7de2ff2b6aceb734a1b026f6cfee7c5a90f03da",
        nonce: "d071544e599235d5eb38b64b551d2a6e",
        pers: "63bc769ae1d95a98bde870e4db7776297041d37c8a5c688d4e024b78d83f4d78",
        reseed: "",
        reseed_addtl: "",
        addtl: [
            "28848becd3f47696f124f4b14853a456156f69be583a7d4682cff8d44b39e1d3",
            "8bfce0b7132661c3cd78175d83926f643e36f7608eec2c5dac3ddcbacc8c2182",
        ],
        entpr: [
            "db9b4790b62336fbb9a684b82947065393eeef8f57bd2477141ad17e776dac34",
            "4a9abe80f6f522f29878bedf8245b27940a76471006fb4a4110beb4decb6c341",
        ],
        out: "e580dc969194b2b18a97478aef9d1a72390aff14562747bf080d741527a6655c\
         e7fc135325b457483a9f9c70f91165a811cf4524b50d51199a0df3bd60d12aba\
         c27d0bf6618e6b114e05420352e23f3603dfe8a225dc19b3d1fff1dc245dc6b1\
         df24c741744bec3f9437dbbf222df84881a457a589e7815ef132f686b760f012",
    },
    Cavp {
        mech: Mech::HmacSha384,
        pr: true,
        entropy: "51ec4987ddacbcf6348e4a891fa571c6e3aec02879eb0181a121a4846344a687",
        nonce: "cdff9798761875320256e5a59bc94663",
        pers: "",
        reseed: "",
        reseed_addtl: "",
        addtl: ["", ""],
        entpr: [
            "faab8864cc0bb1e64343c0b978fcc0d6e84d0d17c1c1f4093fac3b4c01837c6b",
            "37d189d7608f0c335eb38fe1f43573e0c525093f60ef618bab297b8a4d9d8c16",
        ],
        out: "ade04730059471b1829bec8dfbb0ec708be7b4e77d688ce7cfba9ddde059a52f\
         969407291440aa79492f827fe1a2f6568989fd36b4fd84e6699152536bff1538\
         8af319fb306f07de4309eb92ba3da5f7007948335993698d398bac42029912be\
         c6ba39226c2bf238733b5081aa0a2ca392a719385184be619d9ca56771d8e371\
         6a46cfb339f93ff48abe406ef788db2ada45ab5fcb7f689bd801a5ccad855b52\
         cd4bf1d6e338f2c3eac94ce9fdd0dd06632d01ded3753e87957e8569a67eccad",
    },
    Cavp {
        mech: Mech::HmacSha384,
        pr: true,
        entropy: "0b2307c32f34d3f3c3d6887fb17ff68b01f158ef07438a41cde27d2d6725277f",
        nonce: "33f60888aa32b9b7406f78f47bd877a1",
        pers: "",
        reseed: "",
        reseed_addtl: "",
        addtl: [
            "16815bf5482abc969179152f79aa34a04c28d483e6ac81aae14f7e0e051a5662",
            "938c363df2740ba9ccd39168f9bbcd7d421566955f141e13ed039c4d86195392",
        ],
        entpr: [
            "795496f759d693f3f8bbd65cb5b2562c4a8d4a717b6bb8eeabc4d8f56118a97d",
            "3787d3065f1e20e6d71a1dee563fdb2d56561128fa83d8602fe0da3e89b019e1",
        ],
        out: "959517e0b27d461d678ba2dd528bfb7e844f7bf14a15fb176efabb3a5200ff2b\
         373c7c0683f095798951dc7ffd62b172ed814954c44087fc7a6695a5a275bc8a\
         ecd3a2ca8ed631a9ebf5e1d1c515542c67f31e16fd3ebc7e2333c7dffcf385f0\
         d6ebe16b9ed42994be9f83d0cc1e2b3b5773cd2963639ac74ce64a311ac07260\
         14bcd213818cecf5d562cd1c5e97be4028f64400cff31fcd587a004cf60f03c6\
         f3222e4dabae5c4bdef8819670f77f9227eaf55eba5238f90c4bea4f03588b66",
    },
    Cavp {
        mech: Mech::HmacSha384,
        pr: true,
        entropy: "37dc21c72dc7c82d5e13c51ecaf5a8ae06402500d92caf96c0555a95069f4f01",
        nonce: "44a961ead5d6d9bc317afc8206202bdd",
        pers: "41e3b89347bd035bde510ab8ff83d5fdcc9d5f2de648bdb468a714f2c1083c52",
        reseed: "",
        reseed_addtl: "",
        addtl: ["", ""],
        entpr: [
            "d57fc02a2a500df1fb5c4d9d8837b52a5220fdf068fe2b8b4bcc63fbc9bfc94c",
            "8e21d987e8b6cb0f4cd37b144c668f18b7a36ed4e9758ee7b96029aa0ab2196a",
        ],
        out: "a929ee23c5832e5ab93ccaa40bf775593d7d04a1a8411dfa07b4c8a2da2dc91b\
         1bcb9c27a0ba5a7152ce5ded5f76cf6b83c04c0f8a4f6b43383ae3e7d497280c\
         0f944be91b0bca6a56df2d00641bfc1ec549b538898e559407b076164278c0eb\
         7afb6d6f4495a50d4da178c04b259d21bb745692d3bd186edf5bb3da6f66b441\
         8fc3d9b085b0a6c1a5e54696272c305c4b8887595b391dd6ed8da03dc9fdb272\
         8d8c40a2defd8af05ef1c443a72323f2e0b0d268109fb7e7ee70192fa06bc6c2",
    },
    Cavp {
        mech: Mech::HmacSha384,
        pr: true,
        entropy: "8b285ce6b4da70c83fd72aab1b4be62101bf9b29e168726ea2f670aab0deaefc",
        nonce: "5da3404c494c6019ea33679e37cec308",
        pers: "723c0f287db4af285c195cebb1104a106f22e8b243fdcd0566228ab5f227a9e3",
        reseed: "",
        reseed_addtl: "",
        addtl: [
            "881a1874c800db068b5913d195058d0726458de3782ff530af1a761f9628547f",
            "0c27cf271bd7931d187ec6f56038519674468fa2e7e6f994904c9f1afa346939",
        ],
        entpr: [
            "dab13e0cb060f66c1c83fc6fba46477d1a3c802edd7594db0b297dedb9ccbc80",
            "0c817f05658fb9b4c99938ae2140160c4a16d548634a353bc285cb38d0e93243",
        ],
        out: "51e042dd56a193908c9018c25f1c1a8b5e2734b055c3b7fde6a8ba9ec2b95934\
         9df29295abb0a24b4715f98d31de0a369e6262c2b2cd49c5462b7ae284e921f5\
         ad2ec013edc1611343c228683f4170f34a75854b1b656d226e294172d488c10a\
         415f09dee70984b9c49e8d36863192301d1762145e0d9e94e99bd30ce8490438\
         ed050f418cf4ba0b07fe90a82d1ccf38578d99edf0518c4a758a199db4d3533c\
         4dbc55b1da19840b8f365a574aa01647819032dc0ad641388c2093ebd4ab5d99",
    },
    Cavp {
        mech: Mech::HmacSha512,
        pr: true,
        entropy: "64a8afb71975256b6196f3f93038ba8b7a4d7089f7f268134cb3f5926868e4d1",
        nonce: "04c60b44fbf3bc198f4bc58bf1260d12",
        pers: "",
        reseed: "",
        reseed_addtl: "",
        addtl: ["", ""],
        entpr: [
            "3a5aaf8749136a86c4e5aba81692d587133d29d3b7a63fa6204ed84e93be6aeb",
            "f50472d313ef5797d1a290a7cae086052b57e8d5a20ed22ec7702dd424d935ea",
        ],
        out: "4f61f6b5d46ea351dc6f8ff55bcb915d998c8e871b5e122dd95196da241c49a1\
         170b1fc16ffa31a6dc4f0c4068ecc6e5cc0fa6966aedf72bcb19e666b191979f\
         22580b6505c09a784e76f58d30af3abcbe840497ad88621a893ffe13af6aef0f\
         8276f9540068943bb6bc51498a465129880df4c517f7fe70ec239c055102a78b\
         8b0f26d36bc2634a0e61a1431850980c258326197cc80d07c3cafc49a20316a0\
         fa2703f850b66ce274e839d6dddba4d3e744306d768b7437ec9c54ed864c7bca\
         4ea8d0987d815e64f685e0726eb4223aa5eac1a0979fb335248ee59819c36c7c\
         94dadf14474c7e2f10678da59f255474ea50c3ed5ccf86a399ba7f54ae96bff0",
    },
    Cavp {
        mech: Mech::HmacSha512,
        pr: true,
        entropy: "73afadfdf46ac9c528059ec5e4f940f120c19beda8d5b12ae692c1d3b1252675",
        nonce: "4ce532c291c8ce823aeaf923b3be8c43",
        pers: "",
        reseed: "",
        reseed_addtl: "",
        addtl: [
            "7172619bf78c088c4f0d5b358f63cbcc019620c6ea9ffa31e040ec0d51665989",
            "a0670a6df2033cb19b082a3c83fd2eecddd9b9caebf3aed0b781ae9d4ac8bbe2",
        ],
        entpr: [
            "8d8b2a82162bce020237440d3445d4ef91793b983202b0f8532be2d78c34469d",
            "2c67fea05495feec67b76615967efa6f6bcde5bcf18285dd3d8f9b97b3463813",
        ],
        out: "38ebc242f240569f792379afe393a76698fd07dc05d5c86d00791c1b9d1d79f1\
         80c4360fc8f2e5332a961198d7486750671e14d39a2b4852aede2ae9745484ca\
         05d7421191571d334cd714b9433ba026a058cab5619208f2e54f2d48286e49bd\
         0b528d05785beb4ff8953fe875cd2c92277494f2e315ab2790a1cd58f0222438\
         7470bd7edb3181d2b587e5c319a262c7806f8b75e59f2857871d8a182ba0366c\
         d3a968023c22582ec7bad2a204de0eba3d24566f213c1d88ca2b2ca8cafd8149\
         193949da885bd744323f31b39956fdea7bccb1d64d3f14afd03e1755962d9df1\
         f2507098455584358e951f7ff8619f1aab96e1481ede5289224053f603a98ae6",
    },
    Cavp {
        mech: Mech::HmacSha512,
        pr: true,
        entropy: "d7d2a9a0b97f4564e05de6db7bf170d2a726e0f5eb2970839c4a0c686ef372fa",
        nonce: "aa5d8afc07d7e9a44904fe9f7359d8b6",
        pers: "db994880895242ced06eb29157756b25052257bd49ca08c7208d51e7b0ddeeb7",
        reseed: "",
        reseed_addtl: "",
        addtl: ["", ""],
        entpr: [
            "205c7ce06021f5dd60656247503694960c78aa5e3b3f5008d48c6a264bb94e1c",
            "2950f734611e3e10291cdc0199ab9000a9c2eb74081b3c2cb4461ad6406a38e7",
        ],
        out: "6a45639360130d0a679f9addcbf6f46b9945b3b1e5a72eb175144e62786dbcbc\
         8073cc2be8cac421b9576ec496452ecc1a611b1e5ac41500c4213404a2311247\
         c5e828738a8cb55f67b97f39d05e36eb29871e3d709f3bc7c72567e776ae736b\
         63c06f5b57c1127e305387b115f117e302727d042c2c0979b70e2a0674ace292\
         2bcc2839c1a75044f740790b62b078bc3cb056a34a9ad7271e02a1fa86ec8522\
         6ecbb9b126c4a9b3b0b0f4ac6915c641af28b34d7b7da6bbf4ce280671c52eb9\
         19100e198a3feed6b4fd48c01d836c363904d640e475e0d0e6c6ce5f25d0b174\
         c561ecbbae201bac53d8499706d83da43c268bc2c57e2405ed016d6198964c60",
    },
    Cavp {
        mech: Mech::HmacSha512,
        pr: true,
        entropy: "3aca6b55561521007c9ece085e9a6635e346fa804335d6ad42ebd6814c017fa8",
        nonce: "aa7fd3c3dd5d03d9b8efc7f70574581f",
        pers: "4bc9a485ec840d377ae4504aa1df41e444c4231687f3d7851c26c275bc687463",
        reseed: "",
        reseed_addtl: "",
        addtl: [
            "b39c43539fdc24343085cbb65b8d36c54732476d781104c355c391a951313a30",
            "b6850edd4622675ef5a507eab911e249d63fcf62f330cc8a16bb2ccc5858de5d",
        ],
        entpr: [
            "4cc19fae5a456f8a53a656d23a0b665d6ddf7f43020a5febbb552714e447565d",
            "637386b3ab33f78fd9751c7b7e67e1e15f6e50ddc548a1eb5813f6d0d48381bf",
        ],
        out: "546664042bef33064da28a5718f2c2e5f72d7725e3fbe87ad2ee90fbfe6c114e\
         d36440fbbccf29698b4360bc4ad74650de13825838106adc53002bc389ee9006\
         91649b972f3187b84d05cecc8fd034497dd99c6c997d1914b4ef838d84abf23f\
         ae7f3ac9efdcdc04c003ac642c5126b00f9f24bf1431a4f19ef0b5f3d230aab3\
         fdf091ba31b7ddcacdf2566f2cfab30f55b3123e733829b697b7c8b248420ab9\
         8ba6f11b017175256368e8d8361102c9e6d57386becbeabda092dd57aec65bc2\
         0ebee78eea7294571e168c454066d256b81bb8b7bb469207a18ebedbb4348fbe\
         97a4d86d2bd095c41f6de59aa0800e131e98181886a2633cdcc550914d83b327",
    },
    Cavp {
        mech: Mech::HashSha256,
        pr: true,
        entropy: "4a4e743f877ea6e94e545a56ccb5a1f99efc7eb1e8191929152a56d41dc92425",
        nonce: "33b7ab9356acf7da03d3d6773b61f8d9",
        pers: "",
        reseed: "",
        reseed_addtl: "",
        addtl: ["", ""],
        entpr: [
            "2e148f9269d00a162e897a91f3aca46fed1e2adbab4f848218f288650dab8b1e",
            "2566475353ec8ced47d03b76fca779d0668c95136cf7866259d9e3b7e0d1f74f",
        ],
        out: "924b74d6ba3d56dffc0de00711e3010ccbdb730718743f0cc0631931434b0ffc\
         4ad6d5ef96fd81f16e51a10206f674987d1b52f0cf15d294c98bc4a877f4716c\
         0ff2c2484d3f057eafd09154874aa2a213a2641da1a3d7be6988616b6bb483cd\
         9213ed750858ce85811b8f708dcfd607b383eda845c87f60084db7a0500643b1",
    },
    Cavp {
        mech: Mech::HashSha256,
        pr: true,
        entropy: "e6cb69220ef01bb23f8879a508be049ec7e8dacb898e2ddb75cef6bcc5a84a3f",
        nonce: "4429e3d890f2b6ef9a36f21286e9c885",
        pers: "",
        reseed: "",
        reseed_addtl: "",
        addtl: [
            "46f518eabcf170eae6ab571432269e874dff27a66f2c2f792a695b4f68678e3c",
            "0aabce2b5bafc3314db0605d85b80edf9561a0e2e8d4e408d53f551cea6a558b",
        ],
        entpr: [
            "aaecb8f54221c7176e2dd941625bf84eb79e9c53c8d1a5569a33dcb4c198e627",
            "c72ef4489b151dbd6e8214887d3ddc48043e21a4ede40fe6f1ecbcd5f5641be5",
        ],
        out: "8a5b386266528ee2d5e197f636748ea878508a1a0b805473f44cc60f8bddfc57\
         387dc958ac51b3fabf077b8939d21c9424a663c5b0873c7977ca2ce447699a9e\
         39e1ba5e51c6619127e9f18bb6abc2d1831d95bf34f4f81da6c79eda485944b4\
         f7043e4639f6bc8855c1c017cbed40e3bca2eac4c45ebfc69f7a8189e76f51c7",
    },
    Cavp {
        mech: Mech::HashSha256,
        pr: true,
        entropy: "5314e6405ceb2b26b4034502aea394850570650ab622c41090d0c15414a5a7e0",
        nonce: "1ac01cf36c44bf789e53a0d6456d12ce",
        pers: "8f09e95ad10aa3c2d3f8468e70ecfa373a3461de7a5002bd837d35a607dcfc30",
        reseed: "",
        reseed_addtl: "",
        addtl: ["", ""],
        entpr: [
            "7dac9bba1000dde15e3d9099e1d7824b54d8e6241be478435aad647539c72d58",
            "722ed3424e3b586ddea0d37b6318ecd549667086b5e63e35ff85a734c4666b31",
        ],
        out: "c90b12cba054c272e05686ce79b48fbab4059db8311f9b39ad7e5e4f72b58635\
         4cceeb3adec29508396aeeb66cba471f208f28f49306c9501e1fcf221b1a05de\
         d54a64cef14b617f9fb476a370984308f62ab586b11b58b5a95aadca1de8c92c\
         1ed9ae5894fe7ed4ccd9887d666382cbcf7535c78e5cecbb0b1b97b43f59b97d",
    },
    Cavp {
        mech: Mech::HashSha256,
        pr: true,
        entropy: "29e1a42709b7e84dbe50788fbad8cb609c127eec3262636a513fd9059fb8bae4",
        nonce: "f3a521f28dffbd97574c405b69b636ad",
        pers: "c99a1147d8db401f4fcf763867296758e26404a30a4a9fa496a717f21f5d749b",
        reseed: "",
        reseed_addtl: "",
        addtl: [
            "17254ea392aead0dc94992d867813497d3fd6dc7669667150afe6c28a2b89946",
            "157dde59ceb2c662c8665fbe623ec75873fd0c5ccce79a9f5b7098ec8ed77b67",
        ],
        entpr: [
            "d5266c01e10d72dd7e8a3bf717cccb8f643ca233314e3e74f106f46b090e5c73",
            "c7e5f03d26bdf9553338e64ba64ce5b5751b04f9c69992221495f2227b9799d0",
        ],
        out: "e304de9ffd885cf917ead78f05939b8cf54709fc2d0c799a98b5434863372044\
         77b1060bceae2a22f7ff42b6cb4b4bc0610ae2b67558a7c54b65e45bb9f1a869\
         81b74705b48cdbf7d8decf87868267bd948e9394aa4357f8dbbf30612a0eb5b1\
         31884c220e442d36778e8d74091d8a27c070fe690469e07f3aabeef7c629bfab",
    },
    Cavp {
        mech: Mech::HashSha384,
        pr: true,
        entropy: "836ea258e97db514dcfaccc24dfe63708027a33074e8d41443b745703b345c81",
        nonce: "0f04035844f6aae9444486511d129f7c",
        pers: "",
        reseed: "",
        reseed_addtl: "",
        addtl: ["", ""],
        entpr: [
            "84395a07713093916cf9c2463ab9b99831273bcd5d21f30c1ae47aa6218f7ca2",
            "ed21839bfe8027478872d04b68a276d841fdd87cbf58a3b77fd8ba3d2853940c",
        ],
        out: "87a918cb5eb0c5a0ae3ed3031d2a39904af0b33814b7f3e2188e057cb2b2c441\
         44a5facb094c334e6ec70d4366f8615ccf98cdf3392d0d644159f721daf2a77a\
         d7dbec72de6a59360ecd4fad6015e59170adb96ada2caf3951df3c6fd8936c7d\
         9862d9b81c84a9a1e6df423d743d157ee50aa8b92fedd42052ce4f17cf629eae\
         7dc2a2d9f48d7373f30ce53dfe2e2e5febe9718a8787d3e1f3941d0e9c472333\
         2545d1a99e946cf5e3b335f95491226982891de75f3167d880cada8a1e76b20e",
    },
    Cavp {
        mech: Mech::HashSha384,
        pr: true,
        entropy: "38271cac37392c71664c37669bd42aa569ae5c748be3d2cfcae55f08772cec3f",
        nonce: "b196a689b7a242e3fb7a2a1c7368e363",
        pers: "",
        reseed: "",
        reseed_addtl: "",
        addtl: [
            "d27391b8c35ee08e2eaa3bb858ba1713f78350add7a053d4391d5a28b75d63a8",
            "15d8f25259cdde481c02df908432a4caaf707c9ea42b71adf65bd57ba95e56c5",
        ],
        entpr: [
            "907ed3835f9bcac81ebca776102626da02742d55409cec6a30a8a18791833906",
            "ba4e7448a6f023b612873ab47e5299a0c930447f75444c65960553054bf1ad47",
        ],
        out: "2f78f2b101e59c920eefa9f4380bca2c0ab652379abad7516ae0fd32243c3ab3\
         c3c9d49a6ddf53f428e7685a8aea52f94c10048bcb35f76a2b9a43d9e9840922\
         93837ccffd5e4edda9606aac8e855d6d2827d63dc484fd4885b63a95409a8c65\
         3735800477b8429f9dbd5eb777043f2c01c2d56a76603a46a0e3327314c64676\
         bd8e78eb79e76d6b38145c7b507c53817dcf85bea12a6ddb7ecedea2dd101726\
         8c541d46daaf734f02a32ca9f910f7a4f303acdc69a71267a2a4c5af51a32cfa",
    },
    Cavp {
        mech: Mech::HashSha384,
        pr: true,
        entropy: "7b5e1be0fbc3c574ca3b2077e9b9514000fed84112891371da5d31ebf5e1308b",
        nonce: "28d67c22d08552b485e9e4b4d7bf3ad4",
        pers: "db2fffea2aea5c05f20151e7675875d770d37298d3e31a9f87fa108d7f101b22",
        reseed: "",
        reseed_addtl: "",
        addtl: ["", ""],
        entpr: [
            "34f81f22b3f5a9ae12f7dbf7053216d494b2f3e678cac1a489e6d6451399f7bb",
            "84a6eda4216b96e292a84e17a4d2c5f8e19a90d399f434d8a9342459aa9d5d32",
        ],
        out: "c55e32c7f63cc775b583ecbb4f7cb671efee8f0c12496d371551473870fd8335\
         a004d966cc1dffb8bb3e7cb36c8aa6076c16a4cb2202b3ba3ca308f081ef2e8f\
         28182f1e5ee592aa6b36726725ced56d74a24025900919c796cbcc41c4d4d560\
         a85f5a886a0fbbe1fb4aa70f143b48061c21b1b400b9292a0a50fed6d8a98c7a\
         ac9fd62bbcc1cc7214a05d0c634b24a70a4e448d37aa64a28e7796f0954e1a14\
         baa974d21da9872541315effc88c1972de6ce3a3efcf7febb3281174728cf6a9",
    },
    Cavp {
        mech: Mech::HashSha384,
        pr: true,
        entropy: "a815bbc88d6b648b1ddeee942128ea18ffc38352264cdfdb37faa49270574076",
        nonce: "ed51cfdc770d5d087a5ddade3da7d7ea",
        pers: "50d90f28a1990153a7d6f6a6e2d73e92e39f52334cce0f263de930bed2ed5eff",
        reseed: "",
        reseed_addtl: "",
        addtl: [
            "0cb512d86eb264e4fa41443c39f45a8559a6f00660d803c5fce829f37c32876c",
            "7f8db62b3ea5c975ef384b1561b14cbe107e7a1f241219b332b8069b8b670956",
        ],
        entpr: [
            "5ba23c9b62921bbd3126ac8a93a76af7d825f2084606fc824d0297cc35a2f6c1",
            "88156a8048c6c0abe2f5bb8ad04480ac8a51b1653de656f8d71a3f02f0361561",
        ],
        out: "2fe435bbe43330b941ca0c1158fa85b5613461409202f100123825bdb135ea1f\
         bd8615783d8f2736d344d519a7a71df7deb1c561245347858d624fdfac014cf0\
         9a8dccba52fb8c0bc04a5952d8839749e5420b072cce9f83fd5cfb256171e753\
         cd46b3b17d66860cb45e3426e8f573b4a18fbf3ab816092cae265ed9d8f46f49\
         650987786bbbbd29cecce0f9520e05d2ff98becdbb759f8be96047d7c46b6886\
         f609c9a55f99637032e489e3c1e1748101023be7d0b51f2b7d6c1d7b47dfdf97",
    },
    Cavp {
        mech: Mech::HashSha512,
        pr: true,
        entropy: "73c9b115b7efb0a63244d7493ae5820599d7cee5ca054db2f7269ba7f621bdca",
        nonce: "c204e6de789b0394fbbe6663466efcea",
        pers: "",
        reseed: "",
        reseed_addtl: "",
        addtl: ["", ""],
        entpr: [
            "cfcef3776b37649a7f6d2b48f443da79a2f2f81d04f3af9853a9e696c4487440",
            "d0638e28cae8d1c0f57209d677d889d195a672023cb8ade39f794989e1daee34",
        ],
        out: "04744d1d42601995fa3b101ded3d2531cbf45afd83120d58eb26594a863bd831\
         8311b08d3df4c571a9c26dff63a3e9913a9a17a7c455186fdfdd90c664a84b73\
         a1106a5a82f741bd4c7a48bd046c268d8919efc941f8b45a3c3d89cf37141b5c\
         41b10ff543a6926272d623ad8eccd026552090adcfacb124f47c4ad62be90ea5\
         a0a7087d81458445813af88ffb5a8c3519f977131cc851cb4454b0a756c8373f\
         052382435ab934718c955177363389c06b0b5073478e84d253ff02a3f1bef1bb\
         f1338f77f92f029f638a4691c48c470d30d230f007f545e022f66c78a1306978\
         14aa55d2000a49553bef35fab5808e2f3cbb38c405611fa81444124e3f89e1e8",
    },
    Cavp {
        mech: Mech::HashSha512,
        pr: true,
        entropy: "7ba8431c16fb16d1121509f225abd5b37a25b0c5c069b7454c2266269cf26e1b",
        nonce: "7f04482b3a14d8fc7a29816a27ca66a2",
        pers: "",
        reseed: "",
        reseed_addtl: "",
        addtl: [
            "64653b875359f3ab5d96aa494d44669022b48ca5c1c1f76a1814b7655199dbf3",
            "1e5004c4c2f850fa6be2e01710a4df0e576300ff4fc4de40e9c91358f26fd408",
        ],
        entpr: [
            "d05201365d2bccf9a65804b23bba82bfb65596d42fc51cc52922081d6e5074a2",
            "59185a07b20dec5857b79ddab28d46a52e4b0aad9df9cdb776133854aac0db3e",
        ],
        out: "16232b5284ea1a8aadca65677908ba74c970ab6c346be4e6789625c5dc10e5ac\
         a1e6b853fe174bc116a0582ba7e07b20f698eabfb91c89ce5b87232636bef16e\
         5a966d0073d4e92a89735c397dbbdf80bcf9c310a5aec98ad077643ade1d8737\
         d408b788d90c6b538d10da0391d9ea87e74a7f8d0527b1d0edf760c69acfacca\
         dd29bc69b274cf08fd2a506d8d588b4deefc67a31aeb43831c096e3ca7066b43\
         45b26916d3c5f83182406b448cea0fb0d1c620d875a107a6d8d0d3b12eabb404\
         e80c8608e714ac43d6e962c97ef22e88c9ac662d484d24e2a8cf0398e09185e3\
         3680b12595e977623714b3f709b6fddc1861c53c4afdb3fdedf7dc4dcf5bb0e2",
    },
    Cavp {
        mech: Mech::HashSha512,
        pr: true,
        entropy: "2af4195fce8b7fe19e56eb6230cfa9b059c634f42f2e524427f83e9d1025e2b0",
        nonce: "50f4585554374e0d93d91c1898b4d702",
        pers: "eb747ac57067ae2c3e6703dc8a9c74718acafb3c264d501095b48c6315550b61",
        reseed: "",
        reseed_addtl: "",
        addtl: ["", ""],
        entpr: [
            "adb1f10aee4b1822923bc251a65fb2af054afc7b6ea07deb11d135a6ec39ff3c",
            "91aaa8f2b13b1f5110eaea55476223ebe9a5b3ceb3775d8d058189815775d6ba",
        ],
        out: "13bb73d0c94c4619463a158ef3eedcf922382a84d829fdae827039d4aada0ce0\
         1fc13c86e044465c198fe1dd4f89bc372f398627968716c7a36a5679298ba149\
         c7e404268e1fe0e6209e09ca4c69df5c9c06967cb5d87fbc0df4e394d2e61821\
         d6eaf82dfa2ef4af3f03459446999cecaf6374b9fab9a833d62013f9906056a1\
         a98dc70368052a473b62e84f25e34c888ae5272bc40d8f87c865d67c84c443ea\
         4d8a0bf3d17ed176348b1c7940d403ccdf6a6ca6fae1196921504a7338e8010c\
         dc335ff98551bfcd0f9ec95be53b4de7530f12dfcee0387200632f1542babd82\
         cf4ad7030a31c5c517c3b628b292a61b5351c65e2a4575e6d43f086c7afe0abb",
    },
    Cavp {
        mech: Mech::HashSha512,
        pr: true,
        entropy: "0cfbae94684321e071e66da09e0410128b7a14ff1692014c98fac7f384e8362f",
        nonce: "3a217aec700c191b05e4a11803d5f651",
        pers: "e638d92f217337982258337ae63c3b07b30fc5668e8c123ee0e530fc0187f251",
        reseed: "",
        reseed_addtl: "",
        addtl: [
            "30580498cac41c4a514dd913131dd0ef932dfc246710ffb09b33c952fe5e7e69",
            "ce49a8abe2d1b66582eb54c66022fc856324cfd8c9504077b063f3d58e832fa3",
        ],
        entpr: [
            "fa65a1561e9699272c147531b29015053ea0e504c1978cc791fd75eaff51c005",
            "7cb7d7de34f568cd8e5808226db8f414f1da556cf00796dc12ecdd8ad049b1c3",
        ],
        out: "174df659adf93390e0543d04a55d1c23ef5faf8b1a49d36b6010a0ebdd2f77b3\
         5b5a8cf942236619a4304b5c0eaad098ca977a219f2c327f49b5ee4d2a29f48e\
         c91623ce288930b8fe9092ff8ce4aee8e90f6ae9cbf8514d1636f8bda841b49a\
         a3043605e49581c42f2e54a3b9f1dbe51e78996314df8e3cb43687721d1c660b\
         37f118331dcf8b0acec110489741df45f2cd5c2aa2a989cd3635fb52ec156b85\
         5307e30e34092eff182886470ee9ce0df25c54ddcfe1ca1ae713a2063dc16274\
         fb36dd957a3a3fcc80d2a0e908e0e43cd0d55e4241afc3ebf6f36248528f0dcf\
         a780aa417f3dabdb7be6622c0c8c8df5973392c913c777454c393587e050afdf",
    },
    Cavp {
        mech: Mech::CtrAes128,
        pr: true,
        entropy: "5d4041942bcf68864a4997d8171f1f9f",
        nonce: "d4f1f4ae08bcb3e1",
        pers: "",
        reseed: "",
        reseed_addtl: "",
        addtl: ["", ""],
        entpr: [
            "ef55a769b7eaf03fe082029bb32a2b9d",
            "8239e865c0a42e14b964b9c09de85a20",
        ],
        out: "4155320287eedcf7d484c2c2a1e2eb64b9c9ce77c87202a1ae1616c7a5cfd1c6\
         87c7a0bfcc85bda48fdd4629fd330c22d0a76076f88fc7cd04037ee06b7af602",
    },
    Cavp {
        mech: Mech::CtrAes128,
        pr: true,
        entropy: "8e83e0eb37ea3e535e176e77bdb15390",
        nonce: "fcdcc13c9a882294",
        pers: "",
        reseed: "",
        reseed_addtl: "",
        addtl: [
            "a2d938cf8b29675b65626fe8ebb30176",
            "59631e818a14a8bba1b84125d07fcc43",
        ],
        entpr: [
            "6a85e737c8f10431984fc87367d108f8",
            "d7a468e21274c3d9f1b705bcd4ba0458",
        ],
        out: "78d6a670ffd182f5a2887f6d3d8c39b1a8cb2c91ab147ebc95459f24b820ac21\
         23db72d7128d4895f3190c43c61945fc8bac4029730003455e12ff0cc1024182",
    },
    Cavp {
        mech: Mech::CtrAes128,
        pr: true,
        entropy: "04d949a6dce86ebbf108772b9e08ca92",
        nonce: "6516da99a259f3e8",
        pers: "bfa49a8f7bd8b17a9dfa45ed2152b3ad",
        reseed: "",
        reseed_addtl: "",
        addtl: ["", ""],
        entpr: [
            "387e3f6b51707b20ec53d066c30fe3b0",
            "e086a6aa5f722fadf7ef06b8d69c9de8",
        ],
        out: "c90aaf85897144664f250b2bded8faff525a1b325e417a101fef1e6223e92030\
         c90dad69b49c5bf48742d5ae5e5e43ccd9fd0b934ae3d40637360f3f72820ccf",
    },
    Cavp {
        mech: Mech::CtrAes128,
        pr: true,
        entropy: "92898f31fa1cff6d182f260643dff818",
        nonce: "c2a4d972c3b9b697",
        pers: "ea65ee60264e7eb60e8268c4373c5c0b",
        reseed: "",
        reseed_addtl: "",
        addtl: [
            "1a40fae3cc6c7ca0f8daba59236dad1d",
            "9f72766cc746e5ed2e532012bc59318c",
        ],
        entpr: [
            "20728a06f86f8dd441e272b7c42ce810",
            "3db0f094f305503317863e2208f7a501",
        ],
        out: "5a3539870f4d22a40924ee71c96fac720ad6f08882d0832873ec3f93d8ab4523\
         f07eac45145e939fb1d676433db6e80888f6da89087742fe1af43fc423c51f68",
    },
    Cavp {
        mech: Mech::CtrAes192,
        pr: true,
        entropy: "965fa6a2c4009c045cff728f244238262508bf008dccef30",
        nonce: "1d22591b097873d124c3f8c408f89161",
        pers: "",
        reseed: "",
        reseed_addtl: "",
        addtl: ["", ""],
        entpr: [
            "9718b88042a4b60767cae0ffc797e688b0fe3819db2a4bcb",
            "73e3f0fdf380e5e6126ff9f3adb34ff5bcc45fba0ce1d248",
        ],
        out: "909fd2c971921c77322e1df273a07d19f527133e56a9be388c298ca6830873d1\
         e847b8cc654dd3c57c1c8b25fd3909be847c1a281108940fe7f06d9db60ad7b4",
    },
    Cavp {
        mech: Mech::CtrAes192,
        pr: true,
        entropy: "4c413753490a93cd43166fa3809deff61b632e2c22a7f974",
        nonce: "fd2a99c847ea9f9642d26dbf5499797d",
        pers: "",
        reseed: "",
        reseed_addtl: "",
        addtl: [
            "f6368dbd19597ff25acf50c8655a74bf6ee06d6ec2b537183ad067ed4be0ae2a",
            "5b43a0413e3a075a7c3c7720c06b96461f66ac97ea4d13ef3661140886681668",
        ],
        entpr: [
            "7da8daedbed66e45293e1a1c877a34348b534a4a25dec258",
            "37e87356ba1274acfa3b1eb654e596f5efdca52b4c333187",
        ],
        out: "7f7b6037b0f2a20c04e9eb28859bbab4e686a1e34d67ad43544ee3637bf11861\
         5a498a714a6f19ed453d78f39f9ea2ed2c3de6e22d76e328c396b2e1be63839b",
    },
    Cavp {
        mech: Mech::CtrAes192,
        pr: true,
        entropy: "8577cbf8bdaa31a1ae5e32ea09d0bef710ea7437e67b6825",
        nonce: "3f9bdeb56b6e5d0fba56494001fe307e",
        pers: "4b5cd497a417a2987dedf236eaffd2c315a65b761b2b68c3f4b19e4093b4c8c2",
        reseed: "",
        reseed_addtl: "",
        addtl: ["", ""],
        entpr: [
            "31d4baaf6c27d967e8efc85479db4d012855ca680f875980",
            "3774912d4c79faa6d3c980a10dff18ecf6a068e683e19b1f",
        ],
        out: "a391525b20340e0f0fccf03760bb5095c27a130c6a3e134c2c10d59efec1a4a6\
         cb753f0722a53b716985712db292b8eb8b039c11d27c1ffc709ca99f81b796c5",
    },
    Cavp {
        mech: Mech::CtrAes192,
        pr: true,
        entropy: "7938975762fd99ad038ba9e38f3eee4df239d897ce96ea01",
        nonce: "e1fe2bdebaa81a175d92e6ffaeb5991c",
        pers: "8272d8106d76d0ebcc22dd0adc7f4b7ec93268d01a1619fef033071c414a1b4a",
        reseed: "",
        reseed_addtl: "",
        addtl: [
            "0f8006443beaeba5de4a02b4d8ebca115073328b88de74ec4d0060509f5c4305",
            "2bafaa038d8eadf0181256d6e0baba7564307a196c00e8938f9b1cea9600dec9",
        ],
        entpr: [
            "adfbf7b516ad09f19c6a00c14f0f1afffca2b72487048657",
            "3679442d0fc46a1a48250a99ecc113c872a8583298cda4b5",
        ],
        out: "1f5760e9de0f892877522f896341a15445ffeb8d5d5873c6d5a00541779d9f4e\
         4f2706afee4e00f0f68cde67a022b38f7b63fa27123c0ca730eab02b7b056d18",
    },
    Cavp {
        mech: Mech::CtrAes256,
        pr: true,
        entropy: "16a1f035388cd8d956026e3b0117cb524dd3eb563f9a7720bb7dcb0fc6fbe743",
        nonce: "a2d015f22d854e29de278d910c573de5",
        pers: "",
        reseed: "",
        reseed_addtl: "",
        addtl: ["", ""],
        entpr: [
            "cf140bcd4d7130e7e3ea14046c56442b57c43b34ad219553e7105c18f6e561af",
            "e27c9f0be60d82d6cc474efb7fc737b16a6895d9a3a45b971d19b743c1a4ac8f",
        ],
        out: "b4e8395bcb7503410a94633f70e9904a5b30e62c35bc6dd2a03496c4a49932e1\
         84fbffdbcf1de1c72c50d36dc2ae8f04f40f96aae159c3fb816ca16df99b6c3e",
    },
    Cavp {
        mech: Mech::CtrAes256,
        pr: true,
        entropy: "a31337e0cbf2ee3e8d1d39324c978e714b5acc678920d5839fe95477ca3b8741",
        nonce: "a7f8b770a506acfc79b2c431660d310f",
        pers: "",
        reseed: "",
        reseed_addtl: "",
        addtl: [
            "5494597f0e8644d6028495c6599911cf30fc96a1b92a3a5dc862fecfc353c43d",
            "e7635b6f9e63c08942c4b5c86b5e60bbe3e89ea3809fb3939985c93eedd17f8d",
        ],
        entpr: [
            "c2e44d8b2c97f4c14e39c8137cc62818f1a223dde1dfe9def8672c2a6fab8c04",
            "923405e7878b3e203cb531f688c10725d7a55edacc2b9f195f7137080b278ea1",
        ],
        out: "5dbd55ed2f6d6c1749096b40f6a97d9cf42c0841b27ce0efd7433110d8118955\
         c8cefeb9db8e1c7961eb3f517f2047d27281261760a5e2b24535bb6f565bb971",
    },
    Cavp {
        mech: Mech::CtrAes256,
        pr: true,
        entropy: "ca58fdf2b977cb49d4e05be23950d98a6ab3c52fdf74d5858fd1ba64547bdb1e",
        nonce: "c5ea24c0fa0c90150920924232364545",
        pers: "5a7095e98140523391537e75d6199d1ead0dc6a7de6c1fe0ea1833a87e0620e9",
        reseed: "",
        reseed_addtl: "",
        addtl: ["", ""],
        entpr: [
            "7d20766bcfa215c82f9fbc883f80d12cb716d1809ee1c9b3881b2145efa17fce",
            "c89235552ad91d8e1238ac014e3818769cf2b6d413b62c77c0e7e60c474495be",
        ],
        out: "ce2fdbb6d9b7398504c5c042c231c61d9b5a59f87e0dcc627b65115510eb9e3d\
         a4fb1c6a18c074dbdde702236321d039f9a7c452843b4940722bb06c9cdbc343",
    },
    Cavp {
        mech: Mech::CtrAes256,
        pr: true,
        entropy: "534346a3e0baa65d7a51871b6d633a6f1efa9ff55dfde3212c95029adf2387d9",
        nonce: "0cbe99821509975d824fd826c47d2abc",
        pers: "020d7340569e68d992e6e8ddfbead9f993c74d971e4339fe91074f87e9d7d777",
        reseed: "",
        reseed_addtl: "",
        addtl: [
            "f41040eff2a7010287c2a76d7867a66e61299be1e1247a6b22a64b829ada8624",
            "94efe68e2185646a17bb8a83268142a7b7a02786c1ee90ab8f7399ccf543de26",
        ],
        entpr: [
            "286091709d2e91bfef6654b8449d5e5564b6c2fe1f3e4e6e59fe776461bfb0dc",
            "e68e127b2e5b9d6539c26f7e78bec13314e37febdb7105d1d65f0bde23c87d38",
        ],
        out: "da6389d151e3b2b332fbcc02b2cc5af4f69835e9fbbe19130f91cbf30a3c2458\
         0ebfb4311b3487e9d6a61de9dc2842c107152158b0e75a932c38e5b8ddff10e6",
    },
];
