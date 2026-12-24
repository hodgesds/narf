// SPDX-License-Identifier: GPL-2.0-or-later AND NIST-Software
// SPDX-FileCopyrightText: NARF contributors
// SPDX-FileCopyrightText: National Institute of Standards and Technology
// Related Linux source (v7.3-rc4): crypto/testmgr.h (drbg_*_tv_template),
// crypto/testmgr.c (drbg_cavs_test).
// Linux kernel credits: see LICENSES.md.
//
// Test data: NIST CAVP DRBG test vectors (CAVS 14.3, drbgtestvectors.zip:
// drbgvectors_pr_false and drbgvectors_pr_true), NIST-developed and
// distributed under the NIST-Software terms (LICENSES/NIST-Software.txt).
//   <https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/random-number-generators>
// Modified for NARF 2026-12-15: for each driver, COUNT = 0 of the first
// parameter set with a personalization string and additional input in
// the matching file, selected and re-encoded as Rust string constants
// (`seed` is EntropyInput || Nonce; empty strings for absent fields).

//! NIST CAVP known-answer vectors for the DRBG self-tests, one per
//! driver (see `super::kat`).

use super::super::testmgr::RngVector;

// drbg_nopr_hmac_sha256: CAVP pr_false HMAC_DRBG SHA-256 COUNT 0.
pub(super) static DRBG_NOPR_HMAC_SHA256: &[RngVector] = &[RngVector {
    seed: "cdb0d9117cc6dbc9ef9dcb06a97579841d72dc18b2d46a1cb61e314012bdf416\
     d0c0d01d156016d0eb6b7e9c7c3c8da8",
    pers: "6f0fb9eab3f9ea7ab0a719bfa879bf0aaed683307fda0c6d73ce018b6e34faaa",
    reseed: "8ec6f7d5a8e2e88f43986f70b86e050d07c84b931bcf18e601c5a3eee3064c82",
    reseed_addtl: "1ab4ca9014fa98a55938316de8ba5a68c629b0741bdd058c4d70c91cda5099b3",
    addtl1: "16e2d0721b58d839a122852abd3bf2c942a31c84d82fca74211871880d7162ff",
    addtl2: "53686f042a7b087d5d2eca0d2a96de131f275ed7151189f7ca52deaa78b79fb2",
    entpr1: "",
    entpr2: "",
    out: "dda04a2ca7b8147af1548f5d086591ca4fd951a345ce52b3cd49d47e84aa31a1\
     83e31fbc42a1ff1d95afec7143c8008c97bc2a9c091df0a763848391f68cb4a3\
     66ad89857ac725a53b303ddea767be8dc5f605b1b95f6d24c9f06be65a973a08\
     9320b3cc42569dcfd4b92b62a993785b0301b3fc452445656fce22664827b88f",
}];
// drbg_nopr_hmac_sha384: CAVP pr_false HMAC_DRBG SHA-384 COUNT 0.
pub(super) static DRBG_NOPR_HMAC_SHA384: &[RngVector] = &[RngVector {
    seed: "c4868db5c46fde0a10008838b5be62c349209fded42fab461b01e11723c8242a\
     618faba54acba1e0afd4b27cbd731ed9",
    pers: "135132cf2b8a57554bdc13c68e90dc434353e4f65a4d5ca07c3e0a13c62e7265",
    reseed: "d30016b5827dc2bfe4034c6654d69775fe98432b19e3da373213d939d391f54a",
    reseed_addtl: "a0bbd02f6aa71a06d1642ca2cc7cdc5e8857e431b176bcf1ecd20f041467bd2d",
    addtl1: "93ee30a9e7a0e244aa91da62f2215c7233bdfc415740d2770780cbbad61b9ba2",
    addtl2: "36d922cacca00ae89db8f0c1cae5a47d2de8e61ae09357ca431c28a07907fce1",
    entpr1: "",
    entpr2: "",
    out: "2aac4cebed080c68ef0dcff348506eca568180f7370c020deda1a4c9050ce94d\
     4db90fd827165846d6dd6cb2031eec1634b0e7f3e0e89504e34d248e23a8fb31\
     cd32ff39a486946b2940f54c968f96cfc508cd871c84e68458ca7dccabc6dcfb\
     1e9fbef9a47caae14c5239c28686e0fc0942b0c847c9d8d987970c1c5f5f06ea\
     a8385575dacb1e925c0ed85e13edbb9922083f9bbbb79405411ff5dfe7061568\
     5df1f1e49867d0b6ed69afe8ac5e76ffab6ff3d71b4dae998faf8c7d5bc6ae4d",
}];
// drbg_nopr_hmac_sha512: CAVP pr_false HMAC_DRBG SHA-512 COUNT 0.
pub(super) static DRBG_NOPR_HMAC_SHA512: &[RngVector] = &[RngVector {
    seed: "da740cbc36057a8e282ae717fe7dfbb245e9e5d49908a0119c5dbcf0a1f2d5ab\
     46561ff612217ba3ff91baa06d4b5440",
    pers: "fc227293523ecb5b1e28c87863626627d958acc558a672b148ce19e2abd2dde4",
    reseed: "1d61d4d8a41c3254b92104fd555adae0569d1835bb52657ec7fbba0fe03579c5",
    reseed_addtl: "b9ed8e35ad018a375b61189c8d365b00507cb1b4510d21cac212356b5bbaa8b2",
    addtl1: "b7998998eaf9e5d34e64ff7f03de765b31f407899d20535573e670c1b402c26a",
    addtl2: "2089d49d63e0c4df58879d0cb1ba998e5b3d1a7786b785e7cf13ca5ea5e33cfd",
    entpr1: "",
    entpr2: "",
    out: "5b70f3e4da95264233efbab155b828d4e231b67cc92757feca407cc9615a6608\
     71cb07ad1a2e9a99412feda8ee34dc9c57fa08d3f8225b30d29887d20907d123\
     30fffd14d1697ba0756d37491b0a8814106e46c8677d49d9157109c402ad0c24\
     7a2f50cd5d99e538c850b906937a05dbb8888d984bc77f6ca00b0e3bc97b16d6\
     d25814a54aa12143afddd8b2263690565d545f4137e593bb3ca88a37b0aadf79\
     726b95c61906257e6dc47acd5b6b7e4b534243b13c16ad5a0a1163c0099fce43\
     f428cd27c3e6463cf5e9a9621f4b3d0b3d4654316f4707675df39278d5783823\
     049477dcce8c57fdbd576711c91301e9bd6bb0d3e72dc46d480ed8f61fd63811",
}];
// drbg_nopr_sha256: CAVP pr_false Hash_DRBG SHA-256 COUNT 0.
pub(super) static DRBG_NOPR_SHA256: &[RngVector] = &[RngVector {
    seed: "6c623aea73bc8a59e28c6cd9c7c7ec8ca2e75190bd5dcae5978cf0c199c23f4f\
     e55db067a0ed537e66886b7cda02f772",
    pers: "1e59d798810083d1ff848e90b25c9927e3dfb55a0888b0339566a9f9ca7542dc",
    reseed: "9ab40164744c7d00c78b4196f6f917ec33d70030a0812cd4606c5a25387568a9",
    reseed_addtl: "4e8bead7cbba7a7bc9ae1e1617222c4139661347599950e7225d1e2faa5d57f5",
    addtl1: "dcb22a5d9f149858636f3ede2253e419816fb7b1103194451ed6a573a8fe6271",
    addtl2: "8f9d5c78cdabc32e71ac3b3c49239caddf96053250f4fd92056efbd0be487d36",
    entpr1: "",
    entpr2: "",
    out: "6e98a3b1f686f6ffa79355c9d8a5ab7f93312159d52659a2298315f10007c71a\
     dabc0b5ccb4164c0949fbdb221b43acdb62bed3099596f2d7bd5d0048173dd23\
     60a543b234ab61a441ddb9299af84ca45c6e618fd521366dbf509d4ec06174da\
     924361d642b107e5564ac1b32340dd2f3158bf4c00bcb4dcf12c6d67af4b74ee",
}];
// drbg_nopr_sha384: CAVP pr_false Hash_DRBG SHA-384 COUNT 0.
pub(super) static DRBG_NOPR_SHA384: &[RngVector] = &[RngVector {
    seed: "f411e1feeccf01c0d4bde61ca2384a2640b41e383a055b374e0acfa8170c2f28\
     7cf75b960dcd0a0a9d2a4e7e8d5e47d3",
    pers: "25d6dfee3e74d3b6a9f459094203fc76e0e589fa879cc445008c80e3736fc0a9",
    reseed: "d222df563773906b875d55dc1aef90337ff59fc3ca5ed0af5e46d306d630c7e3",
    reseed_addtl: "07a576624662253737789e543734d7c35ded8d74a3b53919b1c28c21a2b5ebc5",
    addtl1: "2561c8591281f0682d3811387d0cdc16c137edfcc9527134212701f73550c572",
    addtl2: "870441d9435f2cbf16f1168f50e32d9b8811be7adc10a5070c5eb993372c5732",
    entpr1: "",
    entpr2: "",
    out: "9107af002a8bc3e0f0394eb0db3a801ca73844db0600873d1d576ccfbdd88dfc\
     3eaa101e52e4c4ad9958d9d0e5f1eb555cd0d93ad2745a1302dfead60c42ef28\
     e7211740b1dc694fdf72dd066d1d66a58aceeb9a8c6a9c67a75326f97b742b85\
     e7abdc853b01bd799bb9f3e8e6b5f2a41919543b17c0da4e4e25f04e1c2859a5\
     6466689ab85c46cb9f593abff0f058f7d26f2c09e379e5e0b6e123f24fb9bcfb\
     a9a468dcb38a9577d63251d20f09b8d2b4dad74fb52e1e8dbdde6e0436563d66",
}];
// drbg_nopr_sha512: CAVP pr_false Hash_DRBG SHA-512 COUNT 0.
pub(super) static DRBG_NOPR_SHA512: &[RngVector] = &[RngVector {
    seed: "4b23595b0a3640cfabb0ec34df6a613308b0448488a5d9ff99da4278e072eb34\
     8e696bffd9ca3a71d2e2f05e600c8364",
    pers: "010ba93ea68a3d4a200e5145859e299c5b5349b7645fb5bbcad687aba7d67313",
    reseed: "04de4babdbe143bde99aa4452f9aa43b0a164eb927555c0496aa0fc9328a521c",
    reseed_addtl: "2b0c7c3efb36b71b917a44086d168313675b426b17c5ab3d0eb6af753f6040e0",
    addtl1: "d0b7d1d12ab15d3bba8f4eba07fee0974838962b247be480683b8e3d4a91033a",
    addtl2: "66c78ca12e45bdca003b49cb6440b977dd85b167e7c803890ed1a73666eaa869",
    entpr1: "",
    entpr2: "",
    out: "4008cbd8281dc82fd6c368f650ef2609bb771e80c63d478a77fa938248dcbb8b\
     79e54ead0265f6ff1ebfafe4e387c6e27df9f03e4a5225e86a4436e56ebf03b3\
     be2cfbcb49c89c92ec1dfa5ee445dd4f6f64e02a2423a0b18ebd02eec52f5cc2\
     1bc3565e796b3ded6552f1b5a574a201c3b11018222806f9618d23d77fd02db8\
     79cf87fe24ed7ba11b3b108b559633db1f95c5121b28011aa4dd20399bd4978e\
     1f8b8880c333a47ff1750679bf28d329347b26d347aae90ee562ae8029579cbe\
     0336e066d6b8ba5e0169fec804c30189a4434c1bf8a5b0a249951d3d89554da3\
     8ff0751b8b1fef9ae18a0aa2bc477736d199a06f61d400039a4cc03869bb10ca",
}];
// drbg_nopr_ctr_aes128: CAVP pr_false CTR_DRBG AES-128 use df COUNT 0.
pub(super) static DRBG_NOPR_CTR_AES128: &[RngVector] = &[RngVector {
    seed: "e14ed7064a97814dd326b9a05bc44543876240c1f7de3dba",
    pers: "26ccf56848a048721d0aad87d6fc65f0",
    reseed: "7ec4ac660fa0bbfa66ac3802e511901f",
    reseed_addtl: "8835d28e7f85a4e95087bdd1bb7ad57e",
    addtl1: "2a9bd50bbb20fefe24649f5f80eede66",
    addtl2: "f7ce3d5c6c381e56b25410c6909c1074",
    entpr1: "",
    entpr2: "",
    out: "d2f3130d309bed1da65545b9d793e035fd2564303d1fdcfb6c7fee019500d9f5\
     d434fab2d3c8d15e39a25f965aaa804c7141407e90c4a86a6c8d303ce83bfb34",
}];
// drbg_nopr_ctr_aes192: CAVP pr_false CTR_DRBG AES-192 use df COUNT 0.
pub(super) static DRBG_NOPR_CTR_AES192: &[RngVector] = &[RngVector {
    seed: "c4b1e6a99587eacd7ec8517f40f9433ca432cea8686433f0d03a29e548e58ca7\
     cbf0ac707b1464e3",
    pers: "0daaead21779b2a428d2b7fb12d9ab8316899edbe26b5460de1549c99e4781c9",
    reseed: "2229144c1b4efb79ab5fe079cda26bc33acbb2a0a87f642c",
    reseed_addtl: "f116a683ca485fda846a598b8d9b079e78c2828286ad530bf01f693cc8af9f84",
    addtl1: "7c89de353298935bd26aa18517355313df0630da5f45ea0240e809179363080b",
    addtl2: "e978b8fe56afc908bed129a46d57a8698d66034d4dbcc7aba3a33d5796fb7559",
    entpr1: "",
    entpr2: "",
    out: "8ce7e9589c2975fd6989a450aa65da9114e515777c97351da037ccb72d4987eb\
     69c680411724ed602e6ac76cd2d085725616c92777a4664d43a59c3ae9946134",
}];
// drbg_nopr_ctr_aes256: CAVP pr_false CTR_DRBG AES-256 use df COUNT 0.
pub(super) static DRBG_NOPR_CTR_AES256: &[RngVector] = &[RngVector {
    seed: "174b46250051a9e3d80c56ae7163dafe7e54481a56cafd3b8625f99bbb29c442\
     98ffd99c466e0e94a45da7e0e82dbc6b",
    pers: "7095268e99938b3e042734b9176c9aa051f00a5f8d2a89ada214b89beef18ebf",
    reseed: "e88be1967c5503f65d23867bbc891bd679db03b4878663f6c877592df25f0d9a",
    reseed_addtl: "cdf6ad549e45b6aa5cd67d024931c33cd133d52d5ae500c3015020beb30da063",
    addtl1: "c7228e90c62f896a09e11684530102f926ec90a3255f6c21b857883c75800143",
    addtl2: "76a94f224178fe4cbf9e2b8acc53c9dc3e50bb613aac8936601453cda3293b17",
    entpr1: "",
    entpr2: "",
    out: "1a6d8dbd642076d13916e5e23038b60b26061f13dd4e006277e0268698ffb2c8\
     7e453bae1251631ac90c701a9849d933995e8b0221fe9aca1985c546c2079027",
}];
// drbg_pr_hmac_sha256: CAVP pr_true HMAC_DRBG SHA-256 COUNT 0.
pub(super) static DRBG_PR_HMAC_SHA256: &[RngVector] = &[RngVector {
    seed: "4294671d493dc085b5184607d7de2ff2b6aceb734a1b026f6cfee7c5a90f03da\
     d071544e599235d5eb38b64b551d2a6e",
    pers: "63bc769ae1d95a98bde870e4db7776297041d37c8a5c688d4e024b78d83f4d78",
    reseed: "",
    reseed_addtl: "",
    addtl1: "28848becd3f47696f124f4b14853a456156f69be583a7d4682cff8d44b39e1d3",
    addtl2: "8bfce0b7132661c3cd78175d83926f643e36f7608eec2c5dac3ddcbacc8c2182",
    entpr1: "db9b4790b62336fbb9a684b82947065393eeef8f57bd2477141ad17e776dac34",
    entpr2: "4a9abe80f6f522f29878bedf8245b27940a76471006fb4a4110beb4decb6c341",
    out: "e580dc969194b2b18a97478aef9d1a72390aff14562747bf080d741527a6655c\
     e7fc135325b457483a9f9c70f91165a811cf4524b50d51199a0df3bd60d12aba\
     c27d0bf6618e6b114e05420352e23f3603dfe8a225dc19b3d1fff1dc245dc6b1\
     df24c741744bec3f9437dbbf222df84881a457a589e7815ef132f686b760f012",
}];
// drbg_pr_hmac_sha384: CAVP pr_true HMAC_DRBG SHA-384 COUNT 0.
pub(super) static DRBG_PR_HMAC_SHA384: &[RngVector] = &[RngVector {
    seed: "8b285ce6b4da70c83fd72aab1b4be62101bf9b29e168726ea2f670aab0deaefc\
     5da3404c494c6019ea33679e37cec308",
    pers: "723c0f287db4af285c195cebb1104a106f22e8b243fdcd0566228ab5f227a9e3",
    reseed: "",
    reseed_addtl: "",
    addtl1: "881a1874c800db068b5913d195058d0726458de3782ff530af1a761f9628547f",
    addtl2: "0c27cf271bd7931d187ec6f56038519674468fa2e7e6f994904c9f1afa346939",
    entpr1: "dab13e0cb060f66c1c83fc6fba46477d1a3c802edd7594db0b297dedb9ccbc80",
    entpr2: "0c817f05658fb9b4c99938ae2140160c4a16d548634a353bc285cb38d0e93243",
    out: "51e042dd56a193908c9018c25f1c1a8b5e2734b055c3b7fde6a8ba9ec2b95934\
     9df29295abb0a24b4715f98d31de0a369e6262c2b2cd49c5462b7ae284e921f5\
     ad2ec013edc1611343c228683f4170f34a75854b1b656d226e294172d488c10a\
     415f09dee70984b9c49e8d36863192301d1762145e0d9e94e99bd30ce8490438\
     ed050f418cf4ba0b07fe90a82d1ccf38578d99edf0518c4a758a199db4d3533c\
     4dbc55b1da19840b8f365a574aa01647819032dc0ad641388c2093ebd4ab5d99",
}];
// drbg_pr_hmac_sha512: CAVP pr_true HMAC_DRBG SHA-512 COUNT 0.
pub(super) static DRBG_PR_HMAC_SHA512: &[RngVector] = &[RngVector {
    seed: "3aca6b55561521007c9ece085e9a6635e346fa804335d6ad42ebd6814c017fa8\
     aa7fd3c3dd5d03d9b8efc7f70574581f",
    pers: "4bc9a485ec840d377ae4504aa1df41e444c4231687f3d7851c26c275bc687463",
    reseed: "",
    reseed_addtl: "",
    addtl1: "b39c43539fdc24343085cbb65b8d36c54732476d781104c355c391a951313a30",
    addtl2: "b6850edd4622675ef5a507eab911e249d63fcf62f330cc8a16bb2ccc5858de5d",
    entpr1: "4cc19fae5a456f8a53a656d23a0b665d6ddf7f43020a5febbb552714e447565d",
    entpr2: "637386b3ab33f78fd9751c7b7e67e1e15f6e50ddc548a1eb5813f6d0d48381bf",
    out: "546664042bef33064da28a5718f2c2e5f72d7725e3fbe87ad2ee90fbfe6c114e\
     d36440fbbccf29698b4360bc4ad74650de13825838106adc53002bc389ee9006\
     91649b972f3187b84d05cecc8fd034497dd99c6c997d1914b4ef838d84abf23f\
     ae7f3ac9efdcdc04c003ac642c5126b00f9f24bf1431a4f19ef0b5f3d230aab3\
     fdf091ba31b7ddcacdf2566f2cfab30f55b3123e733829b697b7c8b248420ab9\
     8ba6f11b017175256368e8d8361102c9e6d57386becbeabda092dd57aec65bc2\
     0ebee78eea7294571e168c454066d256b81bb8b7bb469207a18ebedbb4348fbe\
     97a4d86d2bd095c41f6de59aa0800e131e98181886a2633cdcc550914d83b327",
}];
// drbg_pr_sha256: CAVP pr_true Hash_DRBG SHA-256 COUNT 0.
pub(super) static DRBG_PR_SHA256: &[RngVector] = &[RngVector {
    seed: "29e1a42709b7e84dbe50788fbad8cb609c127eec3262636a513fd9059fb8bae4\
     f3a521f28dffbd97574c405b69b636ad",
    pers: "c99a1147d8db401f4fcf763867296758e26404a30a4a9fa496a717f21f5d749b",
    reseed: "",
    reseed_addtl: "",
    addtl1: "17254ea392aead0dc94992d867813497d3fd6dc7669667150afe6c28a2b89946",
    addtl2: "157dde59ceb2c662c8665fbe623ec75873fd0c5ccce79a9f5b7098ec8ed77b67",
    entpr1: "d5266c01e10d72dd7e8a3bf717cccb8f643ca233314e3e74f106f46b090e5c73",
    entpr2: "c7e5f03d26bdf9553338e64ba64ce5b5751b04f9c69992221495f2227b9799d0",
    out: "e304de9ffd885cf917ead78f05939b8cf54709fc2d0c799a98b5434863372044\
     77b1060bceae2a22f7ff42b6cb4b4bc0610ae2b67558a7c54b65e45bb9f1a869\
     81b74705b48cdbf7d8decf87868267bd948e9394aa4357f8dbbf30612a0eb5b1\
     31884c220e442d36778e8d74091d8a27c070fe690469e07f3aabeef7c629bfab",
}];
// drbg_pr_sha384: CAVP pr_true Hash_DRBG SHA-384 COUNT 0.
pub(super) static DRBG_PR_SHA384: &[RngVector] = &[RngVector {
    seed: "a815bbc88d6b648b1ddeee942128ea18ffc38352264cdfdb37faa49270574076\
     ed51cfdc770d5d087a5ddade3da7d7ea",
    pers: "50d90f28a1990153a7d6f6a6e2d73e92e39f52334cce0f263de930bed2ed5eff",
    reseed: "",
    reseed_addtl: "",
    addtl1: "0cb512d86eb264e4fa41443c39f45a8559a6f00660d803c5fce829f37c32876c",
    addtl2: "7f8db62b3ea5c975ef384b1561b14cbe107e7a1f241219b332b8069b8b670956",
    entpr1: "5ba23c9b62921bbd3126ac8a93a76af7d825f2084606fc824d0297cc35a2f6c1",
    entpr2: "88156a8048c6c0abe2f5bb8ad04480ac8a51b1653de656f8d71a3f02f0361561",
    out: "2fe435bbe43330b941ca0c1158fa85b5613461409202f100123825bdb135ea1f\
     bd8615783d8f2736d344d519a7a71df7deb1c561245347858d624fdfac014cf0\
     9a8dccba52fb8c0bc04a5952d8839749e5420b072cce9f83fd5cfb256171e753\
     cd46b3b17d66860cb45e3426e8f573b4a18fbf3ab816092cae265ed9d8f46f49\
     650987786bbbbd29cecce0f9520e05d2ff98becdbb759f8be96047d7c46b6886\
     f609c9a55f99637032e489e3c1e1748101023be7d0b51f2b7d6c1d7b47dfdf97",
}];
// drbg_pr_sha512: CAVP pr_true Hash_DRBG SHA-512 COUNT 0.
pub(super) static DRBG_PR_SHA512: &[RngVector] = &[RngVector {
    seed: "0cfbae94684321e071e66da09e0410128b7a14ff1692014c98fac7f384e8362f\
     3a217aec700c191b05e4a11803d5f651",
    pers: "e638d92f217337982258337ae63c3b07b30fc5668e8c123ee0e530fc0187f251",
    reseed: "",
    reseed_addtl: "",
    addtl1: "30580498cac41c4a514dd913131dd0ef932dfc246710ffb09b33c952fe5e7e69",
    addtl2: "ce49a8abe2d1b66582eb54c66022fc856324cfd8c9504077b063f3d58e832fa3",
    entpr1: "fa65a1561e9699272c147531b29015053ea0e504c1978cc791fd75eaff51c005",
    entpr2: "7cb7d7de34f568cd8e5808226db8f414f1da556cf00796dc12ecdd8ad049b1c3",
    out: "174df659adf93390e0543d04a55d1c23ef5faf8b1a49d36b6010a0ebdd2f77b3\
     5b5a8cf942236619a4304b5c0eaad098ca977a219f2c327f49b5ee4d2a29f48e\
     c91623ce288930b8fe9092ff8ce4aee8e90f6ae9cbf8514d1636f8bda841b49a\
     a3043605e49581c42f2e54a3b9f1dbe51e78996314df8e3cb43687721d1c660b\
     37f118331dcf8b0acec110489741df45f2cd5c2aa2a989cd3635fb52ec156b85\
     5307e30e34092eff182886470ee9ce0df25c54ddcfe1ca1ae713a2063dc16274\
     fb36dd957a3a3fcc80d2a0e908e0e43cd0d55e4241afc3ebf6f36248528f0dcf\
     a780aa417f3dabdb7be6622c0c8c8df5973392c913c777454c393587e050afdf",
}];
// drbg_pr_ctr_aes128: CAVP pr_true CTR_DRBG AES-128 use df COUNT 0.
pub(super) static DRBG_PR_CTR_AES128: &[RngVector] = &[RngVector {
    seed: "92898f31fa1cff6d182f260643dff818c2a4d972c3b9b697",
    pers: "ea65ee60264e7eb60e8268c4373c5c0b",
    reseed: "",
    reseed_addtl: "",
    addtl1: "1a40fae3cc6c7ca0f8daba59236dad1d",
    addtl2: "9f72766cc746e5ed2e532012bc59318c",
    entpr1: "20728a06f86f8dd441e272b7c42ce810",
    entpr2: "3db0f094f305503317863e2208f7a501",
    out: "5a3539870f4d22a40924ee71c96fac720ad6f08882d0832873ec3f93d8ab4523\
     f07eac45145e939fb1d676433db6e80888f6da89087742fe1af43fc423c51f68",
}];
// drbg_pr_ctr_aes192: CAVP pr_true CTR_DRBG AES-192 use df COUNT 0.
pub(super) static DRBG_PR_CTR_AES192: &[RngVector] = &[RngVector {
    seed: "7938975762fd99ad038ba9e38f3eee4df239d897ce96ea01e1fe2bdebaa81a17\
     5d92e6ffaeb5991c",
    pers: "8272d8106d76d0ebcc22dd0adc7f4b7ec93268d01a1619fef033071c414a1b4a",
    reseed: "",
    reseed_addtl: "",
    addtl1: "0f8006443beaeba5de4a02b4d8ebca115073328b88de74ec4d0060509f5c4305",
    addtl2: "2bafaa038d8eadf0181256d6e0baba7564307a196c00e8938f9b1cea9600dec9",
    entpr1: "adfbf7b516ad09f19c6a00c14f0f1afffca2b72487048657",
    entpr2: "3679442d0fc46a1a48250a99ecc113c872a8583298cda4b5",
    out: "1f5760e9de0f892877522f896341a15445ffeb8d5d5873c6d5a00541779d9f4e\
     4f2706afee4e00f0f68cde67a022b38f7b63fa27123c0ca730eab02b7b056d18",
}];
// drbg_pr_ctr_aes256: CAVP pr_true CTR_DRBG AES-256 use df COUNT 0.
pub(super) static DRBG_PR_CTR_AES256: &[RngVector] = &[RngVector {
    seed: "534346a3e0baa65d7a51871b6d633a6f1efa9ff55dfde3212c95029adf2387d9\
     0cbe99821509975d824fd826c47d2abc",
    pers: "020d7340569e68d992e6e8ddfbead9f993c74d971e4339fe91074f87e9d7d777",
    reseed: "",
    reseed_addtl: "",
    addtl1: "f41040eff2a7010287c2a76d7867a66e61299be1e1247a6b22a64b829ada8624",
    addtl2: "94efe68e2185646a17bb8a83268142a7b7a02786c1ee90ab8f7399ccf543de26",
    entpr1: "286091709d2e91bfef6654b8449d5e5564b6c2fe1f3e4e6e59fe776461bfb0dc",
    entpr2: "e68e127b2e5b9d6539c26f7e78bec13314e37febdb7105d1d65f0bde23c87d38",
    out: "da6389d151e3b2b332fbcc02b2cc5af4f69835e9fbbe19130f91cbf30a3c2458\
     0ebfb4311b3487e9d6a61de9dc2842c107152158b0e75a932c38e5b8ddff10e6",
}];
