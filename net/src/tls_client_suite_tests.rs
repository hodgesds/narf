// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): none; Linux has no in-kernel TLS 1.3
// handshake (net/tls/ is the record layer for a userspace handshake).
// Linux kernel credits: see LICENSES.md.

//! TLS 1.3 handshakes with each cipher suite, on the crypto API
//! (group `net/tls`).
//!
//! The fixtures are NARF's own. The server side of each handshake was
//! computed outside the tree with a Python `cryptography` (OpenSSL 3.5)
//! script written from RFC 8446 §4 and §7, deterministic ECDSA (RFC 6979)
//! for the certificate and CertificateVerify, against the RFC 8448
//! §3 ClientHello the client sends with the RFC 8448 random and key
//! share: a ServerHello selecting the suite with a fixed X25519 key, one
//! record carrying EncryptedExtensions, a self-signed P-256 certificate
//! (pinned as the root), an `ecdsa_secp256r1_sha256` CertificateVerify
//! and Finished, then one application-data record and `close_notify`.
//! The client must finish the handshake and emit the Finished,
//! application-data and `close_notify` records the generator computed,
//! byte for byte: every suite's key schedule (SHA-256 or SHA-384 HKDF),
//! AEAD (`gcm(aes)` with 128- and 256-bit keys,
//! `rfc7539(chacha20,poly1305)`) and the ECDSA check run through the
//! crypto API. A corrupted record and an unoffered suite are refused.
//!
//! References (public-only): RFC 8446, RFC 8448 §3.

use alloc::boxed::Box;
use alloc::vec::Vec;

use narf_crypto::api::alloc_hash;
use narf_kernel_test::{kernel_test_in, TestResult};

use crate::tls_client::{
    derive_secret, hkdf_expand_label, traffic_keys, Cipher, ClientConfig, SliceTransport,
    TlsClient, TlsError,
};
use crate::tls_crypto::{self, Curve, PubKey, SigAlgorithm, SigError, SigHash, SuiteHash};
use crate::tls_x509::{parse_certificate, RootStore, Spki};

fn hex(s: &str) -> Vec<u8> {
    let d = |c: u8| match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => 0,
    };
    let b: Vec<u8> = s.bytes().filter(|c| !c.is_ascii_whitespace()).collect();
    b.chunks_exact(2)
        .map(|p| (d(p[0]) << 4) | d(p[1]))
        .collect()
}

/// RFC 8448 §3 ClientHello inputs (as `tls_client_tests`).
const CLIENT_RANDOM: &str = "cb34ecb1e78163ba1c38c6dacb196a6dffa21a8d9912ec18a2ef6283024dece7";
const CLIENT_PRIV: &str = "49af42ba7f7994852d713ef2784bcbcaa7911de26adc5642cb634540e7ea5005";
const CLIENT_HELLO_RECORD: &str = "16030100c4010000c00303cb34ecb1e78163ba1c38c6dacb196a6dff\
    a21a8d9912ec18a2ef6283024dece7000006130113031302010000910000000b0009000006736572766572\
    ff01000100000a00140012001d0017001800190100010101020103010400230000003300260024001d00\
    2099381de560e4bd43d23d8e435a7dbafeb3c06e51c13cae4d5413691e529aaf2c002b0003020304000d0020\
    001e040305030603020308040805080604010501060102010402050206020202002d00020101001c0002\
    4001";
/// 2020-01-01T00:00:00Z, inside the fixture certificate's validity.
const NOW: u64 = 1_577_836_800;

/// Self-signed P-256 server certificate (CN/SAN `server`, 2019-2040).
const SUITE_CERT_DER: &str = "308201283081cfa00302010202044e415246300a06082a8648ce3d0403023011310f300d06035504030c067365727665\
    72301e170d3139303130313030303030305a170d3430303130313030303030305a3011310f300d06035504030c067365\
    727665723059301306072a8648ce3d020106082a8648ce3d0301070342000446f8cf0b261724d6613b76a5ca6ddc767b\
    00cf6d201438708b8ecb47bf2be74f45688a26673a17723188cd35b4b69748f54d508ad660586bf04d169400d31e02a3\
    15301330110603551d11040a30088206736572766572300a06082a8648ce3d040302034800304502210089d876f4f137\
    a417732d45f1fe505cd8f591517d1da04c7f0d43c4f1c2cfeb9b02205560505ed16df6f9a60bd4236f754268d327546f\
    4ceb2eace7e6bbbd305638e8";

/// Suite 1301: ServerHello record.
const AES128_SH: &str = "160303005a0200005603031ae500749424125456a0e8352ebb7696113fc4bc7383c38e6f825ca1e3ebd66d0013010000\
    2e00330024001d00206e912d0359d47ceebb0eb3de3797fbf2ea45ad7177c1e6f447a565d20870b160002b00020304";

/// Suite 1301: Server flight record (EE, Certificate, CertificateVerify, Finished).
const AES128_FLIGHT: &str = "17030301c2a4fc9a8278c7bac4bf4efe30c17b9ce1b8d2fb139c88dd702adea86f4ba1d2ffbb4450bb92dd1b61a47956\
    df37437feba90218cca2c722ea1ea3de49661487df8e96665d1e5d110eb33eae163febe5ca7471c54aa3ac81afadf641\
    046c872a7893d216e642de959dd5df313182e9803219e3ca052f87b15c82bd966ca2e169592e33994dff743f4b9ee63c\
    34ac2990679fead9b6d24959e5a008824a0a5d99838d25cd7b02243c3be64b20d49069adcb781fcd0efd7512d5dbb7fd\
    4150a462aa57f2a553b7270df8dd1accd851571dab2ed3f1274b8a7e108a472eed1debc180676ec503d89325ef669715\
    6b840223f4859d00add9e258a8c75f4b9f5693cffc91d5c2942365030d742f4e13cabe78cee523b1bc0575f74cea9502\
    0eaa953f51553a0083021646e7d41da5f0d896264523279d0540b49748a84945800b8d93db5c150f0f6478e2bfddc0ce\
    ff9008713a35378ee1b845acabf5288316934f83ef0d6c0ae1fac34b853237bb81998976c69f857c10130703c2f601bd\
    46f4becee3527f172be852cc51c1fdaa7b929955a587a90105d1974c7cc3dc83213e8cf1e296bac9c9be6f24ac9f9a19\
    2a808bdc188cc5efe1ee7ebe03150de410b182628c0c96";

/// Suite 1301: Server application-data record.
const AES128_SERVER_APP: &str = "170303003990306d8922c6384f875e9c1bfa3275ccee3504f9633d649b48db49f051bb3269ebe14fab36f2143a8d579b\
    c092083007328cebfe2ba0d90f11";

/// Suite 1301: Server close_notify record.
const AES128_SERVER_CLOSE: &str = "17030300137e70d72364b6d0cc9ba68fd7a9b7d54bfc1164";

/// Suite 1301: Expected client Finished record.
const AES128_CLIENT_FINISHED: &str = "1703030035b4196e7ba237adc320b386f1a7291f05423d839b6d6dba97e3a7805210190dabd9c99f541aa963f4739e05\
    5870f1df0112df701c62";

/// Suite 1301: Expected client application-data record.
const AES128_CLIENT_APP: &str = "17030300393bedf906b3010cf198e17a77760e06c691058a39780c55a86f2c43bd8823487023154d9038653ff5d24d3b\
    b3d8f890d5e866d66dfe788ba866";

/// Suite 1301: Expected client close_notify record.
const AES128_CLIENT_CLOSE: &str = "170303001369b1fc67860010c15403c943235ec1d0ed7941";

/// Suite 1301: the application payload.
const AES128_PAYLOAD: &[u8] = b"NARF TLS 1.3 suite 1301 application data";

/// Suite 1302: ServerHello record.
const AES256_SH: &str = "160303005a0200005603030347272a46f882bcfe03e34568c341a54982d753e9b8c682854d0c47178dbc770013020000\
    2e00330024001d0020e7cb0fc61a4ac44c2e97883031da8aae05257ccde86f2ed711f2e710f5aaf31d002b00020304";

/// Suite 1302: Server flight record (EE, Certificate, CertificateVerify, Finished).
const AES256_FLIGHT: &str = "17030301d29778d72611ae48b084bb7fc7438458f22fa81e496bc516481a99120ae34f67597bfcce4851fce8c6ec11d1\
    38f83c1cb7d82c7756c2967978ad0e6f5d0e6491d87dfc9eb094dd0e7091a02d2e0614858818292d3167f9f6efe0db2e\
    f02862360ddcd0e9e97c02085161c8beff9f4ccf1f260186d3d666e8ad5a5f3c6db397b32457149a505461538971c878\
    a3003af7336aa28ca02ee9968eae18cd4c15905ac0c3c6322d13447cb0ed185d5ea0f6577fc41e299d5e284e0246f234\
    e8356a9bbfe95ce3a1da65a45f90b1ce51be3dcc2376d1443ebac2e91a2d45855baddc9d9a5b243a6e061fe68e6bb8fd\
    c9daa2ba2436729eec7870eced9c6bfb97f36d928d2cd0a0f7d5e7630490ce7b85f655dfa94f15f206ed56e4014ce52e\
    64059dd9e782c224550d2ab96ccf6b49b9e05d865226d222a584086c63ae832d36ac2f28ef33cef55c501fcb58b8db63\
    907c55fca3d5d23f03942d626670c371aa7b3ffb2658512bde95f94a311c1fcdd772615e8625870a6c806df406161e35\
    61e97d844d6cb38e0bb9801c0aeebff9b315e7693ec2e182f29cdd166fe8cc5ac451842a7ce8d285ebffb7df25022597\
    83e1ac7b15da522da3d8ab6cc06060aa5404d1d67542eed35ddbf18a3d32a75d1b31dae7e10380";

/// Suite 1302: Server application-data record.
const AES256_SERVER_APP: &str = "170303003976550cba8e17ec60b728cd0047112ca6d087c7b30c1fd943a5447547ef514887728ca269c470e0ccda2625\
    08f27c54a8891c4265d7798877dd";

/// Suite 1302: Server close_notify record.
const AES256_SERVER_CLOSE: &str = "17030300136cb5c96a474e7032b4d65f8181a6b0cbdff7b7";

/// Suite 1302: Expected client Finished record.
const AES256_CLIENT_FINISHED: &str = "1703030045fc9ab759de46dd3086d9a2500172c27a497ad4417ce1b0b55facbd96ab4d2883c4d91b3dfe0d1e48a04ba1\
    daca751d968f950ac28a38c31b6054b60f01c9f91000b40e9a7d";

/// Suite 1302: Expected client application-data record.
const AES256_CLIENT_APP: &str = "17030300393c804056079c3416db24f608f8cf80311edcbf097ec0e65616724437d1a3bc441a0cba8ac4e465b63d5543\
    85570780038071786df75665b36d";

/// Suite 1302: Expected client close_notify record.
const AES256_CLIENT_CLOSE: &str = "17030300138f8a877af35c89ccb2269740aad4266e23a48e";

/// Suite 1302: the application payload.
const AES256_PAYLOAD: &[u8] = b"NARF TLS 1.3 suite 1302 application data";

/// Suite 1303: ServerHello record.
const CHACHA_SH: &str = "160303005a020000560303330b9efc744919e6438d83e9cfc611ea41bcb240570e6e571ff7e7ee78fcfbc20013030000\
    2e00330024001d00209cbaef944ab8c8c3a9722250d04304edb2ee2fec7bb17a25af309812b0b8d552002b00020304";

/// Suite 1303: Server flight record (EE, Certificate, CertificateVerify, Finished).
const CHACHA_FLIGHT: &str = "17030301c3af5e35c9daa6958e65638d73a8aee47fac3101aeda8262941dcc9cadd686ae59c3489a8f4ce8a99e576a9f\
    12e9b94a6c0a595bfae130f46110805a576279c417f5de86d7571280093bc40e3fab1f0b5baf2286ee68702c29ce6351\
    be3eda109095067824a3843064fd3609f93256d9f7e0cd686bfbe8c1c9226ca15ae76ea073adccb2e2d6dcada27c7ee5\
    1d707c61e33dc048e4769d9868bca2d0d439594973ddb413d18fc95ed8120418d62314c8feeb59242e876b5d149ac09b\
    33b4e4d15478e0caa68f84d4cfb08fc411b698741fac473215b3732d73ad3e03b8acf88d2fc598eac0b299ff213e52ae\
    37fadc85d2669359f42c8cf600cfe713b9a3a381ad6b36579770c8a7f7238fa4240043be96d662017ec4a5c71bcb7e93\
    842a94269ab705cf8599b656abf06123c907ce511872a3131fc4edae7b49a65f12836e4e581e629970b41767f2551a5a\
    5c6b904e49bff535017feabfdbcfab4f7a6618d192a939529fbca5b4eb2856eca9644ec94724163fcb6d05f3370cabc6\
    29e983488418dd09cedb35975e856344e430c17c0b0e4194e1f3fe12650f22839c2b005be04a032cddd5170988a14dd0\
    9415884f88ec9d72918c2a7ff8df51c3bb4b47ab43c92fbd";

/// Suite 1303: Server application-data record.
const CHACHA_SERVER_APP: &str = "1703030039f2dc8f29e53ca42bf3a25f7198ecf50525818257f9ee2a1b58a871f66b1e8dad14716976ee1efe3f98155b\
    a154c97b8c3f8581b84521dd10f3";

/// Suite 1303: Server close_notify record.
const CHACHA_SERVER_CLOSE: &str = "170303001338e131a9430d39a4fde7a1cea04cdac595ac2f";

/// Suite 1303: Expected client Finished record.
const CHACHA_CLIENT_FINISHED: &str = "1703030035be29cffe27754459bb0875c650849920bb2a0f57f3a7796c4ced855cb01fd7bfee40f446bb5935d196911c\
    622097ebf936ab66c981";

/// Suite 1303: Expected client application-data record.
const CHACHA_CLIENT_APP: &str = "1703030039094346a8a7fce664c74de9e8cc8ae767a6bcb2dbbad2cfd70c998107c8a3b6e51db74d98a7827a8c0e150d\
    0f930571f693a4beeb28240e5d27";

/// Suite 1303: Expected client close_notify record.
const CHACHA_CLIENT_CLOSE: &str = "170303001366c558fed0ee26de89d1617efbbc954f8b8f9d";

/// Suite 1303: the application payload.
const CHACHA_PAYLOAD: &[u8] = b"NARF TLS 1.3 suite 1303 application data";

fn arr32(s: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    let v = hex(s);
    if v.len() == 32 {
        out.copy_from_slice(&v);
    }
    out
}

/// The RFC 8448 extension set (`tls_client_tests::rfc_config`), the
/// suites offered as 1301, 1303, 1302.
fn suite_config<'a>(roots: &'a RootStore<'a>) -> ClientConfig<'a> {
    let mut config = ClientConfig::new(roots, NOW);
    config.server_name = Some("server");
    config.verify_hostname = true;
    config.client_random = Some(arr32(CLIENT_RANDOM));
    config.ephemeral_private = Some(arr32(CLIENT_PRIV));
    config.offered_suites = &[0x1301, 0x1303, 0x1302];
    config.offered_groups = &[
        0x001d, 0x0017, 0x0018, 0x0019, 0x0100, 0x0101, 0x0102, 0x0103, 0x0104,
    ];
    config.offered_sig_algs = &[
        0x0403, 0x0503, 0x0603, 0x0203, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0201,
        0x0402, 0x0502, 0x0602, 0x0202,
    ];
    config.offer_psk_modes = true;
    config.record_size_limit = Some(0x4001);
    config.offer_renegotiation_info = true;
    config.offer_session_ticket = true;
    config
}

fn suite_store() -> RootStore<'static> {
    let mut store = RootStore::new();
    // An unparsable certificate leaves the store empty: the handshake
    // then fails the test with unknown_ca instead of panicking.
    let _ = store.add_root_der(Box::leak(hex(SUITE_CERT_DER).into_boxed_slice()));
    store
}

struct Fixture {
    cipher: Cipher,
    sh: &'static str,
    flight: &'static str,
    server_app: &'static str,
    server_close: &'static str,
    client_finished: &'static str,
    client_app: &'static str,
    client_close: &'static str,
    payload: &'static [u8],
}

const FIXTURES: &[Fixture] = &[
    Fixture {
        cipher: Cipher::Aes128Gcm,
        sh: AES128_SH,
        flight: AES128_FLIGHT,
        server_app: AES128_SERVER_APP,
        server_close: AES128_SERVER_CLOSE,
        client_finished: AES128_CLIENT_FINISHED,
        client_app: AES128_CLIENT_APP,
        client_close: AES128_CLIENT_CLOSE,
        payload: AES128_PAYLOAD,
    },
    Fixture {
        cipher: Cipher::Aes256Gcm,
        sh: AES256_SH,
        flight: AES256_FLIGHT,
        server_app: AES256_SERVER_APP,
        server_close: AES256_SERVER_CLOSE,
        client_finished: AES256_CLIENT_FINISHED,
        client_app: AES256_CLIENT_APP,
        client_close: AES256_CLIENT_CLOSE,
        payload: AES256_PAYLOAD,
    },
    Fixture {
        cipher: Cipher::ChaCha20Poly1305,
        sh: CHACHA_SH,
        flight: CHACHA_FLIGHT,
        server_app: CHACHA_SERVER_APP,
        server_close: CHACHA_SERVER_CLOSE,
        client_finished: CHACHA_CLIENT_FINISHED,
        client_app: CHACHA_CLIENT_APP,
        client_close: CHACHA_CLIENT_CLOSE,
        payload: CHACHA_PAYLOAD,
    },
];

fn connect<'a>(
    input: Vec<u8>,
    store: &'a RootStore<'a>,
) -> Result<TlsClient<'a, SliceTransport<'a>>, TlsError> {
    let transport = SliceTransport::new(Box::leak(input.into_boxed_slice()));
    TlsClient::connect(transport, suite_config(store))
}

fn run_fixture(f: &Fixture) -> Result<(), &'static str> {
    let store = suite_store();
    let mut input = hex(f.sh);
    for r in [f.flight, f.server_app, f.server_close] {
        input.extend_from_slice(&hex(r));
    }
    let mut client = connect(input, &store).map_err(|_| "handshake failed")?;
    if client.negotiated_cipher() != Some(f.cipher) {
        return Err("negotiated suite");
    }
    let mut expected = hex(CLIENT_HELLO_RECORD);
    expected.extend_from_slice(&hex(f.client_finished));
    if client.transport().written() != expected.as_slice() {
        return Err("ClientHello + Finished records differ");
    }
    client.send_app_data(f.payload).map_err(|_| "send")?;
    expected.extend_from_slice(&hex(f.client_app));
    if client.transport().written() != expected.as_slice() {
        return Err("application-data record differs");
    }
    if client.recv_app_data().as_deref() != Ok(f.payload) {
        return Err("received application data");
    }
    if client.recv_app_data() != Err(TlsError::Closed) {
        return Err("server close_notify");
    }
    client.close();
    expected.extend_from_slice(&hex(f.client_close));
    if client.transport().written() != expected.as_slice() {
        return Err("close_notify record differs");
    }
    // A flipped bit in the encrypted flight: bad_record_mac.
    let mut input = hex(f.sh);
    let mut flight = hex(f.flight);
    flight[40] ^= 0x04;
    input.extend_from_slice(&flight);
    if connect(input, &store).err() != Some(TlsError::BadRecordMac) {
        return Err("corrupted flight accepted");
    }
    Ok(())
}

fn handshake_each_suite_on_crypto_api() -> TestResult {
    for f in FIXTURES {
        if let Err(e) = run_fixture(f) {
            narf_console::klog!("tls suite {:04x}: {}", f.cipher.suite(), e);
            return TestResult::Fail(e);
        }
    }
    TestResult::Pass
}
kernel_test_in!("net/tls", handshake_each_suite_on_crypto_api);

/// A ServerHello selecting a suite the client did not offer.
fn handshake_unoffered_suite_rejected() -> TestResult {
    let store = suite_store();
    let mut config = suite_config(&store);
    config.offered_suites = &[0x1301, 0x1303];
    let mut input = hex(AES256_SH);
    input.extend_from_slice(&hex(AES256_FLIGHT));
    let transport = SliceTransport::new(Box::leak(input.into_boxed_slice()));
    match TlsClient::connect(transport, config) {
        Err(TlsError::UnsupportedCipher) => TestResult::Pass,
        _ => TestResult::Fail("an unoffered suite was accepted"),
    }
}
kernel_test_in!("net/tls", handshake_unoffered_suite_rejected);

/// The suites' key schedules and record transforms come from the API:
/// SHA-384 HKDF for AES-256-GCM, 32-byte keys, and the AEAD names.
fn suite_key_schedule_on_api() -> TestResult {
    let r = (|| -> Result<(), &'static str> {
        for (cipher, hash, len, name) in [
            (Cipher::Aes128Gcm, SuiteHash::Sha256, 16, "gcm(aes)"),
            (Cipher::Aes256Gcm, SuiteHash::Sha384, 32, "gcm(aes)"),
            (
                Cipher::ChaCha20Poly1305,
                SuiteHash::Sha256,
                32,
                "rfc7539(chacha20,poly1305)",
            ),
        ] {
            if cipher.hash() != hash || cipher.key_len() != len || cipher.aead_name() != name {
                return Err("suite parameters");
            }
            let secret = [0x5au8; 48];
            let secret = &secret[..hash.digest_len()];
            let keys = traffic_keys(cipher, secret).map_err(|_| "traffic_keys")?;
            if keys.aead.info().name != name || keys.aead.tag_len() != 16 {
                return Err("record transform");
            }
            let iv = hkdf_expand_label(hash, secret, "iv", b"", 12).map_err(|_| "iv")?;
            if keys.iv[..] != iv[..] {
                return Err("record IV");
            }
            // Derive-Secret's output is Hash.length long.
            let empty = hash.digest(b"").map_err(|_| "digest")?;
            let d = derive_secret(hash, secret, "derived", &empty).map_err(|_| "derive")?;
            if d.len() != hash.digest_len() {
                return Err("Derive-Secret length");
            }
        }
        // RFC 5869 Appendix A.1, test case 1 (HKDF-SHA-256), through the
        // API.
        let h = SuiteHash::Sha256;
        let prk = h
            .hkdf_extract(
                Some(hex("000102030405060708090a0b0c").as_slice()),
                &[0x0b; 22],
            )
            .map_err(|_| "extract")?;
        if prk[..] != hex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")[..] {
            return Err("RFC 5869 A.1 PRK");
        }
        let okm = h
            .hkdf_expand(&prk, &hex("f0f1f2f3f4f5f6f7f8f9"), 42)
            .map_err(|_| "expand")?;
        if okm[..]
            != hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")[..]
        {
            return Err("RFC 5869 A.1 OKM");
        }
        // SHA-384's hash is the API's.
        let api = alloc_hash("sha384")
            .and_then(|t| t.digest_sync(b"abc"))
            .map_err(|_| "sha384")?;
        if SuiteHash::Sha384.digest(b"abc").ok() != Some(api) {
            return Err("sha384 digest");
        }
        Ok(())
    })();
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("net/tls", suite_key_schedule_on_api);

/// The signature dispatch: the fixture certificate's self-signature
/// (ECDSA P-256 / SHA-256) through the API, DER/P1363 conversion,
/// scheme/key matching, and the P-384 / P-521 curves registered and
/// refusing a signature that is not theirs.
fn signature_dispatch_on_api() -> TestResult {
    let der = hex(SUITE_CERT_DER);
    let Ok(cert) = parse_certificate(&der) else {
        return TestResult::Fail("fixture certificate parses");
    };
    let Spki::EcP256 { point } = cert.spki else {
        return TestResult::Fail("P-256 key");
    };
    let key = PubKey::Ec {
        curve: Curve::P256,
        point,
    };
    let alg = SigAlgorithm::Ecdsa(SigHash::Sha256);
    if tls_crypto::verify(alg, &key, cert.tbs, cert.signature).is_err() {
        return TestResult::Fail("self-signature through ecdsa-nist-p256");
    }
    let mut tbs = cert.tbs.to_vec();
    tbs[10] ^= 1;
    if tls_crypto::verify(alg, &key, &tbs, cert.signature) != Err(SigError::Invalid) {
        return TestResult::Fail("altered TBS verified");
    }
    if tls_crypto::verify(alg, &key, cert.tbs, &cert.signature[1..]) != Err(SigError::Malformed) {
        return TestResult::Fail("truncated DER accepted");
    }
    // r ‖ s, 32 octets each, sign padding stripped.
    let Some(rs) = tls_crypto::ecdsa_der_to_p1363(cert.signature, 32) else {
        return TestResult::Fail("DER to P1363");
    };
    if rs.len() != 64 {
        return TestResult::Fail("P1363 length");
    }
    // TLS 1.3 binds the curve to the scheme.
    if tls_crypto::tls_scheme(0x0403, &key) != Some(alg)
        || tls_crypto::tls_scheme(0x0503, &key).is_some()
        || tls_crypto::tls_scheme(0x0807, &key).is_some()
    {
        return TestResult::Fail("scheme/key matching");
    }
    // P-384 and P-521 are the API's generic `ecdsa-nist-p384` /
    // `-p521`, and refuse the P-256 signature under a bogus key.
    for (curve, len, hash) in [
        (Curve::P384, 97, SigHash::Sha384),
        (Curve::P521, 133, SigHash::Sha512),
    ] {
        if !tls_crypto::curve_available(curve) {
            return TestResult::Fail("ecdsa-nist-p384 / -p521 not registered");
        }
        let point = alloc::vec![4u8; len];
        let key = PubKey::Ec {
            curve,
            point: &point,
        };
        if tls_crypto::verify(SigAlgorithm::Ecdsa(hash), &key, b"m", cert.signature).is_ok() {
            return TestResult::Fail("a P-256 signature verified on another curve");
        }
    }
    if tls_crypto::tls_scheme(0x0603, &key).is_some() {
        return TestResult::Fail("ecdsa_secp521r1_sha512 matched a P-256 key");
    }
    TestResult::Pass
}
kernel_test_in!("net/tls", signature_dispatch_on_api);
