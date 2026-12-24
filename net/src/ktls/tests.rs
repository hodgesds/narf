// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): net/tls/tls_main.c, net/tls/tls_sw.c
// Linux kernel credits: see LICENSES.md.

//! Kernel tests (`net/ktls`) for the kTLS record layer.
//!
//! The known-answer records in [`KATS`] are NARF's own. They were computed
//! on 2026-12-15 with the NARF-written Python script below, run under
//! `python3 -I` with the `cryptography` package 50.0.2 (`AESGCM`, `AESCCM`
//! with a 16-byte tag, `ChaCha20Poly1305`), framing each record per
//! RFC 5246 §6.2.3.3, RFC 7905 and RFC 8446 §5.2–5.3. Each case is two
//! records (DATA, then ALERT) so the sequence number and the TLS 1.2
//! explicit-nonce advance are covered. No record here comes from Linux.
//!
//! ```text
//! from cryptography.hazmat.primitives.ciphers.aead import AESGCM, AESCCM, ChaCha20Poly1305
//! import struct
//! def bigint_inc(b):
//!     v=(int.from_bytes(b,'big')+1)%(1<<(8*len(b))); return v.to_bytes(len(b),'big')
//! CIPH={51:('gcm',16,8,4),52:('gcm',32,8,4),53:('ccm',16,8,4),54:('chacha',32,12,0)}
//! def aead(kind,key):
//!     return {'gcm':AESGCM,'ccm':lambda k:AESCCM(k,16),'chacha':ChaCha20Poly1305}[kind](key)
//! out=[]
//! for ver in (0x0303,0x0304):
//!   for c,(kind,kl,ivl,sl) in CIPH.items():
//!     key=bytes((i*7+c)&0xff for i in range(kl)); iv=bytes((0xb0+i) for i in range(ivl)); salt=bytes((0xa0+i) for i in range(sl))
//!     seq=bytes([0,0,0,0,0,0,1,0xfe])
//!     info=struct.pack('<HH',ver,c)+iv+key+salt+seq
//!     a=aead(kind,key); wire=b''; civ=iv
//!     for (ty,pt) in ((23,b'kTLS known answer #1'),(21,b'\x01\x00')):
//!         tls13 = ver==0x0304
//!         explicit = (not tls13) and kind!='chacha'
//!         if explicit:
//!             nonce=salt+civ
//!         else:
//!             base=salt+civ
//!             nonce=bytes(x^y for x,y in zip(base, b'\0\0\0\0'+seq))
//!         if tls13:
//!             inner=pt+bytes([ty]); aad=bytes([23,3,3])+struct.pack('>H',len(inner)+16)
//!             ct=a.encrypt(nonce,inner,aad); wire+=bytes([23,3,3])+struct.pack('>H',len(ct))+ct
//!         else:
//!             aad=seq+bytes([ty,3,3])+struct.pack('>H',len(pt)); ct=a.encrypt(nonce,pt,aad)
//!             body=(civ if explicit else b'')+ct; wire+=bytes([ty,3,3])+struct.pack('>H',len(body))+body
//!         seq=bigint_inc(seq)
//!         if explicit: civ=bigint_inc(civ)
//!     out.append((ver,c,info.hex(),wire.hex()))
//! for ver,c,info,wire in out:
//!     print(f'    Kat {{ version: 0x{ver:04x}, cipher: {c}, info: "{info}", wire: "{wire}" }},')
//! ```

use super::*;
use alloc::vec;
use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};

struct Kat {
    version: u16,
    cipher: u16,
    info: &'static str,
    wire: &'static str,
}

const KATS: &[Kat] = &[
    Kat { version: 0x0303, cipher: 51, info: "03033300b0b1b2b3b4b5b6b7333a41484f565d646b727980878e959ca0a1a2a300000000000001fe", wire: "170303002cb0b1b2b3b4b5b6b7a3856b18e5aa959f8dc2154494b9666adff9c9878adbc6ad778fc95a1b681091cab9d980150303001ab0b1b2b3b4b5b6b83eefd8c829ebaf8d276333b47bfc23f04aeb" },
    Kat { version: 0x0303, cipher: 52, info: "03033400b0b1b2b3b4b5b6b7343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060da0a1a2a300000000000001fe", wire: "170303002cb0b1b2b3b4b5b6b712ceccfac60193ab1cd9a8d3d209188dc88cf6988676ea34dae235f0f77d798c737bb7bc150303001ab0b1b2b3b4b5b6b89ccb6ac62940e952008e05c27910d62b3c8a" },
    Kat { version: 0x0303, cipher: 53, info: "03033500b0b1b2b3b4b5b6b7353c434a51585f666d747b828990979ea0a1a2a300000000000001fe", wire: "170303002cb0b1b2b3b4b5b6b7daf1d11348aace4532cc0f3bc08125c4d3aa4264bbc441067a2a04fcb36b8f23716038cb150303001ab0b1b2b3b4b5b6b842429fc1bb5e50f62a627d045b687690a517" },
    Kat { version: 0x0303, cipher: 54, info: "03033600b0b1b2b3b4b5b6b7b8b9babb363d444b525960676e757c838a91989fa6adb4bbc2c9d0d7dee5ecf3fa01080f00000000000001fe", wire: "1703030024fb2c21080fce469e8aa40099e4625c62a946ba513162aed087c8f158d7d524aeaccd73dc1503030012a3f18a262185cd43a854bf5ab974d746ddf6" },
    Kat { version: 0x0304, cipher: 51, info: "04033300b0b1b2b3b4b5b6b7333a41484f565d646b727980878e959ca0a1a2a300000000000001fe", wire: "1703030025b79b0b5e35d938ff60ff00a52b240db07100a9e0c6720c8b8ddc52b1b2730a331b057aa20c17030300138d4fe0b8507e5fea07feee8c1f66edb5568693" },
    Kat { version: 0x0304, cipher: 52, info: "04033400b0b1b2b3b4b5b6b7343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060da0a1a2a300000000000001fe", wire: "1703030025bdf68e470896af7152880c7e66272f0b6f8cc722e23afc06704285601c9735aedd9e81f853170303001378862d641a1b1e524fdbc705fd695be42da758" },
    Kat { version: 0x0304, cipher: 53, info: "04033500b0b1b2b3b4b5b6b7353c434a51585f666d747b828990979ea0a1a2a300000000000001fe", wire: "1703030025939397cb4a3417d2f1cc59831b16a286369dc665a017b9e03e04beeb643c4106a9918eea9b1703030013dc89a86e6a70d7ed0408912c24bf2201b1993e" },
    Kat { version: 0x0304, cipher: 54, info: "04033600b0b1b2b3b4b5b6b7b8b9babb363d444b525960676e757c838a91989fa6adb4bbc2c9d0d7dee5ecf3fa01080f00000000000001fe", wire: "1703030025fb2c21080fce469e8aa40099e4625c62a946ba514261fdb194c5840a64c8d956666d9a1d231703030013a3f10897890c3086f168ae01280376e44b6f43" },
];

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap_or(0))
        .collect()
}

/// A keyed direction for `info`; `Ok(None)` when CCM is not registered.
fn cipher_for(info: &[u8]) -> Result<Option<RecordCipher>, &'static str> {
    let Ok((d, false)) = validate_conf(info, None, None) else {
        return Err("validate_conf rejected a known-answer crypto info");
    };
    match RecordCipher::new(d, info) {
        Ok(c) => Ok(Some(c)),
        Err(e) if e == errno::ENOENT as i32 && d.ccm => Ok(None),
        Err(_) => Err("RecordCipher::new failed"),
    }
}

macro_rules! tri {
    ($e:expr) => {
        match $e {
            Ok(v) => v,
            Err(_) => return TestResult::Fail(concat!(file!(), ":", line!(), ": ", stringify!($e))),
        }
    };
}

/// Every cipher x version: two records (DATA, then ALERT) seal to the
/// independently computed bytes and open back; `getsockopt` read-back
/// shows the sequence (and the TLS 1.2 explicit nonce) advanced by two.
pub(crate) fn ktls_known_answer_records() -> TestResult {
    let mut ran = 0;
    for kat in KATS {
        let info = unhex(kat.info);
        kt_assert_eq!(info_header(&info), Some((kat.version, kat.cipher)));
        let Some(mut tx) = tri!(cipher_for(&info)) else {
            continue;
        };
        let Some(mut rx) = tri!(cipher_for(&info)) else {
            return TestResult::Fail("second direction missing");
        };
        let first = tri!(tx.seal(TLS_RECORD_TYPE_DATA, b"kTLS known answer #1"));
        let second = tri!(tx.seal(TLS_RECORD_TYPE_ALERT, &[1, 0]));
        kt_assert!(!first.seq_wrapped && !second.seq_wrapped);
        let mut wire = first.wire.clone();
        wire.extend_from_slice(&second.wire);
        kt_assert_eq!(wire, unhex(kat.wire));
        let prot = rx.prot();
        let n = tri!(parse_header(&prot, &wire));
        kt_assert_eq!(n, Some(first.wire.len()));
        let n = first.wire.len();
        let a = tri!(rx.open(&wire[..n]));
        kt_assert_eq!(
            (a.content_type, &a.data[..]),
            (23, &b"kTLS known answer #1"[..])
        );
        let b = tri!(rx.open(&wire[n..]));
        kt_assert_eq!((b.content_type, &b.data[..]), (21, &[1u8, 0][..]));
        let back = tx.crypto_info();
        let d = prot.desc;
        kt_assert_eq!(&back[d.info_len - 8..], &[0, 0, 0, 0, 0, 0, 2, 0]);
        if prot.explicit_nonce() != 0 {
            kt_assert_eq!(back[CRYPTO_INFO_HDR + 7], 0xb9);
        } else {
            kt_assert_eq!(&back[..d.info_len - 8], &info[..d.info_len - 8]);
        }
        ran += 1;
    }
    kt_assert!(ran >= 6);
    TestResult::Pass
}
kernel_test_in!("net/ktls", ktls_known_answer_records);

/// A flipped tag bit fails authentication with `EBADMSG`.
pub(crate) fn ktls_tampered_record_is_ebadmsg() -> TestResult {
    let info = unhex(KATS[4].info);
    let (Some(mut tx), Some(mut rx)) = (tri!(cipher_for(&info)), tri!(cipher_for(&info))) else {
        return TestResult::Fail("gcm(aes) missing");
    };
    let mut rec = tri!(tx.seal(TLS_RECORD_TYPE_DATA, b"hello")).wire;
    let last = rec.len() - 1;
    rec[last] ^= 1;
    kt_assert_eq!(rx.open(&rec).err(), Some(errno::EBADMSG as i32));
    TestResult::Pass
}
kernel_test_in!("net/ktls", ktls_tampered_record_is_ebadmsg);

/// TLS 1.3: an all-zero inner plaintext has no content type (`EBADMSG`)
/// and leaves the sequence where it was, so the record can never be read
/// past (`tls_rx_one_record` advances only after a good decrypt); a
/// handshake record keeps its type.
pub(crate) fn ktls_tls13_inner_type() -> TestResult {
    let info = unhex(KATS[4].info);
    let (Some(mut tx), Some(mut rx)) = (tri!(cipher_for(&info)), tri!(cipher_for(&info))) else {
        return TestResult::Fail("gcm(aes) missing");
    };
    let rec = tri!(tx.seal(0, &[0; 4])).wire;
    kt_assert_eq!(rx.open(&rec).err(), Some(errno::EBADMSG as i32));
    kt_assert_eq!(rx.open(&rec).err(), Some(errno::EBADMSG as i32));
    kt_assert_eq!(
        Some(rx.rec_seq()),
        tri!(cipher_for(&info)).map(|c| c.rec_seq())
    );
    let (Some(mut tx), Some(mut rx)) = (tri!(cipher_for(&info)), tri!(cipher_for(&info))) else {
        return TestResult::Fail("gcm(aes) missing");
    };
    let rec = tri!(tx.seal(TLS_RECORD_TYPE_HANDSHAKE, &[24, 0, 0, 1, 0])).wire;
    let o = tri!(rx.open(&rec));
    kt_assert_eq!(
        (o.content_type, &o.data[..], o.padded),
        (22, &[24u8, 0, 0, 1, 0][..], false)
    );
    TestResult::Pass
}
kernel_test_in!("net/ktls", ktls_tls13_inner_type);

/// A record sealed with the last sequence number reports the wrap.
pub(crate) fn ktls_sequence_wrap_is_reported() -> TestResult {
    let mut info = unhex(KATS[0].info);
    let at = info.len() - 8;
    info[at..].fill(0xff);
    let Some(mut tx) = tri!(cipher_for(&info)) else {
        return TestResult::Fail("gcm(aes) missing");
    };
    kt_assert!(tri!(tx.seal(TLS_RECORD_TYPE_DATA, b"x")).seq_wrapped);
    TestResult::Pass
}
kernel_test_in!("net/ktls", ktls_sequence_wrap_is_reported);

/// `tls_rx_msg_size`'s limits and their errnos.
pub(crate) fn ktls_header_checks() -> TestResult {
    let Some(d12) = cipher_desc(TLS_CIPHER_AES_GCM_128) else {
        return TestResult::Fail("no AES-GCM-128 layout");
    };
    let p12 = Prot {
        version: TLS_1_2_VERSION,
        desc: d12,
    };
    let p13 = Prot {
        version: TLS_1_3_VERSION,
        desc: d12,
    };
    let ebadmsg = Err(errno::EBADMSG as i32);
    let emsgsize = Err(errno::EMSGSIZE as i32);
    kt_assert_eq!(parse_header(&p12, &[23, 3, 3, 0, 40, 0, 0, 0]), Ok(None));
    kt_assert_eq!(
        parse_header(&p12, &[23, 3, 3, 0, 40, 0, 0, 0, 0, 0, 0, 0, 0]),
        Ok(Some(45))
    );
    kt_assert_eq!(parse_header(&p13, &[23, 3, 3, 0, 17]), Ok(Some(22)));
    // The length is checked before the content type and version.
    kt_assert_eq!(parse_header(&p13, &[0x99, 9, 9, 0x48, 0]), emsgsize);
    kt_assert_eq!(parse_header(&p13, &[23, 3, 3, 0, 15]), ebadmsg);
    kt_assert_eq!(
        parse_header(&p12, &[23, 3, 3, 0, 23, 0, 0, 0, 0, 0, 0, 0, 0]),
        ebadmsg
    );
    kt_assert_eq!(
        parse_header(&p13, &[23, 3, 4, 0, 17]),
        Err(errno::EINVAL as i32)
    );
    kt_assert_eq!(p13.max_body(), 16384 + 17);
    kt_assert_eq!(
        parse_header(&p13, &[23, 3, 3, 0x40, 0x11]),
        Ok(Some(5 + 16384 + 17))
    );
    kt_assert_eq!(parse_header(&p13, &[23, 3, 3, 0x40, 0x12]), emsgsize);
    TestResult::Pass
}
kernel_test_in!("net/ktls", ktls_header_checks);

fn info_of(v: u16, c: u16, len: usize) -> Vec<u8> {
    let mut b = vec![0u8; len];
    b[..2].copy_from_slice(&v.to_ne_bytes());
    b[2..4].copy_from_slice(&c.to_ne_bytes());
    b
}

/// `do_tls_setsockopt_conf` / `validate_crypto_info` order and errnos,
/// and the crypto-info sizes of all eight ciphers.
pub(crate) fn ktls_conf_validation() -> TestResult {
    let e = |errno: i64, rekey| {
        Err(ConfError {
            errno: errno as i32,
            rekey,
        })
    };
    let ok = |r: Result<(&'static CipherDesc, bool), ConfError>| r.map(|(d, u)| (d.cipher_type, u));
    kt_assert_eq!(
        ok(validate_conf(&[3, 3, 51], None, None)),
        e(errno::EINVAL, false)
    );
    kt_assert_eq!(
        ok(validate_conf(&info_of(200, 51, 40), None, None)),
        e(errno::EINVAL, false)
    );
    for c in [50, 59, 10, 70] {
        kt_assert_eq!(
            ok(validate_conf(&info_of(0x0303, c, 40), None, None)),
            e(errno::EINVAL, false)
        );
    }
    kt_assert_eq!(
        ok(validate_conf(&info_of(0x0303, 51, 39), None, None)),
        e(errno::EINVAL, false)
    );
    kt_assert_eq!(
        ok(validate_conf(&info_of(0x0303, 52, 40), None, None)),
        e(errno::EINVAL, false)
    );
    kt_assert_eq!(
        ok(validate_conf(&info_of(0x0304, 57, 40), None, None)),
        e(errno::EINVAL, false)
    );
    kt_assert_eq!(
        ok(validate_conf(&info_of(0x0303, 57, 40), None, None)),
        Ok((57, false))
    );
    kt_assert_eq!(
        ok(validate_conf(
            &info_of(0x0303, 51, 40),
            None,
            Some((0x0304, 51))
        )),
        e(errno::EINVAL, false)
    );
    kt_assert_eq!(
        ok(validate_conf(
            &info_of(0x0303, 51, 40),
            Some((0x0303, 51)),
            None
        )),
        e(errno::EBUSY, true)
    );
    kt_assert_eq!(
        ok(validate_conf(
            &info_of(0x0304, 52, 56),
            Some((0x0304, 51)),
            None
        )),
        e(errno::EINVAL, true)
    );
    kt_assert_eq!(
        ok(validate_conf(
            &info_of(0x0304, 51, 40),
            Some((0x0304, 51)),
            None
        )),
        Ok((51, true))
    );
    let sizes: Vec<usize> = (51..=58)
        .filter_map(|c| cipher_desc(c).map(|d| d.info_len))
        .collect();
    kt_assert_eq!(sizes, [40, 56, 40, 56, 40, 40, 40, 56]);
    TestResult::Pass
}
kernel_test_in!("net/ktls", ktls_conf_validation);

/// `/proc/net/tls_stat` shape: 17 `%-32s\t%lu` lines in Linux's order.
pub(crate) fn ktls_stat_file_shape() -> TestResult {
    const NS: u64 = 0x6b74_6c73;
    stats::inc(NS, stats::Stat::TxSw);
    stats::inc(NS, stats::Stat::CurrTxSw);
    stats::dec(NS, stats::Stat::CurrTxSw);
    let Ok(text) = alloc::string::String::from_utf8(stats::render(NS)) else {
        return TestResult::Fail("tls_stat is not UTF-8");
    };
    let lines: Vec<&str> = text.lines().collect();
    kt_assert_eq!(lines.len(), 17);
    kt_assert_eq!(lines[0], "TlsCurrTxSw                     \t0");
    kt_assert_eq!(lines[4], "TlsTxSw                         \t1");
    kt_assert_eq!(lines[16], "TlsRxRekeyReceived              \t0");
    TestResult::Pass
}
kernel_test_in!("net/ktls", ktls_stat_file_shape);

/// `tls_get_info` / `tcp_diag_put_ulp` attributes: version and cipher
/// only once keys are set, the zero-copy flag only for device TX, u16
/// payloads padded to four bytes, `"tls\0"` as the ULP name.
pub(crate) fn ktls_info_attributes() -> TestResult {
    use super::info::*;
    let u16a = |kind: u16, v: u16| -> Vec<u8> {
        let mut a = Vec::new();
        a.extend_from_slice(&6u16.to_ne_bytes());
        a.extend_from_slice(&kind.to_ne_bytes());
        a.extend_from_slice(&v.to_ne_bytes());
        a.extend_from_slice(&[0, 0]);
        a
    };
    let flag = |kind: u16| -> Vec<u8> {
        let mut a = Vec::new();
        a.extend_from_slice(&4u16.to_ne_bytes());
        a.extend_from_slice(&kind.to_ne_bytes());
        a
    };
    let hdr = |len: usize, kind: u16| -> Vec<u8> {
        let mut a = Vec::new();
        a.extend_from_slice(&(len as u16).to_ne_bytes());
        a.extend_from_slice(&kind.to_ne_bytes());
        a
    };
    // Before keys: TXCONF / RXCONF BASE and the payload limit only.
    let fresh = TlsInfo {
        tx_conf: TLS_CONF_BASE,
        rx_conf: TLS_CONF_BASE,
        tx_max_payload_len: 16384,
        zerocopy_sendfile: true,
        ..Default::default()
    };
    let mut want = hdr(4 + 24, INET_ULP_INFO_TLS);
    want.extend(u16a(TLS_INFO_TXCONF, TLS_CONF_BASE));
    want.extend(u16a(TLS_INFO_RXCONF, TLS_CONF_BASE));
    want.extend(u16a(TLS_INFO_TX_MAX_PAYLOAD_LEN, 16384));
    kt_assert_eq!(tls_get_info(&fresh), want);
    // Device TX with zero-copy sendfile, software RX without padding.
    let hw = TlsInfo {
        version: 0x0303,
        cipher: TLS_CIPHER_AES_GCM_256,
        tx_conf: TLS_CONF_HW,
        rx_conf: TLS_CONF_SW,
        zerocopy_sendfile: true,
        rx_no_pad: true,
        tx_max_payload_len: 1000,
    };
    let mut body = Vec::new();
    body.extend(u16a(TLS_INFO_VERSION, 0x0303));
    body.extend(u16a(TLS_INFO_CIPHER, TLS_CIPHER_AES_GCM_256));
    body.extend(u16a(TLS_INFO_TXCONF, TLS_CONF_HW));
    body.extend(u16a(TLS_INFO_RXCONF, TLS_CONF_SW));
    body.extend(flag(TLS_INFO_ZC_RO_TX));
    body.extend(flag(TLS_INFO_RX_NO_PAD));
    body.extend(u16a(TLS_INFO_TX_MAX_PAYLOAD_LEN, 1000));
    let mut want = hdr(4 + body.len(), INET_ULP_INFO_TLS);
    want.extend_from_slice(&body);
    kt_assert_eq!(tls_get_info(&hw), want.clone());
    // The zero-copy flag needs device TX.
    let sw = TlsInfo {
        tx_conf: TLS_CONF_SW,
        ..hw
    };
    kt_assert!(!tls_get_info(&sw)
        .chunks(4)
        .any(|c| c == flag(TLS_INFO_ZC_RO_TX).as_slice()));
    // INET_DIAG_ULP_INFO { NAME "tls\0", TLS { ... } }.
    let mut name = hdr(8, INET_ULP_INFO_NAME);
    name.extend_from_slice(b"tls\0");
    let mut attr = hdr(4 + name.len() + want.len(), INET_DIAG_ULP_INFO);
    attr.extend(name);
    attr.extend(want);
    kt_assert_eq!(ulp_info_attr(&hw), attr);
    kt_assert_eq!(INET_DIAG_ULP_INFO, 19);
    TestResult::Pass
}
kernel_test_in!("net/ktls", ktls_info_attributes);
