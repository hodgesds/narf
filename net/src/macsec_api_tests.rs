// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): drivers/net/macsec.c (macsec_alloc_tfm,
// macsec_encrypt, macsec_decrypt, macsec_fill_iv, macsec_fill_iv_xpn),
// net/mac80211/aead_api.c (the CRYPTO_ALG_ASYNC mask).
// Linux kernel credits: see LICENSES.md.

//! MACsec on the crypto API (group `net/macsec`).
//!
//! Each SA's `gcm(aes)` transform comes from the API. These smokes send
//! frames through the software datapath for GCM-AES-128/256 and their
//! XPN forms (with the PN crossing a 32-bit boundary), with
//! confidentiality and integrity only, and ICVs of 8, 12 and 16 octets.
//! Each protected frame must equal, bit for bit, what the library
//! AES-GCM (`narf_crypto::gcm::Key`, the path MACsec used before) makes
//! from the same SecTAG, with the IV built here from IEEE 802.1AE
//! 14.5 (`SCI ‖ PN`) or 802.1AEbw (`(SSCI ‖ PN) ⊕ salt`). Each frame must
//! then decrypt to the original, and a corrupted one must be refused.
//! The keys, SCI, SSCI and salt are the values of the IEEE 802.1AE
//! "MACsec GCM-AES Test Vectors" (and their 802.1AEbw XPN forms) that
//! `macsec_tests` uses; the frames are generated here.
//!
//! An asynchronous `gcm(aes)` engine registered above every other
//! implementation must not become an SA's transform, as Linux masks
//! `CRYPTO_ALG_ASYNC` for callers that cannot wait.
use super::*;
use alloc::boxed::Box;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll};
use narf_crypto::api::{self, AeadImpl, AlgInfo, CryptoError, CryptoFuture, Dir, Imp};

struct Case {
    key: &'static str,
    cipher: u64,
    icv_len: u8,
    encrypt: bool,
    /// First PN (64-bit for XPN).
    pn: u64,
}

impl Case {
    fn xpn(&self) -> bool {
        matches!(
            self.cipher,
            MACSEC_CIPHER_ID_GCM_AES_XPN_128 | MACSEC_CIPHER_ID_GCM_AES_XPN_256
        )
    }
}

const CASES: &[Case] = &[
    Case {
        key: K128,
        cipher: MACSEC_CIPHER_ID_GCM_AES_128,
        icv_len: 16,
        encrypt: true,
        pn: 1,
    },
    Case {
        key: K128,
        cipher: MACSEC_CIPHER_ID_GCM_AES_128,
        icv_len: 16,
        encrypt: false,
        pn: 0x1000,
    },
    Case {
        key: K256,
        cipher: MACSEC_CIPHER_ID_GCM_AES_256,
        icv_len: 8,
        encrypt: true,
        pn: 7,
    },
    Case {
        key: K128,
        cipher: MACSEC_CIPHER_ID_GCM_AES_XPN_128,
        icv_len: 12,
        encrypt: true,
        pn: 0x1_FFFF_FFFD,
    },
    Case {
        key: K256,
        cipher: MACSEC_CIPHER_ID_GCM_AES_XPN_256,
        icv_len: 16,
        encrypt: false,
        pn: 0xB0DF_459C_B2C2_8465,
    },
    Case {
        key: K256,
        cipher: MACSEC_CIPHER_ID_GCM_AES_XPN_256,
        icv_len: 16,
        encrypt: true,
        pn: 0x7_FFFF_FFFE,
    },
];

/// Payload lengths after the EtherType: empty, short (SL set) and full
/// frames.
const LENS: &[usize] = &[0, 1, 29, 46, 300, 1400];

/// Ethernet header + SecTAG with SCI (`macsec_hdr_len(true)`).
const HDR: usize = 2 * 6 + 2 + 6 + 8;
/// The SecTAG and SCI `macsec_handle_frame` strips (`macsec_extra_len`).
const EXTRA: usize = 2 + 6 + 8;

fn frame_with(len: usize, seed: u8) -> Vec<u8> {
    let mut f = hex(DA);
    f.extend_from_slice(&SA_MAC);
    f.extend_from_slice(&[0x08, 0x00]);
    f.extend((0..len).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)));
    f
}

/// The IV of IEEE 802.1AE 14.5 / 802.1AEbw 14.5.
fn ieee_iv(xpn: bool, pn: u64, salt: &[u8]) -> [u8; 12] {
    let mut iv = [0u8; 12];
    if xpn {
        iv[..4].copy_from_slice(&SSCI.to_be_bytes());
        iv[4..].copy_from_slice(&pn.to_be_bytes());
        for (b, s) in iv.iter_mut().zip(salt) {
            *b ^= s;
        }
    } else {
        iv[..8].copy_from_slice(&SCI.to_be_bytes());
        iv[8..].copy_from_slice(&(pn as u32).to_be_bytes());
    }
    iv
}

/// The frame the library AES-GCM makes from the SecTAG of `sent` and
/// the unprotected `plain`.
fn library_frame(
    c: &Case,
    key: &[u8],
    iv: &[u8; 12],
    sent: &[u8],
    plain: &[u8],
) -> core::result::Result<Vec<u8>, &'static str> {
    let gcm = narf_crypto::gcm::Key::new(key, usize::from(c.icv_len)).map_err(|_| "gcm key")?;
    let mut want = sent.get(..HDR).ok_or("short frame")?.to_vec();
    want.extend_from_slice(&plain[2 * 6..]);
    let mut icv = vec![0u8; usize::from(c.icv_len)];
    if c.encrypt {
        let (aad, body) = want.split_at_mut(HDR);
        gcm.seal(iv, aad, body, &mut icv).map_err(|_| "gcm seal")?;
    } else {
        gcm.seal(iv, &want, &mut [], &mut icv)
            .map_err(|_| "gcm seal")?;
    }
    want.extend_from_slice(&icv);
    Ok(want)
}

/// Run one configuration; returns the TX SA transform's description.
fn api_case(c: &Case, cookie: u64) -> core::result::Result<AlgInfo, &'static str> {
    let lower = Lower::new(cookie, SA_MAC);
    let xpn = c.xpn();
    let dev = sw_secy(
        &lower,
        LinkData {
            sci: Some(SCI),
            inc_sci: Some(true),
            encoding_sa: Some(1),
            cipher_suite: Some(c.cipher),
            icv_len: Some(c.icv_len),
            encrypt: Some(c.encrypt),
            ..LinkData::default()
        },
    )
    .map_err(|_| "macsec_newlink failed")?;
    let r = (|| {
        let key = hex(c.key);
        let salt = hex(SALT);
        let pn_len = if xpn { 8 } else { 4 };
        let mut tx = sa_req(c.pn, pn_len, &key, true);
        let mut rx = sa_req(c.pn, pn_len, &key, true);
        if xpn {
            let s: [u8; 12] = salt.clone().try_into().map_err(|_| "salt")?;
            tx.ssci = Some(SSCI);
            tx.salt = Some(s);
            rx.ssci = Some(SSCI);
            rx.salt = Some(s);
        }
        dev::macsec_add_txsa(&dev, 1, tx).map_err(|_| "add_txsa")?;
        dev::macsec_add_rxsc(&dev, SCI, None).map_err(|_| "add_rxsc")?;
        dev::macsec_add_rxsa(&dev, SCI, 1, rx).map_err(|_| "add_rxsa")?;
        dev::dev_change_up(&dev, true).map_err(|_| "open")?;
        let icv_len = usize::from(c.icv_len);
        for (i, &len) in LENS.iter().enumerate() {
            let plain = frame_with(len, i as u8);
            dev::macsec_start_xmit(&dev, &plain, crate::TxMeta::plain())
                .map_err(|_| "transmit refused")?;
            let sent = take(lower.cookie);
            let [sent] = sent.as_slice() else {
                return Err("not one frame sent");
            };
            if sent.len() != plain.len() + EXTRA + icv_len {
                return Err("protected frame length");
            }
            let pn = c.pn + i as u64;
            if sent[16..20] != (pn as u32).to_be_bytes() {
                return Err("SecTAG PN");
            }
            let iv = ieee_iv(xpn, pn, &salt);
            if *sent != library_frame(c, &key, &iv, sent, &plain)? {
                return Err("API frame differs from the library path");
            }
            // The receive path decrypts it back in place.
            let mut f = sent.clone();
            let r =
                dev::macsec_handle_frame(&lower.snap(), &mut f, &crate::RxMeta::default(), None);
            if r != crate::iface::RxHandlerResult::Consumed {
                return Err("protected frame not consumed");
            }
            if f[EXTRA..f.len() - icv_len] != plain[..] {
                return Err("decrypted frame differs from the original");
            }
        }
        // A corrupted frame (first payload octet, or ICV when integrity
        // only covers the clear payload too) is not valid.
        let plain = frame_with(64, 0xa5);
        dev::macsec_start_xmit(&dev, &plain, crate::TxMeta::plain()).map_err(|_| "xmit")?;
        let mut bad = take(lower.cookie).pop().ok_or("no frame")?;
        bad[HDR] ^= 0x40;
        let _ = dev::macsec_handle_frame(&lower.snap(), &mut bad, &crate::RxMeta::default(), None);
        let secy = view_of(&dev);
        let sc = secy.rx_sc(SCI).ok_or("rx sc")?;
        let s = dev::get_rx_sc_stats(&dev, &secy, sc);
        if s.in_pkts_ok != LENS.len() as u64 || s.in_pkts_not_valid != 1 {
            return Err("in_pkts_ok / in_pkts_not_valid differ");
        }
        let txsa = secy.tx_sc.sa[1].as_ref().ok_or("tx sa")?;
        let rxsa = sc.sa[1].as_ref().ok_or("rx sa")?;
        if txsa.tfm().info() != rxsa.tfm().info() {
            return Err("TX and RX SAs on different implementations");
        }
        Ok(txsa.tfm().info().clone())
    })();
    dev::macsec_dellink(&dev);
    r
}

fn smoke_macsec_api_matches_library() -> TestResult {
    for (i, c) in CASES.iter().enumerate() {
        match api_case(c, 0x5EA0 + i as u64) {
            Ok(info) => {
                if info.name != "gcm(aes)" || info.offload {
                    return TestResult::Fail("SA transform is not a synchronous gcm(aes)");
                }
            }
            Err(e) => {
                narf_console::klog!("macsec API case {}: {}", i, e);
                return TestResult::Fail(e);
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!("net/macsec", smoke_macsec_api_matches_library);

/// A `gcm(aes)` "engine" that completes on its second poll (the
/// generic implementation underneath).
struct AsyncGcm;

struct SecondPoll {
    polled: bool,
    inner: CryptoFuture,
}

impl Future for SecondPoll {
    type Output = core::result::Result<Vec<u8>, CryptoError>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if !this.polled {
            this.polled = true;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        this.inner.as_mut().poll(cx)
    }
}

impl AeadImpl for AsyncGcm {
    fn tag_ok(&self, tag_len: usize) -> bool {
        matches!(tag_len, 4 | 8 | 12..=16)
    }

    fn crypt(
        &self,
        key: &[u8],
        nonce: &[u8],
        aad: Vec<u8>,
        data: Vec<u8>,
        tag_len: usize,
        dir: Dir,
    ) -> CryptoFuture {
        let tfm = api::alloc_aead_driver("gcm-aes-generic").and_then(|mut t| {
            t.setkey(key)?;
            t.set_tag_len(tag_len)?;
            Ok(t)
        });
        let inner = match (tfm, dir) {
            (Ok(t), Dir::Encrypt) => t.seal(nonce, aad, data),
            (Ok(t), Dir::Decrypt) => t.open(nonce, aad, data),
            (Err(e), _) => api::ready(Err(e)),
        };
        Box::pin(SecondPoll {
            polled: false,
            inner,
        })
    }
}

const ASYNC_DRIVER: &str = "gcm-aes-macsec-async-test";

fn smoke_macsec_sa_transform_masks_async() -> TestResult {
    let Ok(generic) = api::alloc_aead_driver("gcm-aes-generic") else {
        return TestResult::Fail("gcm-aes-generic");
    };
    let mut info = generic.info().clone();
    info.driver = String::from(ASYNC_DRIVER);
    info.priority = 10_000;
    info.offload = true;
    if api::register(info, Imp::Aead(Arc::new(AsyncGcm))).is_err() {
        api::unregister(ASYNC_DRIVER);
        return TestResult::Fail("the async engine failed registration");
    }
    let r = (|| {
        // A caller that can wait gets the engine...
        let any = api::alloc_aead("gcm(aes)").map_err(|_| "alloc_aead")?;
        if any.info().driver != ASYNC_DRIVER {
            return Err("the engine is not the best gcm(aes)");
        }
        // ...the packet path does not.
        let sync = api::alloc_aead_sync("gcm(aes)").map_err(|_| "alloc_aead_sync")?;
        if sync.info().offload || sync.info().driver == ASYNC_DRIVER {
            return Err("alloc_aead_sync returned the engine");
        }
        for (i, c) in [&CASES[0], &CASES[3]].into_iter().enumerate() {
            let info = api_case(c, 0x5EB0 + i as u64)?;
            if info.driver == ASYNC_DRIVER || info.offload {
                return Err("an SA took the async engine");
            }
        }
        Ok(())
    })();
    api::unregister(ASYNC_DRIVER);
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => {
            narf_console::klog!("macsec async mask: {}", e);
            TestResult::Fail(e)
        }
    }
}
kernel_test_in!("net/macsec", smoke_macsec_sa_transform_masks_async);
