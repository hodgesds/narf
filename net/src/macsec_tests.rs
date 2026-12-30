// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! MACsec kernel tests (group `net/macsec`).
//!
//! Known answers: the IEEE 802.1AE "MACsec GCM-AES Test Vectors" 2.1.1
//! (54-byte packet authentication, GCM-AES-128), 2.1.2 (GCM-AES-256),
//! their 802.1AEbw XPN forms (SSCI 7A30C118, salt
//! E630E81A48DE86A21C66FA6D, PN B0DF459C_B2C28465) and 2.2.1 (54-byte
//! packet encryption, GCM-AES-128): the SecTAG / IV / AAD layout of
//! `macsec_encrypt` must reproduce the published frames. The 8-octet-ICV
//! frame is the same packet with `icv_len 8`, computed with an
//! independent AES-GCM (Python `cryptography`) over the layout
//! `macsec_fill_sectag` defines. Counter expectations follow
//! `macsec_count_tx`, `macsec_post_decrypt` and `macsec_handle_frame`.
use super::dev::{self, LinkData, MacsecDev, NewLink, PnAttr, SaRequest};
use super::genl::*;
use super::*;
use alloc::vec;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::tcb_arena::TcbArc;

fn hex(text: &str) -> Vec<u8> {
    let d = |v: u8| {
        if v <= b'9' {
            v - b'0'
        } else {
            (v | 0x20) - b'a' + 10
        }
    };
    text.as_bytes()
        .chunks_exact(2)
        .map(|p| d(p[0]) << 4 | d(p[1]))
        .collect()
}

static CAPTURED: IrqSafeSpinLock<Vec<(u64, Vec<u8>)>> = IrqSafeSpinLock::new(Vec::new());
fn cap_send(cookie: u64, frame: &[u8], _: crate::TxMeta) -> core::result::Result<(), ()> {
    CAPTURED.lock().push((cookie, frame.to_vec()));
    Ok(())
}
fn take(cookie: u64) -> Vec<Vec<u8>> {
    let mut c = CAPTURED.lock();
    let (mine, rest): (Vec<_>, Vec<_>) = c.drain(..).partition(|(k, _)| *k == cookie);
    *c = rest;
    mine.into_iter().map(|(_, f)| f).collect()
}

/// A lower Ethernet device whose transmit is captured.
struct Lower {
    name: String,
    cookie: u64,
}
impl Lower {
    fn new(cookie: u64, mac: [u8; 6]) -> Self {
        let name = crate::iface::register_with_context("mslow%d", mac, cookie, cap_send);
        crate::iface::set_mtu(&name, 1500);
        crate::iface::set_link_metadata(&name, true, None, None);
        let _ = take(cookie);
        Self { name, cookie }
    }
    fn ifindex(&self) -> u32 {
        crate::iface::ifindex_of(&self.name).unwrap_or(0)
    }
    fn snap(&self) -> crate::iface::NetIfaceSnapshot {
        crate::iface::lookup(&self.name).expect("lower")
    }
}
impl Drop for Lower {
    fn drop(&mut self) {
        crate::iface::unregister(&self.name);
    }
}

fn sw_secy(lower: &Lower, data: LinkData) -> Result<TcbArc<MacsecDev>> {
    let name = dev::macsec_newlink(
        &NewLink {
            name: None,
            link: Some(lower.ifindex()),
            address: None,
            net_ns_id: 0,
        },
        Some(&data),
    )?;
    dev::by_name(&name).ok_or(19)
}

fn sa_req(pn: u64, len: usize, key: &[u8], active: bool) -> SaRequest<'_> {
    SaRequest {
        pn: Some(PnAttr { pn, len }),
        active: Some(active),
        key: Some(key),
        key_id: Some([0x11; MACSEC_KEYID_LEN]),
        ssci: None,
        salt: None,
    }
}

fn stats(name: &str) -> crate::iface::IfaceCounterSnapshot {
    crate::iface::lookup(name)
        .map(|d| d.stats)
        .expect("MACsec device")
}

fn view_of(dev: &TcbArc<MacsecDev>) -> SecY {
    dev.secy.lock().clone()
}

const DA: &str = "d609b1f05663";
const SA_MAC: [u8; 6] = [0x7a, 0x0d, 0x46, 0xdf, 0x99, 0x8d];
const USER: &str =
    "08000f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f30313233340001";
const SCI: Sci = 0x1215_3524_C089_5E81;
const K128: &str = "ad7a2bd03eac835a6f620fdcb506b345";
const K256: &str = "e3c08a8f06c6e3ad95a70557b23f75483ce33021a9c72b7025666204c69c0b72";
const SSCI: u32 = 0x7A30_C118;
const SALT: &str = "e630e81a48de86a21c66fa6d";
/// DA, SA, MACsec EtherType, then TCI 0x22 (SC, AN 2), short length 42,
/// PN B2C28465, SCI 12153524C0895E81.
const TAG_22: &str = "d609b1f056637a0d46df998d88e5222ab2c2846512153524c0895e81";

struct Kat {
    what: &'static str,
    key: &'static str,
    cipher: u64,
    icv_len: u8,
    encrypt: bool,
    /// The full 64-bit PN (XPN) or the 32-bit one.
    pn: u64,
    /// The protected frame, in parts.
    frame: &'static [&'static str],
}

const KATS: &[Kat] = &[
    Kat {
        what: "802.1AE 2.1.1 GCM-AES-128 integrity",
        key: K128,
        cipher: MACSEC_CIPHER_ID_GCM_AES_128,
        icv_len: 16,
        encrypt: false,
        pn: 0xB2C2_8465,
        frame: &[TAG_22, USER, "f09478a9b09007d06f46e9b6a1da25dd"],
    },
    Kat {
        what: "802.1AE 2.1.2 GCM-AES-256 integrity",
        key: K256,
        cipher: MACSEC_CIPHER_ID_GCM_AES_256,
        icv_len: 16,
        encrypt: false,
        pn: 0xB2C2_8465,
        frame: &[TAG_22, USER, "2f0bc5af409e06d609ea8b7d0fa5ea50"],
    },
    Kat {
        what: "802.1AEbw 2.1.1 GCM-AES-XPN-128 integrity",
        key: K128,
        cipher: MACSEC_CIPHER_ID_GCM_AES_XPN_128,
        icv_len: 16,
        encrypt: false,
        pn: 0xB0DF_459C_B2C2_8465,
        frame: &[TAG_22, USER, "17fe1981ebdd4afc5062697e8baa0c23"],
    },
    Kat {
        what: "802.1AEbw 2.1.2 GCM-AES-XPN-256 integrity",
        key: K256,
        cipher: MACSEC_CIPHER_ID_GCM_AES_XPN_256,
        icv_len: 16,
        encrypt: false,
        pn: 0xB0DF_459C_B2C2_8465,
        frame: &[TAG_22, USER, "4dbd2f6a754a6cf728cc129ba6931577"],
    },
    Kat {
        what: "802.1AE 2.2.1 GCM-AES-128 encryption",
        key: K128,
        cipher: MACSEC_CIPHER_ID_GCM_AES_128,
        icv_len: 16,
        encrypt: true,
        pn: 0xB2C2_8465,
        frame: &[
            "d609b1f056637a0d46df998d88e52e2ab2c2846512153524c0895e81",
            "701afa1cc039c0d765128a665dab69243899bf7318ccdc81c9931da17fbe8edd7d17cb8b4c26fc81",
            "d61f2b5d17c69167dabd163366e3d984645d",
        ],
    },
    Kat {
        what: "2.1.1 with an 8-octet ICV (C bit set)",
        key: K128,
        cipher: MACSEC_CIPHER_ID_GCM_AES_128,
        icv_len: 8,
        encrypt: false,
        pn: 0xB2C2_8465,
        frame: &[
            "d609b1f056637a0d46df998d88e5262ab2c2846512153524c0895e81",
            USER,
            "38e40d0d4f5c59e3",
        ],
    },
];

fn plain_frame() -> Vec<u8> {
    let mut plain = hex(DA);
    plain.extend_from_slice(&SA_MAC);
    plain.extend_from_slice(&hex(USER));
    plain
}

fn kat_case(k: &Kat, cookie: u64) -> core::result::Result<(), &'static str> {
    let lower = Lower::new(cookie, SA_MAC);
    let xpn = matches!(
        k.cipher,
        MACSEC_CIPHER_ID_GCM_AES_XPN_128 | MACSEC_CIPHER_ID_GCM_AES_XPN_256
    );
    let dev = sw_secy(
        &lower,
        LinkData {
            sci: Some(SCI),
            inc_sci: Some(true),
            encoding_sa: Some(2),
            cipher_suite: Some(k.cipher),
            icv_len: Some(k.icv_len),
            encrypt: Some(k.encrypt),
            ..LinkData::default()
        },
    )
    .map_err(|_| "macsec_newlink failed")?;
    let r = (|| {
        let key = hex(k.key);
        let pn_len = if xpn { 8 } else { 4 };
        let mut tx = sa_req(k.pn, pn_len, &key, true);
        let rx_pn = if xpn { (k.pn & !0xFFFF_FFFF) | 1 } else { 1 };
        let mut rx = sa_req(rx_pn, pn_len, &key, true);
        let salt: [u8; 12] = hex(SALT).try_into().map_err(|_| "salt")?;
        if xpn {
            tx.ssci = Some(SSCI);
            tx.salt = Some(salt);
            rx.ssci = Some(SSCI);
            rx.salt = Some(salt);
        }
        dev::macsec_add_txsa(&dev, 2, tx).map_err(|_| "add_txsa")?;
        // The receiving SecY is this one: its RX SC has the sender's SCI.
        dev::macsec_add_rxsc(&dev, SCI, None).map_err(|_| "add_rxsc")?;
        dev::macsec_add_rxsa(&dev, SCI, 2, rx).map_err(|_| "add_rxsa")?;
        dev::dev_change_up(&dev, true).map_err(|_| "open")?;
        let plain = plain_frame();
        if dev::macsec_start_xmit(&dev, &plain, crate::TxMeta::plain()).is_err() {
            return Err("transmit refused");
        }
        let sent = take(lower.cookie);
        let want: Vec<u8> = k.frame.iter().flat_map(|p| hex(p)).collect();
        if sent.len() != 1 || sent[0] != want {
            return Err("protected frame differs from the test vector");
        }
        let secy = view_of(&dev);
        let txsa = secy.tx_sc.sa[2].as_ref().ok_or("tx sa")?;
        if txsa.next_pn() != k.pn + 1 {
            return Err("TX next PN not advanced");
        }
        let t = dev::get_tx_sc_stats(&dev);
        let (pkts, octs) = if k.encrypt {
            (t.out_pkts_encrypted, t.out_octets_encrypted)
        } else {
            (t.out_pkts_protected, t.out_octets_protected)
        };
        let st = stats(&dev.name);
        if pkts != 1 || octs != 42 || st.tx_packets != 1 || st.tx_bytes != 54 {
            return Err("macsec_count_tx / count_tx differ");
        }
        // Receive the frame on the lower device.
        let mut frame = want.clone();
        let r =
            dev::macsec_handle_frame(&lower.snap(), &mut frame, &crate::RxMeta::default(), None);
        if r != crate::iface::RxHandlerResult::Consumed {
            return Err("protected frame not consumed");
        }
        let sc = secy.rx_sc(SCI).ok_or("rx sc")?;
        let rs = dev::get_rx_sc_stats(&dev, &secy, sc);
        let checked = if k.encrypt {
            rs.in_octets_decrypted
        } else {
            rs.in_octets_validated
        };
        let rxsa = sc.sa[2].as_ref().ok_or("rx sa")?;
        if rs.in_pkts_ok != 1 || checked != 42 || rxsa.next_pn() != k.pn + 1 {
            return Err("macsec_post_decrypt counts / next PN differ");
        }
        let st = stats(&dev.name);
        if st.rx_packets != 1 || st.rx_bytes != 54 {
            return Err("count_rx differs");
        }
        Ok(())
    })();
    dev::macsec_dellink(&dev);
    r
}

fn smoke_macsec_ieee_8021ae_known_answers() -> TestResult {
    for (i, k) in KATS.iter().enumerate() {
        if let Err(e) = kat_case(k, 0x5EC0 + i as u64) {
            narf_console::klog!("macsec KAT '{}': {}", k.what, e);
            return TestResult::Fail(e);
        }
    }
    TestResult::Pass
}
kernel_test_in!("net/macsec", smoke_macsec_ieee_8021ae_known_answers);

/// `macsec_handle_frame` / `macsec_post_decrypt` / `handle_not_macsec`:
/// replay protection (late frames), validation modes on a bad ICV, a
/// frame for an unused AN, an unknown SCI and untagged frames, each with
/// Linux's counter and device-stats outcome.
fn smoke_macsec_rx_validation_and_replay() -> TestResult {
    let lower = Lower::new(0x5ED0, SA_MAC);
    let r = (|| {
        let dev = sw_secy(
            &lower,
            LinkData {
                sci: Some(SCI),
                inc_sci: Some(true),
                encoding_sa: Some(2),
                replay_protect: Some(true),
                window: Some(4),
                ..LinkData::default()
            },
        )
        .map_err(|_| "newlink")?;
        let r = rx_validation(&lower, &dev);
        dev::macsec_dellink(&dev);
        r
    })();
    drop(lower);
    r.map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!("net/macsec", smoke_macsec_rx_validation_and_replay);

fn rx_validation(lower: &Lower, dev: &TcbArc<MacsecDev>) -> core::result::Result<(), &'static str> {
    use crate::iface::RxHandlerResult::{Consumed, Pass};
    let key = hex(K128);
    dev::macsec_add_txsa(dev, 2, sa_req(100, 4, &key, true)).map_err(|_| "txsa")?;
    dev::macsec_add_rxsc(dev, SCI, None).map_err(|_| "rxsc")?;
    dev::macsec_add_rxsa(dev, SCI, 2, sa_req(1, 4, &key, true)).map_err(|_| "rxsa")?;
    dev::dev_change_up(dev, true).map_err(|_| "open")?;
    let plain = plain_frame();
    // Frames with PN 100..=109.
    for _ in 0..10 {
        dev::macsec_start_xmit(dev, &plain, crate::TxMeta::plain()).map_err(|_| "xmit")?;
    }
    let frames = take(lower.cookie);
    if frames.len() != 10 {
        return Err("not every frame sent");
    }
    let rx = |f: &[u8]| {
        let mut f = f.to_vec();
        dev::macsec_handle_frame(&lower.snap(), &mut f, &crate::RxMeta::default(), None)
    };
    // PN 109 first (next PN 110, lowest 106), then 104 (late: dropped
    // before decryption), then 106 (in the window: OK).
    rx(&frames[9]);
    rx(&frames[4]);
    rx(&frames[6]);
    let secy = view_of(dev);
    let sc = secy.rx_sc(SCI).ok_or("sc")?;
    let s = dev::get_rx_sc_stats(dev, &secy, sc);
    if s.in_pkts_ok != 2 || s.in_pkts_late != 1 || stats(&dev.name).rx_drop != 1 {
        return Err("replay window outcome differs");
    }
    // A corrupted ICV: strict drops it as not valid (rx_errors).
    let mut bad = frames[8].clone();
    let n = bad.len();
    bad[n - 1] ^= 1;
    rx(&bad);
    let s = dev::get_rx_sc_stats(dev, &secy, sc);
    let sa = dev::get_rx_sa_stats(dev, &secy, sc, 2, sc.sa[2].as_ref().ok_or("sa")?);
    if s.in_pkts_not_valid != 1 || sa.in_pkts_not_valid != 1 || stats(&dev.name).rx_errs != 1 {
        return Err("strict validation of a bad ICV differs");
    }
    // validate check: counted invalid and delivered.
    let check = LinkData {
        validation: Some(ValidationType::Check as u8),
        ..LinkData::default()
    };
    dev::macsec_changelink(dev, Some(&check)).map_err(|_| "changelink")?;
    let before = stats(&dev.name).rx_packets;
    rx(&bad);
    let s = dev::get_rx_sc_stats(dev, &secy, sc);
    if s.in_pkts_invalid != 1 || stats(&dev.name).rx_packets != before + 1 {
        return Err("check validation of a bad ICV differs");
    }
    // No SA on AN 3 under check: InPktsUnusedSA, delivered.
    let mut an3 = frames[7].clone();
    an3[14] = (an3[14] & !MACSEC_AN_MASK) | 3;
    rx(&an3);
    if dev::get_rx_sc_stats(dev, &secy, sc).in_pkts_unused_sa != 1 {
        return Err("unused SA not counted");
    }
    // An unknown SCI under check: InPktsUnknownSCI, and the frame goes on
    // to the lower device stripped (PASS with a window).
    let mut other = frames[7].clone();
    other[20] ^= 0xFF;
    if !matches!(rx(&other), Pass(Some(_))) || dev::get_secy_stats(dev).in_pkts_unknown_sci != 1 {
        return Err("unknown SCI outcome differs");
    }
    // Untagged under check: InPktsUntagged; under strict: InPktsNoTag.
    if rx(&plain) != Pass(None) || dev::get_secy_stats(dev).in_pkts_untagged != 1 {
        return Err("untagged frame under check differs");
    }
    let strict = LinkData {
        validation: Some(ValidationType::Strict as u8),
        ..LinkData::default()
    };
    dev::macsec_changelink(dev, Some(&strict)).map_err(|_| "changelink")?;
    rx(&plain);
    if dev::get_secy_stats(dev).in_pkts_no_tag != 1 {
        return Err("untagged frame under strict differs");
    }
    // A bad SecTAG (V bit): InPktsBadTag + rx_errors.
    let mut v = frames[7].clone();
    v[14] |= MACSEC_TCI_VERSION;
    if rx(&v) != Consumed || dev::get_secy_stats(dev).in_pkts_bad_tag != 1 {
        return Err("bad tag not counted");
    }
    Ok(())
}

/// `tx_sa_update_pn`: the last 32-bit PN is sent, the SA then wraps
/// (`__macsec_pn_wrapped`: inactive, SecY not operational) and the next
/// frame is dropped (`tx_dropped`). Without protection a frame goes out
/// untagged (`OutPktsUntagged`).
fn smoke_macsec_tx_pn_wrap_and_unprotected() -> TestResult {
    let lower = Lower::new(0x5EE0, SA_MAC);
    let r = (|| {
        let dev = sw_secy(&lower, LinkData::default()).map_err(|_| "newlink")?;
        let r = pn_wrap(&lower, &dev);
        dev::macsec_dellink(&dev);
        r
    })();
    drop(lower);
    r.map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!("net/macsec", smoke_macsec_tx_pn_wrap_and_unprotected);

fn pn_wrap(lower: &Lower, dev: &TcbArc<MacsecDev>) -> core::result::Result<(), &'static str> {
    let key = hex(K128);
    dev::macsec_add_txsa(dev, 0, sa_req(0xFFFF_FFFF, 4, &key, true)).map_err(|_| "txsa")?;
    let plain = plain_frame();
    let _ = dev::macsec_start_xmit(dev, &plain, crate::TxMeta::plain());
    let sent = take(lower.cookie);
    let secy = view_of(dev);
    let sa = secy.tx_sc.sa[0].as_ref().ok_or("sa")?;
    if sent.len() != 1 || sent[0][16..20] != [0xFF; 4] || sa.active() || secy.operational() {
        return Err("PN wrap did not deactivate the SA / SecY");
    }
    let _ = dev::macsec_start_xmit(dev, &plain, crate::TxMeta::plain());
    if !take(lower.cookie).is_empty() || stats(&dev.name).tx_drop != 1 {
        return Err("frame sent on a non-operational SecY");
    }
    let unprotected = LinkData {
        protect: Some(false),
        ..LinkData::default()
    };
    dev::macsec_changelink(dev, Some(&unprotected)).map_err(|_| "changelink")?;
    let _ = dev::macsec_start_xmit(dev, &plain, crate::TxMeta::plain());
    if take(lower.cookie) != [plain.clone()] || dev::get_secy_stats(dev).out_pkts_untagged != 1 {
        return Err("unprotected frame differs");
    }
    Ok(())
}

// ── offload ─────────────────────────────────────────────────────────

/// One recorded op: `(name, assoc_num, key length, rx SCI)`.
type OpRecord = (&'static str, u8, usize, Option<Sci>);

/// Records each op as an [`OpRecord`].
#[derive(Debug)]
struct Recorder {
    calls: IrqSafeSpinLock<Vec<OpRecord>>,
    fail: AtomicBool,
}
impl Recorder {
    fn log(&self, op: &'static str, ctx: &MacsecContext<'_>) -> Result<()> {
        self.calls.lock().push((
            op,
            ctx.sa.assoc_num,
            ctx.sa.key.map_or(0, |k| k.len()),
            ctx.rx_sc.map(|sc| sc.sci),
        ));
        if self.fail.load(Ordering::Relaxed) {
            Err(5)
        } else {
            Ok(())
        }
    }
    fn last(&self) -> Option<OpRecord> {
        self.calls.lock().last().copied()
    }
}
impl MacsecOffload for Recorder {
    fn dev_open(&self, c: &MacsecContext<'_>) -> Result<()> {
        // `__dev_open` sets the device running before `ndo_open`.
        if !c.live.is_some_and(SecYHandle::netif_running) {
            return Err(22);
        }
        self.log("dev_open", c)
    }
    fn dev_stop(&self, c: &MacsecContext<'_>) -> Result<()> {
        if c.live.is_some_and(SecYHandle::netif_running) {
            return Err(22);
        }
        self.log("dev_stop", c)
    }
    fn add_secy(&self, c: &MacsecContext<'_>) -> Result<()> {
        self.log("add_secy", c)
    }
    fn upd_secy(&self, c: &MacsecContext<'_>) -> Result<()> {
        self.log("upd_secy", c)
    }
    fn del_secy(&self, c: &MacsecContext<'_>) -> Result<()> {
        self.log("del_secy", c)
    }
    fn add_rxsc(&self, c: &MacsecContext<'_>) -> Result<()> {
        // `create_rx_sc` linked the SC into the live SecY first.
        let sci = c.rx_sc.map_or(0, |sc| sc.sci);
        if !c.live.is_some_and(|h| h.with(|s| s.rx_sc(sci).is_some())) {
            return Err(22);
        }
        self.log("add_rxsc", c)
    }
    fn add_rxsa(&self, c: &MacsecContext<'_>) -> Result<()> {
        if c.sa.rx_sa.is_none() || c.secy.rx_sc(c.rx_sc.map_or(0, |sc| sc.sci)).is_none() {
            return Err(22);
        }
        self.log("add_rxsa", c)
    }
    fn del_rxsa(&self, c: &MacsecContext<'_>) -> Result<()> {
        self.log("del_rxsa", c)
    }
    fn add_txsa(&self, c: &MacsecContext<'_>) -> Result<()> {
        self.log("add_txsa", c)
    }
    fn del_txsa(&self, c: &MacsecContext<'_>) -> Result<()> {
        self.log("del_txsa", c)
    }
    fn upd_txsa(&self, c: &MacsecContext<'_>) -> Result<()> {
        self.log("upd_txsa", c)
    }
    /// Reports the SA's PN as a counter, then (like
    /// `aq_mdo_get_tx_sa_stats`) a hardware next PN of PN + 10 into the
    /// live SA, and fails afterwards when `fail` is set (partial stats +
    /// error).
    fn get_tx_sa_stats(&self, c: &MacsecContext<'_>, out: &mut TxSaStats) -> Result<()> {
        let sa = c.sa.tx_sa.ok_or(22)?;
        let pn = sa.next_pn();
        out.out_pkts_protected = pn as u32;
        sa.set_next_pn(pn + 10);
        if self.fail.load(Ordering::Relaxed) {
            return Err(5);
        }
        Ok(())
    }
}
fn send(_: &[u8], _: crate::TxMeta) -> core::result::Result<(), ()> {
    Ok(())
}
fn recorder() -> Arc<Recorder> {
    Arc::new(Recorder {
        calls: IrqSafeSpinLock::new(Vec::new()),
        fail: AtomicBool::new(false),
    })
}

/// `OffloadedSecY` drives a live MACsec device with `offload mac`: the
/// `mdo_*` order and request checks of `drivers/net/macsec.c`, rollback
/// on a driver error, and the netdev's running state as the ops see it.
fn smoke_macsec_offload_ops_follow_linux_order() -> TestResult {
    let name = crate::iface::register("macsec%d", [2, 9, 9, 9, 9, 8], send);
    let rec = recorder();
    let result = offload_order(&name, &rec);
    crate::iface::unregister(&name);
    let gone = macsec_offload(&name).is_none();
    let redacted = !alloc::format!("{:?}", SaKey::new(&[0x5a; 16]).unwrap()).contains("90");
    match result {
        Ok(()) if gone && redacted => TestResult::Pass,
        Ok(()) => TestResult::Fail("offload outlived its interface / key printed"),
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("net/macsec", smoke_macsec_offload_ops_follow_linux_order);

fn offload_order(name: &str, rec: &Arc<Recorder>) -> core::result::Result<(), &'static str> {
    let mac = [2, 9, 9, 9, 9, 8];
    if OffloadedSecY::create(name, SecY::new("msoff0", mac)).err() != Some(95) {
        return Err("SecY created without a registered offload");
    }
    if !set_macsec_offload(name, rec.clone()) || set_macsec_offload("no-such-if", rec.clone()) {
        return Err("offload registry bound wrong");
    }
    let mut secy = SecY::new("msoff0", mac);
    secy.key_len = 24;
    if OffloadedSecY::create(name, secy).err() != Some(22) {
        return Err("bad key length accepted");
    }
    let mut s =
        OffloadedSecY::create(name, SecY::new("msoff0", mac)).map_err(|_| "create failed")?;
    if rec.last().map(|c| c.0) != Some("add_secy")
        || secy_by_ifindex(0, s.handle().ifindex()).as_ref() != Some(s.handle())
    {
        return Err("mdo_add_secy not called / device not named by ifindex");
    }
    if OffloadedSecY::create(name, SecY::new("msoff0", [2, 9, 9, 9, 9, 7])).err() != Some(17)
        || OffloadedSecY::create(name, SecY::new("msoff1", mac)).err() != Some(16)
    {
        return Err("duplicate name / SCI accepted");
    }
    let peer = make_sci([2, 0, 0, 0, 0, 1], 1);
    if s.add_rxsc(peer, None).is_err()
        || s.add_rxsc(peer, None) != Err(17)
        || s.secy().n_rx_sc != 1
        || rec.last() != Some(("add_rxsc", 0, 0, Some(peer)))
    {
        return Err("add_rxsc wrong");
    }
    let key = [0x42u8; 16];
    let p = SaParams {
        active: Some(true),
        ..SaParams::default()
    };
    let big = SaParams {
        pn: Some(1 << 33),
        ..p
    };
    if s.add_rxsa(peer, 4, &key, p) != Err(22)
        || s.add_rxsa(peer, 0, &key[..8], p) != Err(22)
        || s.add_rxsa(peer, 0, &key, big) != Err(22)
        || s.add_rxsa(peer, 1, &key, p).is_err()
        || s.add_rxsa(peer, 1, &key, p) != Err(16)
        || rec.last() != Some(("add_rxsa", 1, 16, Some(peer)))
    {
        return Err("add_rxsa validation / context wrong");
    }
    if s.del_rxsa(peer, 1) != Err(16) {
        return Err("active RX SA deleted");
    }
    // TX: PN required; the active encoding SA makes the SecY operational;
    // a driver error rolls the update back.
    if s.add_txsa(0, &key, SaParams::default()) != Err(22)
        || s.add_txsa(0, &key, SaParams { pn: Some(1), ..p }).is_err()
        || !s.secy().operational()
    {
        return Err("add_txsa wrong");
    }
    rec.fail.store(true, Ordering::Relaxed);
    if s.upd_txsa(0, Some(100), Some(false)).is_ok()
        || !s.secy().operational()
        || s.secy().tx_sc.sa[0].as_ref().map(TxSa::next_pn) != Some(1)
    {
        return Err("upd_txsa not rolled back");
    }
    rec.fail.store(false, Ordering::Relaxed);
    if s.upd_txsa(0, Some(100), Some(false)).is_err()
        || s.secy().operational()
        || s.tx_sa_stats(0).map(|st| st.out_pkts_protected) != Ok(100)
        || s.secy().tx_sc.sa[0].as_ref().map(TxSa::next_pn) != Some(110)
    {
        return Err("upd_txsa / stats / next PN write-back wrong");
    }
    // A failing op still shows its partial stats and its next PN.
    rec.fail.store(true, Ordering::Relaxed);
    let partial = s.tx_sa_stats(0).map(|st| st.out_pkts_protected);
    rec.fail.store(false, Ordering::Relaxed);
    if partial != Ok(110) || s.secy().tx_sc.sa[0].as_ref().map(TxSa::next_pn) != Some(120) {
        return Err("partial stats / write-back lost on a driver error");
    }
    // `get_secy_stats`: a missing op leaves the zeroed stats.
    if s.dev_stats() != DevStats::default() || s.open().is_err() || s.del_txsa(0).is_err() {
        return Err("default op / open / del_txsa wrong");
    }
    if !s.handle().netif_running() {
        return Err("device not running after open");
    }
    // changelink can't change the cipher suite (-EINVAL), can the rest.
    if s.update_secy(|y| y.xpn = true) != Err(22)
        || s.update_secy(|y| y.replay_window = 8).is_err()
        || rec.last().map(|c| c.0) != Some("upd_secy")
    {
        return Err("changelink rules wrong");
    }
    s.stop();
    if rec.last().map(|c| c.0) != Some("dev_stop") || s.handle().netif_running() {
        return Err("dev_stop wrong");
    }
    let h = s.handle().clone();
    s.destroy();
    if rec.last().map(|c| c.0) != Some("del_secy") || !h.is_dead() {
        return Err("mdo_del_secy not called on destroy");
    }
    if crate::iface::lookup("msoff0").is_some() {
        return Err("MACsec netdev left registered");
    }
    Ok(())
}

/// An offload writes into the live SecY the way Linux drivers write into
/// `struct macsec_secy`: `tx_sa->next_pn` / `rx_sa->next_pn` and
/// `macsec_pn_wrapped` are visible at once, from any view; unregistering
/// the lower device deletes its MACsec devices (`macsec_notify`), with
/// `mdo_del_secy`.
fn smoke_macsec_offload_write_back_live() -> TestResult {
    let name = crate::iface::register("macsec-wb%d", [2, 9, 9, 9, 9, 7], send);
    let rec = recorder();
    let result = write_back(&name, &rec);
    crate::iface::unregister(&name);
    result.map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!("net/macsec", smoke_macsec_offload_write_back_live);

fn write_back(name: &str, rec: &Arc<Recorder>) -> core::result::Result<(), &'static str> {
    if !set_macsec_offload(name, rec.clone()) {
        return Err("offload not registered");
    }
    let mut s = OffloadedSecY::create(name, SecY::new("mswb0", [2, 9, 9, 9, 9, 7]))
        .map_err(|_| "create failed")?;
    let key = [0x24u8; 16];
    let p = SaParams {
        pn: Some(5),
        active: Some(true),
        ..SaParams::default()
    };
    let peer = make_sci([2, 0, 0, 0, 0, 2], 1);
    if s.add_txsa(0, &key, p).is_err()
        || s.add_rxsc(peer, None).is_err()
        || s.add_rxsa(peer, 1, &key, p).is_err()
        || !s.secy().operational()
    {
        return Err("setup failed");
    }
    let view = s.handle().secy();
    view.tx_sc.sa[0].as_ref().ok_or("tx")?.set_next_pn(40);
    view.rx_sc(peer)
        .and_then(|sc| sc.sa[1].as_ref())
        .ok_or("rx")?
        .set_next_pn(77);
    let y = s.secy();
    let rx_pn = y
        .rx_sc(peer)
        .and_then(|sc| sc.sa[1].as_ref())
        .map(RxSa::next_pn);
    if y.tx_sc.sa[0].as_ref().map(TxSa::next_pn) != Some(40) || rx_pn != Some(77) {
        return Err("next PN not live");
    }
    // protect_frames (the default): !oper.
    macsec_pn_wrapped(&view, view.tx_sc.sa[0].as_ref().ok_or("tx")?);
    let y = s.secy();
    if y.tx_sc.sa[0].as_ref().map(TxSa::active) != Some(false) || y.operational() {
        return Err("macsec_pn_wrapped did not deactivate / clear operational");
    }
    // Without protect_frames the SecY stays operational.
    if s.upd_txsa(0, Some(1), Some(true)).is_err()
        || s.update_secy(|y| y.protect_frames = false).is_err()
        || !s.secy().operational()
    {
        return Err("re-activate failed");
    }
    let view = s.handle().secy();
    macsec_pn_wrapped(&view, view.tx_sc.sa[0].as_ref().ok_or("tx")?);
    let y = s.secy();
    if y.tx_sc.sa[0].as_ref().map(TxSa::active) != Some(false) || !y.operational() {
        return Err("pn_wrapped cleared operational without protect_frames");
    }
    let h = s.handle().clone();
    // NETDEV_UNREGISTER of the lower device.
    crate::iface::unregister(name);
    if !h.is_dead() || rec.last().map(|c| c.0) != Some("del_secy") {
        return Err("lower unregister did not delete its MACsec device");
    }
    drop(s);
    Ok(())
}

// ── rtnetlink + generic netlink ─────────────────────────────────────

fn nla(ty: u16, data: &[u8]) -> Vec<u8> {
    let mut a = Attrs::default();
    a.put(ty, data);
    a.0
}
fn nl_msg(ty: u16, flags: u16, seq: u32, payload: &[u8]) -> Vec<u8> {
    let mut m = Vec::new();
    m.extend_from_slice(&((16 + payload.len()) as u32).to_ne_bytes());
    m.extend_from_slice(&ty.to_ne_bytes());
    m.extend_from_slice(&flags.to_ne_bytes());
    m.extend_from_slice(&seq.to_ne_bytes());
    m.extend_from_slice(&0u32.to_ne_bytes());
    m.extend_from_slice(payload);
    m
}
const NLM_F_REQUEST: u16 = 1;
const NLM_F_ACK: u16 = 4;
const NLM_F_EXCL: u16 = 0x200;
const NLM_F_CREATE: u16 = 0x400;
const NLM_F_DUMP: u16 = 0x300;
const RTM_NEWLINK: u16 = 16;
const RTM_DELLINK: u16 = 17;
const RTM_GETLINK: u16 = 18;

fn ifinfo(ifindex: i32) -> Vec<u8> {
    let mut b = vec![0u8; 16];
    b[4..8].copy_from_slice(&ifindex.to_ne_bytes());
    b
}
/// The errno of the first `NLMSG_ERROR` reply (0 for an ACK).
fn errno_of(replies: &[Vec<u8>]) -> Option<i32> {
    replies.iter().find_map(|r| {
        (r.len() >= 20 && u16::from_ne_bytes([r[4], r[5]]) == 2)
            .then(|| -i32::from_ne_bytes([r[16], r[17], r[18], r[19]]))
    })
}
fn rtnl(msg: &[u8]) -> Vec<Vec<u8>> {
    crate::netlink_route::build_replies_with_options(
        msg,
        None,
        crate::netlink_route::ReplyOptions {
            net_admin: true,
            ..Default::default()
        },
    )
    .unwrap_or_default()
}
fn newlink(name: &str, link: u32, data: &[u8], flags: u16) -> Vec<u8> {
    let mut p = ifinfo(0);
    let mut b = Vec::from(name.as_bytes());
    b.push(0);
    p.extend(nla(3, &b));
    p.extend(nla(5, &link.to_ne_bytes()));
    let mut info = nla(1, b"macsec\0");
    info.extend(nla(2, data));
    p.extend(nla(18, &info));
    nl_msg(RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK | flags, 7, &p)
}
fn changelink(ifindex: u32, data: &[u8]) -> Vec<u8> {
    let mut p = ifinfo(ifindex as i32);
    let mut info = nla(1, b"macsec\0");
    info.extend(nla(2, data));
    p.extend(nla(18, &info));
    nl_msg(RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, 10, &p)
}
fn genl(cmd: u8, attrs: &[u8], admin: bool, dump: bool) -> Vec<Vec<u8>> {
    let mut p = vec![cmd, MACSEC_GENL_VERSION, 0, 0];
    p.extend_from_slice(attrs);
    let flags = NLM_F_REQUEST | if dump { NLM_F_DUMP } else { NLM_F_ACK };
    let msg = nl_msg(MACSEC_GENL_ID, flags, 9, &p);
    crate::netlink_generic::build_replies_with_context(
        &msg,
        Default::default(),
        crate::netlink_generic::RequestContext {
            init_net_admin: admin,
            net_admin: admin,
            ..Default::default()
        },
    )
    .unwrap_or_default()
}
/// The payload of attribute `ty` at the top of `attrs`.
fn attr(attrs: &[u8], ty: u16) -> Option<&[u8]> {
    let mut off = 0;
    while off + 4 <= attrs.len() {
        let len = usize::from(u16::from_ne_bytes([attrs[off], attrs[off + 1]]));
        if len < 4 || off + len > attrs.len() {
            return None;
        }
        if u16::from_ne_bytes([attrs[off + 2], attrs[off + 3]]) & 0x3FFF == ty {
            return Some(&attrs[off + 4..off + len]);
        }
        off += (len + 3) & !3;
    }
    None
}

/// `ip link add link <lower> name msnl0 type macsec port 11 encrypt on`,
/// its errno ladder (`macsec_rtnl_policy`, `macsec_validate_attr`,
/// `__rtnl_newlink`), the `IFLA_LINKINFO` / `IFLA_LINK` of the dump,
/// changelink, `ip macsec add ...` through the generic-netlink family
/// (`GENL_ADMIN_PERM`), `ip macsec show` and `ip link del`.
fn smoke_macsec_rtnl_and_genl() -> TestResult {
    ensure_registered();
    let lower = Lower::new(0x5EF0, [2, 0x5e, 0, 0, 0, 1]);
    let r = rtnl_genl(&lower);
    if let Some(d) = dev::by_name("msnl0") {
        dev::macsec_dellink(&d);
    }
    drop(lower);
    r.map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!("net/macsec", smoke_macsec_rtnl_and_genl);

fn rtnl_genl(lower: &Lower) -> core::result::Result<(), &'static str> {
    let link = lower.ifindex();
    let mut data = nla(IFLA_MACSEC_ENCRYPT, &[1]);
    data.extend(nla(IFLA_MACSEC_PORT, &11u16.to_be_bytes()));
    // Policy / validate errors.
    let es_scb = [nla(IFLA_MACSEC_ES, &[1]), nla(IFLA_MACSEC_SCB, &[1])].concat();
    let cases: [(Vec<u8>, i32); 6] = [
        (nla(IFLA_MACSEC_ICV_LEN, &[7]), 34),
        (nla(IFLA_MACSEC_ICV_LEN, &[9]), 22),
        (nla(IFLA_MACSEC_CIPHER_SUITE, &7u64.to_ne_bytes()), 22),
        (es_scb, 22),
        (nla(IFLA_MACSEC_REPLAY_PROTECT, &[1]), 22),
        (nla(IFLA_MACSEC_OFFLOAD, &[2]), 95),
    ];
    for (d, want) in cases.iter() {
        let got = errno_of(&rtnl(&newlink("msnl0", link, d, NLM_F_CREATE | NLM_F_EXCL)));
        if got != Some(*want) {
            return Err("IFLA_MACSEC policy / validate errno differs");
        }
    }
    if errno_of(&rtnl(&newlink("msnl0", 0x7FFF, &data, NLM_F_CREATE))) != Some(19) {
        return Err("unknown IFLA_LINK not -ENODEV");
    }
    if errno_of(&rtnl(&newlink(
        "msnl0",
        link,
        &data,
        NLM_F_CREATE | NLM_F_EXCL,
    ))) != Some(0)
    {
        return Err("ip link add type macsec failed");
    }
    if errno_of(&rtnl(&newlink(
        "msnl0",
        link,
        &data,
        NLM_F_CREATE | NLM_F_EXCL,
    ))) != Some(17)
    {
        return Err("duplicate add not -EEXIST");
    }
    let dev = dev::by_name("msnl0").ok_or("msnl0 missing")?;
    let y = view_of(&dev);
    if y.sci != make_sci([2, 0x5e, 0, 0, 0, 1], 11)
        || !y.tx_sc.encrypt
        || crate::iface::lookup("msnl0").map(|d| d.mtu) != Some(1500 - 32)
    {
        return Err("SecY / MTU differ from macsec_newlink");
    }
    // The dump's IFLA_LINK and IFLA_LINKINFO.
    let dump = rtnl(&nl_msg(
        RTM_GETLINK,
        NLM_F_REQUEST | NLM_F_DUMP,
        8,
        &ifinfo(0),
    ));
    let mine = dump
        .iter()
        .find(|m| m.len() > 32 && m[20..24] == (dev.ifindex() as i32).to_ne_bytes())
        .ok_or("msnl0 not dumped")?;
    let attrs = &mine[32..];
    let info = attr(attrs, 18).ok_or("no IFLA_LINKINFO")?;
    let info_data = attr(info, 2).ok_or("no IFLA_INFO_DATA")?;
    if attr(attrs, 5) != Some(&link.to_ne_bytes()[..])
        || attr(info, 1) != Some(&b"macsec\0"[..])
        || attr(info_data, IFLA_MACSEC_ENCRYPT) != Some(&[1u8][..])
    {
        return Err("IFLA_LINK / IFLA_LINKINFO differ");
    }
    // changelink: the encoding SA may change, the cipher suite not.
    let enc_sa = nla(IFLA_MACSEC_ENCODING_SA, &[1]);
    if errno_of(&rtnl(&changelink(dev.ifindex(), &enc_sa))) != Some(0)
        || view_of(&dev).tx_sc.encoding_sa != 1
        || view_of(&dev).operational()
    {
        return Err("changelink encoding_sa differs");
    }
    let cs = nla(
        IFLA_MACSEC_CIPHER_SUITE,
        &MACSEC_CIPHER_ID_GCM_AES_256.to_ne_bytes(),
    );
    if errno_of(&rtnl(&changelink(dev.ifindex(), &cs))) != Some(22) {
        return Err("changelink cipher suite not -EINVAL");
    }
    // ip macsec add msnl0 tx sa 1 pn 5 on key 01 <16 bytes>.
    let ifx = nla(MACSEC_ATTR_IFINDEX, &dev.ifindex().to_ne_bytes());
    let mut sa = nla(MACSEC_SA_ATTR_AN, &[1]);
    sa.extend(nla(MACSEC_SA_ATTR_PN, &5u32.to_ne_bytes()));
    sa.extend(nla(MACSEC_SA_ATTR_ACTIVE, &[1]));
    sa.extend(nla(MACSEC_SA_ATTR_KEY, &[0x33; 16]));
    sa.extend(nla(MACSEC_SA_ATTR_KEYID, &[1; 16]));
    let add_txsa = [ifx.clone(), nla(MACSEC_ATTR_SA_CONFIG, &sa)].concat();
    if errno_of(&genl(MACSEC_CMD_ADD_TXSA, &add_txsa, false, false)) != Some(1) {
        return Err("unprivileged add_txsa not -EPERM");
    }
    if errno_of(&genl(MACSEC_CMD_ADD_TXSA, &add_txsa, true, false)) != Some(0)
        || errno_of(&genl(MACSEC_CMD_ADD_TXSA, &add_txsa, true, false)) != Some(16)
        || !view_of(&dev).operational()
    {
        return Err("add_txsa / -EBUSY / operational differ");
    }
    // An 8-byte PN on a non-XPN SecY: -EINVAL.
    let mut bad = nla(MACSEC_SA_ATTR_AN, &[2]);
    bad.extend(nla(MACSEC_SA_ATTR_PN, &5u64.to_ne_bytes()));
    bad.extend(nla(MACSEC_SA_ATTR_KEY, &[0x33; 16]));
    bad.extend(nla(MACSEC_SA_ATTR_KEYID, &[1; 16]));
    let bad_pn = [ifx.clone(), nla(MACSEC_ATTR_SA_CONFIG, &bad)].concat();
    if errno_of(&genl(MACSEC_CMD_ADD_TXSA, &bad_pn, true, false)) != Some(22) {
        return Err("8-byte PN accepted without XPN");
    }
    // ip macsec add msnl0 rx port 1 address 02:00:00:00:00:02 + an SA.
    let peer = make_sci([2, 0, 0, 0, 0, 2], 1);
    let rxsc = nla(
        MACSEC_ATTR_RXSC_CONFIG,
        &nla(MACSEC_RXSC_ATTR_SCI, &peer.to_be_bytes()),
    );
    let add_rxsc = [ifx.clone(), rxsc.clone()].concat();
    if errno_of(&genl(MACSEC_CMD_ADD_RXSC, &add_rxsc, true, false)) != Some(0) {
        return Err("add_rxsc failed");
    }
    let mut rsa = nla(MACSEC_SA_ATTR_AN, &[0]);
    rsa.extend(nla(MACSEC_SA_ATTR_KEY, &[0x44; 16]));
    rsa.extend(nla(MACSEC_SA_ATTR_KEYID, &[2; 16]));
    let add_rxsa = [ifx.clone(), rxsc.clone(), nla(MACSEC_ATTR_SA_CONFIG, &rsa)].concat();
    if errno_of(&genl(MACSEC_CMD_ADD_RXSA, &add_rxsa, true, false)) != Some(0) {
        return Err("add_rxsa failed");
    }
    // ip macsec show: one GET_TXSC message for msnl0.
    let shown = genl(MACSEC_CMD_GET_TXSC, &[], false, true);
    let ifindex = dev.ifindex().to_ne_bytes();
    let msg = shown
        .iter()
        .find(|m| m.len() > 20 && attr(&m[20..], MACSEC_ATTR_IFINDEX) == Some(&ifindex[..]))
        .ok_or("msnl0 not in the dump")?;
    let a = &msg[20..];
    let secy = attr(a, MACSEC_ATTR_SECY).ok_or("no SECY")?;
    let txsa = attr(attr(a, MACSEC_ATTR_TXSA_LIST).ok_or("no TXSA_LIST")?, 1).ok_or("no TX SA")?;
    let sc = attr(attr(a, MACSEC_ATTR_RXSC_LIST).ok_or("no RXSC_LIST")?, 1).ok_or("no RX SC")?;
    let rxsa = attr(attr(sc, MACSEC_RXSC_ATTR_SA_LIST).ok_or("no SA_LIST")?, 1).ok_or("no SA")?;
    if attr(secy, MACSEC_SECY_ATTR_SCI) != Some(&y.sci.to_be_bytes()[..])
        || attr(secy, MACSEC_SECY_ATTR_CIPHER_SUITE)
            != Some(&MACSEC_DEFAULT_CIPHER_ID.to_ne_bytes()[..])
        || attr(secy, MACSEC_SECY_ATTR_ENCODING_SA) != Some(&[1u8][..])
        || attr(txsa, MACSEC_SA_ATTR_AN) != Some(&[1u8][..])
        || attr(txsa, MACSEC_SA_ATTR_PN) != Some(&5u32.to_ne_bytes()[..])
        || attr(txsa, MACSEC_SA_ATTR_KEYID) != Some(&[1u8; 16][..])
        || attr(sc, MACSEC_RXSC_ATTR_SCI) != Some(&peer.to_be_bytes()[..])
        || attr(rxsa, MACSEC_SA_ATTR_PN) != Some(&1u32.to_ne_bytes()[..])
        || attr(rxsa, MACSEC_SA_ATTR_ACTIVE) != Some(&[0u8][..])
        || attr(a, MACSEC_ATTR_TXSC_STATS).is_none()
        || attr(a, MACSEC_ATTR_SECY_STATS).is_none()
    {
        return Err("GET_TXSC dump differs from dump_secy");
    }
    // offload mac without ops: -EOPNOTSUPP (`macsec_update_offload`).
    let off = [
        ifx.clone(),
        nla(MACSEC_ATTR_OFFLOAD, &nla(MACSEC_OFFLOAD_ATTR_TYPE, &[2])),
    ]
    .concat();
    if errno_of(&genl(MACSEC_CMD_UPD_OFFLOAD, &off, true, false)) != Some(95) {
        return Err("offload mac without ops not -EOPNOTSUPP");
    }
    let del = nl_msg(
        RTM_DELLINK,
        NLM_F_REQUEST | NLM_F_ACK,
        12,
        &ifinfo(dev.ifindex() as i32),
    );
    if errno_of(&rtnl(&del)) != Some(0) || dev::by_name("msnl0").is_some() {
        return Err("ip link del failed");
    }
    let lo_del = nl_msg(
        RTM_DELLINK,
        NLM_F_REQUEST | NLM_F_ACK,
        13,
        &ifinfo(link as i32),
    );
    if errno_of(&rtnl(&lo_del)) != Some(95) {
        return Err("deleting a device of no link kind not -EOPNOTSUPP");
    }
    Ok(())
}

/// `macsec_notify` on the netdev notifier chain: the lower device's
/// carrier (NETDEV_UP / NETDEV_CHANGE, `netif_stacked_transfer_operstate`)
/// and MTU (NETDEV_CHANGEMTU: only ever lowered) reach its MACsec device; `macsec_change_mtu` refuses
/// an MTU past the lower one minus ICV and longest SecTAG (-ERANGE).
fn smoke_macsec_lower_carrier_and_mtu() -> TestResult {
    let lower = Lower::new(0x5F00, [2, 0x5f, 0, 0, 0, 1]);
    let r = (|| {
        let dev = sw_secy(&lower, LinkData::default()).map_err(|_| "newlink")?;
        let r = lower_events(&lower, &dev);
        dev::macsec_dellink(&dev);
        r
    })();
    drop(lower);
    r.map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!("net/macsec", smoke_macsec_lower_carrier_and_mtu);

fn lower_events(lower: &Lower, dev: &TcbArc<MacsecDev>) -> core::result::Result<(), &'static str> {
    let snap = |n: &str| crate::iface::lookup(n).ok_or("device gone");
    // NETDEV_UP of the lower device: its carrier (on) stacks.
    crate::iface::set_link_state(&lower.name, true);
    if !snap(&dev.name)?.carrier {
        return Err("NETDEV_UP did not stack the lower device's carrier");
    }
    crate::iface::set_link_metadata(&lower.name, false, None, None);
    crate::iface::linkwatch_run_queue();
    if snap(&dev.name)?.carrier {
        return Err("carrier loss not stacked");
    }
    crate::iface::set_link_metadata(&lower.name, true, None, None);
    if !snap(&dev.name)?.carrier {
        return Err("carrier gain not stacked");
    }
    crate::iface::try_set_mtu(&lower.name, 1400).map_err(|_| "lower MTU")?;
    if snap(&dev.name)?.mtu != 1400 - 32 {
        return Err("NETDEV_CHANGEMTU did not lower the MACsec MTU");
    }
    crate::iface::try_set_mtu(&lower.name, 1500).map_err(|_| "lower MTU")?;
    if snap(&dev.name)?.mtu != 1400 - 32 {
        return Err("NETDEV_CHANGEMTU raised the MACsec MTU");
    }
    if crate::iface::try_set_mtu(&dev.name, 1469) != Err(34)
        || crate::iface::try_set_mtu(&dev.name, 1468).is_err()
        || snap(&dev.name)?.mtu != 1468
    {
        return Err("macsec_change_mtu limits differ");
    }
    Ok(())
}

/// MACsec on the crypto API: bit-exact against the library path, XPN,
/// and the synchronous-implementation mask.
#[path = "macsec_api_tests.rs"]
mod api_tests;
