// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/ath/ath11k/. See LICENSES.md.

//! ath11k station mac layer offline tests.
//!
//! A scripted fake firmware ([`World`]) sits behind [`FakeWmi`] /
//! [`FakeDp`]: it records every WMI command, answers the ones Linux
//! waits for (VDEV_START_RESP, PEER_ASSOC_CONF, INSTALL_KEY_COMPLETE,
//! scan events, MGMT_TX_COMPLETION, …), plays an access point for
//! Authentication / Association and runs a real WPA2-PSK authenticator
//! (PTK derived with `narf_wireless::eapol::derive_ptk`, MICs and the
//! AES-wrapped GTK verified both ways).
//!
//! Oracles: every expected WMI command is built with the `wmi.rs`
//! encoders (byte-pinned to Linux in `wmi_tests.rs`) from parameter
//! values derived by hand from Linux `ath11k/mac.c`, `reg.c` and
//! mac80211 — each value's origin is commented. The 802.11 frames are
//! literal bytes written out from mac80211's field order.

extern crate alloc;

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::pin;
use core::task::{Context, Poll, Waker};

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
use narf_wireless::eapol::{self, HmacPrimitive, KeyFrame};
use narf_wireless::{
    AssociateRequest, ControlPort, ExternalSecurity, MlmeAssocRequest, MlmeAuthRequest,
    ScanRequest, SecurityConfig,
};

use super::mac::{self, *};
use super::mac_frame::{self as frame, Band};
use super::mac_peer::{self as peer, ChanDef, StaBw, Width};
use super::mac_reg::{self as reg, chan_flag, fw_flag, Wiphy};
use super::wmi::*;

type R = Result<(), &'static str>;

fn run(f: impl FnOnce() -> R) -> TestResult {
    match f() {
        Ok(()) => TestResult::Pass,
        Err(m) => TestResult::Fail(m),
    }
}

macro_rules! ensure {
    ($c:expr, $m:expr) => {
        if !$c {
            return Err($m);
        }
    };
}

/// Drive a future whose waits are all immediately ready.
fn block<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..16 {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
    panic!("mac future did not complete");
}

/// Run `f` with the Wi-Fi diag latch cleared; return what it latched
/// and restore the previous diag state.
fn latched<T>(f: impl FnOnce() -> T) -> (T, u32, u32) {
    use narf_memory::diag;
    let s = diag::snapshot();
    diag::__reset_for_test();
    let v = f();
    let got = diag::snapshot();
    diag::__reset_for_test();
    diag::set_phase(s.phase);
    diag::set_heap_kb(s.heap_used_kb, s.heap_total_kb);
    if s.first_pf_seen {
        diag::note_pf(s.first_pf_cr2, s.first_pf_rip);
    }
    if s.panic_latched {
        diag::latch_panic(s.panic_marker);
    }
    diag::set_wifi_stage(s.wifi_stage);
    diag::latch_wifi_error(s.wifi_err, s.wifi_detail);
    (v, got.wifi_err, got.wifi_detail)
}

fn le(ws: &[u32]) -> Vec<u8> {
    ws.iter().flat_map(|w| w.to_le_bytes()).collect()
}

fn tlv(tag: u16, value: &[u8]) -> Vec<u8> {
    let mut v = le(&[((tag as u32) << 16) | value.len() as u32]);
    v.extend_from_slice(value);
    v
}

fn event(id: u32, tlvs: &[Vec<u8>]) -> Vec<u8> {
    let mut v = le(&[id]);
    for t in tlvs {
        v.extend_from_slice(t);
    }
    v
}

fn mac_words(m: &[u8; 6]) -> [u32; 2] {
    [
        u32::from_le_bytes([m[0], m[1], m[2], m[3]]),
        u32::from_le_bytes([m[4], m[5], 0, 0]),
    ]
}

// ── Fixture constants ───────────────────────────────────────────────

pub(super) const OWN: [u8; 6] = [0x00, 0x03, 0x7F, 0x12, 0x34, 0x56];
pub(super) const BSSID: [u8; 6] = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];
const BSSID2: [u8; 6] = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01];
pub(super) const SSID: &[u8] = b"narf-ap";
const PDEV: u32 = 0;
/// `ht_cap_info`: ENABLED | HT20_SGI | DYNAMIC_SMPS | TX_STBC |
/// RX_STBC_1SS | LDPC | HT40_SGI | RX_LDPC (`WMI_HT_CAP_*`).
const HT_CAP_INFO: u32 = 0x185F;
/// `vht_cap`: MAX_MPDU_11454 | 160 MHz | RXLDPC | SGI80 | SGI160 |
/// TXSTBC | RXSTBC_1 | SU_BFER | SU_BFEE | BFEE_STS=3 | SOUND_DIM=1 |
/// MU_BFEE | A-MPDU exponent 7.
const VHT_CAP: u32 = 0x0391_79F6;
const MAX_MSG_LEN: u32 = 2048;

fn svc_map(bits: &[u32]) -> ServiceMap {
    let mut m = ServiceMap::default();
    for &b in bits {
        m.set(b);
    }
    m
}

fn caps(six_ghz: bool, svc: &[u32]) -> DeviceCaps {
    let hal = HalRegCapExt {
        low_2ghz_chan: 2312,
        high_2ghz_chan: 2732,
        low_5ghz_chan: 5160,
        high_5ghz_chan: if six_ghz { 7125 } else { 5920 },
        ..Default::default()
    };
    let band = BandCap {
        ht_cap_info: HT_CAP_INFO,
        ..Default::default()
    };
    DeviceCaps {
        mac_addr: OWN,
        pdev_id: PDEV,
        pdev: PdevCap {
            pdev_id: PDEV,
            supported_bands: WMI_HOST_WLAN_2G_5G_CAP,
            tx_chain_mask: 3,
            rx_chain_mask: 3,
            vht_cap: VHT_CAP,
            band_2g: band,
            band_5g: band,
            ..Default::default()
        },
        hal_reg_cap: hal,
        hal_reg_cap_2g: hal,
        hal_reg_cap_5g: hal,
        svc: svc_map(svc),
        hw_max_tx_power: 30,
        num_radios: 1,
    }
}

fn rrule(start: u16, end: u16, bw: u16, pwr: u8, flags: u16) -> RegRule {
    RegRule {
        start_freq: start,
        end_freq: end,
        max_bw: bw,
        reg_power: pwr,
        ant_gain: 0,
        flags,
        ..Default::default()
    }
}

/// A US-like REG_CHAN_LIST_CC_EXT: 2.4 GHz 2402–2472, 5 GHz U-NII-1/2A
/// (DFS)/2C (DFS)/3, 6 GHz LPI rules (AP and default client differ in
/// power so a STA vdev changes the channel list).
fn us_reg(ext: bool) -> RegInfo {
    let mut r = RegInfo {
        is_ext_reg_event: ext,
        alpha2: *b"US",
        dfs_region: reg::dfs_region::FCC,
        max_bw_2ghz: 40,
        max_bw_5ghz: 160,
        rules_2ghz: vec![rrule(2402, 2472, 40, 30, 0)],
        rules_5ghz: vec![
            rrule(5170, 5250, 80, 23, 0),
            rrule(5250, 5330, 80, 23, fw_flag::RADAR),
            rrule(5490, 5730, 160, 23, fw_flag::RADAR),
            rrule(5735, 5835, 80, 30, 0),
        ],
        ..Default::default()
    };
    if ext {
        r.rules_6ghz_ap[WMI_REG_INDOOR_AP] = vec![rrule(5945, 7125, 160, 24, 0)];
        r.max_bw_6ghz_ap[WMI_REG_INDOOR_AP] = 160;
        r.rules_6ghz_client[WMI_REG_INDOOR_AP][0] = vec![rrule(5945, 7125, 160, 18, 0)];
        r.max_bw_6ghz_client[WMI_REG_INDOOR_AP][0] = 160;
    }
    r
}

// ── Fake firmware + AP ──────────────────────────────────────────────

#[derive(Clone, Debug)]
pub(super) struct FwCfg {
    pub(super) scan_started: bool,
    pub(super) scan_start_failed: bool,
    pub(super) scan_completed: bool,
    /// `None` → no VDEV_START_RESP.
    pub(super) vdev_start_status: Option<u32>,
    pub(super) peer_assoc_conf: bool,
    pub(super) install_key_status: Option<u32>,
    pub(super) peer_map: bool,
    pub(super) mgmt_ack: bool,
    /// Whether the AP ACKs mac80211 connection-monitor Null frames.
    pub(super) nullfunc_ack: bool,
    /// `None` → the AP never answers.
    pub(super) auth_status: Option<u16>,
    /// Events delivered during the Authentication exchange, ahead of the
    /// AP's answer.
    pub(super) login_strays: Vec<Vec<u8>>,
    pub(super) assoc_status: Option<u16>,
    /// A Reassociation Response status, or the regular association status.
    pub(super) reassoc_status: Option<u16>,
    /// Frames (`(channel, snr, frame)`) delivered as MGMT_RX between
    /// STARTED and COMPLETED.
    pub(super) beacons: Vec<(u32, u32, Vec<u8>)>,
    /// Run the WPA2 authenticator after a successful association.
    pub(super) eapol: bool,
    pub(super) send_m1: bool,
    pub(super) bad_m3_mic: bool,
    pub(super) m3_rsn: Option<Vec<u8>>,
    /// The AP's RSNE (+ RSNXE) elements for the authenticator's M3
    /// (`None` = [`AP_RSN_IE`]).
    pub(super) ap_sec_ies: Option<Vec<u8>>,
    /// An IGTK KDE in M3: (key id, IPN, IGTK).
    pub(super) igtk: Option<(u16, [u8; 6], [u8; 16])>,
    /// Our RSNE (+ RSNXE) the AP expects in M2 (`None` = [`STA_RSN_IE`]).
    pub(super) sta_ies: Option<Vec<u8>>,
    /// The AP does SAE (hostapd `handle_auth_sae`).
    pub(super) sae: Option<SaeAp>,
    /// Elements appended to the Association Response (HE, ...).
    pub(super) assoc_extra: Vec<u8>,
    /// Retransmit M3 once (next replay counter) right after it.
    pub(super) m3_repeat: bool,
    /// Replace the built-in CCMP authenticator: every EAPOL frame the
    /// station sends goes here (`mac_sec_tests.rs`: TKIP / GCMP / WPA1).
    pub(super) eth_hook: Option<fn(&mut World, &[u8])>,
}

/// The fake AP's SAE behaviour.
#[derive(Clone, Debug, Default)]
pub(super) struct SaeAp {
    pub(super) password: Vec<u8>,
    /// H2E (Commit status 126) instead of hunting and pecking.
    pub(super) h2e: bool,
    /// Ask for this anti-clogging token first (status 76).
    pub(super) token: Option<Vec<u8>>,
    /// Answer the Commit with this status instead.
    pub(super) reject: Option<u16>,
    /// Corrupt the AP's Confirm.
    pub(super) bad_confirm: bool,
    /// SAE-EXT-KEY: bind the AP's (H2E) session to AKM 24.
    pub(super) ext_key: bool,
}

impl Default for FwCfg {
    fn default() -> Self {
        FwCfg {
            scan_started: true,
            scan_start_failed: false,
            scan_completed: true,
            vdev_start_status: Some(0),
            peer_assoc_conf: true,
            install_key_status: Some(0),
            peer_map: true,
            mgmt_ack: true,
            nullfunc_ack: true,
            auth_status: Some(0),
            login_strays: Vec::new(),
            assoc_status: Some(0),
            reassoc_status: None,
            beacons: Vec::new(),
            eapol: false,
            send_m1: true,
            bad_m3_mic: false,
            m3_rsn: None,
            ap_sec_ies: None,
            igtk: None,
            sta_ies: None,
            sae: None,
            assoc_extra: Vec::new(),
            m3_repeat: false,
            eth_hook: None,
        }
    }
}

struct HmacSha1;
impl HmacPrimitive for HmacSha1 {
    fn out_len(&self) -> usize {
        20
    }
    fn mac(&self, key: &[u8], data: &[u8]) -> Vec<u8> {
        narf_crypto::pbkdf2_sha1::hmac_sha1(key, data).to_vec()
    }
}

/// `E_K(block)` via AES-CTR on a zero block (CTR's first keystream
/// block is `E_K(counter)`).
fn aes_encrypt(k: &[u8; 16], block: [u8; 16]) -> [u8; 16] {
    let mut b = [0u8; 16];
    narf_crypto::aes_ctr::ctr_apply(k, block, &mut b);
    b
}

/// RFC 3394 §2.2.1 key wrap (the authenticator side).
fn aes_key_wrap(kek: &[u8; 16], plain: &[u8]) -> Vec<u8> {
    let n = plain.len() / 8;
    let mut a = [0xA6u8; 8];
    let mut r: Vec<[u8; 8]> = plain
        .chunks_exact(8)
        .map(|c| c.try_into().unwrap())
        .collect();
    for j in 0..6u64 {
        for (i, ri) in r.iter_mut().enumerate() {
            let mut b = [0u8; 16];
            b[..8].copy_from_slice(&a);
            b[8..].copy_from_slice(ri);
            let e = aes_encrypt(kek, b);
            let t = (n as u64) * j + i as u64 + 1;
            for (x, y) in a.iter_mut().zip(e[..8].iter().zip(t.to_be_bytes().iter())) {
                *x = y.0 ^ y.1;
            }
            ri.copy_from_slice(&e[8..]);
        }
    }
    let mut out = a.to_vec();
    for b in r {
        out.extend_from_slice(&b);
    }
    out
}

pub(super) const PMK: [u8; 32] = [0x5A; 32];
const ANONCE: [u8; 32] = [0x11; 32];
const SNONCE_FILL: u8 = 0x22;
pub(super) const GTK: [u8; 16] = [0x7C; 16];
const GTK_IDX: u8 = 1;

#[derive(Default)]
pub(super) struct Ap {
    /// The PMK (`None` = [`PMK`]; SAE sets it).
    pub(super) pmk: Option<[u8; 32]>,
    /// The PMKID of the last completed SAE (`sae->pmkid`).
    pub(super) pmkid: Option<[u8; 16]>,
    /// The AKM the station chose (from its M2 RSNE).
    pub(super) km: Option<eapol::KeyMgmt>,
    /// The ANonce of the handshake in progress (`None` = [`ANONCE`]).
    pub(super) anonce: Option<[u8; 32]>,
    /// The replay counter of the last M3 (M4 echoes it).
    pub(super) m3_rc: u64,
    pub(super) ptk: Option<eapol::Ptk>,
    /// The AP's SAE session and the SAE frames the station sent
    /// (transaction, status, body).
    pub(super) sae: Option<narf_wireless::sae::SaeSession>,
    pub(super) sae_rx: Vec<(u16, u16, Vec<u8>)>,
    pub(super) m2_mic_ok: bool,
    pub(super) m2_rsn_ok: bool,
    pub(super) m4_ok: bool,
}

#[derive(Default)]
pub(super) struct World {
    pub(super) now: u64,
    /// The radio-wide `dfs_block_radar_events` switch the FakeDp reports.
    pub(super) radar_blocked: bool,
    pub(super) cfg: Option<FwCfg>,
    pub(super) sent: Vec<WmiCmd>,
    pub(super) mgmt: Vec<Vec<u8>>,
    pub(super) events: VecDeque<Vec<u8>>,
    pub(super) next_desc: u32,
    pub(super) done_descs: Vec<u32>,
    pub(super) eapol_rx: VecDeque<Vec<u8>>,
    pub(super) rng_error: bool,
    /// Sends of these exact commands fail with the errno (and are not
    /// recorded in `sent`): a WMI send error such as a credit timeout.
    pub(super) send_fail: Vec<(WmiCmd, i32)>,
    pub(super) rng_calls: u32,
    pub(super) eth_tx: Vec<Vec<u8>>,
    /// `DataPort::send_eapol`'s DONT_ENCRYPT flag, per supplicant frame.
    pub(super) eapol_no_encrypt: Vec<bool>,
    /// Michael MIC failures for `DataPort::take_mic_failures`.
    pub(super) mic_failures: Vec<([u8; 6], bool)>,
    pub(super) ap: Ap,
    pub(super) dp_calls: Vec<&'static str>,
    pub(super) authorized: Option<bool>,
    pub(super) sta_wme: Option<bool>,
    pub(super) pn: Vec<(u32, bool, bool)>,
    /// `(start, tid, buf_size, ssn)` per ampdu_action.
    pub(super) ampdu: Vec<(bool, u8, u16, u16)>,
    /// Further WMI events the firmware sends during each scan, after the
    /// beacons and before COMPLETED (CHAN_INFO, ...).
    pub(super) scan_events: Vec<Vec<u8>>,
    /// `(°C, pdev_id)` the firmware answers each PDEV_GET_TEMPERATURE with
    /// (`WMI_PDEV_TEMPERATURE_EVENTID`); `None` = no answer.
    pub(super) temperature: Option<(i32, u32)>,
}

type Shared = Arc<IrqSafeSpinLock<World>>;

struct FakeWmi(Shared);
struct FakeDp(Shared);

pub(super) fn mgmt_rx_event(chan: u32, snr: u32, freq: u32, status: u32, f: &[u8]) -> Vec<u8> {
    let mut hdr = le(&[chan, snr, 0, 0, f.len() as u32, status]);
    hdr.extend_from_slice(&le(&[0, 0, 0, 0, 0, 0, 0, 0, 0, PDEV, freq]));
    let mut fr = f.to_vec();
    while fr.len() % 4 != 0 {
        fr.push(0);
    }
    event(
        WMI_MGMT_RX_EVENTID,
        &[tlv(WMI_TAG_MGMT_RX_HDR, &hdr), tlv(WMI_TAG_ARRAY_BYTE, &fr)],
    )
}

fn scan_ev(ty: u32, reason: u32, vdev: u32) -> Vec<u8> {
    event(
        WMI_SCAN_EVENTID,
        &[tlv(
            WMI_TAG_SCAN_EVENT,
            &le(&[ty, reason, 0, 1, ATH11K_SCAN_ID, vdev, 0]),
        )],
    )
}

fn vdev_peer_ev(id: u32, tag: u16, vdev: u32, m: &[u8; 6]) -> Vec<u8> {
    let w = mac_words(m);
    event(id, &[tlv(tag, &le(&[vdev, w[0], w[1]]))])
}

impl World {
    pub(super) fn cfg(&self) -> FwCfg {
        self.cfg.clone().unwrap_or_default()
    }

    pub(super) fn on_cmd(&mut self, c: &WmiCmd) {
        let cfg = self.cfg();
        let w = |i: usize| {
            u32::from_le_bytes([
                c.buf[4 * i],
                c.buf[4 * i + 1],
                c.buf[4 * i + 2],
                c.buf[4 * i + 3],
            ])
        };
        match c.cmd_id {
            WMI_START_SCAN_CMDID => {
                let vdev = w(3);
                if cfg.scan_start_failed {
                    self.events
                        .push_back(scan_ev(scan_event::START_FAILED, 0, vdev));
                    return;
                }
                if !cfg.scan_started {
                    return;
                }
                self.events.push_back(scan_ev(scan_event::STARTED, 0, vdev));
                for (ch, snr, f) in &cfg.beacons {
                    let freq = frame::channel_to_freq(
                        *ch,
                        if *ch <= 14 { Band::Ghz2 } else { Band::Ghz5 },
                    )
                    .unwrap();
                    self.events.push_back(mgmt_rx_event(*ch, *snr, freq, 0, f));
                }
                self.events.extend(self.scan_events.iter().cloned());
                if cfg.scan_completed {
                    self.events.push_back(scan_ev(
                        scan_event::COMPLETED,
                        scan_reason::COMPLETED,
                        vdev,
                    ));
                }
            }
            WMI_STOP_SCAN_CMDID => {
                let vdev = w(4);
                self.events
                    .push_back(scan_ev(scan_event::COMPLETED, scan_reason::CANCELLED, vdev));
            }
            WMI_VDEV_START_REQUEST_CMDID | WMI_VDEV_RESTART_REQUEST_CMDID => {
                if let Some(st) = cfg.vdev_start_status {
                    self.events.push_back(event(
                        WMI_VDEV_START_RESP_EVENTID,
                        &[tlv(
                            WMI_TAG_VDEV_START_RESPONSE_EVENT,
                            &le(&[w(1), 0, 0, st, 3, 0, 0, 2, 2, 30]),
                        )],
                    ));
                }
            }
            WMI_WOW_HOSTWAKEUP_FROM_SLEEP_CMDID => {
                // `ath11k_wmi_event_wow_wakeup_host`: wmi_wow_ev_arg
                // {vdev_id, flag, wake_reason, data_len}.
                self.events.push_back(event(
                    WMI_WOW_WAKEUP_HOST_EVENTID,
                    &[tlv(WMI_TAG_WOW_EVENT_INFO, &le(&[0, 0, 0, 0]))],
                ));
            }
            WMI_PDEV_GET_TEMPERATURE_CMDID => {
                if let Some((temp, pdev_id)) = self.temperature {
                    // struct wmi_pdev_temperature_event {temp, pdev_id}.
                    self.events.push_back(event(
                        WMI_PDEV_TEMPERATURE_EVENTID,
                        &[tlv(
                            WMI_TAG_PDEV_TEMPERATURE_EVENT,
                            &le(&[temp as u32, pdev_id]),
                        )],
                    ));
                }
            }
            WMI_VDEV_DELETE_CMDID => {
                self.events.push_back(event(
                    WMI_VDEV_DELETE_RESP_EVENTID,
                    &[tlv(WMI_TAG_VDEV_DELETE_RESP_EVENT, &le(&[w(1)]))],
                ));
            }
            WMI_VDEV_STOP_CMDID => {
                self.events.push_back(event(
                    WMI_VDEV_STOPPED_EVENTID,
                    &[tlv(WMI_TAG_VDEV_STOPPED_EVENT, &le(&[w(1)]))],
                ));
            }
            WMI_PEER_ASSOC_CMDID => {
                if cfg.peer_assoc_conf {
                    let m = [c.buf[4], c.buf[5], c.buf[6], c.buf[7], c.buf[8], c.buf[9]];
                    self.events.push_back(vdev_peer_ev(
                        WMI_PEER_ASSOC_CONF_EVENTID,
                        WMI_TAG_PEER_ASSOC_CONF_EVENT,
                        w(3),
                        &m,
                    ));
                }
            }
            WMI_VDEV_INSTALL_KEY_CMDID => {
                if let Some(st) = cfg.install_key_status {
                    let m = [
                        c.buf[8], c.buf[9], c.buf[10], c.buf[11], c.buf[12], c.buf[13],
                    ];
                    let mw = mac_words(&m);
                    self.events.push_back(event(
                        WMI_VDEV_INSTALL_KEY_COMPLETE_EVENTID,
                        &[tlv(
                            WMI_TAG_VDEV_INSTALL_KEY_COMPLETE_EVENT,
                            &le(&[w(1), mw[0], mw[1], w(4), w(5), st]),
                        )],
                    ));
                }
            }
            WMI_PEER_DELETE_CMDID => {
                let m = [
                    c.buf[8], c.buf[9], c.buf[10], c.buf[11], c.buf[12], c.buf[13],
                ];
                self.events.push_back(vdev_peer_ev(
                    WMI_PEER_DELETE_RESP_EVENTID,
                    WMI_TAG_PEER_DELETE_RESP_EVENT,
                    w(1),
                    &m,
                ));
            }
            _ => {}
        }
    }

    fn on_mgmt(&mut self, f: &[u8]) -> u32 {
        let desc = self.next_desc;
        self.next_desc += 1;
        self.on_mgmt_desc(f, desc)
    }

    /// The firmware side of `WMI_MGMT_TX_SEND_CMDID` for buffer `desc`.
    pub(super) fn on_mgmt_desc(&mut self, f: &[u8], desc: u32) -> u32 {
        let cfg = self.cfg();
        self.mgmt.push(f.to_vec());
        self.events.push_back(event(
            WMI_MGMT_TX_COMPLETION_EVENTID,
            &[tlv(
                WMI_TAG_MGMT_TX_COMPL_EVENT,
                &le(&[desc, if cfg.mgmt_ack { 0 } else { 1 }, PDEV, 0, 0]),
            )],
        ));
        let fc = u16::from_le_bytes([f[0], f[1]]);
        let bssid: [u8; 6] = f[4..10].try_into().unwrap();
        match fc & 0xFC {
            frame::stype::AUTH if f.len() >= 30 && f[24] == 3 && cfg.sae.is_some() => {
                self.on_sae(f, cfg.sae.clone().unwrap());
            }
            frame::stype::AUTH => {
                self.events.extend(cfg.login_strays.iter().cloned());
                if let Some(st) = cfg.auth_status {
                    let mut r = frame::mgmt_hdr(frame::stype::AUTH, &OWN, &bssid, &bssid);
                    r.extend_from_slice(&[0, 0, 2, 0]);
                    r.extend_from_slice(&st.to_le_bytes());
                    self.events.push_back(mgmt_rx_event(6, 60, 2437, 0, &r));
                }
            }
            frame::stype::ASSOC_REQ | frame::stype::REASSOC_REQ => {
                let reassoc = fc & 0xFC == frame::stype::REASSOC_REQ;
                let status = if reassoc {
                    cfg.reassoc_status.or(cfg.assoc_status)
                } else {
                    cfg.assoc_status
                };
                if let Some(st) = status {
                    let mut r = assoc_resp_for(st, &bssid);
                    if reassoc {
                        r[0] = frame::stype::REASSOC_RESP as u8;
                    }
                    r.extend_from_slice(&cfg.assoc_extra);
                    self.events.push_back(mgmt_rx_event(6, 60, 2437, 0, &r));
                    if st == 0 && cfg.eapol && cfg.send_m1 {
                        // hostapd picks the descriptor version of the AKM
                        // in the station's RSNE.
                        let fixed = if reassoc { 34 } else { 28 };
                        let km = frame::find_elem(&f[fixed..], frame::eid::RSN)
                            .filter(|r| r.len() >= 18)
                            .and_then(|r| eapol::KeyMgmt::from_suite_type(r[17]))
                            .unwrap_or(eapol::KeyMgmt::Psk);
                        self.eapol_rx.push_back(m1_ver(km.key_info_version()));
                    }
                }
            }
            _ => {}
        }
        desc
    }

    /// hostapd `handle_auth_sae` for the station's Commit / Confirm.
    fn on_sae(&mut self, f: &[u8], cfg: SaeAp) {
        use narf_wireless::sae::SaeSession;
        let trans = u16::from_le_bytes([f[26], f[27]]);
        let status = u16::from_le_bytes([f[28], f[29]]);
        let body = f[30..].to_vec();
        self.ap.sae_rx.push((trans, status, body.clone()));
        let reply = |w: &mut World, trans: u16, status: u16, data: &[u8]| {
            let mut r = frame::mgmt_hdr(frame::stype::AUTH, &OWN, &BSSID, &BSSID);
            r.extend_from_slice(&[3, 0]);
            r.extend_from_slice(&trans.to_le_bytes());
            r.extend_from_slice(&status.to_le_bytes());
            r.extend_from_slice(data);
            w.events.push_back(mgmt_rx_event(6, 60, 2437, 0, &r));
        };
        match trans {
            1 => {
                if let Some(st) = cfg.reject {
                    reply(self, 1, st, &19u16.to_le_bytes());
                    return;
                }
                let mut commit = body.clone();
                if let Some(tok) = &cfg.token {
                    let has = if cfg.h2e {
                        body.len() == 98 + 3 + tok.len() && body[101..] == tok[..]
                    } else {
                        body.len() == 98 + tok.len() && body[2..2 + tok.len()] == tok[..]
                    };
                    if !has {
                        let mut d = 19u16.to_le_bytes().to_vec();
                        if cfg.h2e {
                            d.extend_from_slice(&[0xFF, 1 + tok.len() as u8, 93]);
                        }
                        d.extend_from_slice(tok);
                        reply(self, 1, 76, &d);
                        return;
                    }
                    commit = if cfg.h2e {
                        body[..98].to_vec()
                    } else {
                        let mut c = body[..2].to_vec();
                        c.extend_from_slice(&body[2 + tok.len()..]);
                        c
                    };
                }
                let mut ap = if cfg.h2e {
                    SaeSession::new_h2e_bytes(SSID, &cfg.password, BSSID, OWN)
                } else {
                    SaeSession::new_hunt_and_peck(&cfg.password, BSSID, OWN)
                }
                .with_test_seed([0x77; 64]);
                if cfg.ext_key {
                    let Ok(bound) = ap.with_akm_suite_selector([0x00, 0x0F, 0xAC, 24]) else {
                        return;
                    };
                    ap = bound;
                }
                let own = ap.build_commit();
                if ap.on_commit(&commit).is_err() {
                    return;
                }
                reply(self, 1, if cfg.h2e { 126 } else { 0 }, &own);
                self.ap.sae = Some(ap);
            }
            2 => {
                let Some(mut ap) = self.ap.sae.take() else {
                    return;
                };
                let mut confirm = ap.build_confirm();
                // hostapd silently discards a Confirm that does not verify.
                if ap.on_confirm(&body).is_err() {
                    return;
                }
                if cfg.bad_confirm {
                    confirm[5] ^= 1;
                }
                self.ap.pmk = ap.pmk().copied();
                self.ap.pmkid = ap.pmkid().copied();
                reply(self, 2, 0, &confirm);
            }
            _ => {}
        }
    }

    /// The authenticator (hostapd `wpa_auth`): M2 → M3, M4 → done, with
    /// the station's AKM (from the RSNE in M2): PTK by `wpa_pmk_to_ptk`,
    /// MICs by `wpa_eapol_key_mic`, descriptor version of the AKM.
    pub(super) fn on_eth(&mut self, f: &[u8]) {
        self.eth_tx.push(f.to_vec());
        let cfg = self.cfg();
        if let Some(hook) = cfg.eth_hook {
            return hook(self, f);
        }
        let Some((_, pdu)) = frame::parse_eapol_eth(f) else {
            return;
        };
        let Some(k) = KeyFrame::decode(&pdu[4..], 16) else {
            return;
        };
        let mut zeroed = pdu.to_vec();
        zeroed[EAPOL_MIC_OFFSET..EAPOL_MIC_OFFSET + 16].fill(0);
        let ki = k.key_information & !eapol::KI_VERSION_MASK;
        let ver = k.key_information & eapol::KI_VERSION_MASK;
        if ki & !eapol::KI_SECURE == 0x0108 && k.key_nonce != [0; 32] {
            // M2: AKM from the station's RSNE (suite at offset 18 of the body).
            let km = (k.key_data.len() >= 22 && k.key_data[0] == 0x30)
                .then(|| eapol::KeyMgmt::from_suite_type(k.key_data[19]))
                .flatten()
                .unwrap_or(eapol::KeyMgmt::Psk);
            let pmk = self.ap.pmk.unwrap_or(PMK);
            let anonce = self.ap.anonce.unwrap_or(ANONCE);
            let ptk = eapol::wpa_pmk_to_ptk(km, &pmk, &BSSID, &OWN, &anonce, &k.key_nonce, 16);
            self.ap.m2_mic_ok = ver == km.key_info_version()
                && eapol::wpa_eapol_key_mic(km, ver, &ptk.kck, &zeroed).as_deref()
                    == Some(&pdu[EAPOL_MIC_OFFSET..EAPOL_MIC_OFFSET + 16]);
            self.ap.m2_rsn_ok = k.key_data == cfg.sta_ies.clone().unwrap_or(STA_RSN_IE.to_vec());
            let mut kd = cfg
                .m3_rsn
                .clone()
                .or(cfg.ap_sec_ies.clone())
                .unwrap_or_else(|| AP_RSN_IE.to_vec());
            kd.extend_from_slice(&[0xDD, 22, 0x00, 0x0F, 0xAC, 0x01, GTK_IDX, 0x00]);
            kd.extend_from_slice(&GTK);
            if let Some((id, ipn, igtk)) = cfg.igtk {
                kd.extend_from_slice(&[0xDD, 28, 0x00, 0x0F, 0xAC, 0x09]);
                kd.extend_from_slice(&id.to_le_bytes());
                kd.extend_from_slice(&ipn);
                kd.extend_from_slice(&igtk);
            }
            // IEEE 802.11 §12.7.2: pad with 0xdd then zeros to 8 bytes.
            if kd.len() % 8 != 0 {
                kd.push(0xDD);
                while kd.len() % 8 != 0 {
                    kd.push(0);
                }
            }
            let mut kek = [0u8; 16];
            kek.copy_from_slice(&ptk.kek);
            // M3, then (m3_repeat) its retransmission with the next counter.
            for rep in 0..=(cfg.m3_repeat as u64) {
                let mut m3 = KeyFrame::empty(16);
                m3.key_information = 0x13C8 | km.key_info_version();
                m3.key_length = 16;
                m3.replay_counter = k.replay_counter + 1 + rep;
                m3.key_nonce = anonce;
                self.ap.m3_rc = m3.replay_counter;
                m3.key_data = aes_key_wrap(&kek, &kd);
                let mut b = m3.into_eapol();
                let mut mic = [0u8; 16];
                mic.copy_from_slice(
                    &eapol::wpa_eapol_key_mic(km, km.key_info_version(), &ptk.kck, &b).unwrap(),
                );
                if cfg.bad_m3_mic {
                    mic[0] ^= 0x01;
                }
                b[EAPOL_MIC_OFFSET..EAPOL_MIC_OFFSET + 16].copy_from_slice(&mic);
                self.eapol_rx.push_back(frame::eapol_eth(&OWN, &BSSID, &b));
            }
            self.ap.ptk = Some(ptk);
            self.ap.km = Some(km);
        } else if ki == 0x0308
            && k.key_nonce == [0; 32]
            && k.replay_counter >= self.ap.m3_rc - cfg.m3_repeat as u64
        {
            if let (Some(ptk), Some(km)) = (&self.ap.ptk, self.ap.km) {
                self.ap.m4_ok = eapol::wpa_eapol_key_mic(km, ver, &ptk.kck, &zeroed).as_deref()
                    == Some(&pdu[EAPOL_MIC_OFFSET..EAPOL_MIC_OFFSET + 16]);
            }
        }
    }
}

impl WmiPort for FakeWmi {
    fn send(&self, cmd: WmiCmd) -> impl Future<Output = Result<(), i32>> + Send {
        let mut w = self.0.lock();
        if let Some(&(_, e)) = w.send_fail.iter().find(|(c, _)| *c == cmd) {
            return core::future::ready(Err(e));
        }
        w.on_cmd(&cmd);
        w.sent.push(cmd);
        core::future::ready(Ok(()))
    }
    fn next_event(&self, timeout_ms: u32) -> impl Future<Output = Option<Vec<u8>>> + Send {
        let mut w = self.0.lock();
        let e = w.events.pop_front();
        if e.is_none() {
            w.now += timeout_ms as u64;
        }
        core::future::ready(e)
    }
    fn mgmt_tx(
        &self,
        _vdev_id: u32,
        f: &[u8],
        _chanfreq: Option<u32>,
    ) -> impl Future<Output = Result<u32, i32>> + Send {
        let d = self.0.lock().on_mgmt(f);
        core::future::ready(Ok(d))
    }
    fn mgmt_tx_done(&self, desc_id: u32) {
        self.0.lock().done_descs.push(desc_id);
    }
    fn now_ms(&self) -> u64 {
        self.0.lock().now
    }
    fn max_msg_len(&self) -> u32 {
        MAX_MSG_LEN
    }
    fn random_bytes(&self, out: &mut [u8]) -> Result<(), i32> {
        let mut state = self.0.lock();
        state.rng_calls += 1;
        if state.rng_error {
            out.fill(0xa5);
            return Err(errno::EIO);
        }
        out.fill(SNONCE_FILL);
        Ok(())
    }
}

impl DataPort for FakeDp {
    fn radar_events_blocked(&self) -> bool {
        self.0.lock().radar_blocked
    }
    fn ppdu_stats_req(&self) -> impl Future<Output = Result<(), i32>> + Send {
        self.0.lock().dp_calls.push("ppdu_stats");
        core::future::ready(Ok(()))
    }
    fn mon_status_default(&self, enable: bool) -> impl Future<Output = Result<(), i32>> + Send {
        self.0
            .lock()
            .dp_calls
            .push(if enable { "mon_on" } else { "mon_off" });
        core::future::ready(Ok(()))
    }
    fn monitor_mode(&self, start: bool) -> impl Future<Output = Result<(), i32>> + Send {
        self.0
            .lock()
            .dp_calls
            .push(if start { "monitor_on" } else { "monitor_off" });
        core::future::ready(Ok(()))
    }
    fn vdev_tx_attach(&self, _vdev_id: u32, _addr: [u8; 6], _ap: bool) {
        self.0.lock().dp_calls.push("vdev_tx_attach");
    }
    fn ap_started(&self, _vdev_id: u32, _bssid: [u8; 6], _privacy: bool) {
        self.0.lock().dp_calls.push("ap_started");
    }
    fn ap_stopped(&self, _vdev_id: u32) {
        self.0.lock().dp_calls.push("ap_stopped");
    }
    fn ap_channel_switching(&self, _vdev_id: u32, blocked: bool) {
        self.0.lock().dp_calls.push(if blocked {
            "ap_csa_block"
        } else {
            "ap_csa_unblock"
        });
    }
    fn ap_dfs_cac(&self, _vdev_id: u32, running: bool) {
        self.0.lock().dp_calls.push(if running {
            "ap_cac_start"
        } else {
            "ap_cac_stop"
        });
    }
    fn ap_station_added(&self, _vdev_id: u32, _addr: [u8; 6], _wme: bool) {
        self.0.lock().dp_calls.push("ap_station_add");
    }
    fn ap_station_removed(&self, _vdev_id: u32, _addr: [u8; 6]) {
        self.0.lock().dp_calls.push("ap_station_del");
    }
    fn ap_group_key(&self, _vdev_id: u32, _installed: bool) {
        self.0.lock().dp_calls.push("ap_gtk");
    }
    fn wait_peer_mapped(
        &self,
        _vdev_id: u32,
        _addr: [u8; 6],
        mapped: bool,
        timeout_ms: u32,
    ) -> impl Future<Output = Result<(), i32>> + Send {
        let mut w = self.0.lock();
        w.dp_calls
            .push(if mapped { "peer_map" } else { "peer_unmap" });
        let ok = !mapped || w.cfg().peer_map;
        if !ok {
            w.now += timeout_ms as u64;
        }
        core::future::ready(if ok { Ok(()) } else { Err(110) })
    }
    fn peer_setup(
        &self,
        _vdev_id: u32,
        _addr: [u8; 6],
    ) -> impl Future<Output = Result<(), i32>> + Send {
        self.0.lock().dp_calls.push("peer_setup");
        core::future::ready(Ok(()))
    }
    fn peer_cleanup(&self, _vdev_id: u32, _addr: [u8; 6]) {
        self.0.lock().dp_calls.push("peer_cleanup");
    }
    fn rx_pn_replay_config(
        &self,
        _vdev_id: u32,
        _addr: [u8; 6],
        cipher: u32,
        _key_len: usize,
        _key_idx: u8,
        pairwise: bool,
        install: bool,
    ) -> impl Future<Output = Result<(), i32>> + Send {
        self.0.lock().pn.push((cipher, pairwise, install));
        core::future::ready(Ok(()))
    }
    fn send_eth(&self, f: &[u8]) -> impl Future<Output = Result<(), i32>> + Send {
        self.0.lock().on_eth(f);
        core::future::ready(Ok(()))
    }
    fn take_mic_failures(&self) -> impl Future<Output = Vec<([u8; 6], bool)>> + Send {
        core::future::ready(core::mem::take(&mut self.0.lock().mic_failures))
    }
    fn send_eapol(
        &self,
        f: &[u8],
        no_encrypt: bool,
    ) -> impl Future<Output = Result<(), i32>> + Send {
        let mut w = self.0.lock();
        w.eapol_no_encrypt.push(no_encrypt);
        w.on_eth(f);
        core::future::ready(Ok(()))
    }
    fn probe_ap(
        &self,
        _timeout_ms: u32,
    ) -> impl Future<Output = Result<super::txq::TxStatus, i32>> + Send {
        let mut w = self.0.lock();
        w.dp_calls.push("nullfunc");
        let acked = w.cfg().nullfunc_ack;
        core::future::ready(Ok(super::txq::TxStatus {
            acked,
            dropped: false,
            ack_signal: acked.then_some(-50),
        }))
    }
    fn recv_eapol(&self, timeout_ms: u32) -> impl Future<Output = Option<(Vec<u8>, bool)>> + Send {
        let mut w = self.0.lock();
        let e = w.eapol_rx.pop_front();
        if e.is_none() {
            w.now += timeout_ms as u64;
        }
        // Encrypted once the PTK is in (the fake AP never sends otherwise).
        let enc =
            w.pn.iter()
                .any(|&(_, pairwise, install)| pairwise && install);
        core::future::ready(e.map(|f| (f, enc)))
    }
    fn flush_tx(&self) -> impl Future<Output = ()> + Send {
        self.0.lock().dp_calls.push("flush");
        core::future::ready(())
    }
    fn set_authorized(&self, _addr: [u8; 6], authorized: bool) {
        self.0.lock().authorized = Some(authorized);
    }
    fn set_sta_wme(&self, _addr: [u8; 6], wme: bool) {
        self.0.lock().sta_wme = Some(wme);
    }
    fn peer_frags_flush(&self, _vdev_id: u32, _addr: [u8; 6]) {}
    fn ampdu_rx_start(
        &self,
        _vdev_id: u32,
        _addr: [u8; 6],
        tid: u8,
        buf_size: u16,
        ssn: u16,
    ) -> impl Future<Output = Result<(), i32>> + Send {
        self.0.lock().ampdu.push((true, tid, buf_size, ssn));
        core::future::ready(Ok(()))
    }
    fn ampdu_rx_stop(
        &self,
        _vdev_id: u32,
        _addr: [u8; 6],
        tid: u8,
    ) -> impl Future<Output = Result<(), i32>> + Send {
        self.0.lock().ampdu.push((false, tid, 0, 0));
        core::future::ready(Ok(()))
    }
}

type TestMac = Mac<FakeWmi, FakeDp>;

fn new_mac(c: DeviceCaps, reg: Option<&RegInfo>, cfg: FwCfg) -> (TestMac, Shared) {
    new_mac_cfg(c, reg, MacConfig::wcn6855(), cfg)
}

fn new_mac_cfg(
    c: DeviceCaps,
    reg: Option<&RegInfo>,
    mc: MacConfig,
    cfg: FwCfg,
) -> (TestMac, Shared) {
    let w: Shared = Arc::new(IrqSafeSpinLock::new(World {
        cfg: Some(cfg),
        next_desc: 1,
        ..Default::default()
    }));
    let m = Mac::new(FakeWmi(w.clone()), FakeDp(w.clone()), c, mc, reg);
    (m, w)
}

fn set_cfg(w: &Shared, f: impl FnOnce(&mut FwCfg)) {
    let mut g = w.lock();
    let mut c = g.cfg();
    f(&mut c);
    g.cfg = Some(c);
}

fn take_sent(w: &Shared) -> Vec<WmiCmd> {
    core::mem::take(&mut w.lock().sent)
}

/// Compare two command lists; prints the first difference.
fn same_cmds(got: &[WmiCmd], exp: &[WmiCmd]) -> bool {
    use core::fmt::Write as _;
    for (i, e) in exp.iter().enumerate() {
        match got.get(i) {
            Some(g) if g == e => {}
            Some(g) => {
                let _ = writeln!(
                    narf_console::Writer,
                    "  mac_tests: cmd #{} differs: got {:#x} {:x?} want {:#x} {:x?}",
                    i,
                    g.cmd_id,
                    &g.buf[..g.buf.len().min(48)],
                    e.cmd_id,
                    &e.buf[..e.buf.len().min(48)]
                );
                return false;
            }
            None => {
                let _ = writeln!(
                    narf_console::Writer,
                    "  mac_tests: missing cmd #{} {:#x}",
                    i,
                    e.cmd_id
                );
                return false;
            }
        }
    }
    if got.len() != exp.len() {
        let _ = writeln!(
            narf_console::Writer,
            "  mac_tests: {} extra cmds, first {:#x}",
            got.len() - exp.len(),
            got[exp.len()].cmd_id
        );
        return false;
    }
    true
}

fn pdev(id: u32, v: u32) -> WmiCmd {
    pdev_set_param_cmd(id, v, PDEV)
}

fn vdev(id: u32, v: u32) -> WmiCmd {
    vdev_set_param_cmd(0, id, v)
}

fn ps(id: u32, v: u32) -> WmiCmd {
    sta_powersave_param_cmd(0, id, v)
}

// ── Frames ──────────────────────────────────────────────────────────

/// AP RSN element: version 1, group CCMP, 1 pairwise CCMP, 1 AKM PSK,
/// RSN capabilities 0x000c (16 GTKSA/PTKSA replay counters).
pub(super) const AP_RSN_IE: [u8; 22] = [
    0x30, 0x14, 0x01, 0x00, 0x00, 0x0F, 0xAC, 0x04, 0x01, 0x00, 0x00, 0x0F, 0xAC, 0x04, 0x01, 0x00,
    0x00, 0x0F, 0xAC, 0x02, 0x0C, 0x00,
];
/// Our RSN element (`wpa_gen_wpa_ie_rsn`, PMF optional): capabilities
/// 0x008c = MFPC | 16 PTKSA replay counters (`rsn_supp_capab`: the AP has
/// a WMM element); no group management cipher (the AP is not MFP capable).
pub(super) const STA_RSN_IE: [u8; 22] = [
    0x30, 0x14, 0x01, 0x00, 0x00, 0x0F, 0xAC, 0x04, 0x01, 0x00, 0x00, 0x0F, 0xAC, 0x04, 0x01, 0x00,
    0x00, 0x0F, 0xAC, 0x02, 0x8C, 0x00,
];
/// AP HT capabilities: cap 0x016e (SUP_WIDTH_20_40 | SM_PS disabled |
/// SGI20 | SGI40 | RX_STBC 1), A-MPDU 0x17 (64K, 8 µs), MCS 0–15,
/// tx_params TX_DEFINED.
fn ap_ht_cap() -> Vec<u8> {
    let mut v = vec![0x2D, 26, 0x6E, 0x01, 0x17, 0xFF, 0xFF];
    v.extend_from_slice(&[0; 8]); // rx_mask[2..10]
    v.extend_from_slice(&[0, 0, 0x01, 0, 0, 0]); // rx_highest, tx_params, reserved
    v.extend_from_slice(&[0; 7]); // ext cap, txbf, asel
    v
}
/// HT operation: primary 6, secondary above + any width.
fn ap_ht_oper(primary: u8, param: u8) -> Vec<u8> {
    let mut v = vec![0x3D, 22, primary, param];
    v.extend_from_slice(&[0; 20]);
    v
}
/// WMM Parameter element: BE aifsn 3 cw a4, BK aifsn 7 cw a4, VI aifsn
/// 2 cw 43 txop 94, VO aifsn 2 cw 32 txop 47.
const AP_WMM: [u8; 26] = [
    0xDD, 0x18, 0x00, 0x50, 0xF2, 0x02, 0x01, 0x01, 0x80, 0x00, 0x03, 0xA4, 0x00, 0x00, 0x27, 0xA4,
    0x00, 0x00, 0x42, 0x43, 0x5E, 0x00, 0x62, 0x32, 0x2F, 0x00,
];

fn rates_ies() -> Vec<u8> {
    vec![
        0x01, 0x08, 0x82, 0x84, 0x8B, 0x96, 0x0C, 0x12, 0x18, 0x24, 0x32, 0x04, 0x30, 0x48, 0x60,
        0x6C,
    ]
}

/// A 2.4 GHz WPA2 HT40+ beacon on channel 6.
pub(super) fn beacon(bssid: &[u8; 6], ssid: &[u8], ds: u8, rsn: bool) -> Vec<u8> {
    beacon_sec(bssid, ssid, ds, rsn.then_some(&AP_RSN_IE[..]))
}

/// [`beacon`] with the given security elements (RSNE, RSNXE) in the RSN
/// element's place; `None` = Open.
pub(super) fn beacon_sec(bssid: &[u8; 6], ssid: &[u8], ds: u8, sec: Option<&[u8]>) -> Vec<u8> {
    let rsn = sec.is_some();
    let mut f = frame::mgmt_hdr(frame::stype::BEACON, &[0xFF; 6], bssid, bssid);
    f.extend_from_slice(&[0x10, 0x32, 0x54, 0x76, 0, 0, 0, 0]); // TSF
    f.extend_from_slice(&100u16.to_le_bytes()); // beacon interval
    let cap: u16 = 0x0421 | if rsn { 0x0010 } else { 0 };
    f.extend_from_slice(&cap.to_le_bytes());
    f.push(0);
    f.push(ssid.len() as u8);
    f.extend_from_slice(ssid);
    f.extend_from_slice(&rates_ies()[..10]);
    f.extend_from_slice(&[0x03, 0x01, ds]);
    f.extend_from_slice(&[0x05, 0x04, 0x00, 0x01, 0x00, 0x00]); // TIM, DTIM period 1
    f.extend_from_slice(&[0x2A, 0x01, 0x00]); // ERP
    if let Some(e) = sec {
        f.extend_from_slice(e);
    }
    f.extend_from_slice(&rates_ies()[10..]);
    f.extend_from_slice(&ap_ht_cap());
    f.extend_from_slice(&ap_ht_oper(ds, 0x05));
    f.extend_from_slice(&AP_WMM);
    f
}

fn probe_resp(da: &[u8; 6], bssid: &[u8; 6], ssid: &[u8]) -> Vec<u8> {
    let mut f = beacon(bssid, ssid, 6, true);
    f[0] = 0x50;
    f[4..10].copy_from_slice(da);
    f
}

/// Association Response: capab 0x0431, status, AID 1 (|0xc000),
/// rates, HT cap / op, WMM param.
fn assoc_resp(status: u16) -> Vec<u8> {
    assoc_resp_for(status, &BSSID)
}

fn assoc_resp_for(status: u16, bssid: &[u8; 6]) -> Vec<u8> {
    let mut f = frame::mgmt_hdr(frame::stype::ASSOC_RESP, &OWN, bssid, bssid);
    f.extend_from_slice(&0x0431u16.to_le_bytes());
    f.extend_from_slice(&status.to_le_bytes());
    f.extend_from_slice(&0xC001u16.to_le_bytes());
    f.extend_from_slice(&rates_ies());
    f.extend_from_slice(&ap_ht_cap());
    f.extend_from_slice(&ap_ht_oper(6, 0x05));
    f.extend_from_slice(&AP_WMM);
    f
}

fn m1() -> Vec<u8> {
    m1_ver(2)
}

/// Message 1/4 with Key Descriptor Version `ver`.
fn m1_ver(ver: u16) -> Vec<u8> {
    let mut k = KeyFrame::empty(16);
    k.key_information = 0x0088 | ver; // ver | pairwise | ack
    k.key_length = 16;
    k.replay_counter = 1;
    k.key_nonce = ANONCE;
    frame::eapol_eth(&OWN, &BSSID, &k.into_eapol())
}

// ── Expected command blocks ─────────────────────────────────────────

/// `ath11k_reg_update_chan_list` channel list for the fixture, built
/// from `mac_reg` (pinned separately by `smoke_ath11k_mac_reg_*`).
fn chan_list_cmds(m: &TestMac) -> Vec<WmiCmd> {
    scan_chan_list_cmds(PDEV, &m.scan_chan_list(), MAX_MSG_LEN).unwrap()
}

/// `ath11k_mac_op_start` for the fixture (SPOOF_MAC service set).
fn exp_start(m: &TestMac, seeds: &[u32; 16]) -> Vec<WmiCmd> {
    let mut v = vec![
        pdev(WMI_PDEV_PARAM_PMF_QOS, 1),
        pdev(WMI_PDEV_PARAM_DYNAMIC_BW, 1),
        scan_prob_req_oui_cmd(&OWN),
        pdev(WMI_PDEV_PARAM_ARP_AC_OVERRIDE, 0),
        dfs_phyerr_offload_enable_cmd(PDEV),
        pdev(WMI_PDEV_PARAM_MESH_MCAST_ENABLE, 1),
        pdev(WMI_PDEV_PARAM_TX_CHAIN_MASK, 3),
        pdev(WMI_PDEV_PARAM_RX_CHAIN_MASK, 3),
    ];
    v.extend(chan_list_cmds(m));
    let th4: [u32; 5] = core::array::from_fn(|i| seeds[i]);
    let th6: [u32; 11] = core::array::from_fn(|i| seeds[5 + i]);
    v.push(pdev_lro_cfg_cmd(PDEV, &th4, &th6));
    v.push(pdev(WMI_PDEV_PARAM_IDLE_PS_CONFIG, 1));
    v
}

const SEEDS: [u32; 16] = [0x2222_2222; 16];

/// `ath11k_mac_op_conf_tx(ac)` ×4 for `q` (AC order VO, VI, BE, BK),
/// starting from `wmm` (WME order BE, BK, VI, VO).
fn exp_conf_tx(q: &[TxQueueParams; 4], wmm: &mut [WmmParamsArg; 4]) -> Vec<WmiCmd> {
    let mut v = Vec::new();
    for (ac, p) in q.iter().enumerate() {
        let wme = [3usize, 2, 0, 1][ac];
        wmm[wme] = WmmParamsArg {
            cwmin: p.cw_min,
            cwmax: p.cw_max,
            aifs: p.aifs,
            txop: p.txop,
            ..wmm[wme]
        };
        v.push(vdev_set_wmm_params_cmd(0, wmm, WMI_WMM_PARAM_TYPE_LEGACY));
        v.push(ps(sta_ps_param::UAPSD, 0));
        v.push(ps(
            sta_ps_param::RX_WAKE_POLICY,
            sta_ps_param::RX_WAKE_POLICY_WAKE,
        ));
    }
    v
}

/// `ath11k_mac_op_add_interface` + mac80211's ERP reset + WMM defaults.
fn exp_add_interface() -> Vec<WmiCmd> {
    let mut v = vec![
        vdev_create_cmd(
            &OWN,
            &VdevCreateParams {
                if_id: 0,
                vdev_type: vdev_type::STA,
                subtype: vdev_subtype::NONE,
                pdev_id: PDEV,
                chains_2g: Chains { tx: 2, rx: 2 },
                chains_5g: Chains { tx: 2, rx: 2 },
                // ath11k_mac_setup_vdev_params_mbssid without a tx BSS and
                // without WMI_TLV_SERVICE_MBSS_PARAM_IN_VDEV_START_SUPPORT.
                mbssid_flags: WMI_HOST_VDEV_FLAGS_NON_MBSSID_AP,
                ..Default::default()
            },
        ),
        // ath11k_mac_op_update_vif_offload: frame_mode = NATIVE_WIFI (1)
        vdev(WMI_VDEV_PARAM_TX_ENCAP_TYPE, 1),
        vdev(WMI_VDEV_PARAM_RX_DECAP_TYPE, 1),
        // nss = get_num_chains(cfg_tx_chainmask = 3)
        vdev(WMI_VDEV_PARAM_NSS, 2),
        ps(
            sta_ps_param::RX_WAKE_POLICY,
            sta_ps_param::RX_WAKE_POLICY_WAKE,
        ),
        ps(
            sta_ps_param::TX_WAKE_THRESHOLD,
            sta_ps_param::TX_WAKE_THRESHOLD_ALWAYS,
        ),
        ps(
            sta_ps_param::PSPOLL_COUNT,
            sta_ps_param::PSPOLL_COUNT_NO_MAX,
        ),
        sta_powersave_mode_cmd(0, sta_ps_mode::DISABLED),
        // wiphy->rts_threshold = (u32)-1
        vdev(WMI_VDEV_PARAM_RTS_THRESHOLD, 0xFFFF_FFFF),
        // ieee80211_reset_erp_info: SLOT LONG, PREAMBLE LONG (CTS deferred)
        vdev(WMI_VDEV_PARAM_SLOT_TIME, 1),
        vdev(WMI_VDEV_PARAM_PREAMBLE, 1),
    ];
    // ieee80211_set_wmm_default(link, true, enable_qos = false): every AC
    // cw_min 15, cw_max 1023, aifs 2, txop 0.
    let mut wmm = [WmmParamsArg::default(); 4];
    v.extend(exp_conf_tx(&mac::wmm_default(false, false), &mut wmm));
    v
}

fn started_mac(c: DeviceCaps, reg: Option<&RegInfo>, cfg: FwCfg) -> (TestMac, Shared) {
    let (mut m, w) = new_mac(c, reg, cfg);
    block(m.start()).unwrap();
    block(m.add_interface()).unwrap();
    take_sent(&w);
    (m, w)
}

fn default_caps() -> DeviceCaps {
    caps(
        false,
        &[
            WMI_TLV_SERVICE_SPOOF_MAC_SUPPORT,
            WMI_TLV_SERVICE_11D_OFFLOAD,
        ],
    )
}

// ── Bring-up ────────────────────────────────────────────────────────

fn smoke_ath11k_mac_start_sequence() -> TestResult {
    run(|| {
        let reg = us_reg(false);
        let (mut m, w) = new_mac(default_caps(), Some(&reg), FwCfg::default());
        ensure!(block(m.start()).is_ok(), "start");
        let sent = take_sent(&w);
        ensure!(
            same_cmds(&sent, &exp_start(&m, &SEEDS)),
            "ath11k_mac_op_start command list"
        );
        ensure!(
            w.lock().dp_calls == ["ppdu_stats", "mon_on"],
            "ppdu stats request then monitor-status default, in Linux order"
        );
        // A second start is WARN_ON + -EINVAL.
        let (r, err, _) = latched(|| block(m.start()));
        ensure!(
            r.is_err() && err == step::START_PDEV_PARAM,
            "double start refused"
        );
        // Without SPOOF_MAC_SUPPORT no SCAN_PROB_REQ_OUI.
        let (mut m2, w2) = new_mac(caps(false, &[]), Some(&reg), FwCfg::default());
        block(m2.start()).unwrap();
        let s2 = take_sent(&w2);
        ensure!(
            !s2.iter().any(|c| c.cmd_id == WMI_SCAN_PROB_REQ_OUI_CMDID),
            "OUI only with the spoof-MAC service"
        );
        // The OUI word: 00:03:7f → 0x00037f.
        ensure!(
            scan_prob_req_oui_cmd(&OWN).buf
                == le(&[(WMI_TAG_SCAN_PROB_REQ_OUI_CMD as u32) << 16 | 4, 0x037F]),
            "prob req oui = mac[0]<<16 | mac[1]<<8 | mac[2]"
        );
        // LRO: tlv, lro_enable 0, res 0, th_4[5], th_6[11], pdev_id.
        let l = pdev_lro_cfg_cmd(
            7,
            &[1, 2, 3, 4, 5],
            &[6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
        );
        let mut want = vec![((WMI_TAG_LRO_INFO_CMD as u32) << 16) | 76, 0, 0];
        want.extend(1..=16);
        want.push(7);
        ensure!(
            l.cmd_id == WMI_LRO_CONFIG_CMDID && l.buf == le(&want),
            "lro config layout"
        );
        Ok(())
    })
}
kernel_test_in!("drivers/wireless/ath11k", smoke_ath11k_mac_start_sequence);

/// `MacConfig::for_hw` is the mac-layer slice of Linux core.c
/// `ath11k_hw_params[]`: `idle_ps`, `supports_sta_ps`,
/// `vdev_start_delay` and `current_cc_support` are true on the client
/// parts and false on IPQ8074 / IPQ6018 / IPQ5018 / QCN9074 (each value
/// read off that chip's table entry).
fn smoke_ath11k_mac_config_per_hw_rev() -> TestResult {
    use super::hw::HwRev;
    run(|| {
        let client = [
            HwRev::Qca6390Hw20,
            HwRev::Wcn6855Hw20,
            HwRev::Wcn6855Hw21,
            HwRev::Qca2066Hw21,
            HwRev::Qca6698aqHw21,
            HwRev::Wcn6750Hw10,
        ];
        let ap = [
            HwRev::Ipq8074,
            HwRev::Ipq6018Hw10,
            HwRev::Ipq5018Hw10,
            HwRev::Qcn9074Hw10,
        ];
        for (revs, want) in [(&client[..], true), (&ap[..], false)] {
            for &rev in revs {
                let c = MacConfig::for_hw(rev, 1, false);
                // support_fw_mac_sequence: core.c `true` for qca6390 hw2.0,
                // wcn6855 hw2.0/hw2.1, wcn6750, qca2066, qca6698aq; `false`
                // for ipq8074, ipq6018, qcn9074, ipq5018.
                if c.idle_ps != want
                    || c.supports_sta_ps != want
                    || c.vdev_start_delay != want
                    || c.current_cc_support != want
                    || c.support_fw_mac_sequence != want
                {
                    return Err("per-hw policy flags differ from ath11k_hw_params");
                }
                if c.num_rxdma_per_pdev != 1 || c.single_pdev_only || c.vdev_id != 0 {
                    return Err("DP fields not taken from the caller");
                }
            }
        }
        // hw_params.supports_monitor: only IPQ8074, IPQ6018 and QCN9074.
        for &rev in client.iter().chain(ap.iter()) {
            let want = matches!(
                rev,
                HwRev::Ipq8074 | HwRev::Ipq6018Hw10 | HwRev::Qcn9074Hw10
            );
            if MacConfig::for_hw(rev, 1, false).supports_monitor != want {
                return Err("supports_monitor differs from ath11k_hw_params");
            }
        }
        if MacConfig::wcn6855() != MacConfig::for_hw(HwRev::Wcn6855Hw20, 2, true) {
            return Err("wcn6855() is not the WCN6855 table entry");
        }
        if MacConfig::for_hw(HwRev::Ipq8074, 1, false)
            .with_vdev(2)
            .vdev_id
            != 2
        {
            return Err("with_vdev");
        }
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_mac_config_per_hw_rev
);

/// A WMI port that fails one `PDEV_SET_PARAM` id with `-ESHUTDOWN`.
struct Failing(Shared, u32);

impl WmiPort for Failing {
    fn send(&self, cmd: WmiCmd) -> impl Future<Output = Result<(), i32>> + Send {
        let mut g = self.0.lock();
        let fail = cmd.cmd_id == WMI_PDEV_SET_PARAM_CMDID && cmd.buf[8..12] == self.1.to_le_bytes();
        g.sent.push(cmd);
        core::future::ready(if fail { Err(108) } else { Ok(()) })
    }
    fn next_event(&self, t: u32) -> impl Future<Output = Option<Vec<u8>>> + Send {
        self.0.lock().now += t as u64;
        core::future::ready(None)
    }
    fn mgmt_tx(
        &self,
        _: u32,
        _: &[u8],
        _: Option<u32>,
    ) -> impl Future<Output = Result<u32, i32>> + Send {
        core::future::ready(Err(5))
    }
    fn mgmt_tx_done(&self, _: u32) {}
    fn now_ms(&self) -> u64 {
        self.0.lock().now
    }
    fn max_msg_len(&self) -> u32 {
        MAX_MSG_LEN
    }
    fn random_bytes(&self, out: &mut [u8]) -> Result<(), i32> {
        out.fill(0);
        Ok(())
    }
}

fn smoke_ath11k_mac_start_failure_latches() -> TestResult {
    run(|| {
        let reg = us_reg(false);
        let world: Shared = Arc::new(IrqSafeSpinLock::new(World::default()));
        let mut mf = Mac::new(
            Failing(world.clone(), WMI_PDEV_PARAM_DYNAMIC_BW),
            FakeDp(world.clone()),
            default_caps(),
            MacConfig::wcn6855(),
            Some(&reg),
        );
        let (r, err, detail) = latched(|| block(mf.start()));
        ensure!(
            r == Err(MacError::new(
                step::START_PDEV_PARAM,
                WMI_PDEV_PARAM_DYNAMIC_BW,
                108
            )),
            "DYNAMIC_BW failure is the error, with the port's errno"
        );
        ensure!(
            err == step::START_PDEV_PARAM && detail == WMI_PDEV_PARAM_DYNAMIC_BW,
            "latched step 150 / param id"
        );
        ensure!(
            world.lock().sent.len() == 2,
            "start stops at the failing command"
        );
        // ath11k_mac_op_start's err path leaves the radio OFF: a retry
        // runs the whole sequence again.
        let (r, _, _) = latched(|| block(mf.start()));
        ensure!(
            r.is_err() && world.lock().sent.len() == 4,
            "retried from the top"
        );
        // The IDLE_PS failure is the last one in the sequence.
        let w2: Shared = Arc::new(IrqSafeSpinLock::new(World::default()));
        let mut m2 = Mac::new(
            Failing(w2.clone(), WMI_PDEV_PARAM_IDLE_PS_CONFIG),
            FakeDp(w2.clone()),
            default_caps(),
            MacConfig::wcn6855(),
            Some(&reg),
        );
        let (r, err, _) = latched(|| block(m2.start()));
        ensure!(
            r.is_err() && err == step::START_PDEV_PARAM,
            "idle ps failure"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_mac_start_failure_latches
);

// ── Regulatory ──────────────────────────────────────────────────────

fn smoke_ath11k_mac_reg_channels() -> TestResult {
    run(|| {
        let reg = us_reg(false);
        let (m, _) = new_mac(default_caps(), Some(&reg), FwCfg::default());
        let wp = m.wiphy();
        let ch = |f: u32| wp.get(f).copied().unwrap();
        // 2402–2472: ch 1 (2412 ± 10) … ch 11 (2462) fit, ch 12 (2467) does not.
        ensure!(ch(2412).flags & chan_flag::DISABLED == 0, "ch1 enabled");
        ensure!(ch(2462).flags & chan_flag::DISABLED == 0, "ch11 enabled");
        ensure!(ch(2467).flags & chan_flag::DISABLED != 0, "ch12 disabled");
        ensure!(ch(2484).flags & chan_flag::DISABLED != 0, "ch14 disabled");
        // Self-managed: max_power = max_reg_power = rule power.
        ensure!(
            ch(2437).max_power == 30 && ch(2437).max_reg_power == 30,
            "2.4 GHz power 30 dBm"
        );
        ensure!(ch(5180).max_power == 23, "U-NII-1 23 dBm");
        // RADAR → IEEE80211_CHAN_RADAR; FCC no NO_IR.
        ensure!(ch(5260).flags & chan_flag::RADAR != 0, "ch52 DFS");
        ensure!(ch(5500).flags & chan_flag::RADAR != 0, "ch100 DFS");
        ensure!(ch(5180).flags & chan_flag::RADAR == 0, "ch36 not DFS");
        ensure!(
            ch(5845).flags & chan_flag::DISABLED != 0,
            "ch169 disabled (rule ends 5835)"
        );
        ensure!(
            ch(5825).flags & chan_flag::DISABLED == 0,
            "ch165 enabled (5815–5835)"
        );
        // HT40 neighbours: ch 1 has no -20 MHz neighbour; ch 11 no +20 enabled.
        ensure!(
            ch(2412).flags & chan_flag::NO_HT40MINUS != 0,
            "ch1 no HT40-"
        );
        ensure!(ch(2412).flags & chan_flag::NO_HT40PLUS == 0, "ch1 HT40+ ok");
        ensure!(
            ch(2462).flags & chan_flag::NO_HT40PLUS != 0,
            "ch11 no HT40+ (ch15 absent)"
        );
        // 2.4 GHz rule is 40 MHz wide → no 80 MHz; 5 GHz AUTO_BW spans
        // contiguous rules (5170–5330 = 160 MHz) → 80 allowed.
        ensure!(
            ch(2437).flags & chan_flag::NO_80MHZ != 0,
            "2.4 GHz no 80 MHz"
        );
        ensure!(ch(5180).flags & chan_flag::NO_80MHZ == 0, "ch36 80 MHz ok");
        // No 6 GHz band without high_5ghz_chan >= 5925.
        ensure!(!wp.supports_6ghz(), "no 6 GHz band");

        // ath11k_reg_update_chan_list content.
        let list = m.scan_chan_list();
        ensure!(list.len() == 11 + 25, "11 + 25 enabled channels");
        ensure!(
            list[0].mhz == 2412 && list[10].mhz == 2462 && list[11].mhz == 5180,
            "band order"
        );
        let c1 = list[0];
        ensure!(
            c1 == ChannelParam {
                mhz: 2412,
                cfreq1: 2412,
                allow_ht: true,
                allow_vht: true,
                allow_he: true,
                phy_mode: phy_mode::MODE_11G,
                maxpower: 60,
                maxregpower: 60,
                antennamax: 0,
                ..Default::default()
            },
            "2412: HT/VHT/HE allowed, 11G, 2 × 30 dBm"
        );
        let c52 = list.iter().find(|c| c.mhz == 5260).unwrap();
        ensure!(
            c52.dfs_set && c52.is_chan_passive && c52.phy_mode == phy_mode::MODE_11A,
            "DFS → passive"
        );
        ensure!(c52.maxpower == 46 && c52.maxregpower == 46, "2 × 23 dBm");
        // (2048 - 20) / 28 = 72 channels per command → one command.
        ensure!(chan_list_cmds(&m).len() == 1, "single chan list command");
        let split = scan_chan_list_cmds(PDEV, &list, 20 + 28 * 10).unwrap();
        ensure!(
            split.len() == 4,
            "36 channels / 10 per command = 4 commands"
        );
        Ok(())
    })
}
kernel_test_in!("drivers/wireless/ath11k", smoke_ath11k_mac_reg_channels);

fn smoke_ath11k_mac_reg_build_and_intersect() -> TestResult {
    run(|| {
        // ath11k_reg_adjust_bw
        ensure!(reg::adjust_bw(5490, 5590, 160) == 80, "100 MHz → 80");
        ensure!(reg::adjust_bw(5590, 5650, 160) == 40, "60 MHz → 40");
        ensure!(reg::adjust_bw(5650, 5660, 160) == 0, "10 MHz → 0");
        ensure!(reg::adjust_bw(5700, 5650, 160) == 0, "end <= start → 0");
        // ETSI weather radar split: 5490–5710 DFS → 5490–5590 / 5590–5650
        // (CAC 600 s) / 5650–5710.
        let mut info = us_reg(false);
        info.dfs_region = reg::dfs_region::ETSI;
        info.rules_5ghz = vec![rrule(5490, 5710, 160, 27, fw_flag::RADAR)];
        let d = reg::build_regd(&info, reg::VdevKind::NotSta).unwrap();
        ensure!(d.dfs_region == 2, "ETSI → NL80211_DFS_ETSI");
        ensure!(d.rules.len() == 4, "2.4 GHz + three weather-radar pieces");
        let w = &d.rules[1..];
        ensure!(
            (w[0].start, w[0].end, w[0].max_bw) == (5490, 5590, 80)
                && (w[1].start, w[1].end, w[1].max_bw, w[1].dfs_cac_ms)
                    == (5590, 5650, 40, 600_000)
                && (w[2].start, w[2].end, w[2].max_bw) == (5650, 5710, 40),
            "weather radar split ranges"
        );
        ensure!(
            w[0].flags == reg::rrf::AUTO_BW | reg::rrf::DFS,
            "5 GHz rules: AUTO_BW | DFS"
        );
        // NO11AX phy bitmap → NO_HE on every rule.
        let mut nohe = us_reg(false);
        nohe.phybitmap = reg::ATH11K_REG_PHY_BITMAP_NO11AX;
        let d = reg::build_regd(&nohe, reg::VdevKind::NotSta).unwrap();
        ensure!(
            d.rules.iter().all(|r| r.flags & reg::rrf::NO_HE != 0),
            "NO11AX → NO_HE"
        );
        // No rules → no regdomain.
        let empty = RegInfo::default();
        ensure!(
            reg::build_regd(&empty, reg::VdevKind::NotSta).is_none(),
            "no rules → None"
        );
        // ath11k_reg_handle_chan_list: status != PASS → -EINVAL.
        let mut st = reg::RegState::default();
        let mut bad = us_reg(false);
        bad.status_code = 2;
        ensure!(
            st.handle_chan_list(&bad, true, reg::VdevKind::NotSta, 1, 2)
                == Err(reg::RegError::Status(2)),
            "failed country set refused"
        );
        // First → default; same alpha2 again → unchanged; new country →
        // intersected new regd.
        let us = us_reg(false);
        ensure!(
            st.handle_chan_list(&us, true, reg::VdevKind::NotSta, 1, 2)
                == Ok(reg::RegUpdate::Default),
            "default regd"
        );
        ensure!(
            st.handle_chan_list(&us, true, reg::VdevKind::NotSta, 1, 2)
                == Ok(reg::RegUpdate::Unchanged),
            "same alpha2 skipped"
        );
        let mut de = us_reg(false);
        de.alpha2 = *b"DE";
        de.rules_2ghz = vec![rrule(2400, 2483, 40, 20, 0)];
        de.rules_5ghz = vec![rrule(5150, 5250, 80, 23, fw_flag::NO_IR)];
        ensure!(
            st.handle_chan_list(&de, true, reg::VdevKind::NotSta, 1, 2) == Ok(reg::RegUpdate::New),
            "new regd"
        );
        let cur = st.current();
        ensure!(cur.alpha2 == *b"DE", "current = new");
        // Intersection: 2402–2472 ∩ 2400–2483 = 2402–2472 at min(30, 20) dBm.
        ensure!(
            (cur.rules[0].start, cur.rules[0].end, cur.rules[0].max_eirp) == (2402, 2472, 20),
            "2.4 GHz intersected"
        );
        ensure!(
            (cur.rules[1].start, cur.rules[1].end) == (5170, 5250)
                && cur.rules[1].flags & reg::rrf::NO_IR != 0,
            "5 GHz intersected, NO_IR unioned"
        );
        ensure!(cur.rules.len() == 2, "only overlapping pairs");
        // phy id beyond num_radios but < num_rxdma_per_pdev: accepted, dropped.
        let mut phy1 = us_reg(false);
        phy1.phy_id = 1;
        ensure!(
            st.handle_chan_list(&phy1, true, reg::VdevKind::NotSta, 1, 2)
                == Ok(reg::RegUpdate::Unchanged),
            "phy 1 dropped"
        );
        phy1.phy_id = 2;
        ensure!(
            st.handle_chan_list(&phy1, true, reg::VdevKind::NotSta, 1, 2)
                == Err(reg::RegError::BadPhy(2)),
            "phy 2 refused"
        );
        // World regd fallback.
        let (m, _) = new_mac(default_caps(), None, FwCfg::default());
        let wp = m.wiphy();
        ensure!(
            wp.get(2412).unwrap().flags & chan_flag::DISABLED == 0,
            "world: ch1"
        );
        ensure!(
            wp.get(5180).unwrap().flags & chan_flag::NO_IR != 0,
            "world: 5 GHz NO_IR"
        );
        ensure!(
            wp.get(5500).unwrap().flags & chan_flag::DISABLED != 0,
            "world: ch100 off"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_mac_reg_build_and_intersect
);

fn smoke_ath11k_mac_reg_6ghz_sta_rules() -> TestResult {
    run(|| {
        // With 6 GHz and REG_CC_EXT, the STA vdev re-handles the stored
        // event with client LPI rules (18 dBm vs the AP's 24) and the
        // channel list is sent again.
        let reg = us_reg(true);
        let c = caps(true, &[WMI_TLV_SERVICE_REG_CC_EXT_EVENT_SUPPORT]);
        let (mut m, w) = new_mac(c, Some(&reg), FwCfg::default());
        ensure!(m.wiphy().supports_6ghz(), "6 GHz band registered");
        ensure!(
            m.wiphy().get(5955).unwrap().max_power == 24,
            "AP LPI power before a STA vdev"
        );
        ensure!(
            m.wiphy().get(5935).unwrap().hw_value == 2,
            "6 GHz ch 2 present (last)"
        );
        block(m.start()).unwrap();
        let before = chan_list_cmds(&m);
        take_sent(&w);
        block(m.add_interface()).unwrap();
        ensure!(
            m.wiphy().get(5955).unwrap().max_power == 18,
            "client LPI power after add_interface"
        );
        let sent = take_sent(&w);
        let after = chan_list_cmds(&m);
        ensure!(before != after, "channel list changed");
        ensure!(
            sent.iter()
                .rev()
                .take(after.len())
                .rev()
                .cloned()
                .collect::<Vec<_>>()
                == after,
            "new channel list sent after the interface"
        );
        // PSC: 5975 (ch 5) is PSC, 5955 (ch 1) is not.
        let l = m.scan_chan_list();
        ensure!(
            l.iter().find(|c| c.mhz == 5975).unwrap().psc_channel,
            "ch5 PSC"
        );
        ensure!(
            !l.iter().find(|c| c.mhz == 5955).unwrap().psc_channel,
            "ch1 not PSC"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_mac_reg_6ghz_sta_rules
);

fn smoke_ath11k_mac_add_interface() -> TestResult {
    run(|| {
        let reg = us_reg(false);
        let (mut m, w) = new_mac(default_caps(), Some(&reg), FwCfg::default());
        block(m.start()).unwrap();
        take_sent(&w);
        ensure!(block(m.add_interface()) == Ok(0), "vdev 0");
        let sent = take_sent(&w);
        ensure!(
            same_cmds(&sent, &exp_add_interface()),
            "add_interface command list"
        );
        ensure!(
            m.state_11d() == State11d::Preparing,
            "11D_OFFLOAD → PREPARING"
        );
        ensure!(
            w.lock().dp_calls.contains(&"vdev_tx_attach"),
            "ath11k_dp_vdev_tx_attach"
        );
        // VDEV_CREATE body: if_id 0, type STA, subtype 0, mac, 2 bands,
        // pdev, mbssid flags NON_MBSSID_AP (1) / tx vdev 0 — Linux since
        // 5a81610acf66 "wifi: ath11k: configure MBSSID device parameters"
        // (the old 0/0 expectation predates it) — then 2 ×
        // TXRX_STREAMS(band, 2, 2).
        let vc = &sent[0];
        let mw = mac_words(&OWN);
        let mut want = vec![
            ((WMI_TAG_VDEV_CREATE_CMD as u32) << 16) | 36,
            0,
            2,
            0,
            mw[0],
            mw[1],
            2,
            PDEV,
            1,
            0,
            ((WMI_TAG_ARRAY_STRUCT as u32) << 16) | 32,
        ];
        for band in 0..2 {
            want.extend_from_slice(&[((WMI_TAG_VDEV_TXRX_STREAMS as u32) << 16) | 12, band, 2, 2]);
        }
        ensure!(
            vc.cmd_id == WMI_VDEV_CREATE_CMDID && vc.buf == le(&want),
            "vdev create words"
        );
        // A second interface is refused.
        let (r, err, _) = latched(|| block(m.add_interface()));
        ensure!(
            r.is_err() && err == step::VDEV_CREATE,
            "second vdev refused"
        );
        Ok(())
    })
}
kernel_test_in!("drivers/wireless/ath11k", smoke_ath11k_mac_add_interface);

/// `ath11k_mac_setup_vdev_params_mbssid` (ath11k mac.c:6798-6826) for a
/// station: no transmitting BSS → `WMI_HOST_VDEV_FLAGS_NON_MBSSID_AP`, sent
/// in VDEV_CREATE when firmware lacks
/// `WMI_TLV_SERVICE_MBSS_PARAM_IN_VDEV_START_SUPPORT` (mac.c:6840-6849) and
/// in VDEV_START otherwise (mac.c:7590-7598), never in both.
fn smoke_ath11k_mac_station_mbssid_flags() -> TestResult {
    run(|| {
        let reg = us_reg(false);
        let svc = [
            WMI_TLV_SERVICE_SPOOF_MAC_SUPPORT,
            WMI_TLV_SERVICE_11D_OFFLOAD,
            WMI_TLV_SERVICE_MBSS_PARAM_IN_VDEV_START_SUPPORT,
        ];
        let c = FwCfg {
            beacons: vec![(6, 50, beacon(&BSSID, SSID, 6, false))],
            ..Default::default()
        };
        let (mut m, w) = new_mac(caps(false, &svc), Some(&reg), c);
        block(m.start()).unwrap();
        take_sent(&w);
        block(m.add_interface()).unwrap();
        let sent = take_sent(&w);
        let want_create = vdev_create_cmd(
            &OWN,
            &VdevCreateParams {
                if_id: 0,
                vdev_type: vdev_type::STA,
                subtype: vdev_subtype::NONE,
                pdev_id: PDEV,
                chains_2g: Chains { tx: 2, rx: 2 },
                chains_5g: Chains { tx: 2, rx: 2 },
                ..Default::default()
            },
        );
        ensure!(
            sent.first() == Some(&want_create),
            "service set: VDEV_CREATE carries 0 / 0"
        );
        ensure!(
            exp_add_interface().first() != Some(&want_create),
            "service clear form differs (NON_MBSSID_AP in VDEV_CREATE)"
        );
        block(m.hw_scan(&[], &[2437], None, false)).unwrap();
        take_sent(&w);
        block(m.connect(&open_req())).unwrap();
        let sent = take_sent(&w);
        let start = sent
            .iter()
            .find(|c| c.cmd_id == WMI_VDEV_START_REQUEST_CMDID)
            .ok_or("no VDEV_START")?;
        let zero_flags = exp_prep_connection(&m)
            .into_iter()
            .find(|c| c.cmd_id == WMI_VDEV_START_REQUEST_CMDID)
            .ok_or("no expected VDEV_START")?;
        ensure!(
            start != &zero_flags,
            "VDEV_START differs from the 0-flag form"
        );
        // Rebuild the expected start with NON_MBSSID_AP.
        let ch = *m.wiphy().get(2437).unwrap();
        let def = ChanDef {
            freq: 2437,
            band: Band::Ghz2,
            width: Width::W40,
            center_freq1: 2447,
            center_freq2: 0,
        };
        let mut arg = VdevStartReqArg {
            vdev_id: 0,
            bcn_intval: 100,
            dtim_period: 0,
            pref_tx_streams: 2,
            pref_rx_streams: 2,
            mbssid_flags: WMI_HOST_VDEV_FLAGS_NON_MBSSID_AP,
            ..Default::default()
        };
        arg.channel = ChannelArg {
            freq: 2437,
            band_center_freq1: 2447,
            mode: peer::vdev_phymode(&def),
            max_power: ch.max_power as u8,
            max_reg_power: ch.max_reg_power as u8,
            max_antenna_gain: 0,
            ..Default::default()
        };
        let want = vdev_start_cmd(&arg, false).unwrap();
        ensure!(
            start == &want,
            "service set: VDEV_START carries NON_MBSSID_AP"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_mac_station_mbssid_flags
);

/// The monitor vif (`ath11k_mac_op_add_interface` for MONITOR +
/// `ath11k_mac_monitor_start`): VDEV_CREATE (type MONITOR), the
/// encap/decap / NSS / RTS parameters, DP attach, VDEV_START on the
/// monitor chandef, VDEV_UP (aid 0, own address, no BSSID) and the HTT
/// monitor-mode ring config. Removal (`ath11k_mac_monitor_stop` + vdev
/// delete): VDEV_STOP, VDEV_DOWN, ring config reset, VDEV_DELETE. A
/// failed VDEV_START response deletes the vdev again.
fn smoke_ath11k_mac_monitor_vdev_sequence() -> TestResult {
    run(|| {
        let reg = us_reg(false);
        let (mut m, w) = new_mac(default_caps(), Some(&reg), FwCfg::default());
        block(m.start()).unwrap();
        take_sent(&w);
        let ch = narf_wireless::monitor::Channel {
            frequency_mhz: 5180,
            width: 1,
            center1_mhz: 5180,
            center2_mhz: 0,
        };
        let def = m.monitor_chandef(ch).map_err(|_| "monitor chandef")?;
        ensure!(
            def.freq == 5180 && def.width == Width::W20,
            "chandef fields"
        );
        ensure!(
            block(m.add_monitor_interface(def)) == Ok(0),
            "monitor vdev 0"
        );
        let sent = take_sent(&w);
        let ids: Vec<u32> = sent.iter().map(|c| c.cmd_id).collect();
        ensure!(
            ids == vec![
                WMI_VDEV_CREATE_CMDID,
                WMI_VDEV_SET_PARAM_CMDID,
                WMI_VDEV_SET_PARAM_CMDID,
                WMI_VDEV_SET_PARAM_CMDID,
                WMI_VDEV_SET_PARAM_CMDID,
                WMI_VDEV_START_REQUEST_CMDID,
                WMI_VDEV_UP_CMDID,
            ],
            "monitor start command ids"
        );
        let create = vdev_create_cmd(
            &OWN,
            &VdevCreateParams {
                if_id: 0,
                vdev_type: vdev_type::MONITOR,
                subtype: vdev_subtype::NONE,
                pdev_id: PDEV,
                chains_2g: Chains { tx: 2, rx: 2 },
                chains_5g: Chains { tx: 2, rx: 2 },
                ..Default::default()
            },
        );
        ensure!(
            same_cmds(
                &sent[..5],
                &[
                    create,
                    vdev(WMI_VDEV_PARAM_TX_ENCAP_TYPE, 1),
                    vdev(WMI_VDEV_PARAM_RX_DECAP_TYPE, 1),
                    vdev(WMI_VDEV_PARAM_NSS, 2),
                    vdev(WMI_VDEV_PARAM_RTS_THRESHOLD, 0xFFFF_FFFF),
                ]
            ),
            "monitor vdev create + params"
        );
        ensure!(
            sent[6] == vdev_up_cmd(0, 0, &OWN, None, 0, 0, None),
            "monitor vdev up (aid 0, radio address)"
        );
        {
            let g = w.lock();
            ensure!(
                g.dp_calls.ends_with(&["vdev_tx_attach", "monitor_on"]),
                "dp attach then monitor ring config"
            );
        }
        ensure!(
            m.vif()
                .is_some_and(|v| v.kind == VifKind::Monitor && v.is_started && v.is_up),
            "monitor vif started"
        );
        ensure!(block(m.remove_interface()).is_ok(), "monitor removal");
        let ids: Vec<u32> = take_sent(&w).iter().map(|c| c.cmd_id).collect();
        ensure!(
            ids == vec![
                WMI_VDEV_STOP_CMDID,
                WMI_VDEV_DOWN_CMDID,
                WMI_VDEV_DELETE_CMDID
            ],
            "monitor stop command ids"
        );
        ensure!(
            w.lock().dp_calls.last() == Some(&"monitor_off"),
            "monitor ring config reset"
        );
        ensure!(m.vif().is_none(), "vif gone");

        set_cfg(&w, |c| c.vdev_start_status = Some(1));
        let (r, err, _) = latched(|| block(m.add_monitor_interface(def)));
        ensure!(
            r.is_err() && err == step::VDEV_START_STATUS,
            "failed start refused"
        );
        ensure!(m.vif().is_none(), "failed start deletes the vdev");
        ensure!(
            take_sent(&w).last().map(|c| c.cmd_id) == Some(WMI_VDEV_DELETE_CMDID),
            "vdev delete after the failed start"
        );
        let bad = narf_wireless::monitor::Channel {
            frequency_mhz: 5185,
            ..ch
        };
        let (r, _, _) = latched(|| m.monitor_chandef(bad));
        ensure!(r.is_err(), "unknown channel refused");
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_mac_monitor_vdev_sequence
);

fn smoke_ath11k_mac_wmm_params_layout() -> TestResult {
    run(|| {
        let ac = [
            WmmParamsArg {
                cwmin: 15,
                cwmax: 1023,
                aifs: 3,
                txop: 0,
                acm: 0,
                no_ack: 0,
            },
            WmmParamsArg {
                cwmin: 15,
                cwmax: 1023,
                aifs: 7,
                txop: 0,
                acm: 1,
                no_ack: 0,
            },
            WmmParamsArg {
                cwmin: 7,
                cwmax: 15,
                aifs: 2,
                txop: 94,
                acm: 0,
                no_ack: 1,
            },
            WmmParamsArg {
                cwmin: 3,
                cwmax: 7,
                aifs: 2,
                txop: 47,
                acm: 0,
                no_ack: 0,
            },
        ];
        let c = vdev_set_wmm_params_cmd(5, &ac, WMI_WMM_PARAM_TYPE_LEGACY);
        let t = WMI_TAG_VDEV_SET_WMM_PARAMS_CMD as u32;
        let mut want = vec![(t << 16) | 120, 5];
        for a in &ac {
            want.extend_from_slice(&[
                (t << 16) | 24,
                a.cwmin as u32,
                a.cwmax as u32,
                a.aifs as u32,
                a.txop as u32,
                a.acm as u32,
                a.no_ack as u32,
            ]);
        }
        want.push(0);
        ensure!(
            c.cmd_id == WMI_VDEV_SET_WMM_PARAMS_CMDID && c.buf == le(&want),
            "wmm params: 124 bytes, per-AC tag quirk"
        );
        // mac80211 QoS defaults (enable_qos, not 11b): VO 3/7/2/47,
        // VI 7/15/2/94, BE 15/1023/3/0, BK 15/1023/7/0.
        let d = mac::wmm_default(true, false);
        ensure!(
            (d[0].cw_min, d[0].cw_max, d[0].aifs, d[0].txop) == (3, 7, 2, 47)
                && (d[1].cw_min, d[1].cw_max, d[1].aifs, d[1].txop) == (7, 15, 2, 94)
                && (d[2].cw_min, d[2].cw_max, d[2].aifs, d[2].txop) == (15, 1023, 3, 0)
                && (d[3].cw_min, d[3].cw_max, d[3].aifs, d[3].txop) == (15, 1023, 7, 0),
            "QoS defaults"
        );
        let b = mac::wmm_default(true, true);
        ensure!(
            (b[0].cw_min, b[0].cw_max, b[0].txop) == (7, 15, 102) && b[2].cw_min == 31,
            "11b defaults"
        );
        // The fixture's WMM element: VO aifsn 2 ecw 2/3 txop 47 …
        let p = frame::WmmParam::parse(&AP_WMM[2..]).unwrap();
        let q = mac::wmm_from_ie(&p);
        ensure!(
            (q[0].cw_min, q[0].cw_max, q[0].aifs, q[0].txop) == (3, 7, 2, 47)
                && (q[1].cw_min, q[1].cw_max, q[1].aifs, q[1].txop) == (7, 15, 2, 94)
                && (q[2].cw_min, q[2].cw_max, q[2].aifs, q[2].txop) == (15, 1023, 3, 0)
                && (q[3].cw_min, q[3].cw_max, q[3].aifs, q[3].txop) == (15, 1023, 7, 0),
            "ACI → AC mapping and ecw2cw"
        );
        // AIFSN below 2 is raised to 2.
        let mut low = p;
        low.ac[0].aci_aifsn = 0x01;
        ensure!(mac::wmm_from_ie(&low)[2].aifs == 2, "aifs < 2 → 2");
        // OBSS spatial reuse: pdev_id never filled.
        let o = obss_spr_cmd(3, 0, 0, 0);
        ensure!(
            o.cmd_id == WMI_PDEV_OBSS_PD_SPATIAL_REUSE_CMDID
                && o.buf
                    == le(&[
                        ((WMI_TAG_OBSS_SPATIAL_REUSE_SET_CMD as u32) << 16) | 20,
                        0,
                        0,
                        0,
                        0,
                        3
                    ]),
            "obss spr layout"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_mac_wmm_params_layout
);

// ── Scan ────────────────────────────────────────────────────────────

fn all_freqs(m: &TestMac) -> Vec<u32> {
    m.wiphy()
        .iter()
        .filter(|c| c.flags & chan_flag::DISABLED == 0)
        .map(|c| c.center_freq)
        .collect()
}

/// One `ieee80211_put_preq_ies_band` block without caller IEs for a wiphy
/// without 6 GHz: Supported (+ Extended) Rates, HT, VHT (80 MHz usable),
/// HE (unadjusted).
fn exp_preq_block(m: &TestMac, band: Band) -> Vec<u8> {
    let mut v = match band {
        // ath11k_g_rates in 500 kb/s units, eight then four.
        Band::Ghz2 => vec![1u8, 8, 2, 4, 11, 22, 12, 18, 24, 36, 50, 4, 48, 72, 96, 108],
        // ath11k_a_rates.
        _ => vec![1u8, 8, 12, 18, 24, 36, 48, 72, 96, 108],
    };
    if band != Band::Ghz6 {
        let h = m.own_caps().ht(band);
        frame::HtCapIe {
            cap_info: h.cap,
            ampdu_params_info: h.ampdu_factor | (h.ampdu_density << 2),
            rx_mask: h.rx_mask,
            rx_highest: h.rx_highest,
            tx_params: h.tx_params,
            ..Default::default()
        }
        .put(&mut v);
    }
    let have_80 = m
        .wiphy()
        .band(band)
        .iter()
        .any(|c| c.flags & (chan_flag::DISABLED | chan_flag::NO_80MHZ) == 0);
    if let (Some(x), true) = (m.own_caps().vht(band), have_80) {
        frame::VhtCapIe {
            vht_cap_info: x.cap,
            rx_mcs_map: x.rx_mcs_map,
            rx_highest: x.rx_highest,
            tx_mcs_map: x.tx_mcs_map,
            tx_highest: x.tx_highest,
        }
        .put(&mut v);
    }
    if let Some(h) = m.own_he(band) {
        v.extend(exp_he_cap_ie(h));
    }
    // A wiphy with 6 GHz would add the HE 6 GHz element here; callers use
    // 2.4 / 5 GHz-only wiphys (see smoke_ath11k_mac_probe_req_ies for 6 GHz).
    v
}

/// The `req->ie` of a scan over every enabled channel of a 2.4 + 5 GHz
/// wiphy, no caller IEs.
fn exp_preq_ies_2g_5g(m: &TestMac) -> Vec<u8> {
    let mut v = exp_preq_block(m, Band::Ghz2);
    v.extend(exp_preq_block(m, Band::Ghz5));
    v
}

/// `ath11k_mac_op_hw_scan` copies `req->ie` (`arg->extraie`) for active
/// and passive scans alike.
fn exp_scan_start(m: &TestMac, ssids: &[Vec<u8>], prio_11d: bool, extraie: Vec<u8>) -> WmiCmd {
    let mut a = ScanReqParams::start_scan_init(prio_11d, false);
    a.vdev_id = 0;
    a.scan_id = ATH11K_SCAN_ID;
    a.scan_ctrl_flags |= scan_flag::FILTER_PROBE_REQ;
    a.extraie = extraie;
    if ssids.is_empty() {
        a.scan_ctrl_flags |= scan_flag::PASSIVE;
    } else {
        a.ssids = ssids.to_vec();
    }
    a.chan_list = all_freqs(m);
    scan_start_cmd(&a).unwrap()
}

fn smoke_ath11k_mac_scan_collects() -> TestResult {
    run(|| {
        let reg = us_reg(false);
        let mut cfg = FwCfg::default();
        let mut weak = beacon(&BSSID, SSID, 6, true);
        weak[8] = 0; // unchanged identity
        cfg.beacons = vec![
            (6, 50, beacon(&BSSID, SSID, 6, true)),
            // Same BSS again, weaker: the latest signal wins.
            (6, 40, weak),
            // Heard on ch 5, DS says ch 6: listed on 2437, signal kept.
            (5, 70, beacon(&BSSID, SSID, 6, true)),
            // An open network with a truncated trailing element.
            (1, 30, {
                let mut b = beacon(&BSSID2, b"open", 1, false);
                b.extend_from_slice(&[0xDD, 0x09, 0x00]);
                b
            }),
            // Probe response to another station: ignored.
            (
                6,
                55,
                probe_resp(&[0x02, 9, 9, 9, 9, 9], &[0x02, 7, 7, 7, 7, 7], b"other"),
            ),
            // SSID element longer than 32 bytes: dropped.
            (6, 55, beacon(&[0x02, 8, 8, 8, 8, 8], &[b'x'; 33], 6, false)),
            // DS channel 13 (disabled under US): dropped.
            (11, 55, beacon(&[0x02, 6, 6, 6, 6, 6], b"ch13", 13, false)),
        ];
        let (mut m, w) = started_mac(default_caps(), Some(&reg), cfg);
        let res = block(m.scan(&ScanRequest {
            ssids: Vec::new(),
            frequencies_mhz: Vec::new(),
            channels: Vec::new(),
            active: false,
            random_mac: None,
            colocated_6ghz: false,
            duration_tu: None,
            duration_mandatory: false,
            extra_ies: Vec::new(),
        }));
        let Ok(res) = res else {
            return Err("scan failed");
        };
        let sent = take_sent(&w);
        // ath11k_mac_op_hw_scan: start_scan_init(PREPARING → MEDIUM),
        // FILTER_PROBE_REQ, PASSIVE, every enabled channel; then
        // ath11k_mac_11d_scan_start (still PREPARING) = 11D_SCAN_START
        // (vdev 0, 600000 ms, 0).
        // The passive scan still carries mac80211's req->ie (F-CMD-10: the
        // old expectation of an empty extra-IE array was NARF's).
        let want = vec![
            exp_scan_start(&m, &[], true, exp_preq_ies_2g_5g(&m)),
            scan_11d_start_cmd(0, 600_000, 0),
        ];
        ensure!(same_cmds(&sent, &want), "hw_scan command list");
        ensure!(
            !exp_preq_ies_2g_5g(&m).is_empty(),
            "a passive scan's extra IEs are not empty"
        );
        ensure!(m.state_11d() == State11d::Running, "11d running");
        ensure!(m.scan_state() == ScanState::Idle, "scan finished");
        ensure!(res.len() == 2, "two BSSes");
        let a = res.iter().find(|b| b.bssid == BSSID).unwrap();
        ensure!(a.ssid == SSID && a.channel == 6, "ssid / channel");
        // ATH11K_DEFAULT_NOISE_FLOOR (-95) + snr 40.
        ensure!(a.rssi == -55, "latest same-channel signal (snr 40 - 95)");
        ensure!(
            matches!(a.security, narf_wireless::scan::BssSecurity::Wpa2),
            "RSN PSK → WPA2"
        );
        let o = res.iter().find(|b| b.bssid == BSSID2).unwrap();
        ensure!(o.channel == 1 && o.rssi == -65, "open BSS on ch1");
        ensure!(
            matches!(o.security, narf_wireless::scan::BssSecurity::Open),
            "open"
        );
        let table = m.bss_table();
        let e = table.iter().find(|b| b.bssid == BSSID2).unwrap();
        ensure!(
            !e.parsed().well_formed && e.parsed().ssid.as_deref() == Some(&b"open"[..]),
            "truncated element tolerated"
        );
        // A second, active scan for SSID: probe IEs, MEDIUM no longer.
        let res2 = block(m.scan(&ScanRequest {
            ssids: vec![SSID.to_vec()],
            frequencies_mhz: Vec::new(),
            channels: vec![6],
            active: true,
            random_mac: None,
            colocated_6ghz: false,
            duration_tu: None,
            duration_mandatory: false,
            extra_ies: Vec::new(),
        }));
        ensure!(res2.is_ok(), "active scan");
        let sent = take_sent(&w);
        ensure!(
            sent.len() == 1 && sent[0].cmd_id == WMI_START_SCAN_CMDID,
            "only START_SCAN (11d running)"
        );
        // Channel list = 2437 only; SSID list; not passive.
        let body = &sent[0].buf;
        let rd = |o: usize| u32::from_le_bytes([body[o], body[o + 1], body[o + 2], body[o + 3]]);
        ensure!(
            rd(16) == scan_priority::LOW,
            "LOW priority after 11d started"
        );
        ensure!(rd(4 + 4 * 14) & scan_flag::PASSIVE == 0, "active");
        ensure!(
            rd(4 + 4 * 16) == 1 && rd(4 + 4 * 18) == 1,
            "one channel, one ssid"
        );
        ensure!(rd(160 + 4) == 2437, "channel 2437");
        // Invalid requests.
        ensure!(
            block(m.scan(&ScanRequest {
                ssids: vec![],
                frequencies_mhz: Vec::new(),
                channels: vec![12],
                active: false,
                random_mac: None,
                colocated_6ghz: false,
                duration_tu: None,
                duration_mandatory: false,
                extra_ies: Vec::new(),
            }))
            .err()
                == Some(narf_wireless::WirelessError::InvalidArgs),
            "disabled channel refused"
        );
        ensure!(
            block(m.scan(&ScanRequest {
                ssids: vec![vec![0; 33]],
                frequencies_mhz: Vec::new(),
                channels: vec![],
                active: true,
                random_mac: None,
                colocated_6ghz: false,
                duration_tu: None,
                duration_mandatory: false,
                extra_ies: Vec::new(),
            }))
            .err()
                == Some(narf_wireless::WirelessError::InvalidArgs),
            "long SSID refused"
        );
        Ok(())
    })
}
kernel_test_in!("drivers/wireless/ath11k", smoke_ath11k_mac_scan_collects);

/// The START_SCAN extra-IE bytes and their `ie_len` field (dword 19 of
/// `wmi_start_scan_cmd`).
fn scan_extraie_matches(cmd: &WmiCmd, want: &[u8]) -> bool {
    let b = &cmd.buf;
    let rd = |o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
    cmd.cmd_id == WMI_START_SCAN_CMDID
        && rd(4 + 4 * 19) as usize == want.len()
        && (want.is_empty() || b.windows(want.len()).any(|w| w == want))
}

/// `ieee80211_put_he_cap` with `conn = NULL` (unlimited): mac80211's
/// `struct ieee80211_he_cap_elem` + `he_mcs_nss_supp` sized by PHY cap 0
/// bits 3 (160) / 4 (80+80) + PPE thresholds when PHY cap 6 bit 7 is set
/// (`ieee80211_he_mcs_nss_size`, `ieee80211_he_ppe_size`).
fn exp_he_cap_ie(h: &mac::he::StaHeCap) -> Vec<u8> {
    let mut v = vec![0xFF, 0, 35];
    v.extend_from_slice(&h.mac);
    v.extend_from_slice(&h.phy);
    for (rx, tx, bit) in [(0, 1, 0u8), (2, 3, 0x08), (4, 5, 0x10)] {
        if bit == 0 || h.phy[0] & bit != 0 {
            v.extend_from_slice(&h.mcs[rx].to_le_bytes());
            v.extend_from_slice(&h.mcs[tx].to_le_bytes());
        }
    }
    if h.phy[6] & 0x80 != 0 {
        let hdr = h.ppe[0];
        let n = (hdr & 0x78).count_ones() as usize * (1 + (hdr & 7) as usize);
        v.extend_from_slice(&h.ppe[..(n * 12 + 7).div_ceil(8)]);
    }
    v[1] = (v.len() - 2) as u8;
    v
}

/// `ieee80211_build_preq_ies` as mac80211 builds `req->ie` for ath11k's
/// hw_scan (net/mac80211/scan.c `ieee80211_prep_hw_scan`, util.c
/// `ieee80211_put_preq_ies[_band]`): `SINGLE_SCAN_ON_ALL_BANDS` gives one
/// block per band of the requested channels, in band order; each block
/// re-splits the caller's IEs from offset 0 (`before_extrates`,
/// `before_ht`, `before_vht`, `before_he`) and the rest follows the last
/// block. The scan chandef has no channel, so no DS Parameter Set. Every
/// block carries HE Capabilities (unadjusted: `conn` unlimited) and the
/// HE 6 GHz Band Capabilities with SM PS = `WLAN_HT_CAP_SM_PS_DISABLED`
/// (`ieee80211_put_he_6ghz_cap(.., IEEE80211_SMPS_OFF)`).
fn smoke_ath11k_mac_probe_req_ies() -> TestResult {
    run(|| {
        let reg = us_reg(true);
        let mut c = caps(true, &[WMI_TLV_SERVICE_REG_CC_EXT_EVENT_SUPPORT]);
        // HE PHY cap 0 with 160 MHz (bit 3) and 80+80 (bit 4) on 5 GHz:
        // the probe keeps both MCS sets (an association at 160 MHz would
        // drop the 80+80 one), and dynamic SM PS in the 6 GHz HT info so
        // the SMPS_OFF override is visible.
        c.pdev.band_5g.he_cap_phy_info[0] = 0x18;
        c.pdev.band_2g.he_cap_phy_info[0] = 0x02;
        c.pdev.band_6g.ht_cap_info = HT_CAP_INFO;
        let (mut m, w) = started_mac(c.clone(), Some(&reg), FwCfg::default());
        ensure!(m.wiphy().supports_6ghz(), "6 GHz registered");
        let own6 = mac::he::own_he_6ghz_cap(&c.pdev, &c.pdev.band_6g);
        ensure!(own6 & 0x0600 == 1 << 9, "device 6 GHz SM PS dynamic");
        let mut he6 = vec![0xFF, 3, 59];
        he6.extend_from_slice(&((own6 & !0x0600) | (3 << 9)).to_le_bytes());
        let (ht2, ht5, vht5, he2, he5, he6g, he5_assoc160) = {
            let ht = |b: Band| {
                let h = m.own_caps().ht(b);
                let mut v = Vec::new();
                frame::HtCapIe {
                    cap_info: h.cap,
                    ampdu_params_info: h.ampdu_factor | (h.ampdu_density << 2),
                    rx_mask: h.rx_mask,
                    rx_highest: h.rx_highest,
                    tx_params: h.tx_params,
                    ..Default::default()
                }
                .put(&mut v);
                v
            };
            let v5 = m.own_caps().vht(Band::Ghz5).unwrap();
            let mut vht5 = Vec::new();
            frame::VhtCapIe {
                vht_cap_info: v5.cap,
                rx_mcs_map: v5.rx_mcs_map,
                rx_highest: v5.rx_highest,
                tx_mcs_map: v5.tx_mcs_map,
                tx_highest: v5.tx_highest,
            }
            .put(&mut vht5);
            let he = |b: Band| exp_he_cap_ie(m.own_he(b).unwrap());
            (
                ht(Band::Ghz2),
                ht(Band::Ghz5),
                vht5,
                he(Band::Ghz2),
                he(Band::Ghz5),
                he(Band::Ghz6),
                mac::he::put_he_cap(m.own_he(Band::Ghz5).unwrap(), Width::W160),
            )
        };
        // 802.11 rates in 500 kb/s units (ath11k_g_rates / ath11k_a_rates).
        let g8 = [1u8, 8, 2, 4, 11, 22, 12, 18, 24, 36];
        let g_ext = [50u8, 4, 48, 72, 96, 108];
        let a8 = [1u8, 8, 12, 18, 24, 36, 48, 72, 96, 108];
        // Caller IEs: Extended Capabilities (before_vht) + a vendor IE.
        let ext_cap = [127u8, 3, 0x04, 0x00, 0x08];
        let vendor = [221u8, 4, 0x00, 0x50, 0xf2, 0x08];
        let mut extra = ext_cap.to_vec();
        extra.extend_from_slice(&vendor);
        let mut want = Vec::new();
        // 2.4 GHz block.
        want.extend_from_slice(&g8);
        want.extend_from_slice(&g_ext);
        want.extend_from_slice(&ht2);
        want.extend_from_slice(&ext_cap);
        want.extend_from_slice(&he2);
        want.extend_from_slice(&he6);
        // 5 GHz block.
        want.extend_from_slice(&a8);
        want.extend_from_slice(&ht5);
        want.extend_from_slice(&ext_cap);
        want.extend_from_slice(&vht5);
        want.extend_from_slice(&he5);
        want.extend_from_slice(&he6);
        // 6 GHz block: no HT / VHT.
        want.extend_from_slice(&a8);
        want.extend_from_slice(&ext_cap);
        want.extend_from_slice(&he6g);
        want.extend_from_slice(&he6);
        // Remaining custom IEs.
        want.extend_from_slice(&vendor);
        ensure!(
            he5 != he5_assoc160,
            "unlimited HE cap differs from the 160 MHz association form"
        );
        let req = |freqs: Vec<u32>, active: bool, extra_ies: Vec<u8>| ScanRequest {
            ssids: vec![SSID.to_vec()],
            frequencies_mhz: freqs,
            channels: Vec::new(),
            active,
            random_mac: None,
            colocated_6ghz: false,
            duration_tu: None,
            duration_mandatory: false,
            extra_ies,
        };
        ensure!(
            block(m.scan(&req(vec![2437, 5180, 5955], true, extra.clone()))).is_ok(),
            "active tri-band scan"
        );
        let sent = take_sent(&w);
        let start = sent
            .iter()
            .find(|c| c.cmd_id == WMI_START_SCAN_CMDID)
            .ok_or("no START_SCAN")?;
        ensure!(
            scan_extraie_matches(start, &want),
            "per-band preq IEs with HE, HE 6 GHz and split custom IEs"
        );
        ensure!(
            !start
                .buf
                .windows(3)
                .any(|w| w == [frame::eid::DS_PARAMS, 1, 6]),
            "no DS Parameter Set (scan chandef without a channel)"
        );

        // A 2.4 GHz-only request has a single block; the HE 6 GHz element
        // still follows because a 6 GHz channel is usable.
        ensure!(
            block(m.scan(&req(vec![2437], true, Vec::new()))).is_ok(),
            "2.4 GHz scan"
        );
        let mut want24 = Vec::new();
        want24.extend_from_slice(&g8);
        want24.extend_from_slice(&g_ext);
        want24.extend_from_slice(&ht2);
        want24.extend_from_slice(&he2);
        want24.extend_from_slice(&he6);
        let sent = take_sent(&w);
        let start = sent
            .iter()
            .find(|c| c.cmd_id == WMI_START_SCAN_CMDID)
            .ok_or("no START_SCAN")?;
        ensure!(
            scan_extraie_matches(start, &want24),
            "only the requested band's block"
        );

        // No 80 MHz anywhere on 5 GHz: no VHT Capabilities
        // (`have_80mhz`), and without 6 GHz no HE 6 GHz element.
        // ath11k_reg_build_regd sets NL80211_RRF_AUTO_BW on every 5 GHz
        // rule (reg.c:717-723), so cfg80211 derives the channel width from
        // the contiguous rule span (reg_get_max_bandwidth, net/wireless/
        // reg.c:1208-1229) and a rule's 40 MHz max_bw alone does not set
        // NO_80MHZ. Firmware's REGULATORY_CHAN_NO_80MHZ
        // (→ NL80211_RRF_NO_80MHZ, reg.c:336) caps it at 40 MHz.
        let mut reg40 = us_reg(false);
        for r in reg40.rules_5ghz.iter_mut() {
            r.flags |= fw_flag::NO_80MHZ;
        }
        let (mut m, w) = started_mac(default_caps(), Some(&reg40), FwCfg::default());
        ensure!(
            m.wiphy()
                .band(Band::Ghz5)
                .iter()
                .all(|c| c.flags & (chan_flag::DISABLED | chan_flag::NO_80MHZ) != 0),
            "every 5 GHz channel is NO_80MHZ"
        );
        ensure!(
            block(m.scan(&req(vec![5180], true, Vec::new()))).is_ok(),
            "5 GHz scan"
        );
        let mut want5 = a8.to_vec();
        {
            let h = m.own_caps().ht(Band::Ghz5);
            frame::HtCapIe {
                cap_info: h.cap,
                ampdu_params_info: h.ampdu_factor | (h.ampdu_density << 2),
                rx_mask: h.rx_mask,
                rx_highest: h.rx_highest,
                tx_params: h.tx_params,
                ..Default::default()
            }
            .put(&mut want5);
        }
        want5.extend(exp_he_cap_ie(m.own_he(Band::Ghz5).unwrap()));
        let sent = take_sent(&w);
        let start = sent
            .iter()
            .find(|c| c.cmd_id == WMI_START_SCAN_CMDID)
            .ok_or("no START_SCAN")?;
        ensure!(
            scan_extraie_matches(start, &want5),
            "no VHT without an 80 MHz channel, no HE 6 GHz without 6 GHz"
        );
        Ok(())
    })
}
kernel_test_in!("drivers/wireless/ath11k", smoke_ath11k_mac_probe_req_ies);

fn smoke_ath11k_mac_scan_rx_filtering() -> TestResult {
    run(|| {
        // Frames outside a scan are not recorded; CRC / decrypt errors
        // are dropped (ath11k_mgmt_rx_event).
        let reg = us_reg(false);
        let (mut m, w) = started_mac(default_caps(), Some(&reg), FwCfg::default());
        w.lock().events.push_back(mgmt_rx_event(
            6,
            50,
            2437,
            0,
            &beacon(&BSSID, SSID, 6, true),
        ));
        let _ = block(m.poll());
        ensure!(m.bss_table().is_empty(), "no scan → no BSS");
        set_cfg(&w, |c| {
            c.beacons = vec![(6, 50, beacon(&BSSID, SSID, 6, true))];
        });
        // The CRC-error copy goes in before the scan's good one.
        let r = block(async {
            m.handle_event(&mgmt_rx_event(
                6,
                50,
                2437,
                rx_status::ERR_CRC,
                &beacon(&BSSID2, b"crc", 6, false),
            ));
            m.hw_scan(&[], &[2437], None, false).await
        });
        ensure!(
            r.as_ref().map_or(0, |v| v.len()) == 1,
            "one BSS from the good beacon"
        );
        ensure!(
            !m.bss_table().iter().any(|b| b.bssid == BSSID2),
            "CRC error dropped"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_mac_scan_rx_filtering
);

/// cfg80211's table rules: at `bss_entries_limit` a new BSS takes the place
/// of the one seen longest ago (`cfg80211_bss_expire_oldest`), one not seen
/// for 30 s goes (`cfg80211_bss_expire`), and the BSS of the association is
/// held through both.
fn smoke_ath11k_mac_scan_table_limit_and_expiry() -> TestResult {
    run(|| {
        let (mut m, w) = open_ap_mac();
        block(m.connect(&open_req())).unwrap();
        let bssid = |i: usize| [0x02, 0x77, 0, 0, (i >> 8) as u8, i as u8];
        let round = |m: &mut TestMac, range: core::ops::Range<usize>| {
            {
                let mut world = w.lock();
                world.now += 1000;
                world.scan_events = range
                    .map(|i| mgmt_rx_event(6, 40, 2437, 0, &beacon(&bssid(i), b"many", 6, false)))
                    .collect();
            }
            set_cfg(&w, |c| c.beacons.clear());
            block(m.hw_scan(&[], &[2437], None, false))
        };
        let has = |m: &TestMac, want: [u8; 6]| m.bss_table().iter().any(|b| b.bssid == want);
        let first = round(&mut m, 0..BSS_ENTRIES_LIMIT - 1);
        ensure!(
            first.is_ok_and(|found| found.len() == BSS_ENTRIES_LIMIT),
            "the limit itself fits"
        );
        ensure!(
            round(&mut m, 2000..2050).is_ok_and(|found| found.len() == BSS_ENTRIES_LIMIT),
            "the table stays at bss_entries_limit"
        );
        ensure!(
            (2000..2050).all(|i| has(&m, bssid(i))),
            "entries of the newest scan are kept"
        );
        ensure!(has(&m, BSSID), "the current BSS is held at the limit");
        // The same BSS again updates its entry.
        ensure!(
            round(&mut m, 2049..2050).is_ok() && m.bss_table().len() == BSS_ENTRIES_LIMIT,
            "a known BSS adds no entry"
        );
        w.lock().now += 31_000;
        let found = round(&mut m, 3000..3001);
        ensure!(
            found.is_ok_and(|found| found.len() == 2) && m.bss_table().len() == 2,
            "entries not seen for 30 s are gone"
        );
        ensure!(
            has(&m, BSSID) && has(&m, bssid(3000)),
            "the current BSS is held past the expiry"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_mac_scan_table_limit_and_expiry
);

/// The beacon of a hidden network has an entry of its own; the one that the
/// connection was made with stays held.
fn smoke_ath11k_mac_hidden_network_entry_is_held() -> TestResult {
    run(|| {
        let reg = us_reg(false);
        let mut pr = beacon(&BSSID, SSID, 6, false);
        pr[0] = 0x50; // Probe Response
        pr[4..10].copy_from_slice(&OWN);
        let c = FwCfg {
            beacons: vec![(6, 50, pr)],
            ..Default::default()
        };
        let (mut m, w) = started_mac(default_caps(), Some(&reg), c);
        block(m.hw_scan(&[], &[2437], None, false)).unwrap();
        block(m.connect(&open_req())).unwrap();
        set_cfg(&w, |c| c.beacons.clear());
        m.handle_event(&mgmt_rx_event(
            6,
            50,
            2437,
            0,
            &beacon(&BSSID, b"", 6, false),
        ));
        w.lock().now += 31_000;
        let found = block(m.hw_scan(&[], &[2437], None, false));
        ensure!(
            found.is_ok_and(|found| found.iter().any(|b| b.ssid() == SSID)),
            "the entry of the connection is held"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_mac_hidden_network_entry_is_held
);

/// `ieee80211_rx_bss_info`: a beacon of the current AP refreshes its entry
/// while no scan runs, one of another AP adds none.
fn smoke_ath11k_mac_own_beacon_refreshes_the_entry() -> TestResult {
    run(|| {
        let (mut m, w) = open_ap_mac();
        block(m.connect(&open_req())).unwrap();
        let entries = m.bss_table().len();
        w.lock().now += 20_000;
        let now = w.lock().now;
        m.handle_event(&mgmt_rx_event(
            6,
            50,
            2437,
            0,
            &beacon(&BSSID, SSID, 6, false),
        ));
        m.handle_event(&mgmt_rx_event(
            6,
            50,
            2437,
            0,
            &beacon(&BSSID2, b"other", 6, false),
        ));
        ensure!(
            m.bss_table()
                .iter()
                .any(|b| b.bssid == BSSID && b.last_seen_ms == now),
            "the entry is as new as the beacon"
        );
        ensure!(
            m.bss_table().len() == entries,
            "another AP's beacon is for a scan only"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_mac_own_beacon_refreshes_the_entry
);

/// `ieee80211_rx_mgmt_auth` / `ieee80211_rx_mgmt_assoc_resp`: a login frame
/// is used only as the answer to the request in progress. Outside an
/// exchange, from another BSSID or of another transaction it is dropped on
/// arrival.
fn smoke_ath11k_mac_login_frames_answer_an_exchange() -> TestResult {
    run(|| {
        let auth = |bssid: &[u8; 6], transaction: u8, status: u8| {
            let mut f = frame::mgmt_hdr(frame::stype::AUTH, &OWN, bssid, bssid);
            f.extend_from_slice(&[0, 0, transaction, 0, status, 0]);
            mgmt_rx_event(6, 60, 2437, 0, &f)
        };
        let (mut m, w) = open_ap_mac();
        // Refusals that do not answer our request, ahead of the AP's answer.
        set_cfg(&w, |c| {
            c.login_strays = vec![
                auth(&BSSID2, 2, 1),
                auth(&BSSID, 1, 1),
                auth(&BSSID, 3, 1),
                mgmt_rx_event(6, 60, 2437, 0, &assoc_resp(17)),
            ];
        });
        ensure!(block(m.connect(&open_req())).is_ok(), "the join goes on");
        ensure!(m.kept_login_response().is_none(), "the answer was used");
        for _ in 0..100 {
            m.handle_event(&auth(&BSSID, 2, 0));
            m.handle_event(&mgmt_rx_event(6, 60, 2437, 0, &assoc_resp(0)));
        }
        ensure!(
            m.kept_login_response().is_none(),
            "nothing is kept for an established link"
        );
        ensure!(
            block(m.poll()).is_none() && m.link().is_some_and(|l| l.assoc),
            "the link is unchanged"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_mac_login_frames_answer_an_exchange
);

fn smoke_ath11k_mac_scan_negatives() -> TestResult {
    run(|| {
        let reg = us_reg(false);
        // No STARTED: wait 5 s (11D_OFFLOAD), then STOP_SCAN + -ETIMEDOUT.
        let (mut m, w) = started_mac(
            default_caps(),
            Some(&reg),
            FwCfg {
                scan_started: false,
                ..Default::default()
            },
        );
        let t0 = w.lock().now;
        let (r, err, detail) = latched(|| block(m.hw_scan(&[], &[2412], None, false)));
        ensure!(
            r.is_err() && err == step::SCAN_START_TIMEOUT && detail == 5000,
            "start timeout latched (5 s)"
        );
        ensure!(w.lock().now - t0 >= 5000, "waited the Linux timeout");
        let sent = take_sent(&w);
        ensure!(
            sent.iter()
                .any(|c| *c == scan_stop_cmd(0, 0, ATH11K_SCAN_ID, PDEV, ScanCancel::Single)),
            "STOP_SCAN(single, ATH11K_SCAN_ID)"
        );
        ensure!(m.scan_state() == ScanState::Idle, "state reset");
        // START_FAILED → -EINVAL.
        set_cfg(&w, |c| {
            c.scan_started = true;
            c.scan_start_failed = true;
        });
        let (r, err, _) = latched(|| block(m.hw_scan(&[], &[2412], None, false)));
        ensure!(
            r.map_err(|e| e.errno) == Err(22) && err == step::SCAN_START_FAILED,
            "start failed → -EINVAL"
        );
        // STARTED but never COMPLETED: timeout work aborts after
        // max_scan_time + 200 ms; STOP_SCAN is answered with CANCELLED.
        set_cfg(&w, |c| {
            c.scan_start_failed = false;
            c.scan_completed = false;
        });
        take_sent(&w);
        let t0 = w.lock().now;
        let (r, err, _) = latched(|| block(m.hw_scan(&[], &[2412], None, false)));
        ensure!(
            r.is_ok() && err == step::SCAN_TIMEOUT,
            "scan timeout latched, results still returned"
        );
        ensure!(w.lock().now - t0 >= 20_200, "20 s + 200 ms");
        let sent = take_sent(&w);
        ensure!(
            sent.last().unwrap().cmd_id == WMI_STOP_SCAN_CMDID,
            "abort sends STOP_SCAN"
        );
        ensure!(m.scan_state() == ScanState::Idle, "aborted scan finished");
        // No vdev → refused.
        let (mut m2, _w2) = new_mac(default_caps(), Some(&reg), FwCfg::default());
        let (r, err, _) = latched(|| block(m2.hw_scan(&[], &[2412], None, false)));
        ensure!(r.is_err() && err == step::SCAN_BUSY, "no vdev");
        Ok(())
    })
}
kernel_test_in!("drivers/wireless/ath11k", smoke_ath11k_mac_scan_negatives);

// ── Frames ──────────────────────────────────────────────────────────

/// The Association Request mac80211 sends to the fixture WPA2 AP
/// (`ieee80211_send_assoc` / `ieee80211_add_link_elems`), with the HT
/// capability word `ht_cap`.
fn exp_assoc_req(ht_cap: u16) -> Vec<u8> {
    let mut want = vec![
        0x00, 0x00, 0x00, 0x00, // FC assoc req, duration
        0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, // DA
        0x00, 0x03, 0x7F, 0x12, 0x34, 0x56, // SA
        0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, // BSSID
        0x00, 0x00, // seq
        0x31, 0x04, // ESS | PRIVACY | SHORT_PREAMBLE | SHORT_SLOT (2.4 GHz)
        0x05, 0x00, // listen interval = ATH11K_MAX_HW_LISTEN_INTERVAL
        0x00, 0x07, b'n', b'a', b'r', b'f', b'-', b'a', b'p', // SSID
        // Supported Rates: the 8 first common rates, basic bit clear.
        0x01, 0x08, 0x02, 0x04, 0x0B, 0x16, 0x0C, 0x12, 0x18, 0x24, 0x32, 0x04, 0x30, 0x48, 0x60,
        0x6C, // Extended Supported Rates
    ];
    want.extend_from_slice(&STA_RSN_IE); // before HT (before_ht[])
                                         // HT capabilities: ath11k_create_ht_cap(0x185f) = LDPC | 20/40 |
                                         // SM_PS dynamic (powersave + DYNAMIC_SMPS) | SGI20 | SGI40 |
                                         // TX_STBC | RX_STBC 1 | MAX_AMSDU (vht max mpdu ≠ 0) | DSSSCCK40
                                         // = 0x19e7; A-MPDU 64K / no density; MCS 0–15; TX_DEFINED.
    want.extend_from_slice(&[0x2D, 26]);
    want.extend_from_slice(&ht_cap.to_le_bytes());
    want.extend_from_slice(&[0x03, 0xFF, 0xFF]);
    want.extend_from_slice(&[0; 8]);
    want.extend_from_slice(&[0, 0, 0x01, 0, 0, 0]);
    want.extend_from_slice(&[0; 7]);
    // WMM Information element, QoS info 0 (no U-APSD queues).
    want.extend_from_slice(&[0xDD, 0x07, 0x00, 0x50, 0xF2, 0x02, 0x00, 0x01, 0x00]);
    want
}

fn smoke_ath11k_mac_auth_assoc_frames() -> TestResult {
    run(|| {
        // ieee80211_send_auth, Open System: FC b0 00, duration 0, DA =
        // BSSID, SA = us, BSSID, seq 0, alg 0, transaction 1, status 0.
        let auth = frame::build_auth_open(&OWN, &BSSID);
        let want: [u8; 30] = [
            0xB0, 0x00, 0x00, 0x00, 0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x00, 0x03, 0x7F, 0x12,
            0x34, 0x56, 0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00,
            0x00, 0x00,
        ];
        ensure!(auth == want, "auth frame bytes");
        // ieee80211_send_deauth_disassoc: FC c0 00 … reason 3.
        let d = frame::build_deauth(&OWN, &BSSID, 3);
        ensure!(
            d[0] == 0xC0 && d[1] == 0 && d[24..] == [3, 0] && d.len() == 26,
            "deauth frame"
        );

        // Association Request for the fixture WPA2 HT40 AP, as mac80211
        // builds it (ieee80211_send_assoc / ieee80211_add_link_elems).
        let reg = us_reg(false);
        let cfg = FwCfg {
            beacons: vec![(6, 50, beacon(&BSSID, SSID, 6, true))],
            ..Default::default()
        };
        let (mut m, _w) = started_mac(default_caps(), Some(&reg), cfg);
        block(m.hw_scan(&[], &[2437], None, false)).unwrap();
        let bss = m.bss_table()[0].clone();
        let ies = bss.parsed();
        // The link's channel (HT40+, centre 2447) decides the HT width.
        let (mode, def) = peer::determine_chan(
            m.wiphy(),
            m.own_caps(),
            2437,
            ies.ht_cap.as_ref(),
            ies.ht_oper.as_ref(),
            None,
            None,
        );
        ensure!(mode == peer::ConnMode::Ht, "HT connection");
        ensure!(
            def == ChanDef {
                freq: 2437,
                band: Band::Ghz2,
                width: Width::W40,
                center_freq1: 2447,
                center_freq2: 0,
            },
            "HT40+ at 2447"
        );
        let plan = super::mac::sec::select_rsn(&ies, bss.capability, &wpa2_req().security)
            .unwrap()
            .unwrap()
            .0;
        let p = m.assoc_request_params(&bss, &ies, SSID, Some(&plan), &[]);
        let f = frame::build_assoc_req(&p);
        // Without a link mac80211's conn bw_limit is 20 MHz: 40 MHz and
        // SGI40 are cleared (0x19e7 → 0x19a5). The HT40 request is
        // checked on the air in smoke_ath11k_mac_connect_wpa2.
        ensure!(f == exp_assoc_req(0x19A5), "association request bytes");
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_mac_auth_assoc_frames
);

/// `NL80211_ATTR_PREV_BSSID` must select a Reassociation Request and accept
/// the matching Reassociation Response.
fn smoke_ath11k_mac_userspace_reassociation() -> TestResult {
    run(|| {
        let (mut m, w) = scanned_mac(FwCfg::default());
        let bss = m.bss_table()[0].clone();
        let ies = bss.parsed();
        block(m.prep_connection(&bss, &ies, None, Some(ExternalSecurity::default())))
            .map_err(|_| "prepare reassociation")?;

        let previous = [0x02, 0x10, 0x20, 0x30, 0x40, 0x50];
        let resp =
            block(m.associate_exchange_with_prev(&bss, &ies, SSID, None, &[], Some(previous)))
                .map_err(|_| "reassociation exchange")?;
        ensure!(
            frame::parse_assoc_resp(&resp).is_some_and(|a| a.reassoc),
            "reassociation response accepted"
        );
        let sent = w.lock().mgmt.last().cloned().ok_or("reassociation frame")?;
        ensure!(
            sent[..2] == frame::stype::REASSOC_REQ.to_le_bytes() && sent[28..34] == previous,
            "reassociation request subtype and current AP"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_mac_userspace_reassociation
);

/// cfg80211 retries a rejected Reassociation Request once as a plain
/// Association Request. Keep that compatibility behavior in the
/// external-supplicant path too.
fn smoke_ath11k_mac_userspace_reassociation_fallback() -> TestResult {
    run(|| {
        let (mut m, w) = scanned_mac(FwCfg {
            reassoc_status: Some(1),
            ..FwCfg::default()
        });
        let first = MlmeAuthRequest {
            peer: BSSID,
            ssid: SSID.to_vec(),
            frequency_mhz: 2437,
            auth_type: 0,
            auth_data: Vec::new(),
            ie: Vec::new(),
        };
        block(m.sme_authenticate(&first)).map_err(|_| "first authentication")?;
        block(m.sme_associate(&MlmeAssocRequest {
            peer: BSSID,
            ssid: SSID.to_vec(),
            frequency_mhz: 2437,
            ie: Vec::new(),
            prev_bssid: None,
            use_mfp: false,
            control_port: ControlPort::default(),
            privacy: true,
        }))
        .map_err(|_| "first association")?;

        let next = MlmeAuthRequest {
            peer: BSSID2,
            ssid: b"open".to_vec(),
            frequency_mhz: 2412,
            auth_type: 0,
            auth_data: Vec::new(),
            ie: Vec::new(),
        };
        block(m.sme_authenticate(&next)).map_err(|_| "roam authentication")?;
        w.lock().mgmt.clear();
        let resp = block(m.sme_associate(&MlmeAssocRequest {
            peer: BSSID2,
            ssid: b"open".to_vec(),
            frequency_mhz: 2412,
            ie: Vec::new(),
            prev_bssid: Some(BSSID),
            use_mfp: false,
            control_port: ControlPort::default(),
            privacy: false,
        }))
        .map_err(|_| "reassociation fallback")?;
        ensure!(
            frame::parse_assoc_resp(&resp).is_some_and(|a| !a.reassoc && a.status == 0),
            "plain association response after reassociation refusal"
        );
        let mgmt = w.lock().mgmt.clone();
        ensure!(
            mgmt.len() == 2
                && mgmt[0][..2] == frame::stype::REASSOC_REQ.to_le_bytes()
                && mgmt[1][..2] == frame::stype::ASSOC_REQ.to_le_bytes(),
            "reassociation then single association fallback"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_mac_userspace_reassociation_fallback
);

/// A high-level CONNECT roam must use the same Reassociation Request as the
/// userspace-SME path, so nl80211 can publish ROAM rather than falling back
/// to an unsupported fresh connect.
fn smoke_ath11k_mac_kernel_roam() -> TestResult {
    run(|| {
        let (mut m, w) = scanned_mac(FwCfg {
            eapol: true,
            ..FwCfg::default()
        });
        block(m.connect(&wpa2_req())).map_err(|_| "initial WPA2 connection")?;
        take_sent(&w);
        w.lock().mgmt.clear();
        let req = AssociateRequest {
            bssid: BSSID2,
            ssid: b"open".to_vec(),
            frequency_mhz: 2412,
            channel: 1,
            security: SecurityConfig::Open,
            ie: Vec::new(),
        };
        block(m.roam(&req)).map_err(|_| "kernel roam")?;
        let mgmt = w.lock().mgmt.clone();
        ensure!(
            m.connected_bssid() == Some(BSSID2)
                && mgmt.len() == 2
                && mgmt[0][..2] == frame::stype::AUTH.to_le_bytes()
                && mgmt[1][..2] == frame::stype::REASSOC_REQ.to_le_bytes()
                && mgmt[1][4..10] == BSSID2
                && mgmt[1][28..34] == BSSID,
            "roam authentication then reassociation with previous BSSID"
        );
        Ok(())
    })
}
kernel_test_in!("drivers/wireless/ath11k", smoke_ath11k_mac_kernel_roam);

fn smoke_ath11k_mac_frame_parsers() -> TestResult {
    run(|| {
        // Element walk stops at a truncated element.
        let (e, done) = frame::elements(&[0, 2, b'a', b'b', 1, 5, 0x82]);
        ensure!(e.len() == 1 && !done, "truncated tail");
        let (e, done) = frame::elements(&[0, 0, 3, 1, 6]);
        ensure!(e.len() == 2 && done, "complete walk");
        // Short HT cap / op elements are ignored.
        let p = frame::ParsedIes::parse(&[0x2D, 3, 1, 2, 3, 0x3D, 1, 6]);
        ensure!(
            p.ht_cap.is_none() && p.ht_oper.is_none(),
            "short HT elements"
        );
        // A temporary Association rejection only becomes a comeback when it
        // carries the complete Timeout Interval element with type 3.
        let mut comeback = assoc_resp(frame::WLAN_STATUS_ASSOC_REJECTED_TEMPORARILY);
        comeback.extend_from_slice(&[
            frame::eid::TIMEOUT_INTERVAL,
            5,
            frame::WLAN_TIMEOUT_ASSOC_COMEBACK,
            0x64,
            0,
            0,
            0,
        ]);
        ensure!(
            frame::assoc_comeback_tu(&comeback) == Some(100),
            "temporary association comeback Timeout Interval"
        );
        comeback[26..28].copy_from_slice(&0u16.to_le_bytes());
        ensure!(
            frame::assoc_comeback_tu(&comeback).is_none(),
            "success response is never a comeback"
        );
        let mut malformed = assoc_resp(frame::WLAN_STATUS_ASSOC_REJECTED_TEMPORARILY);
        malformed.extend_from_slice(&[
            frame::eid::TIMEOUT_INTERVAL,
            4,
            frame::WLAN_TIMEOUT_ASSOC_COMEBACK,
            1,
            0,
            0,
        ]);
        ensure!(
            frame::assoc_comeback_tu(&malformed).is_none(),
            "truncated comeback interval ignored"
        );
        // DS params must be exactly 1 byte.
        let p = frame::ParsedIes::parse(&[0x03, 2, 6, 0]);
        ensure!(p.ds_channel.is_none(), "DS len 2 ignored");
        // `ieee802_11_parse_elems`: a channel switch element that is not
        // exactly as long as its struct is ignored.
        for len in 0..=5usize {
            let element = |id: u8| {
                let mut ies = vec![id, len as u8];
                ies.extend_from_slice(&[1, 6, 6, 2, 0][..len]);
                frame::ParsedIes::parse(&ies)
            };
            ensure!(
                element(frame::eid::CHANNEL_SWITCH).channel_switch.is_some() == (len == 3),
                "Channel Switch element length"
            );
            ensure!(
                element(frame::eid::EXT_CHANSWITCH_ANN)
                    .ext_channel_switch
                    .is_some()
                    == (len == 4),
                "Extended Channel Switch element length"
            );
            ensure!(
                element(frame::eid::WIDE_BW_CHANNEL_SWITCH)
                    .wide_bw_channel_switch
                    .is_some()
                    == (len == 3),
                "Wide Bandwidth Channel Switch element length"
            );
        }
        // A WMM info element (subtype 0) sets wmm_used but is no param.
        let p = frame::ParsedIes::parse(&[0xDD, 0x07, 0x00, 0x50, 0xF2, 0x02, 0x00, 0x01, 0x00]);
        ensure!(p.wmm_used && p.wmm_param.is_none(), "WMM info");
        // Assoc response AID mask.
        let r = assoc_resp(0);
        let a = frame::parse_assoc_resp(&r).unwrap();
        ensure!(
            a.aid() == 1 && a.capab_info == 0x0431 && a.status == 0,
            "assoc resp fields"
        );
        ensure!(
            frame::parse_assoc_resp(&r[..29]).is_none(),
            "short assoc resp"
        );
        ensure!(frame::parse_auth(&r).is_none(), "assoc resp is not auth");
        // Beacon fixed fields.
        let b = beacon(&BSSID, SSID, 6, true);
        let bf = frame::parse_beacon(&b).unwrap();
        ensure!(
            bf.beacon_int == 100 && bf.capability == 0x0431 && !bf.is_probe_resp,
            "beacon fields"
        );
        ensure!(frame::parse_beacon(&b[..35]).is_none(), "short beacon");
        // Security classification.
        use narf_wireless::scan::BssSecurity;
        let sae = [
            0x01, 0x00, 0x00, 0x0F, 0xAC, 0x04, 0x01, 0x00, 0x00, 0x0F, 0xAC, 0x04, 0x01, 0x00,
            0x00, 0x0F, 0xAC, 0x08, 0xC0, 0x00,
        ];
        let mut ie = vec![0x30, sae.len() as u8];
        ie.extend_from_slice(&sae);
        ensure!(
            matches!(
                bss_security(0x11, &frame::ParsedIes::parse(&ie)),
                BssSecurity::Wpa3
            ),
            "SAE-only → WPA3"
        );
        ensure!(
            matches!(
                bss_security(0x11, &frame::ParsedIes::parse(&[])),
                BssSecurity::Wep
            ),
            "privacy only → WEP"
        );
        ensure!(
            matches!(
                bss_security(0x11, &frame::ParsedIes::parse(&[0x30, 2, 2, 0])),
                BssSecurity::Wep
            ),
            "bad RSN version → WEP"
        );
        // Channel numbering.
        ensure!(frame::channel_to_freq(14, Band::Ghz2) == Some(2484), "ch14");
        ensure!(
            frame::channel_to_freq(2, Band::Ghz6) == Some(5935),
            "6 GHz ch2"
        );
        ensure!(
            frame::freq_to_channel(5935) == 2 && frame::freq_to_channel(5955) == 1,
            "6 GHz numbering"
        );
        ensure!(
            mac::channel_number_freq(149) == Some(5745) && mac::channel_number_freq(0).is_none(),
            "nl80211 channel → freq"
        );
        Ok(())
    })
}
kernel_test_in!("drivers/wireless/ath11k", smoke_ath11k_mac_frame_parsers);

fn smoke_ath11k_mac_key_wrap_vector() -> TestResult {
    run(|| {
        // RFC 3394 §4.1: 128-bit key data with a 128-bit KEK.
        let kek: [u8; 16] = core::array::from_fn(|i| i as u8);
        let key = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD,
            0xEE, 0xFF,
        ];
        let want = [
            0x1F, 0xA6, 0x8B, 0x0A, 0x81, 0x12, 0xB4, 0x47, 0xAE, 0xF3, 0x4B, 0xD8, 0xFB, 0x5A,
            0x7B, 0x82, 0x9D, 0x3E, 0x86, 0x23, 0x71, 0xD2, 0xCF, 0xE5,
        ];
        ensure!(
            aes_key_wrap(&kek, &key) == want,
            "test-side wrap matches RFC 3394"
        );
        ensure!(
            narf_drivers_wireless_iwlwifi::iwlwifi::rekey::aes_key_unwrap(&kek, &want).as_deref()
                == Some(&key[..]),
            "the unwrap the mac layer uses"
        );
        Ok(())
    })
}
kernel_test_in!("drivers/wireless/ath11k", smoke_ath11k_mac_key_wrap_vector);

// ── Capabilities / peer assoc ───────────────────────────────────────

fn smoke_ath11k_mac_own_caps() -> TestResult {
    run(|| {
        let c = default_caps();
        let o = peer::own_caps(&c.pdev);
        ensure!(o.num_tx_chains == 2 && o.num_rx_chains == 2, "2x2");
        let h = o.ht_2g;
        ensure!(
            h.ht_supported && h.cap == 0x19E7,
            "HT cap from ht_cap_info 0x185f"
        );
        ensure!(
            h.rx_mask[..3] == [0xFF, 0xFF, 0] && h.tx_params == 1 && h.ampdu_factor == 3,
            "MCS / A-MPDU"
        );
        // ath11k_create_vht_cap: set_vht_txbf_cap keeps SU BFER/BFEE (2
        // chains), sounding dim min(1, 1), STS 3; MCS 0–9 on 2 streams.
        let v = o.vht_5g;
        ensure!(
            v.vht_supported && v.cap == VHT_CAP,
            "VHT cap unchanged for 2x2"
        );
        ensure!(
            v.rx_mcs_map == 0xFFFA && v.tx_mcs_map == 0xFFFA,
            "MCS 0-9 × 2 streams"
        );
        // 1x1: SU BFER / sounding dim / TXSTBC dropped (rate_cap_tx_chainmask 1).
        let mut one = c.pdev;
        one.tx_chain_mask = 1;
        one.rx_chain_mask = 1;
        let o1 = peer::own_caps(&one);
        ensure!(
            o1.vht_5g.cap & peer::vht::SU_BEAMFORMER_CAPABLE == 0,
            "1x1: no SU BFER"
        );
        ensure!(
            o1.vht_5g.cap & peer::vht::SU_BEAMFORMEE_CAPABLE == 0,
            "1x1: no SU BFEE"
        );
        ensure!(o1.vht_5g.cap & peer::vht::TXSTBC == 0, "1x1: no TX STBC");
        ensure!(
            o1.vht_5g.rx_mcs_map == 0xFFFE && o1.ht_2g.rx_mask[1] == 0,
            "1 stream"
        );
        // txbf conf: STS 3 → 0x30, sound dim 1 → 0x100, SU BFER 4, SU BFEE 1, MU BFEE 2.
        ensure!(
            peer::txbf_conf(VHT_CAP, 2) == Some(0x137),
            "vdev txbf param"
        );
        ensure!(peer::txbf_conf(0, 2).is_none(), "no BF → no command");
        // HT disabled in firmware.
        ensure!(
            !peer::create_ht_cap(0x2, 3, 2, 0).ht_supported,
            "!ENABLED → no HT"
        );
        Ok(())
    })
}
kernel_test_in!("drivers/wireless/ath11k", smoke_ath11k_mac_own_caps);

/// The peer assoc arguments for the fixture AP, derived by hand from
/// `ath11k_peer_assoc_prepare` (comments give each value's origin).
fn exp_peer_assoc() -> PeerAssocParams {
    PeerAssocParams {
        vdev_id: 0,
        peer_new_assoc: 1,
        peer_associd: 1,
        peer_mac: BSSID,
        peer_caps: 0x0431,
        peer_listen_intval: 5,
        // sta ht_cap: AP 0x016e & (ours | ~symmetric bits) = 0x016e
        peer_ht_caps: 0x016E,
        // (1 << (13 + 3)) - 1
        peer_max_mpdu: 65535,
        // ath11k_parse_mpdudensity(5) = 4
        peer_mpdu_density: 4,
        // HT | CW40 | SGI | RX_STBC(1) << 6 | DS (rx_mask[1])
        peer_rate_caps: 0x08 | 0x02 | 0x04 | 0x40 | 0x01,
        peer_nss: 2,
        peer_phymode: phy_mode::MODE_11NG_HT40,
        peer_legacy_rates: vec![
            0x82, 0x84, 0x8B, 0x96, 0x0C, 0x12, 0x18, 0x24, 0x30, 0x48, 0x60, 0x6C,
        ],
        peer_ht_rates: (0..16).collect(),
        is_wme_set: true,
        qos_flag: true,
        ht_flag: true,
        bw_40: true,
        stbc_flag: true,
        // SM_PS 3 (disabled) → spatial mux
        spatial_mux_flag: true,
        need_ptk_4_way: true,
        auth_flag: true,
        is_assoc: true,
        ..Default::default()
    }
}

fn smoke_ath11k_mac_peer_assoc_prepare() -> TestResult {
    run(|| {
        let c = default_caps();
        let own = peer::own_caps(&c.pdev);
        let resp = assoc_resp(0);
        let a = frame::parse_assoc_resp(&resp).unwrap();
        let rie = frame::ParsedIes::parse(a.ies);
        let def = ChanDef {
            freq: 2437,
            band: Band::Ghz2,
            width: Width::W40,
            center_freq1: 2447,
            center_freq2: 0,
        };
        let mut sta = peer::ApSta {
            addr: BSSID,
            ..Default::default()
        };
        sta.ht_cap = peer::sta_ht_cap(own.ht(Band::Ghz2), rie.ht_cap.as_ref());
        ensure!(
            sta.ht_cap.cap == 0x016E && sta.ht_cap.ampdu_density == 5,
            "sta HT cap"
        );
        ensure!(
            sta.ht_cap.rx_mask[..4] == [0xFF, 0xFF, 0, 0],
            "MCS intersection (4 streams max)"
        );
        sta.supp_rates = peer::rates_to_mask(Band::Ghz2, &rie.rates).0;
        ensure!(sta.supp_rates == 0xFFF, "all 12 g rates");
        sta.bandwidth = Some(peer::sta_bandwidth(&sta.ht_cap, &sta.vht_cap, &def));
        ensure!(sta.bandwidth == Some(StaBw::Bw40), "HT40");
        sta.rx_nss = peer::sta_rx_nss(&sta.ht_cap, &sta.vht_cap);
        ensure!(sta.rx_nss == 2, "2 streams");
        sta.wme = true;
        let p = peer::peer_assoc_prepare(&peer::PeerAssocInput {
            vdev_id: 0,
            he: None,
            aid: 1,
            assoc_capability: 0x0431,
            listen_interval: 5,
            nss_ratio_info: 2,
            def,
            sta: &sta,
            rsn: true,
            wpa: false,
        });
        ensure!(p == exp_peer_assoc(), "peer assoc params");
        // QOS | NEED_PTK_4_WAY | HT | BW_40 | STBC | SPATIAL_MUX; AUTH
        // cleared for the 4-way (is_assoc, hw crypto on).
        ensure!(peer_assoc_flags(&p, false) == 0x0020_B006, "peer_flags");
        // Open network: AUTH kept.
        let mut open = p.clone();
        open.need_ptk_4_way = false;
        ensure!(
            peer_assoc_flags(&open, false) == 0x0020_B003,
            "open peer_flags"
        );
        // 11b-only AP on 2.4 GHz.
        let b = peer::ApSta {
            addr: BSSID,
            supp_rates: 0xF,
            ..Default::default()
        };
        let pb = peer::peer_assoc_prepare(&peer::PeerAssocInput {
            sta: &b,
            def: ChanDef {
                width: Width::W20NoHt,
                center_freq1: 2437,
                ..def
            },
            ..peer::PeerAssocInput {
                vdev_id: 0,
                he: None,
                aid: 2,
                assoc_capability: 1,
                listen_interval: 5,
                nss_ratio_info: 2,
                def,
                sta: &b,
                rsn: false,
                wpa: false,
            }
        });
        ensure!(
            pb.peer_phymode == phy_mode::MODE_11B
                && pb.peer_legacy_rates == [0x82, 0x84, 0x8B, 0x96],
            "11b"
        );
        ensure!(
            pb.peer_nss == 1 && !pb.ht_flag && pb.peer_ht_rates.is_empty(),
            "legacy nss 1"
        );
        // An HT peer with an empty RX MCS map gets MCS 0–7 (firmware WAR).
        let mut z = sta;
        z.ht_cap.rx_mask = [0; 10];
        let pz = peer::peer_assoc_prepare(&peer::PeerAssocInput {
            sta: &z,
            ..peer::PeerAssocInput {
                vdev_id: 0,
                he: None,
                aid: 1,
                assoc_capability: 1,
                listen_interval: 5,
                nss_ratio_info: 2,
                def,
                sta: &z,
                rsn: false,
                wpa: false,
            }
        });
        ensure!(
            pz.peer_ht_rates == (0..8).collect::<Vec<u8>>() && pz.peer_nss == 1,
            "MCS 0-7 workaround"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_mac_peer_assoc_prepare
);

fn smoke_ath11k_mac_wide_chandef() -> TestResult {
    run(|| {
        let reg = us_reg(false);
        let (m, _) = new_mac(default_caps(), Some(&reg), FwCfg::default());
        let own = m.own_caps();
        let htc = frame::HtCapIe::parse(&ap_ht_cap()[2..]).unwrap();
        let hto = frame::HtOperIe::parse(&ap_ht_oper(36, 0x05)[2..]).unwrap();
        let vc = frame::VhtCapIe {
            vht_cap_info: 0x0F81_59B1,
            rx_mcs_map: 0xFFFA,
            tx_mcs_map: 0xFFFA,
            ..Default::default()
        };
        // VHT op: 80 MHz, centre ch 42.
        let vo = frame::VhtOperIe {
            chan_width: 1,
            center_freq_seg0_idx: 42,
            ..Default::default()
        };
        let (mode, def) = peer::determine_chan(
            m.wiphy(),
            own,
            5180,
            Some(&htc),
            Some(&hto),
            Some(&vc),
            Some(&vo),
        );
        ensure!(mode == peer::ConnMode::Vht, "VHT");
        ensure!(
            def == ChanDef {
                freq: 5180,
                band: Band::Ghz5,
                width: Width::W80,
                center_freq1: 5210,
                center_freq2: 0,
            },
            "VHT80 centre 5210"
        );
        ensure!(
            peer::vdev_phymode(&def) == phy_mode::MODE_11AX_HE80,
            "ath11k_phymodes[5G][80] = HE80"
        );
        // VHT Operation 160 MHz: segment 0 is the contiguous 160 MHz
        // centre (channel 50 = 5250 MHz), so primary channel 36 is in its
        // lower 80 MHz segment. Both local and AP VHT capabilities must
        // allow a >80 MHz channel.
        let mut vc160 = vc;
        vc160.vht_cap_info |= peer::vht::SUPP_CHAN_WIDTH_160MHZ;
        let vo160 = frame::VhtOperIe {
            chan_width: 2,
            center_freq_seg0_idx: 50,
            ..Default::default()
        };
        let (_, d160) = peer::determine_chan(
            m.wiphy(),
            own,
            5180,
            Some(&htc),
            Some(&hto),
            Some(&vc160),
            Some(&vo160),
        );
        ensure!(
            d160 == ChanDef {
                freq: 5180,
                band: Band::Ghz5,
                width: Width::W160,
                center_freq1: 5250,
                center_freq2: 0,
            } && peer::vdev_phymode(&d160) == phy_mode::MODE_11AX_HE160,
            "VHT160 centre and ath11k HE160 vdev mode"
        );
        let vcap160 = peer::assoc_vht_cap(own.vht(Band::Ghz5).unwrap(), &vc160, Width::W160);
        ensure!(
            vcap160.vht_cap_info & peer::vht::SUPP_CHAN_WIDTH_MASK != 0
                && vcap160.vht_cap_info & peer::vht::SHORT_GI_160 != 0,
            "association VHT capability retains 160 MHz"
        );
        // VHT Operation 80+80: segment zero is the primary 80 MHz block;
        // segment one names the distinct second block. Both peers must carry
        // the 80+80 capability bit (not merely contiguous-160 support).
        let mut own80p80 = *own;
        own80p80.vht_5g.cap &= !peer::vht::SUPP_CHAN_WIDTH_MASK;
        own80p80.vht_5g.cap |= peer::vht::SUPP_CHAN_WIDTH_160_80PLUS80MHZ;
        let mut vc80p80 = vc;
        vc80p80.vht_cap_info &= !peer::vht::SUPP_CHAN_WIDTH_MASK;
        vc80p80.vht_cap_info |= peer::vht::SUPP_CHAN_WIDTH_160_80PLUS80MHZ;
        let vo80p80 = frame::VhtOperIe {
            chan_width: 3,
            center_freq_seg0_idx: 42,
            center_freq_seg1_idx: 106,
            ..Default::default()
        };
        let (_, d80p80) = peer::determine_chan(
            m.wiphy(),
            &own80p80,
            5180,
            Some(&htc),
            Some(&hto),
            Some(&vc80p80),
            Some(&vo80p80),
        );
        ensure!(
            d80p80
                == ChanDef {
                    freq: 5180,
                    band: Band::Ghz5,
                    width: Width::W80P80,
                    center_freq1: 5210,
                    center_freq2: 5530,
                }
                && peer::vdev_phymode(&d80p80) == phy_mode::MODE_11AX_HE80_80,
            "VHT80+80 centres and ath11k HE80_80 vdev mode"
        );
        let vcap80p80 =
            peer::assoc_vht_cap(own80p80.vht(Band::Ghz5).unwrap(), &vc80p80, Width::W80P80);
        ensure!(
            vcap80p80.vht_cap_info & peer::vht::SUPP_CHAN_WIDTH_MASK
                == peer::vht::SUPP_CHAN_WIDTH_160_80PLUS80MHZ,
            "association VHT capability retains 80+80, not contiguous 160"
        );
        // ch 165 can't do 80 MHz (ch 169-177 off) → HT40 ABOVE also off → 20.
        let hto165 = frame::HtOperIe::parse(&ap_ht_oper(165, 0x05)[2..]).unwrap();
        let vo165 = frame::VhtOperIe {
            chan_width: 1,
            center_freq_seg0_idx: 171,
            ..Default::default()
        };
        let (_, d165) = peer::determine_chan(
            m.wiphy(),
            own,
            5825,
            Some(&htc),
            Some(&hto165),
            Some(&vc),
            Some(&vo165),
        );
        ensure!(
            d165.width == Width::W20 && d165.center_freq1 == 5825,
            "downgraded to 20 MHz"
        );
        // Wrong control channel in HT operation → legacy.
        let (mode, d) =
            peer::determine_chan(m.wiphy(), own, 5180, Some(&htc), Some(&hto165), None, None);
        ensure!(
            mode == peer::ConnMode::Legacy && d.width == Width::W20NoHt,
            "mismatched HT op → no HT"
        );
        ensure!(
            peer::vdev_phymode(&d) == phy_mode::MODE_11AX_HE20,
            "20_NOHT → HE20"
        );
        // sta VHT intersection + peer assoc VHT fields.
        let mut sta = peer::ApSta {
            addr: BSSID,
            ..Default::default()
        };
        sta.ht_cap = peer::sta_ht_cap(own.ht(Band::Ghz5), Some(&htc));
        sta.vht_cap = peer::sta_vht_cap(own.vht(Band::Ghz5).unwrap(), &sta.ht_cap, Some(&vc), true);
        ensure!(sta.vht_cap.vht_supported, "VHT peer");
        ensure!(sta.vht_cap.rx_mcs_map == 0xFFFA, "MCS map intersection");
        sta.bandwidth = Some(peer::sta_bandwidth(&sta.ht_cap, &sta.vht_cap, &def));
        ensure!(sta.bandwidth == Some(StaBw::Bw80), "80");
        sta.rx_nss = peer::sta_rx_nss(&sta.ht_cap, &sta.vht_cap);
        let p = peer::peer_assoc_prepare(&peer::PeerAssocInput {
            vdev_id: 0,
            he: None,
            aid: 3,
            assoc_capability: 0x0011,
            listen_interval: 5,
            nss_ratio_info: 2,
            def,
            sta: &sta,
            rsn: true,
            wpa: false,
        });
        ensure!(
            p.peer_phymode == phy_mode::MODE_11AC_VHT80 && p.bw_80 && p.vht_flag && p.vht_capable,
            "VHT80 phymode/flags"
        );
        ensure!(
            p.rx_mcs_set == 0xFFFA && p.tx_mcs_set == (0xFFFA | (1 << 24)),
            "tx_mcs_set gets DISABLE_VHT_MCS_SUPPORT_0_11"
        );
        ensure!(
            p.peer_nss == 2 && p.peer_legacy_rates.is_empty(),
            "nss 2, no legacy rates listed"
        );
        // `ath11k_peer_assoc_h_vht`: after it has intersected the VHT
        // RX-MCS map, WMI must receive both BW_160 and the NSS override.
        let mut sta160 = sta;
        sta160.vht_cap = peer::sta_vht_cap(
            own.vht(Band::Ghz5).unwrap(),
            &sta160.ht_cap,
            Some(&vc160),
            true,
        );
        sta160.bandwidth = Some(peer::sta_bandwidth(&sta160.ht_cap, &sta160.vht_cap, &d160));
        sta160.rx_nss = peer::sta_rx_nss(&sta160.ht_cap, &sta160.vht_cap);
        let p160 = peer::peer_assoc_prepare(&peer::PeerAssocInput {
            vdev_id: 0,
            he: None,
            aid: 3,
            assoc_capability: 0x0011,
            listen_interval: 5,
            nss_ratio_info: 2,
            def: d160,
            sta: &sta160,
            rsn: true,
            wpa: false,
        });
        ensure!(
            p160.peer_phymode == phy_mode::MODE_11AC_VHT160
                && p160.bw_160
                && p160.peer_nss == 2
                && p160.peer_bw_rxnss_override == 0x8000_0001,
            "VHT160 peer flags and negotiated two-stream NSS override"
        );
        let mut sta80p80 = sta;
        sta80p80.vht_cap = peer::sta_vht_cap(
            own80p80.vht(Band::Ghz5).unwrap(),
            &sta80p80.ht_cap,
            Some(&vc80p80),
            true,
        );
        sta80p80.bandwidth = Some(peer::sta_bandwidth(
            &sta80p80.ht_cap,
            &sta80p80.vht_cap,
            &d80p80,
        ));
        sta80p80.rx_nss = peer::sta_rx_nss(&sta80p80.ht_cap, &sta80p80.vht_cap);
        let p80p80 = peer::peer_assoc_prepare(&peer::PeerAssocInput {
            vdev_id: 0,
            he: None,
            aid: 3,
            assoc_capability: 0x0011,
            listen_interval: 5,
            nss_ratio_info: 2,
            def: d80p80,
            sta: &sta80p80,
            rsn: true,
            wpa: false,
        });
        ensure!(
            p80p80.peer_phymode == phy_mode::MODE_11AC_VHT80_80
                && p80p80.bw_160
                && p80p80.peer_nss == 2
                && p80p80.peer_bw_rxnss_override == 0x8000_0008,
            "VHT80+80 uses the distinct NSS override field"
        );
        // `WMI_NSS_RATIO_1BY2_NSS` halves only the 160 MHz override;
        // the peer's normal (80 MHz) NSS remains two.
        let p160_half = peer::peer_assoc_prepare(&peer::PeerAssocInput {
            nss_ratio_info: 0,
            ..peer::PeerAssocInput {
                vdev_id: 0,
                he: None,
                aid: 3,
                assoc_capability: 0x0011,
                listen_interval: 5,
                nss_ratio_info: 2,
                def: d160,
                sta: &sta160,
                rsn: true,
                wpa: false,
            }
        });
        ensure!(
            p160_half.peer_nss == 2 && p160_half.peer_bw_rxnss_override == 0x8000_0000,
            "VHT160 one-half NSS ratio"
        );
        // `ath11k_peer_assoc_h_he`: WMI's HE rate-set index 0 is 80 MHz
        // and index 1 is contiguous 160 MHz.  The same negotiated NSS must
        // be carried in the 160-MHz override.
        let he160 = mac::he::StaHeCap {
            has_he: true,
            phy: [
                mac::he::cap::PHY0_160MHZ_IN_5G,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
            ],
            mcs: [0xFFFA, 0xFFFA, 0xFFFA, 0xFFFA, 0xFFFF, 0xFFFF],
            ..Default::default()
        };
        let he_sta = peer::ApSta {
            addr: BSSID,
            bandwidth: Some(StaBw::Bw160),
            rx_nss: 2,
            wme: true,
            ..Default::default()
        };
        let ap_he = peer::ApHe {
            cap: he160,
            oper_params: 0,
            six_ghz_cap: None,
        };
        let phe160 = peer::peer_assoc_prepare(&peer::PeerAssocInput {
            vdev_id: 0,
            he: Some(&ap_he),
            aid: 3,
            assoc_capability: 0x0011,
            listen_interval: 5,
            nss_ratio_info: 2,
            def: d160,
            sta: &he_sta,
            rsn: true,
            wpa: false,
        });
        ensure!(
            phe160.peer_phymode == phy_mode::MODE_11AX_HE160
                && phe160.bw_160
                && phe160.peer_nss == 2
                && phe160.peer_bw_rxnss_override == 0x8000_0001
                && phe160.peer_he_mcs == vec![(0xFFFA, 0xFFFA), (0xFFFA, 0xFFFA)],
            "HE160 peer maps and negotiated two-stream NSS override"
        );
        // Asymmetric HE maps: the AP receives 2SS (RX maps 0xFFFA)
        // but transmits 1SS (TX maps 0xFFFE: NSS 0 supported, NSS 1+
        // not supported). `peer_nss` is the peer's receive stream
        // count, so it stays 2; deriving it from the TX map would
        // cap the uplink at one stream.
        let he160_asym = mac::he::StaHeCap {
            mcs: [0xFFFA, 0xFFFE, 0xFFFA, 0xFFFE, 0xFFFF, 0xFFFF],
            ..ap_he.cap.clone()
        };
        let ap_he_asym = peer::ApHe {
            cap: he160_asym,
            oper_params: 0,
            six_ghz_cap: None,
        };
        let phe160_asym = peer::peer_assoc_prepare(&peer::PeerAssocInput {
            vdev_id: 0,
            he: Some(&ap_he_asym),
            aid: 3,
            assoc_capability: 0x0011,
            listen_interval: 5,
            nss_ratio_info: 2,
            def: d160,
            sta: &he_sta,
            rsn: true,
            wpa: false,
        });
        ensure!(
            phe160_asym.peer_nss == 2
                && phe160_asym.peer_bw_rxnss_override == 0x8000_0001
                && phe160_asym.peer_he_mcs == vec![(0xFFFA, 0xFFFE), (0xFFFA, 0xFFFE)],
            "HE160 peer_nss from RX map, not the 1SS TX map"
        );
        let he80p80 = mac::he::StaHeCap {
            has_he: true,
            phy: [
                mac::he::cap::PHY0_80PLUS80_MHZ_IN_5G,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
            ],
            mcs: [0xFFFA, 0xFFFA, 0xFFFF, 0xFFFF, 0xFFFA, 0xFFFA],
            ..Default::default()
        };
        let ap_he80p80 = peer::ApHe {
            cap: he80p80,
            oper_params: 0,
            six_ghz_cap: None,
        };
        let phe80p80 = peer::peer_assoc_prepare(&peer::PeerAssocInput {
            vdev_id: 0,
            he: Some(&ap_he80p80),
            aid: 3,
            assoc_capability: 0x0011,
            listen_interval: 5,
            nss_ratio_info: 2,
            def: d80p80,
            sta: &he_sta,
            rsn: true,
            wpa: false,
        });
        ensure!(
            phe80p80.peer_phymode == phy_mode::MODE_11AX_HE80_80
                && phe80p80.bw_160
                && phe80p80.peer_nss == 2
                && phe80p80.peer_bw_rxnss_override == 0x8000_0008
                && phe80p80.peer_he_mcs
                    == vec![(0xFFFA, 0xFFFA), (0xFFFF, 0xFFFF), (0xFFFA, 0xFFFA)],
            "HE80+80 retains the indexed placeholder and distinct NSS field"
        );
        // A VHT peer whose rx map is all 3s is not VHT.
        let bad = frame::VhtCapIe {
            rx_mcs_map: 0xFFFF,
            ..vc
        };
        ensure!(
            !peer::sta_vht_cap(own.vht(Band::Ghz5).unwrap(), &sta.ht_cap, Some(&bad), true)
                .vht_supported,
            "rx map 0xffff → no VHT"
        );
        Ok(())
    })
}
kernel_test_in!("drivers/wireless/ath11k", smoke_ath11k_mac_wide_chandef);

// ── Connect ─────────────────────────────────────────────────────────

fn scanned_mac(cfg: FwCfg) -> (TestMac, Shared) {
    let reg = us_reg(false);
    let mut c = cfg;
    c.beacons = vec![
        (6, 50, beacon(&BSSID, SSID, 6, true)),
        (1, 30, beacon(&BSSID2, b"open", 1, false)),
    ];
    let (mut m, w) = started_mac(default_caps(), Some(&reg), c);
    block(m.hw_scan(&[], &[2412, 2437], None, false)).unwrap();
    take_sent(&w);
    w.lock().mgmt.clear();
    (m, w)
}

fn wpa2_req() -> AssociateRequest {
    AssociateRequest {
        bssid: BSSID,
        ssid: SSID.to_vec(),
        frequency_mhz: 2437,
        channel: 6,
        security: SecurityConfig::Wpa2 { psk: PMK },
        ie: Vec::new(),
    }
}

/// Everything up to and including `ath11k_mac_start_vdev_delay`.
fn exp_prep_connection(m: &TestMac) -> Vec<WmiCmd> {
    let def = ChanDef {
        freq: 2437,
        band: Band::Ghz2,
        width: Width::W40,
        center_freq1: 2447,
        center_freq2: 0,
    };
    let ch = *m.wiphy().get(2437).unwrap();
    let mut arg = VdevStartReqArg {
        vdev_id: 0,
        bcn_intval: 100,
        dtim_period: 0,
        pref_tx_streams: 2,
        pref_rx_streams: 2,
        ..Default::default()
    };
    arg.channel = ChannelArg {
        freq: 2437,
        band_center_freq1: 2447,
        mode: peer::vdev_phymode(&def),
        max_power: ch.max_power as u8,
        max_reg_power: ch.max_reg_power as u8,
        max_antenna_gain: 0,
        ..Default::default()
    };
    vec![
        // ieee80211_recalc_txpower: min(30 dBm, hw_max 30) × 2 = 60 ≠ 30
        pdev(WMI_PDEV_PARAM_TXPOWER_LIMIT2G, 60),
        pdev(WMI_PDEV_PARAM_TXPOWER_LIMIT5G, 60),
        // BSS_CHANGED_BEACON_INT
        vdev(WMI_VDEV_PARAM_BEACON_INTERVAL, 100),
        // BSS_CHANGED_BASIC_RATES: lowest basic = 1 Mbps CCK, hw 3,
        // preamble CCK → (1 << 28) | (1 << 8) | 3
        vdev(WMI_VDEV_PARAM_MGMT_RATE, 0x1000_0103),
        vdev(WMI_VDEV_PARAM_BEACON_RATE, 0x1000_0103),
        // ath11k_mac_station_add → ath11k_peer_create
        peer_create_cmd(0, &BSSID, peer_type::DEFAULT),
        // ath11k_mac_start_vdev_delay → ath11k_mac_vdev_start
        vdev_start_cmd(&arg, false).unwrap(),
        // ath11k_mac_set_txbf_conf
        vdev(WMI_VDEV_PARAM_TXBF, 0x137),
        // WCN6855 clears the mgmt rate at vdev start
        vdev(WMI_VDEV_PARAM_MGMT_RATE, 0x1000_0103),
    ]
}

/// `ieee80211_assoc_success` → `conf_tx` ×4, BSS_CHANGED_* →
/// `ath11k_bss_assoc`.
fn exp_assoc_success(rsn: bool) -> Vec<WmiCmd> {
    let mut wmm = mac::wmm_default(false, false).map(|p| WmmParamsArg {
        cwmin: p.cw_min,
        cwmax: p.cw_max,
        aifs: p.aifs,
        txop: p.txop,
        ..Default::default()
    });
    // arvif->wmm_params after add_interface (WME order is symmetric here).
    let p = frame::WmmParam::parse(&AP_WMM[2..]).unwrap();
    let mut v = exp_conf_tx(&mac::wmm_from_ie(&p), &mut wmm);
    // BEACON_INFO → DTIM 1; ERP: short slot (assoc capab) / short
    // preamble (ERP without Barker) changed → SHORT (2).
    v.push(vdev(WMI_VDEV_PARAM_DTIM_PERIOD, 1));
    v.push(vdev(WMI_VDEV_PARAM_SLOT_TIME, 2));
    v.push(vdev(WMI_VDEV_PARAM_PREAMBLE, 2));
    let mut pa = exp_peer_assoc();
    if !rsn {
        pa.need_ptk_4_way = false;
    }
    v.push(peer_assoc_cmd(&pa, false).unwrap());
    // ath11k_setup_peer_smps: SM_PS disabled → WMI_PEER_SMPS_PS_NONE
    v.push(peer_set_param_cmd(&BSSID, 0, peer_param::MIMO_PS_STATE, 0));
    v.push(vdev_up_cmd(0, 1, &BSSID, None, 0, 0, None));
    if !rsn {
        // Open: authorized before BSS_CHANGED_ASSOC.
        v.push(peer_set_param_cmd(&BSSID, 0, peer_param::AUTHORIZE, 1));
    }
    v.push(obss_spr_cmd(0, 0, 0, 0));
    v.push(vdev(WMI_VDEV_PARAM_DTIM_POLICY, 3));
    // ath11k_mac_11d_scan_stop_all
    v.push(scan_11d_stop_cmd(0));
    v
}

/// `ath11k_mac_vif_setup_ps` for the 100 TU test AP: inactivity time
/// `ieee80211_tu_to_usec(100) / 1000` = 102400 / 1000 = 102 ms (ath11k
/// mac.c:1237-1241; `conf->dynamic_ps_timeout` stays 0 with
/// `SUPPORTS_DYNAMIC_PS`), then `WMI_STA_PS_MODE_ENABLED`.
fn ps_on() -> Vec<WmiCmd> {
    vec![
        ps(sta_ps_param::INACTIVITY_TIME, 102),
        sta_powersave_mode_cmd(0, sta_ps_mode::ENABLED),
    ]
}

fn smoke_ath11k_mac_connect_wpa2() -> TestResult {
    run(|| {
        let (mut m, w) = scanned_mac(FwCfg {
            eapol: true,
            ..Default::default()
        });
        let r = block(m.connect(&wpa2_req()));
        ensure!(r.is_ok(), "WPA2 connect");
        let sent = take_sent(&w);
        let mut want = exp_prep_connection(&m);
        want.extend(exp_assoc_success(true));
        let ptk = w.lock().ap.ptk.clone().unwrap();
        want.push(vdev_install_key_cmd(&VdevInstallKeyArg {
            vdev_id: 0,
            macaddr: BSSID,
            key_idx: 0,
            key_flags: WMI_KEY_PAIRWISE,
            key_cipher: cipher::AES_CCM,
            key_data: ptk.tk.clone(),
            ..Default::default()
        }));
        want.push(vdev_install_key_cmd(&VdevInstallKeyArg {
            vdev_id: 0,
            macaddr: BSSID,
            key_idx: GTK_IDX as u32,
            key_flags: WMI_KEY_GROUP,
            key_cipher: cipher::AES_CCM,
            key_data: GTK.to_vec(),
            ..Default::default()
        }));
        want.push(peer_set_param_cmd(&BSSID, 0, peer_param::AUTHORIZE, 1));
        want.extend(ps_on());
        ensure!(same_cmds(&sent, &want), "WPA2 join command list");
        let g = w.lock();
        ensure!(g.ap.m2_mic_ok, "M2 MIC verifies with the AP's PTK");
        ensure!(g.ap.m2_rsn_ok, "M2 carries our RSN element");
        ensure!(g.ap.m4_ok, "M4 MIC + replay counter");
        ensure!(g.authorized == Some(true), "port authorized");
        ensure!(
            g.pn == [
                (cipher::AES_CCM, true, true),
                (cipher::AES_CCM, false, true)
            ],
            "PN replay config for PTK then GTK"
        );
        ensure!(g.mgmt.len() == 2, "auth + assoc request");
        ensure!(
            g.mgmt[0] == frame::build_auth_open(&OWN, &BSSID),
            "auth frame sent"
        );
        ensure!(
            g.mgmt[1] == exp_assoc_req(0x19E7),
            "HT40 association request on the air"
        );
        ensure!(
            g.done_descs == [1, 2],
            "both mgmt buffers released on completion"
        );
        ensure!(
            g.dp_calls
                .iter()
                .filter(|c| **c == "peer_map" || **c == "peer_setup")
                .count()
                == 2,
            "peer map wait + dp peer setup"
        );
        // M2: version 2 | pairwise | MIC, replay 1, SNonce, RSN element.
        let (_, pdu) = frame::parse_eapol_eth(&g.eth_tx[0]).unwrap();
        let m2 = KeyFrame::decode(&pdu[4..], 16).unwrap();
        ensure!(
            m2.key_information == 0x010A
                && m2.replay_counter == 1
                && m2.key_nonce == [SNONCE_FILL; 32],
            "M2 fields"
        );
        // wpa_supplicant's DEFAULT_EAPOL_VERSION (wpa_alloc_eapol).
        ensure!(pdu[0] == 1 && pdu[1] == 3, "EAPOL v1 key frame");
        // 4 + 95 (16-byte MIC for AKM 2) + 22-byte RSN element.
        ensure!(
            pdu.len() == 121 && pdu[2..4] == [0, 117],
            "M2 length: 16-byte Key MIC"
        );
        drop(g);
        ensure!(m.connected_bssid() == Some(BSSID), "connected");
        ensure!(
            narf_memory::diag::snapshot().wifi_stage == narf_memory::diag::WifiStage::Connected,
            "stage Connected"
        );
        let v = m.vif().unwrap();
        ensure!(
            v.is_up && v.is_started && v.aid == 1 && v.ps,
            "vif up / started / aid / ps"
        );
        Ok(())
    })
}
kernel_test_in!("drivers/wireless/ath11k", smoke_ath11k_mac_connect_wpa2);

fn smoke_ath11k_mac_connect_open_and_disconnect() -> TestResult {
    run(|| {
        let (mut m, w) = scanned_mac(FwCfg::default());
        // Open to a WPA2 BSS is refused before any command.
        let mut bad = wpa2_req();
        bad.security = SecurityConfig::Open;
        let (r, err, _) = latched(|| block(m.connect(&bad)));
        ensure!(
            r.is_err() && err == step::CONNECT_UNSUPPORTED && take_sent(&w).is_empty(),
            "open to RSN refused"
        );
        // This scanned BSS advertises only WPA2 AKMs, so SAE is refused
        // before an authentication frame is sent.
        let mut sae = wpa2_req();
        sae.security = SecurityConfig::Wpa3 {
            password: b"x".to_vec(),
        };
        ensure!(
            block(m.associate(&sae)) == Err(narf_wireless::WirelessError::NotSupported),
            "SAE"
        );
        // Unknown BSS.
        let mut unk = wpa2_req();
        unk.bssid = [0x02, 0, 0, 0, 0, 9];
        let (r, err, _) = latched(|| block(m.connect(&unk)));
        ensure!(
            r.map_err(|e| e.errno) == Err(2) && err == step::CONNECT_NO_BSS,
            "not scanned → -ENOENT"
        );

        // The open BSS on channel 1 (HT40+ at 2422).
        let req = AssociateRequest {
            bssid: BSSID2,
            ssid: b"open".to_vec(),
            frequency_mhz: 2412,
            channel: 1,
            security: SecurityConfig::Open,
            ie: Vec::new(),
        };
        // The fake AP answers as whichever BSSID a frame is addressed to,
        // so make it silent: the authentication goes unanswered.
        set_cfg(&w, |c| c.auth_status = None);
        let r = block(m.connect(&req));
        ensure!(
            r.map_err(|e| e.step) == Err(step::AUTH_TIMEOUT),
            "auth to a silent AP times out"
        );
        let g = w.lock();
        ensure!(
            g.mgmt.len() == 3,
            "three auth attempts (IEEE80211_AUTH_MAX_TRIES)"
        );
        drop(g);
        let sent = take_sent(&w);
        // Teardown before association: no VDEV_DOWN; vdev stop + peer delete.
        ensure!(
            !sent.iter().any(|c| c.cmd_id == WMI_VDEV_DOWN_CMDID),
            "no vdev down before assoc"
        );
        let tail: Vec<u32> = sent.iter().rev().take(2).map(|c| c.cmd_id).collect();
        ensure!(
            tail == [WMI_PEER_DELETE_CMDID, WMI_VDEV_STOP_CMDID],
            "vdev stop then peer delete"
        );
        ensure!(
            m.link().is_none() && !m.vif().unwrap().is_started,
            "state cleared"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_mac_connect_open_and_disconnect
);

fn open_ap_mac() -> (TestMac, Shared) {
    // An open AP at BSSID (the fake AP's address).
    let reg = us_reg(false);
    let c = FwCfg {
        beacons: vec![(6, 50, beacon(&BSSID, SSID, 6, false))],
        ..Default::default()
    };
    let (mut m, w) = started_mac(default_caps(), Some(&reg), c);
    block(m.hw_scan(&[], &[2437], None, false)).unwrap();
    take_sent(&w);
    (m, w)
}

fn open_req() -> AssociateRequest {
    AssociateRequest {
        bssid: BSSID,
        ssid: SSID.to_vec(),
        frequency_mhz: 2437,
        channel: 6,
        security: SecurityConfig::Open,
        ie: Vec::new(),
    }
}

/// `ieee80211_set_disassoc` + `unassign_vif_chanctx` after a full open
/// association.
fn exp_disconnect(ptk: bool) -> Vec<WmiCmd> {
    let mut v = Vec::new();
    // ieee80211_recalc_ps_vif on disassociation: firmware power save
    // is disabled before the vdev goes down, not left armed for the
    // next association on the same vdev.
    v.push(sta_powersave_mode_cmd(0, sta_ps_mode::DISABLED));
    if ptk {
        // ath11k_install_key(DISABLE_KEY) keeps key->keylen (mac.c:
        // 4364-4384): 16 for the fixture's CCMP-128 PTK.
        v.push(vdev_install_key_cmd(&VdevInstallKeyArg {
            vdev_id: 0,
            macaddr: BSSID,
            key_idx: 0,
            key_flags: WMI_KEY_PAIRWISE,
            key_cipher: cipher::NONE,
            null_key_len: 16,
            ..Default::default()
        }));
    }
    v.push(vdev_stop_cmd(0));
    v.push(peer_delete_cmd(&BSSID, 0));
    v.push(vdev(WMI_VDEV_PARAM_SLOT_TIME, 1));
    v.push(vdev(WMI_VDEV_PARAM_PREAMBLE, 1));
    v.push(vdev_down_cmd(0));
    // arvif->wmm_params still hold the AP's values, overwritten AC by AC.
    let p = frame::WmmParam::parse(&AP_WMM[2..]).unwrap();
    let mut wmm = [WmmParamsArg::default(); 4];
    let _ = exp_conf_tx(&mac::wmm_default(false, false), &mut wmm);
    let _ = exp_conf_tx(&mac::wmm_from_ie(&p), &mut wmm);
    v.extend(exp_conf_tx(&mac::wmm_default(false, false), &mut wmm));
    // unassign → ath11k_mac_11d_scan_start
    v.push(scan_11d_start_cmd(0, 600_000, 0));
    v
}

fn smoke_ath11k_mac_open_connect_disconnect() -> TestResult {
    run(|| {
        let (mut m, w) = open_ap_mac();
        ensure!(block(m.connect(&open_req())).is_ok(), "open connect");
        let sent = take_sent(&w);
        let mut want = exp_prep_connection(&m);
        want.extend(exp_assoc_success(false));
        want.extend(ps_on());
        ensure!(same_cmds(&sent, &want), "open join command list");
        ensure!(w.lock().eth_tx.is_empty(), "no EAPOL");
        // Disconnect: deauth (reason 3), then the teardown.
        w.lock().mgmt.clear();
        ensure!(block(m.disassociate()).is_ok(), "disassociate");
        let sent = take_sent(&w);
        ensure!(
            same_cmds(&sent, &exp_disconnect(false)),
            "disconnect command list"
        );
        let g = w.lock();
        ensure!(
            g.mgmt.len() == 1 && g.mgmt[0] == frame::build_deauth(&OWN, &BSSID, 3),
            "deauth reason 3"
        );
        ensure!(g.authorized == Some(false), "port closed");
        ensure!(
            g.dp_calls.contains(&"peer_cleanup") && g.dp_calls.contains(&"peer_unmap"),
            "dp peer cleanup + unmap wait"
        );
        drop(g);
        ensure!(
            m.link().is_none() && m.connected_bssid().is_none(),
            "disconnected"
        );
        ensure!(
            block(m.disassociate()).is_ok() && take_sent(&w).is_empty(),
            "second disassociate is a no-op"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_mac_open_connect_disconnect
);

/// A background hw scan must not stall station deferred work for its
/// whole duration: an ADDBA Request the AP sends mid-scan is answered
/// (RX BA session started, ADDBA Response transmitted) before the
/// scan returns, without waiting for the next `poll`. In mac80211
/// the Block Ack work runs on the iface workqueue while the firmware
/// scans; here the scan holds the mac, so the scan wait drains it.
fn smoke_ath11k_mac_scan_drains_addba() -> TestResult {
    run(|| {
        let (mut m, w) = open_ap_mac();
        ensure!(block(m.connect(&open_req())).is_ok(), "open connect");
        take_sent(&w);
        w.lock().mgmt.clear();
        // The AP's ADDBA Request (category 3, action 0, token 5,
        // capab = policy 1 << 1 | tid 0 << 2 | buf 64 << 6, timeout
        // 0, SSN 0x123 << 4), delivered as MGMT_RX between the scan's
        // STARTED and COMPLETED events.
        let mut addba = frame::mgmt_hdr(frame::stype::ACTION, &OWN, &BSSID, &BSSID);
        addba.extend_from_slice(&[3, 0, 5]);
        addba.extend_from_slice(&(1u16 << 1 | 64u16 << 6).to_le_bytes());
        addba.extend_from_slice(&0u16.to_le_bytes());
        addba.extend_from_slice(&(0x123u16 << 4).to_le_bytes());
        set_cfg(&w, |c| c.beacons = vec![(6, 50, addba)]);
        ensure!(
            block(m.hw_scan(&[], &[2437], None, false)).is_ok(),
            "background scan while associated"
        );
        let g = w.lock();
        ensure!(
            g.ampdu == vec![(true, 0, 64, 0x123)],
            "RX BA session started during the scan, not after poll"
        );
        ensure!(
            g.mgmt.len() == 1 && g.mgmt[0][24..27] == [3, 1, 5],
            "ADDBA Response (category 3, action 1, token 5) sent during the scan"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_mac_scan_drains_addba
);

/// An open station on a MAC built with `mac_cfg` (the fake AP scanned).
fn open_ap_mac_cfg(mac_cfg: MacConfig) -> (TestMac, Shared) {
    let reg = us_reg(false);
    let w: Shared = Arc::new(IrqSafeSpinLock::new(World {
        cfg: Some(FwCfg {
            beacons: vec![(6, 50, beacon(&BSSID, SSID, 6, false))],
            ..Default::default()
        }),
        next_desc: 1,
        ..Default::default()
    }));
    let mut m = Mac::new(
        FakeWmi(w.clone()),
        FakeDp(w.clone()),
        default_caps(),
        mac_cfg,
        Some(&reg),
    );
    block(m.start()).unwrap();
    block(m.add_interface()).unwrap();
    block(m.hw_scan(&[], &[2437], None, false)).unwrap();
    take_sent(&w);
    (m, w)
}

/// `ath11k_mac_op_reconfig_complete` (mac.c:9284-9289) on a
/// `support_fw_mac_sequence` part: `ieee80211_hw_restart_disconnect` for
/// the up station vif `ieee80211_reconfig` replayed, then
/// `ieee80211_sta_restart` →
/// `ieee80211_sta_connection_lost(sdata, WLAN_REASON_UNSPECIFIED, true)`:
/// a Deauthentication with reason 1 (tx = true) and the normal
/// `ieee80211_set_disassoc` teardown, reported as a locally generated
/// disconnect. Not for an association made afresh, not without an
/// association, and not on an AP-class part.
fn smoke_ath11k_mac_hw_restart_disconnect() -> TestResult {
    run(|| {
        // WCN6855 (core.c:571 support_fw_mac_sequence = true).
        let (mut m, w) = open_ap_mac();
        ensure!(block(m.connect(&open_req())).is_ok(), "open connect");
        take_sent(&w);
        w.lock().mgmt.clear();
        ensure!(
            block(m.hw_restart_disconnect()).is_none()
                && take_sent(&w).is_empty()
                && w.lock().mgmt.is_empty()
                && m.connected_bssid() == Some(BSSID),
            "a fresh association is never restart-disconnected"
        );
        let state = m.kernel_recovery().ok_or("replay-safe open station")?;
        // ieee80211_reconfig: the association replayed on a rebuilt MAC.
        let (mut m, w) = open_ap_mac();
        block(m.restore_station_recovery(state.clone())).map_err(|_| "station replay")?;
        ensure!(m.connected_bssid() == Some(BSSID), "replayed");
        take_sent(&w);
        w.lock().mgmt.clear();
        let d = block(m.hw_restart_disconnect());
        ensure!(
            d == Some(Disconnect {
                reason: 1,
                from_ap: false,
                deauth: true,
                bssid: BSSID,
            }),
            "locally generated deauth, WLAN_REASON_UNSPECIFIED"
        );
        let sent = take_sent(&w);
        ensure!(
            sent.contains(&peer_delete_cmd(&BSSID, 0)) && sent.contains(&vdev_down_cmd(0)),
            "ieee80211_set_disassoc teardown"
        );
        ensure!(
            w.lock().mgmt == [frame::build_deauth(&OWN, &BSSID, 1)],
            "Deauthentication reason 1 sent to the AP (tx = true)"
        );
        ensure!(
            m.link().is_none() && m.connected_bssid().is_none() && !m.vif().unwrap().is_up,
            "station disconnected"
        );
        // ieee80211_sta_restart: `!ifmgd->associated` returns at once.
        ensure!(
            block(m.hw_restart_disconnect()).is_none() && take_sent(&w).is_empty(),
            "nothing to disconnect without an association"
        );
        ensure!(w.lock().mgmt.len() == 1, "no second Deauthentication");

        // An AP-class part (support_fw_mac_sequence = false, e.g. ipq8074
        // core.c:211): ath11k_mac_op_reconfig_complete keeps the replay.
        let mut cfg = MacConfig::wcn6855();
        cfg.support_fw_mac_sequence = false;
        let (mut m, w) = open_ap_mac_cfg(cfg);
        block(m.restore_station_recovery(state)).map_err(|_| "AP-class replay")?;
        take_sent(&w);
        w.lock().mgmt.clear();
        ensure!(
            block(m.hw_restart_disconnect()).is_none(),
            "no disconnect without support_fw_mac_sequence"
        );
        ensure!(
            take_sent(&w).is_empty() && w.lock().mgmt.is_empty(),
            "no command and no frame"
        );
        ensure!(
            m.connected_bssid() == Some(BSSID),
            "AP-class station kept associated"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_mac_hw_restart_disconnect
);

/// A started station MAC with WoWLAN, NLO and STA keepalive services: the
/// vdev exists (`ath11k_mac_op_add_interface`) but nothing is associated.
fn wow_mac(keepalive: bool) -> (TestMac, Shared) {
    let mut svc = vec![WMI_TLV_SERVICE_WOW, WMI_TLV_SERVICE_NLO];
    if keepalive {
        svc.push(WMI_TLV_SERVICE_STA_KEEP_ALIVE);
    }
    let reg = us_reg(false);
    started_mac(caps(false, &svc), Some(&reg), FwCfg::default())
}

fn nlo_for(networks: Vec<NloNetwork>) -> NloConfig {
    NloConfig {
        probe_ssids: Vec::new(),
        channels_mhz: vec![2437],
        probe_ies: Vec::new(),
        networks,
        plans: vec![(30, None)],
        delay_secs: 0,
        random_mac: None,
    }
}

/// `ath11k_wow_cleanup` for vdev 0: every wake event off, then the 22
/// `ATH11K_WOW_PATTERNS` slots deleted (wow.c `ath11k_wow_vif_cleanup`).
fn exp_wow_cleanup() -> Vec<WmiCmd> {
    let mut v: Vec<WmiCmd> = (0..24)
        .map(|e| wow_wakeup_event_cmd(0, e, false).unwrap())
        .collect();
    v.extend((0..22).map(|id| wow_del_pattern_cmd(0, id)));
    v
}

/// The tail of `ath11k_wow_op_suspend` for an unassociated STA vdev: ARP/NS
/// offload (STA vdev, no service gate), no GTK (vdev not up), the data
/// filter `DROP_NON_ICMPV6_MC | DROP_NON_ARP_BC` (bits 1 | 0), the 30 s
/// null-frame keepalive (`WMI_STA_KEEPALIVE_INTERVAL_DEFAULT`, method 1)
/// when STA_KEEP_ALIVE is advertised. WOW_ENABLE is not part of it: the
/// radio's `ath11k_wow_enable` sends it once after every vif.
fn exp_wow_tail(keepalive: bool) -> Vec<WmiCmd> {
    let mut v = vec![
        arp_ns_offload_cmd(0, &ArpNsOffload::default(), true).unwrap(),
        hw_data_filter_cmd(0, 0b11, true),
    ];
    if keepalive {
        v.push(sta_keepalive_cmd(&StaKeepaliveParams {
            vdev_id: 0,
            enabled: true,
            method: 1,
            interval_secs: 30,
            src_ipv4: 0,
            dst_ipv4: 0,
            dest_mac: [0; 6],
        }));
    }
    v
}

/// WoW on a station that is not associated (`ath11k_wow_set_wakeups` arms
/// every arvif; net-detect is for exactly this case). The wake events go
/// out in ascending `enum wmi_wow_wakeup_event` order after the NLO
/// configuration: BMISS 0, DEAUTH 2, MAGIC 3, NLO_DETECTED 7, DISASSOC 8,
/// CSA 10. Resume (`ath11k_wow_op_resume`): NLO stop, filter clear, ARP/NS
/// off, keepalive interval 0; the wake events stay for the next cleanup.
/// Without a vdev there is nothing to arm.
fn smoke_ath11k_mac_wow_unassociated_station() -> TestResult {
    run(|| {
        let (mut m, w) = wow_mac(true);
        ensure!(m.link().is_none(), "not associated");
        let nlo = nlo_for(vec![NloNetwork {
            ssid: SSID.to_vec(),
            rssi_threshold_dbm: None,
            hidden: false,
        }]);
        ensure!(
            m.set_wowlan_config(Some(WowlanConfig {
                disconnect: true,
                magic_packet: true,
                net_detect: Some(nlo.clone()),
                ..Default::default()
            }))
            .is_ok(),
            "SET_WOWLAN"
        );
        ensure!(
            block(m.prepare_wowlan()).is_ok(),
            "WoW armed without an association"
        );
        let mut want = exp_wow_cleanup();
        want.push(nlo_config_start_cmd(0, &nlo).unwrap());
        for e in [0, 2, 3, 7, 8, 10] {
            want.push(wow_wakeup_event_cmd(0, e, true).unwrap());
        }
        want.extend(exp_wow_tail(true));
        let sent = take_sent(&w);
        ensure!(
            sent.len() == want.len() && same_cmds(&sent, &want),
            "ath11k_wow_op_suspend per-vif command list, no WOW_ENABLE"
        );
        ensure!(
            block(m.send_wow_enable()).is_ok() && take_sent(&w) == [wow_enable_cmd()],
            "ath11k_wmi_wow_enable: the pdev-wide WOW_ENABLE alone"
        );
        m.mark_wow_armed(true);
        ensure!(block(m.finish_wowlan_resume()).is_ok(), "WoW resume");
        let want = vec![
            nlo_config_stop_cmd(0),
            hw_data_filter_cmd(0, 0, false),
            arp_ns_offload_cmd(0, &ArpNsOffload::default(), false).unwrap(),
            sta_keepalive_cmd(&StaKeepaliveParams {
                vdev_id: 0,
                enabled: true,
                method: 1,
                interval_secs: 0,
                src_ipv4: 0,
                dst_ipv4: 0,
                dest_mac: [0; 6],
            }),
        ];
        ensure!(
            same_cmds(&take_sent(&w), &want),
            "ath11k_wow_op_resume command list"
        );
        ensure!(!m.wow_armed(), "resume completed");

        // No vdev (the interface is not open): nothing to arm.
        let reg = us_reg(false);
        let (mut m, w) = new_mac(
            caps(false, &[WMI_TLV_SERVICE_WOW]),
            Some(&reg),
            FwCfg::default(),
        );
        block(m.start()).unwrap();
        take_sent(&w);
        ensure!(
            m.set_wowlan_config(Some(WowlanConfig::default())).is_ok(),
            "SET_WOWLAN"
        );
        let r = block(m.prepare_wowlan());
        ensure!(
            r.is_err_and(|e| e.errno == mac::errno::ENODEV) && take_sent(&w).is_empty(),
            "no vdev: refused before any command"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_mac_wow_unassociated_station
);

/// `ath11k_vif_wow_set_wakeups`: a request `ath11k_wmi_pno_check_and_convert`
/// rejects (no match set: `!uc_networks_count` → -EINVAL) skips NLO — no
/// `WMI_NETWORK_LIST_OFFLOAD_CONFIG`, no NLO_DETECTED — and the suspend
/// continues; `nlo_enabled` was already set, so resume still stops NLO.
/// Without `WMI_TLV_SERVICE_STA_KEEP_ALIVE` no keepalive is sent
/// (`ath11k_mac_vif_set_keepalive`).
fn smoke_ath11k_mac_wow_nlo_rejected_still_suspends() -> TestResult {
    run(|| {
        let (mut m, w) = wow_mac(false);
        ensure!(
            m.set_wowlan_config(Some(WowlanConfig {
                net_detect: Some(nlo_for(Vec::new())),
                ..Default::default()
            }))
            .is_ok(),
            "SET_WOWLAN"
        );
        ensure!(
            block(m.prepare_wowlan()).is_ok(),
            "suspend continues without NLO"
        );
        let mut want = exp_wow_cleanup();
        want.extend(exp_wow_tail(false));
        ensure!(
            same_cmds(&take_sent(&w), &want),
            "no NLO command, no wake event, no keepalive"
        );
        m.mark_wow_armed(true);
        ensure!(block(m.finish_wowlan_resume()).is_ok(), "WoW resume");
        let sent = take_sent(&w);
        ensure!(
            sent.first() == Some(&nlo_config_stop_cmd(0)),
            "resume stops NLO (nlo_enabled was set)"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_mac_wow_nlo_rejected_still_suspends
);

/// `struct wmi_pdev_bss_chan_info_event` (wmi.h): freq, noise_floor, then
/// the rx_clear / cycle / tx / rx / rx_bss 64-bit counters as low/high
/// pairs, then pdev_id.
fn bss_chan_info_ev(pdev_id: u32) -> Vec<u8> {
    event(
        WMI_PDEV_BSS_CHAN_INFO_EVENTID,
        &[tlv(
            WMI_TAG_PDEV_BSS_CHAN_INFO_EVENT,
            &le(&[
                2437,
                (-95i32) as u32,
                320_000,
                0,
                640_000,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                pdev_id,
            ]),
        )],
    )
}

/// `ath11k_pdev_bss_chan_info_event` → `ath11k_mac_get_ar_by_pdev_id`:
/// with `single_pdev_only` (WCN6855) the event belongs to the one radio
/// whatever pdev id firmware echoes; on a multi-pdev part a foreign pdev
/// id is dropped ("invalid pdev id"). 640 000 / 320 000 ticks at the
/// 320 kHz-per-ms counter are 2 ms total, 1 ms busy.
fn smoke_ath11k_mac_single_pdev_ignores_event_pdev_id() -> TestResult {
    run(|| {
        let (mut m, w) = open_ap_mac();
        w.lock().events.push_back(bss_chan_info_ev(PDEV + 1));
        block(m.poll());
        let got = m.take_bss_survey();
        ensure!(
            got.len() == 1
                && got[0].frequency_mhz == 2437
                && got[0].noise_dbm == -95
                && got[0].time_ms == 2
                && got[0].time_busy_ms == 1,
            "single-pdev: survey kept despite a foreign pdev id"
        );
        let mut cfg = MacConfig::wcn6855();
        cfg.single_pdev_only = false;
        let (mut m, w) = open_ap_mac_cfg(cfg);
        w.lock().events.push_back(bss_chan_info_ev(PDEV + 1));
        block(m.poll());
        ensure!(
            m.take_bss_survey().is_empty(),
            "multi-pdev: foreign pdev id dropped"
        );
        w.lock().events.push_back(bss_chan_info_ev(PDEV));
        block(m.poll());
        ensure!(
            m.take_bss_survey().len() == 1,
            "multi-pdev: own pdev id kept"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_mac_single_pdev_ignores_event_pdev_id
);

/// `struct wmi_chan_info_event`: err_code, freq, cmd_flags, noise_floor,
/// rx_clear_count, cycle_count, six unused counters, mac_clk_mhz, vdev_id.
fn chan_info_ev(freq: u32, flags: u32, noise: i32, rx_clear: u32, cycle: u32, clk: u32) -> Vec<u8> {
    event(
        WMI_CHAN_INFO_EVENTID,
        &[tlv(
            WMI_TAG_CHAN_INFO_EVENT,
            &le(&[
                0,
                freq,
                flags,
                noise as u32,
                rx_clear,
                cycle,
                0,
                0,
                0,
                0,
                0,
                0,
                clk,
                0,
            ]),
        )],
    )
}

/// `ath11k_chan_info_event` (wmi.c:7945-8017): during a scan, START_RESP
/// (cmd_flags 0) sets the channel's survey noise, time = cycle_count /
/// cc and busy = rx_clear_count / cc with cc = IPQ8074_CC_FREQ_HERTZ
/// (320 000) or mac_clk_mhz * 1000; it carries no RX/TX time. END_RESP
/// (1), a frequency outside the wiphy, and any report outside a running
/// scan are ignored.
fn smoke_ath11k_mac_chan_info_scan_survey() -> TestResult {
    run(|| {
        let (mut m, w) = open_ap_mac();
        let _ = m.take_bss_survey();
        // No scan running (ATH11K_SCAN_IDLE): "without a scan request".
        w.lock()
            .events
            .push_back(chan_info_ev(2437, 0, -96, 320_000, 640_000, 0));
        block(m.poll());
        ensure!(m.take_bss_survey().is_empty(), "idle: ignored");
        w.lock().scan_events = vec![
            chan_info_ev(2437, 0, -96, 320_000, 640_000, 0),
            chan_info_ev(2412, 0, -92, 160_000, 800_000, 80),
            chan_info_ev(2462, 1, -90, 1, 1, 0),
            chan_info_ev(4000, 0, -90, 320_000, 640_000, 0),
        ];
        ensure!(
            block(m.hw_scan(&[], &[2412, 2437, 2462], None, false)).is_ok(),
            "scan"
        );
        let got = m.take_bss_survey();
        ensure!(
            got == [
                BssSurvey {
                    frequency_mhz: 2437,
                    noise_dbm: -96,
                    time_ms: 2,
                    time_busy_ms: 1,
                    time_rx_ms: None,
                    time_tx_ms: None,
                },
                BssSurvey {
                    frequency_mhz: 2412,
                    noise_dbm: -92,
                    time_ms: 10,
                    time_busy_ms: 2,
                    time_rx_ms: None,
                    time_tx_ms: None,
                },
            ],
            "START_RESP surveys only, mac_clk_mhz override"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_mac_chan_info_scan_survey
);

/// SCAN FOREIGN_CHAN (`struct wmi_scan_event`: event_type, reason,
/// channel_freq, scan_req_id, scan_id, vdev_id, tsf).
fn foreign_chan_ev(freq: u32) -> Vec<u8> {
    event(
        WMI_SCAN_EVENTID,
        &[tlv(
            WMI_TAG_SCAN_EVENT,
            &le(&[scan_event::FOREIGN_CHAN, 0, freq, 1, ATH11K_SCAN_ID, 0, 0]),
        )],
    )
}

/// `ath11k_mac_op_remain_on_channel`: ready-on-channel at STARTED, then
/// `wait_for_completion_timeout(&ar->scan.on_channel, 3 * HZ)` for the
/// FOREIGN_CHAN at `roc_freq` (`ath11k_wmi_event_scan_foreign_chan`);
/// without it the scan is stopped and the op fails with -ETIMEDOUT, the
/// stop's completion reporting the ROC expired.
fn smoke_ath11k_mac_roc_waits_for_foreign_chan() -> TestResult {
    run(|| {
        let (mut m, w) = open_ap_mac();
        set_cfg(&w, |c| c.scan_completed = false);
        w.lock().scan_events = vec![foreign_chan_ev(2437)];
        ensure!(
            block(m.remain_on_channel(7, 2437, 100)).is_ok(),
            "FOREIGN_CHAN at roc_freq: on channel"
        );
        ensure!(
            m.take_remain_on_channel_events()
                == [RemainOnChannelEvent {
                    cookie: 7,
                    frequency_mhz: 2437,
                    duration_ms: 100,
                    started: true,
                }]
                && m.remain_on_channel_active(2437),
            "ready on channel, ROC active"
        );
        block(m.cancel_remain_on_channel(7, false)).map_err(|_| "cancel")?;
        let _ = m.take_remain_on_channel_events();
        take_sent(&w);

        // FOREIGN_CHAN on another frequency only: -ETIMEDOUT after 3 s.
        w.lock().scan_events = vec![foreign_chan_ev(2412)];
        let t0 = w.lock().now;
        let r = block(m.remain_on_channel(8, 2437, 100));
        ensure!(
            r.is_err_and(|e| e.errno == mac::errno::ETIMEDOUT) && w.lock().now - t0 >= 3000,
            "no FOREIGN_CHAN at roc_freq: -ETIMEDOUT after 3 s"
        );
        ensure!(
            take_sent(&w)
                .last()
                .is_some_and(|c| c.cmd_id == WMI_STOP_SCAN_CMDID)
                && m.scan_state() == ScanState::Idle,
            "ath11k_scan_stop"
        );
        ensure!(
            m.take_remain_on_channel_events()
                == [
                    RemainOnChannelEvent {
                        cookie: 8,
                        frequency_mhz: 2437,
                        duration_ms: 100,
                        started: true,
                    },
                    RemainOnChannelEvent {
                        cookie: 8,
                        frequency_mhz: 2437,
                        duration_ms: 100,
                        started: false,
                    },
                ],
            "ready at STARTED, expired at the stop's completion"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_mac_roc_waits_for_foreign_chan
);

/// `IEEE80211_ROC_TYPE_MGMT_TX`: the stay for a userspace frame reports no
/// remain-on-channel transitions, lasts at least 10 ms and ends with
/// `cfg80211_tx_mgmt_expired` for each frame's cookie and channel.
fn smoke_ath11k_mac_roc_for_a_userspace_frame() -> TestResult {
    run(|| {
        let (mut m, w) = open_ap_mac();
        set_cfg(&w, |c| c.scan_completed = false);
        w.lock().scan_events = vec![foreign_chan_ev(2412)];
        ensure!(
            block(m.remain_for_frame(5, 2412, 0)).is_ok(),
            "on the frame's channel"
        );
        ensure!(
            m.has_remain_on_channel(5, true) && !m.has_remain_on_channel(5, false),
            "cancelled by its own command only"
        );
        let mut gas = frame::mgmt_hdr(frame::stype::ACTION, &BSSID2, &OWN, &BSSID2);
        gas.extend_from_slice(&[4, 10, 1, 0]);
        ensure!(
            block(m.registered_mgmt_tx(&gas, Some(2412))).is_ok_and(|acked| acked)
                && w.lock().mgmt.last() == Some(&gas),
            "sent and acknowledged"
        );
        ensure!(m.take_expired_frame_waits().is_empty(), "still waiting");
        // A second frame on the channel shares the stay, which then lasts for
        // its wait.
        m.join_remain_on_channel(6, 50);
        ensure!(
            m.has_remain_on_channel(6, true) && !m.has_remain_on_channel(6, false),
            "the second frame waits too"
        );
        w.lock().now += 10;
        block(m.poll());
        ensure!(
            m.take_expired_frame_waits().is_empty(),
            "the second still waits"
        );
        w.lock().now += 40;
        block(m.poll());
        ensure!(
            m.take_expired_frame_waits() == [(5, 2412), (6, 2412)]
                && m.scan_state() == ScanState::Idle,
            "both waits expired"
        );
        ensure!(
            !m.has_remain_on_channel(6, true),
            "nothing waits after the stay"
        );
        ensure!(
            m.take_remain_on_channel_events().is_empty(),
            "no remain-on-channel events for a frame"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_mac_roc_for_a_userspace_frame
);

/// `ieee80211_rx_h_action_post_userspace`: an SA Query Request goes to
/// userspace first and is answered here once it comes back.
fn smoke_ath11k_mac_sa_query_after_userspace() -> TestResult {
    run(|| {
        let (mut m, w) = open_ap_mac();
        block(m.connect(&open_req())).unwrap();
        m.offer_sa_query_to_userspace();
        let _ = m.take_registered_mgmt_rx();
        let mut request = frame::mgmt_hdr(frame::stype::ACTION, &OWN, &BSSID, &BSSID);
        request.extend_from_slice(&[8, 0, 1, 2]);
        let sent = w.lock().mgmt.len();
        w.lock()
            .events
            .push_back(mgmt_rx_event(6, 60, 2437, 0, &request));
        block(m.poll());
        block(m.poll());
        let offered = m.take_registered_mgmt_rx();
        ensure!(
            offered.len() == 1 && offered[0].frame == request && w.lock().mgmt.len() == sent,
            "offered, not answered"
        );
        m.sa_query_rx(&request);
        block(m.poll());
        ensure!(
            w.lock().mgmt.last() == Some(&mac::sec::build_sa_query(&OWN, &BSSID, 1, [1, 2])),
            "answered when no program took it"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_mac_sa_query_after_userspace
);

/// The ROC scan goes through `ath11k_wmi_start_scan_init` like any other:
/// with `WMI_TLV_SERVICE_PASSIVE_SCAN_START_TIME_ENHANCE` advertised it
/// carries `WMI_SCAN_FLAG_EXT_PASSIVE_SCAN_START_TIME_ENHANCE`; the ROC
/// fields are mac.c's: 2 * max ROC duration (10 s) dwell / max scan time,
/// passive, one channel, burst_duration = duration, no probe-request
/// filter on a single-pdev part.
fn smoke_ath11k_mac_roc_scan_init() -> TestResult {
    run(|| {
        let reg = us_reg(false);
        let (mut m, w) = started_mac(
            caps(false, &[WMI_TLV_SERVICE_PASSIVE_SCAN_START_TIME_ENHANCE]),
            Some(&reg),
            FwCfg {
                scan_completed: false,
                ..Default::default()
            },
        );
        w.lock().scan_events = vec![foreign_chan_ev(2437)];
        ensure!(block(m.remain_on_channel(9, 2437, 200)).is_ok(), "ROC");
        let mut a = ScanReqParams::start_scan_init(false, true);
        a.vdev_id = 0;
        a.scan_id = ATH11K_SCAN_ID;
        a.dwell_time_active = 10_000;
        a.dwell_time_passive = 10_000;
        a.max_scan_time = 10_000;
        a.scan_ctrl_flags |= scan_flag::PASSIVE;
        a.chan_list = vec![2437];
        a.burst_duration = 200;
        let want = scan_start_cmd(&a).unwrap();
        ensure!(
            take_sent(&w)
                .iter()
                .find(|c| c.cmd_id == WMI_START_SCAN_CMDID)
                == Some(&want),
            "ROC START_SCAN with the start-time-enhance flag"
        );
        Ok(())
    })
}
kernel_test_in!("drivers/wireless/ath11k", smoke_ath11k_mac_roc_scan_init);

/// `ath11k_mgmt_rx_event`: a unicast protected frame arrives decrypted; a
/// non-robust one (here a shared-key Authentication, transaction 3) also
/// has IV/MIC stripped, so the Protected bit is cleared before mac80211 /
/// cfg80211 registrations see it. A group-addressed protected frame keeps
/// the bit (firmware delivers those encrypted), and an unprotected frame
/// passes unchanged.
fn smoke_ath11k_mac_mgmt_rx_clears_protected_non_robust() -> TestResult {
    run(|| {
        let (mut m, w) = open_ap_mac();
        let _ = m.take_registered_mgmt_rx();
        let auth = |da: &[u8; 6], protected: bool| {
            let fc = frame::stype::AUTH | if protected { frame::FCTL_PROTECTED } else { 0 };
            let mut f = frame::mgmt_hdr(fc, da, &BSSID, &BSSID);
            f.extend_from_slice(&[1, 0, 3, 0, 0, 0]);
            f
        };
        for f in [auth(&OWN, true), auth(&[0xff; 6], true), auth(&OWN, false)] {
            w.lock().events.push_back(mgmt_rx_event(6, 40, 2437, 0, &f));
        }
        block(m.poll());
        let got: Vec<Vec<u8>> = m
            .take_registered_mgmt_rx()
            .into_iter()
            .map(|r| r.frame)
            .collect();
        ensure!(
            got == [auth(&OWN, false), auth(&[0xff; 6], true), auth(&OWN, false)],
            "unicast non-robust: Protected cleared; group / plain unchanged"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_mac_mgmt_rx_clears_protected_non_robust
);

/// `ieee80211_rx_h_userspace_mgmt`: a station hands userspace the frames it
/// can register for (`ieee80211_default_mgmt_stypes`) that mac80211's own
/// action handlers do not take. Beacons and Block Ack actions stay in the
/// kernel, and of a station without an entry only Public actions count.
fn smoke_ath11k_mac_mgmt_rx_for_userspace() -> TestResult {
    run(|| {
        let bit = |stype: u16| 1u16 << (stype >> 4);
        ensure!(
            VifKind::Station.mgmt_rx_stypes()
                == bit(frame::stype::ACTION)
                    | bit(frame::stype::AUTH)
                    | bit(frame::stype::PROBE_REQ),
            "station RX types"
        );
        ensure!(
            VifKind::Ap.mgmt_rx_stypes()
                == VifKind::Station.mgmt_rx_stypes()
                    | bit(frame::stype::ASSOC_REQ)
                    | bit(frame::stype::REASSOC_REQ)
                    | bit(frame::stype::DISASSOC)
                    | bit(frame::stype::DEAUTH)
                && VifKind::P2pGo.mgmt_rx_stypes() == VifKind::Ap.mgmt_rx_stypes(),
            "AP / GO RX types"
        );
        let (mut m, _w) = open_ap_mac();
        block(m.connect(&open_req())).unwrap();
        let _ = m.take_registered_mgmt_rx();
        let action = |sa: &[u8; 6], body: &[u8]| {
            let mut f = frame::mgmt_hdr(frame::stype::ACTION, &OWN, sa, &BSSID);
            f.extend_from_slice(body);
            f
        };
        // WNM BSS Transition Management Request from the AP, a Public
        // Action (GAS) from another station.
        let btm = action(&BSSID, &[10, 7, 1, 0, 0, 0, 1]);
        let gas = action(&BSSID2, &[4, 10, 1, 0]);
        // The same request from a station that is not our AP.
        let foreign = action(&BSSID2, &[10, 7, 1, 0, 0, 0, 1]);
        let delba = action(&BSSID, &[3, 2, 0, 0, 1, 0]);
        for f in [
            &beacon(&BSSID, SSID, 6, false),
            &btm,
            &delba,
            &assoc_resp(0),
            &foreign,
            &gas,
        ] {
            m.handle_event(&mgmt_rx_event(6, 40, 2437, 0, f));
        }
        let got: Vec<Vec<u8>> = m
            .take_registered_mgmt_rx()
            .into_iter()
            .map(|r| r.frame)
            .collect();
        ensure!(got == [btm, gas], "only the declined action frames");
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_mac_mgmt_rx_for_userspace
);

fn smoke_ath11k_mac_connect_negatives() -> TestResult {
    run(|| {
        // VDEV_START_RESP with a failure status.
        let (mut m, w) = open_ap_mac();
        set_cfg(&w, |c| c.vdev_start_status = Some(2));
        let (r, err, detail) = latched(|| block(m.connect(&open_req())));
        ensure!(
            r.map_err(|e| e.errno) == Err(22) && err == step::VDEV_START_STATUS && detail == 2,
            "vdev start status → -EINVAL"
        );
        let sent = take_sent(&w);
        ensure!(
            sent.last().unwrap().cmd_id == WMI_PEER_DELETE_CMDID,
            "peer removed after failed start"
        );
        ensure!(
            !sent.iter().any(|c| c.cmd_id == WMI_VDEV_STOP_CMDID),
            "never started → no stop"
        );
        ensure!(w.lock().mgmt.is_empty(), "no auth on a failed start");

        // No VDEV_START_RESP.
        set_cfg(&w, |c| c.vdev_start_status = None);
        let (r, err, _) = latched(|| block(m.connect(&open_req())));
        ensure!(
            r.map_err(|e| e.errno) == Err(110) && err == step::VDEV_START_TIMEOUT,
            "vdev start timeout"
        );

        // No PEER_MAP.
        set_cfg(&w, |c| {
            c.vdev_start_status = Some(0);
            c.peer_map = false;
        });
        take_sent(&w);
        let (r, err, _) = latched(|| block(m.connect(&open_req())));
        ensure!(
            r.is_err() && err == step::PEER_MAP_TIMEOUT,
            "peer map timeout"
        );

        // Authentication denied (status 1).
        set_cfg(&w, |c| {
            c.peer_map = true;
            c.auth_status = Some(1);
        });
        let (r, err, detail) = latched(|| block(m.connect(&open_req())));
        ensure!(
            r.map_err(|e| e.errno) == Err(111) && err == step::AUTH_REJECTED && detail == 1,
            "auth denied"
        );

        // Association rejected (status 17: AP unable to handle more STAs).
        set_cfg(&w, |c| {
            c.auth_status = Some(0);
            c.assoc_status = Some(17);
        });
        take_sent(&w);
        let (r, err, detail) = latched(|| block(m.associate(&open_req())));
        ensure!(
            r == Err(narf_wireless::WirelessError::Denied),
            "assoc reject → Denied"
        );
        ensure!(
            err == step::ASSOC_REJECTED && detail == 17,
            "assoc reject latched with the status"
        );
        let sent = take_sent(&w);
        ensure!(
            !sent
                .iter()
                .any(|c| c.cmd_id == WMI_PEER_ASSOC_CMDID || c.cmd_id == WMI_VDEV_DOWN_CMDID),
            "no peer assoc / vdev down"
        );

        // No PEER_ASSOC_CONF.
        set_cfg(&w, |c| {
            c.assoc_status = Some(0);
            c.peer_assoc_conf = false;
        });
        take_sent(&w);
        let (r, err, _) = latched(|| block(m.connect(&open_req())));
        ensure!(
            r.is_err() && err == step::PEER_ASSOC_TIMEOUT,
            "peer assoc conf timeout"
        );
        let sent = take_sent(&w);
        ensure!(
            sent.iter().any(|c| c.cmd_id == WMI_VDEV_DOWN_CMDID),
            "associated → vdev down in teardown"
        );
        ensure!(m.link().is_none(), "torn down");

        // A silent AP with unacked frames: 3 auth tries, -ETIMEDOUT, and
        // the BSS leaves the table (cfg80211_unlink_bss).
        set_cfg(&w, |c| {
            c.peer_assoc_conf = true;
            c.auth_status = None;
            c.mgmt_ack = false;
        });
        w.lock().mgmt.clear();
        let (r, err, detail) = latched(|| block(m.connect(&open_req())));
        ensure!(
            r.map_err(|e| e.errno) == Err(110) && err == step::AUTH_TIMEOUT && detail == 3,
            "auth timeout"
        );
        ensure!(w.lock().mgmt.len() == 3, "IEEE80211_AUTH_MAX_TRIES");
        ensure!(
            m.bss_table().iter().all(|b| b.bssid != BSSID),
            "BSS unlinked"
        );
        let (r, err, _) = latched(|| block(m.connect(&open_req())));
        ensure!(
            r.is_err() && err == step::CONNECT_NO_BSS,
            "needs a new scan"
        );

        // Rescan; then the AP answers auth but not assoc: 3 acked assoc
        // tries.
        set_cfg(&w, |c| {
            c.mgmt_ack = true;
            c.auth_status = Some(0);
            c.assoc_status = None;
        });
        block(m.hw_scan(&[], &[2437], None, false)).unwrap();
        w.lock().mgmt.clear();
        let (r, err, _) = latched(|| block(m.connect(&open_req())));
        ensure!(r.is_err() && err == step::ASSOC_TIMEOUT, "assoc timeout");
        let g = w.lock();
        ensure!(
            g.mgmt.len() == 4 && g.mgmt[1..].iter().all(|f| f[0] == 0x00),
            "1 auth + 3 assoc requests"
        );
        drop(g);
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_mac_connect_negatives
);

fn smoke_ath11k_mac_four_way_negatives() -> TestResult {
    run(|| {
        // Bad M3 MIC: dropped, then the 10 s timeout as a MIC failure;
        // deauth is sent and no key is installed.
        let (mut m, w) = scanned_mac(FwCfg {
            eapol: true,
            bad_m3_mic: true,
            ..Default::default()
        });
        let (r, err, _) = latched(|| block(m.connect(&wpa2_req())));
        ensure!(
            r.map_err(|e| e.errno) == Err(110) && err == step::EAPOL_MIC,
            "M3 MIC failure"
        );
        let sent = take_sent(&w);
        ensure!(
            !sent.iter().any(|c| c.cmd_id == WMI_VDEV_INSTALL_KEY_CMDID),
            "no key installed"
        );
        ensure!(
            w.lock().mgmt.last().unwrap() == &frame::build_deauth(&OWN, &BSSID, 3),
            "deauth after a failed handshake"
        );
        ensure!(w.lock().authorized != Some(true), "never authorized");

        // No M1 at all: plain timeout.
        let (mut m, w) = scanned_mac(FwCfg {
            eapol: true,
            send_m1: false,
            ..Default::default()
        });
        let t0 = w.lock().now;
        let (r, err, _) = latched(|| block(m.connect(&wpa2_req())));
        ensure!(r.is_err() && err == step::EAPOL_TIMEOUT, "4-way timeout");
        ensure!(w.lock().now - t0 >= 10_000, "10 s auth timeout");

        // M3 RSN element ≠ beacon's: deauth with WLAN_REASON_IE_DIFFERENT.
        let mut other = AP_RSN_IE.to_vec();
        other[20] = 0x00;
        let (mut m, w) = scanned_mac(FwCfg {
            eapol: true,
            m3_rsn: Some(other),
            ..Default::default()
        });
        let (r, err, detail) = latched(|| block(m.connect(&wpa2_req())));
        ensure!(
            r.is_err() && err == step::EAPOL_PROTO && detail == 4,
            "RSN IE mismatch"
        );
        ensure!(
            w.lock().mgmt.last().unwrap() == &frame::build_deauth(&OWN, &BSSID, 17),
            "reason 17"
        );

        // INSTALL_KEY_COMPLETE with a failure status.
        let (mut m, w) = scanned_mac(FwCfg {
            eapol: true,
            install_key_status: Some(1),
            ..Default::default()
        });
        let (r, err, detail) = latched(|| block(m.connect(&wpa2_req())));
        ensure!(
            r.is_err() && err == step::KEY_INSTALL_STATUS && detail == 1,
            "install key status"
        );
        let sent = take_sent(&w);
        ensure!(
            sent.iter()
                .filter(|c| c.cmd_id == WMI_VDEV_INSTALL_KEY_CMDID)
                .count()
                == 1,
            "PTK only; no DISABLE_KEY for a key that never installed"
        );
        ensure!(
            sent.iter().any(|c| c.cmd_id == WMI_VDEV_DOWN_CMDID),
            "vdev down"
        );
        // No completion at all.
        let (mut m, _w) = scanned_mac(FwCfg {
            eapol: true,
            install_key_status: None,
            ..Default::default()
        });
        let (r, err, _) = latched(|| block(m.connect(&wpa2_req())));
        ensure!(
            r.is_err() && err == step::KEY_INSTALL_TIMEOUT,
            "install key timeout"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_mac_four_way_negatives
);

fn smoke_ath11k_mac_link_loss() -> TestResult {
    run(|| {
        // PEER_STA_KICKOUT of the AP (ath11k_peer_sta_kickout_event,
        // wmi.c:7848-7900) is ieee80211_report_low_ack(sta, 10) =
        // cfg80211_cqm_pktloss_notify only (status.c:1280-1285): the managed
        // station stays associated and nothing is transmitted.
        let (mut m, w) = open_ap_mac();
        block(m.connect(&open_req())).unwrap();
        take_sent(&w);
        w.lock().mgmt.clear();
        let mw = mac_words(&BSSID);
        // A kickout for an unknown peer has no station: "Spurious quick
        // kickout" — no CQM event.
        let other = mac_words(&[0x02, 1, 1, 1, 1, 1]);
        w.lock().events.push_back(event(
            WMI_PEER_STA_KICKOUT_EVENTID,
            &[tlv(
                WMI_TAG_PEER_STA_KICKOUT_EVENT,
                &le(&[other[0], other[1]]),
            )],
        ));
        ensure!(
            block(m.poll()).is_none() && m.connected_bssid().is_some(),
            "foreign kickout ignored"
        );
        ensure!(m.take_cqm_pktloss().is_empty(), "no CQM for a foreign peer");
        let kickout = event(
            WMI_PEER_STA_KICKOUT_EVENTID,
            &[tlv(WMI_TAG_PEER_STA_KICKOUT_EVENT, &le(&[mw[0], mw[1]]))],
        );
        w.lock().events.push_back(kickout.clone());
        let (l, err, _) = latched(|| block(m.poll()));
        ensure!(l.is_none() && err == 0, "kickout is not a link loss");
        ensure!(
            m.connected_bssid() == Some(BSSID) && m.link().is_some_and(|l| l.assoc),
            "still associated after the kickout"
        );
        ensure!(m.take_cqm_pktloss() == [BSSID], "one CQM packet-loss event");
        ensure!(
            w.lock().mgmt.is_empty() && take_sent(&w).is_empty(),
            "no deauth, no WMI teardown"
        );
        ensure!(m.take_disconnect().is_none(), "no disconnect reported");
        // Every kickout is reported again once the previous one is drained.
        w.lock().events.push_back(kickout);
        ensure!(block(m.poll()).is_none(), "second kickout");
        ensure!(m.take_cqm_pktloss() == [BSSID], "reported again");

        // Beacon miss (ath11k_mac_handle_beacon_miss_iter, mac.c:1759-1782):
        // ieee80211_beacon_loss probes the AP at once and connection_loss_work
        // is armed for ATH11K_CONNECTION_LOSS_HZ = 3 s (core.h:50).
        let nullfuncs = |w: &Shared| {
            w.lock()
                .dp_calls
                .iter()
                .filter(|&&c| c == "nullfunc")
                .count()
        };
        let roam_ev = |vdev: u32, reason: u32| {
            event(
                WMI_ROAM_EVENTID,
                &[tlv(WMI_TAG_ROAM_EVENT, &le(&[vdev, reason, 0]))],
            )
        };
        let (mut m, w) = open_ap_mac();
        block(m.connect(&open_req())).unwrap();
        // A miss on another vdev is not ours: no probe, no CQM, no timer.
        w.lock().events.push_back(roam_ev(1, 2));
        ensure!(block(m.poll()).is_none(), "foreign vdev");
        ensure!(
            nullfuncs(&w) == 0 && !m.take_cqm_beacon_loss(),
            "other vdev's beacon miss ignored"
        );
        // WMI_ROAM_REASON_BETTER_AP (1) is "not implemented" in Linux.
        w.lock().events.push_back(roam_ev(0, 1));
        w.lock().now += 5000;
        ensure!(
            block(m.poll()).is_none() && nullfuncs(&w) == 0,
            "BETTER_AP ignored"
        );
        // ROAM(BEACON_MISS): the first directed Null goes out in the same
        // poll, without waiting the 3 s (the old NARF delay), and
        // ieee80211_mgd_probe_ap(sdata, true) raises the CQM beacon loss.
        w.lock().events.push_back(roam_ev(0, 2));
        ensure!(block(m.poll()).is_none(), "ACKed probe keeps the link");
        ensure!(nullfuncs(&w) == 1, "AP probed immediately, one ACKed Null");
        ensure!(m.take_cqm_beacon_loss(), "CQM beacon-loss notification");
        ensure!(!m.take_cqm_beacon_loss(), "notification drained once");
        // A beacon from the BSSID cancels connection_loss_work.
        w.lock().now += 1000;
        w.lock().events.push_back(mgmt_rx_event(
            6,
            50,
            2437,
            0,
            &beacon(&BSSID, SSID, 6, false),
        ));
        w.lock().now += 5000;
        ensure!(
            block(m.poll()).is_none() && m.connected_bssid().is_some(),
            "beacon cancels connection loss"
        );
        ensure!(nullfuncs(&w) == 1, "no further probe after the beacon");
        // An ACKed probe does NOT cancel connection_loss_work ("Firmware
        // doesn't report beacon loss events repeatedly"): with no beacon
        // the link is lost at exactly 3 s. A second miss inside the window
        // leaves the queued delayed work's expiry unchanged.
        let bss_cached = |m: &TestMac| m.bss_table().iter().any(|b| b.bssid == BSSID);
        ensure!(bss_cached(&m), "BSS cached before the loss");
        w.lock().mgmt.clear();
        w.lock().events.push_back(roam_ev(0, 2));
        ensure!(block(m.poll()).is_none(), "armed");
        w.lock().now += 2000;
        w.lock().events.push_back(roam_ev(0, 2));
        ensure!(block(m.poll()).is_none(), "second miss, still associated");
        ensure!(nullfuncs(&w) == 3, "each miss is probed, each ACKed");
        w.lock().now += 999;
        ensure!(block(m.poll()).is_none(), "2999 ms: not yet");
        w.lock().now += 1;
        let (l, err, detail) = latched(|| block(m.poll()));
        ensure!(
            l == Some(LinkLoss::BeaconLoss) && err == step::LINK_BEACON_LOSS && detail == 0,
            "connection loss at 3 s despite the ACKed probe"
        );
        ensure!(m.link().is_none(), "disconnected");
        ensure!(
            w.lock().mgmt.last() == Some(&frame::build_deauth(&OWN, &BSSID, 4)),
            "__ieee80211_disconnect sends deauth reason 4"
        );
        ensure!(
            !bss_cached(&m),
            "__ieee80211_disconnect unlinks the BSS (cfg80211_unlink_bss)"
        );
        ensure!(
            m.take_disconnect()
                == Some(Disconnect {
                    reason: 4,
                    from_ap: false,
                    deauth: true,
                    bssid: BSSID,
                }),
            "locally generated deauth reported"
        );

        // Two unacknowledged Nulls are mac80211's max_nullfunc_tries (2):
        // ieee80211_sta_connection_lost(.., 4, tx = false) right away,
        // without waiting for connection_loss_work and without a deauth.
        let (mut m, w) = open_ap_mac();
        block(m.connect(&open_req())).unwrap();
        set_cfg(&w, |c| c.nullfunc_ack = false);
        w.lock().mgmt.clear();
        w.lock().events.push_back(roam_ev(0, 2));
        let (l, err, detail) = latched(|| block(m.poll()));
        ensure!(
            l == Some(LinkLoss::ProbeFailed) && err == step::LINK_BEACON_LOSS && detail == 1,
            "two NACKed probes lose the connection immediately"
        );
        ensure!(nullfuncs(&w) == 2, "exactly max_nullfunc_tries probes");
        ensure!(m.link().is_none(), "disconnected");
        ensure!(w.lock().mgmt.is_empty(), "no deauth on a failed probe");
        ensure!(
            bss_cached(&m),
            "the BSS stays cached (no __ieee80211_disconnect)"
        );
        ensure!(
            m.take_disconnect()
                == Some(Disconnect {
                    reason: 4,
                    from_ap: false,
                    deauth: true,
                    bssid: BSSID,
                }),
            "reason 4 reported as a local deauth"
        );

        // Deauthentication from the AP: no deauth sent back.
        let (mut m, w) = open_ap_mac();
        block(m.connect(&open_req())).unwrap();
        w.lock().mgmt.clear();
        let mut d = frame::build_deauth(&BSSID, &BSSID, 7);
        d[4..10].copy_from_slice(&OWN);
        w.lock().events.push_back(mgmt_rx_event(6, 50, 2437, 0, &d));
        let (l, err, detail) = latched(|| block(m.poll()));
        ensure!(
            l == Some(LinkLoss::Deauth {
                deauth: true,
                reason: 7
            }),
            "deauth reason 7"
        );
        ensure!(
            err == step::LINK_DEAUTH_RX && detail == 0x1_0007,
            "latched deauth + reason"
        );
        ensure!(w.lock().mgmt.is_empty(), "no deauth reply");
        ensure!(m.link().is_none(), "disconnected");
        Ok(())
    })
}
kernel_test_in!("drivers/wireless/ath11k", smoke_ath11k_mac_link_loss);

/// A beacon frame from [`beacon`] with its TIM's DTIM period replaced.
fn beacon_dtim(bssid: &[u8; 6], dtim_period: u8) -> Vec<u8> {
    let mut b = beacon(bssid, SSID, 6, false);
    let tim = b
        .windows(4)
        .position(|w| w == [0x05, 0x04, 0x00, 0x01])
        .unwrap();
    b[tim + 3] = dtim_period;
    b
}

/// `ieee80211_rx_mgmt_beacon`'s first-beacon branch (net/mac80211/mlme.c:
/// 7736-7746). A BSS known only from a probe response associates with
/// `have_beacon` false (mlme.c:9592-9601, no `cbss->beacon_ies`), so
/// `ieee80211_powersave_allowed` refuses PS (mlme.c:3419-3421) and no
/// `BSS_CHANGED_BEACON_INFO` is sent at association (mlme.c:3988-3993).
/// The first associated beacon sets `dtim_period = elems->dtim_period ?: 1`,
/// runs `ieee80211_recalc_ps_vif` (→ `BSS_CHANGED_PS` →
/// `ath11k_mac_vif_setup_ps`) and then `BSS_CHANGED_BEACON_INFO` →
/// `WMI_VDEV_PARAM_DTIM_PERIOD` (ath11k mac.c:3584-3599).
fn smoke_ath11k_mac_first_beacon_ps() -> TestResult {
    run(|| {
        let reg = us_reg(false);
        let mut pr = beacon(&BSSID, SSID, 6, false);
        pr[0] = 0x50; // Probe Response
        pr[4..10].copy_from_slice(&OWN);
        let c = FwCfg {
            beacons: vec![(6, 50, pr)],
            ..Default::default()
        };
        let (mut m, w) = started_mac(default_caps(), Some(&reg), c);
        block(m.hw_scan(&[], &[2437], None, false)).unwrap();
        ensure!(
            m.bss_table()
                .iter()
                .any(|b| b.bssid == BSSID && b.beacon_ies.is_none()),
            "BSS known from a probe response only"
        );
        take_sent(&w);
        ensure!(block(m.connect(&open_req())).is_ok(), "open connect");
        let sent = take_sent(&w);
        // ath11k_mac_vif_setup_ps writes INACTIVITY_TIME then
        // WMI_STA_PS_MODE_ENABLED. The association's conf_tx does send
        // STA_POWERSAVE_PARAM (UAPSD, RX_WAKE_POLICY) through
        // ath11k_conf_tx_uapsd (mac.c:5390-5440), so only the setup_ps
        // writes and any PS mode change are excluded here.
        ensure!(
            !sent.iter().any(|c| c.cmd_id == WMI_STA_POWERSAVE_MODE_CMDID
                || *c == ps(sta_ps_param::INACTIVITY_TIME, 102)),
            "no PS before a beacon (ieee80211_powersave_allowed)"
        );
        ensure!(
            !sent
                .iter()
                .any(|c| *c == vdev(WMI_VDEV_PARAM_DTIM_PERIOD, 1)),
            "no DTIM period before BSS_CHANGED_BEACON_INFO"
        );
        ensure!(m.vif().is_some_and(|v| !v.ps), "CAM after association");
        // A beacon from another BSS is not ours.
        let other = [0x02, 0x55, 0x55, 0x55, 0x55, 0x55];
        w.lock()
            .events
            .push_back(mgmt_rx_event(6, 50, 2437, 0, &beacon_dtim(&other, 2)));
        ensure!(block(m.poll()).is_none(), "foreign beacon");
        ensure!(take_sent(&w).is_empty(), "foreign beacon programs nothing");
        // The AP's first beacon, DTIM period 3.
        w.lock()
            .events
            .push_back(mgmt_rx_event(6, 50, 2437, 0, &beacon_dtim(&BSSID, 3)));
        ensure!(block(m.poll()).is_none(), "first beacon");
        let mut want = ps_on();
        want.push(vdev(WMI_VDEV_PARAM_DTIM_PERIOD, 3));
        ensure!(
            same_cmds(&take_sent(&w), &want),
            "BSS_CHANGED_PS (setup_ps), then BEACON_INFO (DTIM 3)"
        );
        ensure!(
            m.vif().is_some_and(|v| v.ps && v.dtim_period == 3),
            "PS on, DTIM 3"
        );
        // Later beacons are not first beacons.
        w.lock()
            .events
            .push_back(mgmt_rx_event(6, 50, 2437, 0, &beacon_dtim(&BSSID, 3)));
        ensure!(block(m.poll()).is_none(), "second beacon");
        ensure!(take_sent(&w).is_empty(), "no repeated PS / DTIM");

        // A bogus first beacon with DTIM period 0 programs 1 ("a few bogus
        // AP send dtim_period = 0"), and with power save off by the user
        // (`!mgd->powersave`) only the DTIM period is sent.
        let c = FwCfg {
            beacons: vec![(6, 50, {
                let mut pr = beacon(&BSSID, SSID, 6, false);
                pr[0] = 0x50;
                pr[4..10].copy_from_slice(&OWN);
                pr
            })],
            ..Default::default()
        };
        let (mut m, w) = started_mac(default_caps(), Some(&reg), c);
        block(m.hw_scan(&[], &[2437], None, false)).unwrap();
        block(m.set_power_save(false));
        take_sent(&w);
        ensure!(block(m.connect(&open_req())).is_ok(), "open connect");
        take_sent(&w);
        // Power save off also means no dynamic SMPS in the
        // Association Request's HT Capabilities (SM Power Save =
        // disabled, 3), even though the static config default has
        // power save on: the runtime toggle is what counts.
        let assoc = w
            .lock()
            .mgmt
            .iter()
            .find(|f| f.first() == Some(&0x00))
            .cloned()
            .ok_or("association request")?;
        let ht = assoc
            .windows(2)
            .position(|w| w == [0x2d, 26])
            .ok_or("HT capabilities IE")?;
        let ht_cap = u16::from_le_bytes([assoc[ht + 2], assoc[ht + 3]]);
        ensure!(
            (ht_cap >> 2) & 0x3 == 3,
            "SMPS disabled with power save off"
        );
        w.lock()
            .events
            .push_back(mgmt_rx_event(6, 50, 2437, 0, &beacon_dtim(&BSSID, 0)));
        ensure!(block(m.poll()).is_none(), "first beacon, PS off");
        ensure!(
            same_cmds(&take_sent(&w), &[vdev(WMI_VDEV_PARAM_DTIM_PERIOD, 1)]),
            "DTIM 0 → 1, no PS when the user disabled it"
        );
        ensure!(m.vif().is_some_and(|v| !v.ps), "still CAM");
        // Turning power save back on while authorized with a beacon
        // seen arms it at once; deauthorizing the port disarms it
        // (ieee80211_recalc_ps_vif), and re-authorizing re-arms it.
        block(m.set_power_save(true));
        ensure!(same_cmds(&take_sent(&w), &ps_on()), "power save on arms PS");
        ensure!(m.vif().is_some_and(|v| v.ps), "PS armed");
        block(m.ext_set_authorized(false)).unwrap();
        ensure!(
            same_cmds(
                &take_sent(&w),
                &[sta_powersave_mode_cmd(0, sta_ps_mode::DISABLED)]
            ),
            "deauthorize disables firmware PS"
        );
        ensure!(m.vif().is_some_and(|v| !v.ps), "CAM after deauthorize");
        block(m.ext_set_authorized(true)).unwrap();
        let mut want = vec![peer_set_param_cmd(&BSSID, 0, peer_param::AUTHORIZE, 1)];
        want.extend(ps_on());
        ensure!(same_cmds(&take_sent(&w), &want), "re-authorize re-arms PS");
        Ok(())
    })
}
kernel_test_in!("drivers/wireless/ath11k", smoke_ath11k_mac_first_beacon_ps);

/// `ath11k_mac_vif_setup_ps`'s inactivity time is
/// `ieee80211_tu_to_usec(beacon_int) / 1000` (ath11k mac.c:1237-1241), not
/// mac80211's 100 ms dynamic-PS default, because ath11k's
/// `SUPPORTS_DYNAMIC_PS` leaves `conf->dynamic_ps_timeout` at 0.
fn smoke_ath11k_mac_ps_inactivity_time() -> TestResult {
    run(|| {
        // TU × 1024 / 1000, integer division as in C.
        ensure!(mac::ps_inactivity_time_ms(100) == 102, "100 TU → 102 ms");
        ensure!(mac::ps_inactivity_time_ms(200) == 204, "200 TU → 204 ms");
        ensure!(mac::ps_inactivity_time_ms(1) == 1, "1 TU → 1 ms");
        ensure!(
            mac::ps_inactivity_time_ms(15) == 15,
            "15 TU = 15360 µs → 15 ms"
        );
        ensure!(
            mac::ps_inactivity_time_ms(u16::MAX as u32) == 67_107,
            "65535 TU → 67107 ms"
        );
        ensure!(
            mac::ps_inactivity_time_ms(100) != 100,
            "not the mac80211 dynamic_ps_timeout default"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_mac_ps_inactivity_time
);

/// [`beacon`] (open, channel 6) with capability bits added and elements
/// appended.
fn beacon_with(capab_or: u16, extra: &[u8]) -> Vec<u8> {
    let mut b = beacon(&BSSID, SSID, 6, false);
    // 24-byte header + 8-byte TSF + 2-byte beacon interval.
    let cap = u16::from_le_bytes([b[34], b[35]]) | capab_or;
    b[34..36].copy_from_slice(&cap.to_le_bytes());
    b.extend_from_slice(extra);
    b
}

/// `ieee80211_handle_pwr_constr` (net/mac80211/mlme.c:3205-3352) on the
/// associated AP's beacons → `__ieee80211_recalc_txpower` (iface.c:47-74:
/// min of the channel max power and `ap_power_level`) →
/// `BSS_CHANGED_TXPOWER` → `ath11k_mac_txpower_recalc` (ath11k mac.c:735-790:
/// `WMI_PDEV_PARAM_TXPOWER_LIMIT2G/5G` = 2 × dBm, skipped for a txpower ≤ 0).
fn smoke_ath11k_mac_ap_power_constraint() -> TestResult {
    run(|| {
        const SPECTRUM_MGMT: u16 = 1 << 8; // WLAN_CAPABILITY_SPECTRUM_MGMT
        const RADIO_MEASURE: u16 = 1 << 12; // WLAN_CAPABILITY_RADIO_MEASURE
        let (mut m, w) = open_ap_mac();
        block(m.connect(&open_req())).unwrap();
        take_sent(&w);
        ensure!(
            m.vif().and_then(|v| v.txpower) == Some(30),
            "channel max (US 2.4 GHz 30 dBm) at association"
        );
        let txp = |dbm: u32| {
            vec![
                pdev(WMI_PDEV_PARAM_TXPOWER_LIMIT2G, 2 * dbm),
                pdev(WMI_PDEV_PARAM_TXPOWER_LIMIT5G, 2 * dbm),
            ]
        };
        // Country "US " with one subband triplet (first channel, count,
        // max dBm): six data bytes, the minimum even length.
        let country =
            |first: u8, n: u8, dbm: i8| vec![7u8, 6, b'U', b'S', b' ', first, n, dbm as u8];
        let pc = |db: u8| vec![32u8, 1, db];
        let dtpc = |dbm: i8| vec![221u8, 6, 0x00, 0x40, 0x96, 0x00, dbm as u8, 0x00];
        let cat = |parts: &[Vec<u8>]| parts.concat();
        let step = |m: &mut TestMac, w: &Shared, capab: u16, extra: Vec<u8>| {
            w.lock()
                .events
                .push_back(mgmt_rx_event(6, 50, 2437, 0, &beacon_with(capab, &extra)));
            let _ = block(m.poll());
            take_sent(w)
        };
        // Without Spectrum Management / Radio Measurement the Country
        // element is not an 802.11h power limit.
        let sent = step(&mut m, &w, 0, cat(&[country(1, 11, 20), pc(3)]));
        ensure!(
            sent.is_empty(),
            "Country ignored without 802.11h capability"
        );
        // 20 dBm − 3 dB constraint = 17 dBm → 34.
        let sent = step(&mut m, &w, SPECTRUM_MGMT, cat(&[country(1, 11, 20), pc(3)]));
        ensure!(
            same_cmds(&sent, &txp(17)),
            "Power Constraint applied: 17 dBm"
        );
        ensure!(
            m.vif().and_then(|v| v.txpower) == Some(17),
            "bss txpower 17"
        );
        // Unchanged level: no BSS_CHANGED_TXPOWER.
        let sent = step(&mut m, &w, SPECTRUM_MGMT, cat(&[country(1, 11, 20), pc(3)]));
        ensure!(sent.is_empty(), "same level, no command");
        // No power element at all: ieee80211_handle_pwr_constr returns 0 and
        // keeps the previous level.
        let sent = step(&mut m, &w, 0, Vec::new());
        ensure!(
            sent.is_empty() && m.vif().and_then(|v| v.txpower) == Some(17),
            "level retained without power elements"
        );
        // A subband that does not cover channel 6 (step 1 on 2.4 GHz).
        let sent = step(&mut m, &w, RADIO_MEASURE, cat(&[country(36, 4, 5), pc(3)]));
        ensure!(sent.is_empty(), "triplet not covering the channel ignored");
        // An operating (extension, ≥ 201) triplet is skipped; the padded
        // two-triplet element (length 10) still matches 1..=11 at 15 dBm.
        let ext = vec![7u8, 10, b'U', b'S', b' ', 201, 1, 0, 1, 11, 15, 0];
        let sent = step(&mut m, &w, RADIO_MEASURE, cat(&[ext, pc(3)]));
        ensure!(
            same_cmds(&sent, &txp(12)),
            "15 − 3 after an extension triplet"
        );
        // Cisco DTPC alone: its signed level.
        let sent = step(&mut m, &w, 0, dtpc(10));
        ensure!(same_cmds(&sent, &txp(10)), "Cisco DTPC 10 dBm");
        // Both: the smaller of 802.11h (17) and DTPC.
        let sent = step(
            &mut m,
            &w,
            SPECTRUM_MGMT,
            cat(&[country(1, 11, 20), pc(3), dtpc(25)]),
        );
        ensure!(same_cmds(&sent, &txp(17)), "802.11h 17 < DTPC 25");
        let sent = step(
            &mut m,
            &w,
            SPECTRUM_MGMT,
            cat(&[country(1, 11, 20), pc(3), dtpc(9)]),
        );
        ensure!(same_cmds(&sent, &txp(9)), "DTPC 9 < 802.11h 17");
        // An AP level above the channel maximum leaves the channel max.
        let sent = step(&mut m, &w, SPECTRUM_MGMT, country(1, 11, 40));
        ensure!(same_cmds(&sent, &txp(30)), "min(channel 30, AP 40) = 30");
        // 2 − 5 floors at 0; ath11k_mac_txpower_recalc skips txpower ≤ 0.
        let sent = step(&mut m, &w, SPECTRUM_MGMT, cat(&[country(1, 11, 2), pc(5)]));
        ensure!(
            sent.is_empty() && m.vif().and_then(|v| v.txpower) == Some(0),
            "0 dBm is recorded but not sent"
        );
        // An odd-length Country element is invalid.
        let odd = vec![7u8, 7, b'U', b'S', b' ', 1, 11, 20, 0];
        let sent = step(&mut m, &w, SPECTRUM_MGMT, odd);
        ensure!(
            sent.is_empty() && m.vif().and_then(|v| v.txpower) == Some(0),
            "invalid Country element ignored"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_mac_ap_power_constraint
);

/// `ieee80211_handle_bss_capability` (net/mac80211/mlme.c:3897-3940) on
/// each associated beacon: ERP Use_Protection / Barker_Preamble (or, with
/// no ERP element, the Short Preamble capability) and the Short Slot
/// capability → `BSS_CHANGED_ERP_CTS_PROT` / `_SLOT` / `_PREAMBLE` →
/// `WMI_VDEV_PARAM_PROTECTION_MODE` / `SLOT_TIME` / `PREAMBLE` (ath11k
/// mac.c:3634-3690, in that order).
fn smoke_ath11k_mac_beacon_erp_tracking() -> TestResult {
    run(|| {
        let (mut m, w) = open_ap_mac();
        block(m.connect(&open_req())).unwrap();
        take_sent(&w);
        ensure!(
            m.vif()
                .is_some_and(|v| !v.use_cts_prot && v.use_short_slot && v.use_short_preamble),
            "association: no protection, short slot, short preamble"
        );
        // The test beacon's ERP element is the only [0x2A, 0x01, x].
        let with = |capab: u16, erp: Option<u8>| {
            let mut b = beacon(&BSSID, SSID, 6, false);
            b[34..36].copy_from_slice(&capab.to_le_bytes());
            let pos = b.windows(3).position(|w| w == [0x2A, 0x01, 0x00]).unwrap();
            match erp {
                Some(e) => b[pos + 2] = e,
                None => {
                    b.drain(pos..pos + 3);
                }
            }
            b
        };
        let rx = |m: &mut TestMac, w: &Shared, b: Vec<u8>| {
            w.lock().events.push_back(mgmt_rx_event(6, 50, 2437, 0, &b));
            let _ = block(m.poll());
            take_sent(w)
        };
        // ESS | Short Preamble | Short Slot, as the test AP.
        const CAP: u16 = 0x0421;
        // An 11b station joined: Use_Protection.
        let sent = rx(&mut m, &w, with(CAP, Some(0x02)));
        ensure!(
            same_cmds(&sent, &[vdev(WMI_VDEV_PARAM_PROTECTION_MODE, 1)]),
            "protection on"
        );
        ensure!(m.vif().is_some_and(|v| v.use_cts_prot), "use_cts_prot");
        let sent = rx(&mut m, &w, with(CAP, Some(0x02)));
        ensure!(sent.is_empty(), "unchanged ERP sends nothing");
        // Barker_Preamble → long preamble (WMI_VDEV_PREAMBLE_LONG = 1).
        let sent = rx(&mut m, &w, with(CAP, Some(0x06)));
        ensure!(
            same_cmds(&sent, &[vdev(WMI_VDEV_PARAM_PREAMBLE, 1)]),
            "long preamble"
        );
        // Everything flips: protection off, long slot (no Short Slot bit,
        // WMI_VDEV_SLOT_TIME_LONG = 1), short preamble — in CTS, slot,
        // preamble order.
        let sent = rx(&mut m, &w, with(0x0021, Some(0x00)));
        ensure!(
            same_cmds(
                &sent,
                &[
                    vdev(WMI_VDEV_PARAM_PROTECTION_MODE, 0),
                    vdev(WMI_VDEV_PARAM_SLOT_TIME, 1),
                    vdev(WMI_VDEV_PARAM_PREAMBLE, 2),
                ]
            ),
            "CTS, slot, preamble in ath11k order"
        );
        // No ERP element: no protection, preamble from the capability
        // (Short Preamble clear → long).
        let sent = rx(&mut m, &w, with(0x0001, None));
        ensure!(
            same_cmds(&sent, &[vdev(WMI_VDEV_PARAM_PREAMBLE, 1)]),
            "no ERP: preamble from capability"
        );
        // A beacon from another BSS changes nothing.
        let mut other = with(CAP, Some(0x02));
        other[10..22].copy_from_slice(&[
            0x02, 0x44, 0x44, 0x44, 0x44, 0x44, 0x02, 0x44, 0x44, 0x44, 0x44, 0x44,
        ]);
        let sent = rx(&mut m, &w, other);
        ensure!(
            sent.is_empty() && m.vif().is_some_and(|v| !v.use_cts_prot),
            "foreign beacon ignored"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_mac_beacon_erp_tracking
);

/// `ieee80211_sta_wmm_params` runs `drv_conf_tx` from the interface work: a
/// beacon with a new parameter-set count sends nothing while its event is
/// handled, and only the newest parameters are programmed afterwards.
fn smoke_ath11k_mac_beacon_wmm_update_is_deferred() -> TestResult {
    run(|| {
        let (mut m, w) = open_ap_mac();
        block(m.connect(&open_req())).unwrap();
        let _ = block(m.poll());
        take_sent(&w);
        // AP_WMM with another parameter-set count and AIFSN of AC_BE.
        let update = |count: u8, be_aifsn: u8| {
            let mut b = beacon(&BSSID, SSID, 6, false);
            let at = b.windows(8).position(|x| *x == AP_WMM[..8]).unwrap();
            b[at + 8] = count;
            b[at + 10] = be_aifsn;
            mgmt_rx_event(6, 50, 2437, 0, &b)
        };
        let mut wmm = m.vif().unwrap().wmm;
        for count in 1..=6 {
            m.handle_event(&update(count, 3 + count));
        }
        ensure!(
            take_sent(&w).is_empty(),
            "no command while events are handled"
        );
        // AC order VO, VI, BE, BK over the WME order BE, BK, VI, VO.
        let mut q = [3usize, 2, 0, 1].map(|wme| TxQueueParams {
            txop: wmm[wme].txop,
            cw_min: wmm[wme].cwmin,
            cw_max: wmm[wme].cwmax,
            aifs: wmm[wme].aifs,
            uapsd: false,
        });
        q[2].aifs = 9;
        let _ = block(m.poll());
        ensure!(
            same_cmds(&take_sent(&w), &exp_conf_tx(&q, &mut wmm)),
            "one conf_tx per AC with the newest parameters"
        );
        m.handle_event(&update(6, 9));
        let _ = block(m.poll());
        ensure!(take_sent(&w).is_empty(), "an unchanged count sends nothing");
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_mac_beacon_wmm_update_is_deferred
);

/// `ath11k_mac_op_sta_rc_update` → `ath11k_sta_rc_update_wk` (ath11k
/// mac.c:4992-5100, 5314-5352) driven by the AP's HT Notify Channel Width
/// (net/mac80211/rx.c:3681-3694 → ht.c:607-643), VHT Operating Mode
/// Notification action (rx.c:3717-3735 → vht.c:647-720) and the Operating
/// Mode Notification element in its beacons (mlme.c). `arsta->bw` starts at
/// 0 (kzalloc), so the first narrowing to 20 MHz is a "downgrade"
/// (`bw > bw_prev` false): CHWIDTH then PHYMODE; a widening sends PHYMODE
/// then CHWIDTH; an NSS change follows with WMI_PEER_NSS.
fn smoke_ath11k_mac_sta_rc_update() -> TestResult {
    run(|| {
        let (mut m, w) = open_ap_mac();
        block(m.connect(&open_req())).unwrap();
        take_sent(&w);
        ensure!(
            m.link()
                .is_some_and(|l| l.sta.bandwidth == Some(StaBw::Bw40) && l.sta.rx_nss == 2),
            "HT40, two streams at association"
        );
        let action = |body: &[u8]| {
            let mut f = frame::mgmt_hdr(frame::stype::ACTION, &OWN, &BSSID, &BSSID);
            f.extend_from_slice(body);
            f
        };
        let rx = |m: &mut TestMac, w: &Shared, f: Vec<u8>| {
            w.lock().events.push_back(mgmt_rx_event(6, 50, 2437, 0, &f));
            let _ = block(m.poll());
            take_sent(w)
        };
        let p = |param: u32, v: u32| peer_set_param_cmd(&BSSID, 0, param, v);
        // WLAN_CATEGORY_HT (7), WLAN_HT_ACTION_NOTIFY_CHANWIDTH (0), 20 MHz.
        let sent = rx(&mut m, &w, action(&[7, 0, 0]));
        ensure!(
            same_cmds(
                &sent,
                &[
                    p(peer_param::CHWIDTH, 0),
                    p(peer_param::PHYMODE, phy_mode::MODE_11NG_HT20),
                ]
            ),
            "Notify Channel Width 20: CHWIDTH then PHYMODE"
        );
        ensure!(
            m.link()
                .is_some_and(|l| l.sta.bandwidth == Some(StaBw::Bw20)),
            "sta bandwidth 20"
        );
        // IEEE80211_HT_CHANWIDTH_ANY: back to the 40 MHz capability.
        let sent = rx(&mut m, &w, action(&[7, 0, 1]));
        ensure!(
            same_cmds(
                &sent,
                &[
                    p(peer_param::PHYMODE, phy_mode::MODE_11NG_HT40),
                    p(peer_param::CHWIDTH, 1),
                ]
            ),
            "widening: PHYMODE then CHWIDTH"
        );
        ensure!(
            rx(&mut m, &w, action(&[7, 0, 1])).is_empty(),
            "no change, no update"
        );
        ensure!(
            rx(&mut m, &w, action(&[7, 0, 2])).is_empty(),
            "invalid chanwidth"
        );
        ensure!(
            rx(&mut m, &w, action(&[7, 0])).is_empty(),
            "truncated action"
        );
        // WLAN_HT_ACTION_SMPS is handled only by an AP.
        ensure!(
            rx(&mut m, &w, action(&[7, 1, 0])).is_empty(),
            "SM PS ignored"
        );
        // From another station: not the AP's sta_info.
        let mut foreign = action(&[7, 0, 0]);
        foreign[10..16].copy_from_slice(&[0x02, 0x77, 0x77, 0x77, 0x77, 0x77]);
        ensure!(rx(&mut m, &w, foreign).is_empty(), "foreign SA ignored");
        // WLAN_CATEGORY_VHT (21), WLAN_VHT_ACTION_OPMODE_NOTIF (2):
        // 20 MHz, 1 stream.
        let sent = rx(&mut m, &w, action(&[21, 2, 0x00]));
        ensure!(
            same_cmds(
                &sent,
                &[
                    p(peer_param::CHWIDTH, 0),
                    p(peer_param::PHYMODE, phy_mode::MODE_11NG_HT20),
                    p(peer_param::NSS, 1),
                ]
            ),
            "opmode 20 MHz / 1 SS: CHWIDTH, PHYMODE, NSS"
        );
        // RX NSS type beamforming: "ignore - no support for BF yet".
        ensure!(
            rx(&mut m, &w, action(&[21, 2, 0x81])).is_empty(),
            "BF NSS ignored"
        );
        // 4 streams exceed capa_nss (2): the NSS is ignored, 40 MHz applies.
        let sent = rx(&mut m, &w, action(&[21, 2, 0x31]));
        ensure!(
            same_cmds(
                &sent,
                &[
                    p(peer_param::PHYMODE, phy_mode::MODE_11NG_HT40),
                    p(peer_param::CHWIDTH, 1),
                ]
            ),
            "NSS above capability ignored"
        );
        ensure!(
            m.link().is_some_and(|l| l.sta.rx_nss == 1),
            "rx_nss kept at 1"
        );
        // The Operating Mode Notification element in a beacon: 20 MHz, 2 SS.
        let b = beacon_with(0, &[199, 1, 0x10]);
        let sent = rx(&mut m, &w, b.clone());
        ensure!(
            same_cmds(
                &sent,
                &[
                    p(peer_param::CHWIDTH, 0),
                    p(peer_param::PHYMODE, phy_mode::MODE_11NG_HT20),
                    p(peer_param::NSS, 2),
                ]
            ),
            "beacon opmode element"
        );
        ensure!(rx(&mut m, &w, b).is_empty(), "same beacon, no update");
        Ok(())
    })
}
kernel_test_in!("drivers/wireless/ath11k", smoke_ath11k_mac_sta_rc_update);

/// `ieee80211_sta_process_chanswitch` through ath11k's live-vdev restart:
/// a mode-1 beacon CSA closes data immediately, waits `(count - 1)` TBTTs,
/// sends `WMI_VDEV_RESTART_REQUEST`, and only releases data after a beacon on
/// the new frequency.
fn smoke_ath11k_mac_channel_switch() -> TestResult {
    run(|| {
        let (mut m, w) = open_ap_mac();
        block(m.connect(&open_req())).unwrap();
        take_sent(&w);
        let mut csa = beacon(&BSSID, SSID, 6, false);
        // Channel Switch Announcement: mode=1, channel 11, count=2.
        csa.extend_from_slice(&[frame::eid::CHANNEL_SWITCH, 3, 1, 11, 2]);
        w.lock()
            .events
            .push_back(mgmt_rx_event(6, 50, 2437, 0, &csa));
        ensure!(block(m.poll()).is_none(), "CSA queued");
        ensure!(w.lock().authorized == Some(false), "mode-1 blocks data");

        // 100 TU beacon interval gives ceil(100 * 1024 / 1000) = 103 ms.
        w.lock().now += 102;
        ensure!(block(m.poll()).is_none(), "CSA not early");
        ensure!(
            !w.lock()
                .sent
                .iter()
                .any(|c| c.cmd_id == WMI_VDEV_RESTART_REQUEST_CMDID),
            "no early vdev restart"
        );
        w.lock().now += 1;
        ensure!(block(m.poll()).is_none(), "CSA restart succeeds");
        ensure!(
            w.lock()
                .sent
                .iter()
                .any(|c| c.cmd_id == WMI_VDEV_RESTART_REQUEST_CMDID),
            "vdev restart command"
        );
        ensure!(
            w.lock().sent.iter().any(|c| c.cmd_id == WMI_VDEV_UP_CMDID),
            "vdev re-up command"
        );
        // ath11k_wmi_put_wmi_channel (wmi.c:880-932) never sets
        // WMI_CHAN_INFO_CHAN_CHANGE_CAUSE_CSA (BIT(13)): the wmi_channel
        // TLV's info word follows mhz / band_center_freq1 / _freq2.
        let info = {
            let g = w.lock();
            let r = g
                .sent
                .iter()
                .find(|c| c.cmd_id == WMI_VDEV_RESTART_REQUEST_CMDID)
                .ok_or("restart")?;
            let b = &r.buf;
            let rd = |o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
            let at = (0..b.len().saturating_sub(16))
                .step_by(4)
                .find(|&o| rd(o) == 2462 && rd(o + 4) == m.link().map_or(0, |l| l.def.center_freq1))
                .ok_or("wmi_channel")?;
            rd(at + 12)
        };
        ensure!(info & (1 << 13) == 0, "no CSA change-cause bit on restart");
        ensure!(
            m.link().is_some_and(|l| l.def.freq == 2462),
            "new channel recorded"
        );
        ensure!(
            m.bss_table()
                .iter()
                .filter(|b| b.bssid == BSSID)
                .all(|b| b.freq == 2462),
            "the table's entry moved with the AP"
        );
        ensure!(
            w.lock().authorized == Some(false),
            "await new-channel beacon"
        );

        w.lock().events.push_back(mgmt_rx_event(
            11,
            50,
            2462,
            0,
            &beacon(&BSSID, SSID, 11, false),
        ));
        ensure!(block(m.poll()).is_none(), "new-channel beacon received");
        ensure!(
            w.lock().authorized == Some(true),
            "data reopened after beacon"
        );
        Ok(())
    })
}
kernel_test_in!("drivers/wireless/ath11k", smoke_ath11k_mac_channel_switch);

fn smoke_ath11k_mac_11d_new_country() -> TestResult {
    run(|| {
        // WMI_11D_NEW_COUNTRY_EVENTID → state IDLE + ath11k_update_11d →
        // SET_CURRENT_COUNTRY(alpha2 "DE\0").
        let (mut m, w) = started_mac(default_caps(), Some(&us_reg(false)), FwCfg::default());
        let cc = u32::from_le_bytes([b'D', b'E', 0, 0]);
        w.lock().events.push_back(event(
            WMI_11D_NEW_COUNTRY_EVENTID,
            &[tlv(WMI_TAG_11D_NEW_COUNTRY_EVENT, &le(&[cc]))],
        ));
        let _ = block(m.poll());
        let sent = take_sent(&w);
        ensure!(
            sent == [set_current_country_cmd(PDEV, *b"DE\0")],
            "set current country"
        );
        ensure!(m.state_11d() == State11d::Idle, "11d idle");
        // Missing TLV → -EPROTO.
        ensure!(
            decode_11d_new_cc(&[]).map_err(|e| e.errno()) == Err(71),
            "11d event needs its TLV"
        );
        // A new REG_CHAN_LIST_CC for DE then re-sends the channel list.
        let mut ev = le(&[
            0,
            0,
            u32::from_le_bytes([b'D', b'E', 0, 0]),
            1,
            276,
            0x37,
            2,
            0,
            20,
            40,
            20,
            160,
            1,
            1,
        ]);
        let rule =
            |s: u32, e: u32, bw: u32, p: u32, f: u32| le(&[12, s | (e << 16), bw | (p << 16), f]);
        let mut rules = rule(2400, 2483, 40, 20, 0);
        rules.extend(rule(5150, 5250, 80, 23, 0));
        let mut body = tlv(WMI_TAG_REG_CHAN_LIST_CC_EVENT, &ev);
        body.extend(tlv(WMI_TAG_ARRAY_STRUCT, &rules));
        ev = le(&[WMI_REG_CHAN_LIST_CC_EVENTID]);
        ev.extend(body);
        w.lock().events.push_back(ev);
        let _ = block(m.poll());
        let sent = take_sent(&w);
        ensure!(
            m.wiphy().get(5260).unwrap().flags & chan_flag::DISABLED != 0,
            "DE ∩ US: ch52 gone"
        );
        ensure!(sent == chan_list_cmds(&m), "channel list re-sent");
        Ok(())
    })
}
kernel_test_in!("drivers/wireless/ath11k", smoke_ath11k_mac_11d_new_country);

/// A legacy WMI_REG_CHAN_LIST_CC_EVENTID (`wmi_reg_chan_list_cc_event`,
/// wmi.h:4532-4547: status, phy_id, alpha2, num_phy, country_id,
/// domain_code, dfs_region, phybitmap, min/max bw 2g/5g, num 2g/5g)
/// with 2.4 GHz 2400-2483 and the 5 GHz U-NII-2C rule 5490-5730, which
/// `ath11k_world_regd` (reg.c:11-30) does not have.
fn reg_cc_event(status: u32, phy_id: u32, alpha2: [u8; 2]) -> Vec<u8> {
    let fixed = le(&[
        status,
        phy_id,
        u32::from_le_bytes([alpha2[0], alpha2[1], 0, 0]),
        2,
        840,
        0x3a,
        1,
        0,
        20,
        40,
        20,
        160,
        1,
        1,
    ]);
    let rule =
        |s: u32, e: u32, bw: u32, p: u32, f: u32| le(&[12, s | (e << 16), bw | (p << 16), f]);
    let mut rules = rule(2400, 2483, 40, 20, 0);
    rules.extend(rule(5490, 5730, 160, 23, 0));
    let mut ev = le(&[WMI_REG_CHAN_LIST_CC_EVENTID]);
    ev.extend(tlv(WMI_TAG_REG_CHAN_LIST_CC_EVENT, &fixed));
    ev.extend(tlv(WMI_TAG_ARRAY_STRUCT, &rules));
    ev
}

/// REG-01: the MAC registered without a default (no accepted start-up
/// event yet) and started from `ath11k_world_regd`. The first accepted
/// event then arrives from the core's queue: Linux would have applied it
/// at `ath11k_mac_register` and sent it with `ath11k_mac_op_start`'s
/// `ath11k_reg_update_chan_list` (mac.c:6702), so the started pdev must
/// get WMI_SCAN_CHAN_LIST again rather than keep the world table.
fn smoke_ath11k_mac_reg_late_default_resends_chan_list() -> TestResult {
    run(|| {
        let (mut m, w) = new_mac(default_caps(), None, FwCfg::default());
        ensure!(m.regd().alpha2 == *b"00", "world regd without a seed");
        ensure!(
            m.wiphy().get(5500).unwrap().flags & chan_flag::DISABLED != 0,
            "world regd: ch100 disabled"
        );
        block(m.start()).unwrap();
        take_sent(&w);
        // Negative first: a failed-status and a phy-1 event build nothing
        // (reg.c:886-892, 908-920) and send nothing.
        w.lock().events.push_back(reg_cc_event(1, 0, *b"US"));
        w.lock().events.push_back(reg_cc_event(0, 1, *b"US"));
        let _ = block(m.poll());
        ensure!(take_sent(&w).is_empty(), "rejected events send nothing");
        ensure!(m.regd().alpha2 == *b"00", "rejected events keep world");
        // The accepted phy-0 event: default regd, applied and re-sent.
        w.lock().events.push_back(reg_cc_event(0, 0, *b"US"));
        let _ = block(m.poll());
        ensure!(m.regd().alpha2 == *b"US", "default regd applied");
        ensure!(
            m.wiphy().get(5500).unwrap().flags & chan_flag::DISABLED == 0,
            "US default: ch100 enabled"
        );
        let sent = take_sent(&w);
        ensure!(
            !sent.is_empty() && sent == chan_list_cmds(&m),
            "started pdev gets the default regd's channel list"
        );
        // The same event again (the core queue replays every start-up
        // event): same alpha2, no new regd → ignored (reg.c:923-930).
        w.lock().events.push_back(reg_cc_event(0, 0, *b"US"));
        let _ = block(m.poll());
        ensure!(take_sent(&w).is_empty(), "duplicate default ignored");
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_mac_reg_late_default_resends_chan_list
);

/// REG-01, not started: a late default updates the wiphy, but nothing
/// is sent (the driver-initiated notifier returns unless
/// `ar->state == ATH11K_STATE_ON`, reg.c:57-66); `start` then sends the
/// default regd's table once.
fn smoke_ath11k_mac_reg_late_default_before_start() -> TestResult {
    run(|| {
        let (mut m, w) = new_mac(default_caps(), None, FwCfg::default());
        w.lock().events.push_back(reg_cc_event(0, 0, *b"US"));
        let _ = block(m.poll());
        ensure!(take_sent(&w).is_empty(), "nothing sent while stopped");
        ensure!(m.regd().alpha2 == *b"US", "default regd applied");
        block(m.start()).unwrap();
        let sent = take_sent(&w);
        let chan = chan_list_cmds(&m);
        let lists = sent
            .iter()
            .filter(|c| c.cmd_id == WMI_SCAN_CHAN_LIST_CMDID)
            .count();
        ensure!(
            lists == chan.len() && sent.windows(chan.len()).any(|win| win == &chan[..]),
            "start sends the default regd's channel list once"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_mac_reg_late_default_before_start
);

/// REG-11: a failed-status REG event — the firmware refusing a requested
/// country, which the 21ME logs on every Linux boot — is only
/// `ath11k_warn`ed by Linux (reg.c:886-892, wmi.c:7262-7266). It changes
/// nothing, sends nothing and must not take the first-wins Wi-Fi diag
/// latch; Linux's `WARN_ON` fallback (reg.c:983-994) still does.
fn smoke_ath11k_mac_reg_rejected_country_not_latched() -> TestResult {
    run(|| {
        let us = us_reg(false);
        let ((sent, alpha2), err, _) = latched(|| {
            let (mut m, w) = started_mac(default_caps(), Some(&us), FwCfg::default());
            // REG_CURRENT_ALPHA2_NOT_FOUND (1) for phy 0, then its phy-1 copy.
            w.lock().events.push_back(reg_cc_event(1, 0, *b"DE"));
            w.lock().events.push_back(reg_cc_event(1, 1, *b"DE"));
            let _ = block(m.poll());
            (take_sent(&w), m.regd().alpha2)
        });
        ensure!(err == 0, "rejected country is not a latched failure");
        ensure!(
            sent.is_empty() && alpha2 == *b"US",
            "rejected country: regd kept, nothing sent"
        );
        // The same at registration: world regd, no latch.
        let mut bad = us_reg(false);
        bad.status_code = 1;
        let (alpha2, err, _) = latched(|| {
            new_mac(default_caps(), Some(&bad), FwCfg::default())
                .0
                .regd()
                .alpha2
        });
        ensure!(
            err == 0 && alpha2 == *b"00",
            "failed-status seed: world regd, not latched"
        );
        // Positive control: phy 2 on a single-pdev part (>= num_rxdma_per_pdev)
        // is Linux's WARN_ON fallback and stays a latched error.
        let mut phy2 = us_reg(false);
        phy2.phy_id = 2;
        let (_, err, detail) = latched(|| {
            new_mac(default_caps(), Some(&phy2), FwCfg::default())
                .0
                .regd()
                .alpha2
        });
        ensure!(
            err == step::REG_EVENT && detail == 0x102,
            "WARN_ON fallback latched"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_mac_reg_rejected_country_not_latched
);

/// REG-02 / A6: `ath11k_mac_register` (mac.c:10672-10678) sends the
/// SMBIOS country (`ab->new_alpha2`, core.c:1407-1424) with
/// WMI_SET_CURRENT_COUNTRY when `current_cc_support`, and keeps it as
/// `ar->alpha2`. On the 21ME the firmware answers with a failed-status
/// REG event (Linux's "Failed to set the requested Country regulatory
/// setting"): the BDF regd stays, nothing else happens.
fn smoke_ath11k_mac_smbios_country_at_registration() -> TestResult {
    run(|| {
        let us = us_reg(false);
        let ca = MacConfig::wcn6855().with_country(Some(*b"CA"));
        let ((first, rejected, regd, alpha2), err, _) = latched(|| {
            let (mut m, w) = new_mac_cfg(default_caps(), Some(&us), ca, FwCfg::default());
            let _ = block(m.poll());
            let first = take_sent(&w);
            w.lock().events.push_back(reg_cc_event(1, 0, *b"CA"));
            w.lock().events.push_back(reg_cc_event(1, 1, *b"CA"));
            let _ = block(m.poll());
            (first, take_sent(&w), m.regd().alpha2, m.config().alpha2)
        });
        ensure!(
            first == [set_current_country_cmd(PDEV, *b"CA\0")],
            "registration sends the SMBIOS country"
        );
        ensure!(
            rejected.is_empty() && regd == *b"US" && err == 0,
            "firmware rejection: BDF regd kept, nothing sent, not latched"
        );
        ensure!(alpha2 == Some(*b"CA"), "ar->alpha2 = new_alpha2");
        // Accepted instead: the reply is a new regd (intersected with the
        // default, reg.c:932-939) and a started pdev gets its channel list.
        let (mut m, w) = new_mac_cfg(default_caps(), Some(&us), ca, FwCfg::default());
        block(m.start()).unwrap();
        take_sent(&w);
        w.lock().events.push_back(reg_cc_event(0, 0, *b"CA"));
        let _ = block(m.poll());
        let sent = take_sent(&w);
        ensure!(
            sent.first() == Some(&set_current_country_cmd(PDEV, *b"CA\0")),
            "country sent first"
        );
        ensure!(
            m.regd().alpha2 == *b"CA" && sent[1..] == chan_list_cmds(&m)[..],
            "accepted country: new regd and channel list"
        );
        // Negative: no country, a zero first byte, no current_cc_support,
        // or a virtual vdev (slot 1) send nothing.
        let no_cc = MacConfig {
            current_cc_support: false,
            ..MacConfig::wcn6855()
        };
        for (mc, label) in [
            (MacConfig::wcn6855(), "no SMBIOS country"),
            (
                MacConfig::wcn6855().with_country(Some([0, b'A'])),
                "new_alpha2[0] == 0",
            ),
            (no_cc.with_country(Some(*b"CA")), "no current_cc_support"),
            (ca.with_vdev(1), "virtual vdev"),
        ] {
            let (mut m, w) = new_mac_cfg(default_caps(), Some(&us), mc, FwCfg::default());
            let _ = block(m.poll());
            if !take_sent(&w).is_empty() {
                return Err(label);
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_mac_smbios_country_at_registration
);

/// A17 / REG-03: a rebuilt MAC (firmware recovery, cold resume) re-sends
/// the current `ar->alpha2` when both bytes are set
/// (`ath11k_mac_op_reconfig_complete`, mac.c:9265-9267;
/// `ath11k_core_resume_default`, core.c:1322-1329) — the SMBIOS one, or
/// the one 11d learned since (`ath11k_update_11d`, core.c:2391-2414).
fn smoke_ath11k_mac_country_resent_after_rebuild() -> TestResult {
    run(|| {
        let us = us_reg(false);
        let ca = MacConfig::wcn6855().with_country(Some(*b"CA"));
        let (mut m, w) = new_mac_cfg(default_caps(), Some(&us), ca, FwCfg::default());
        let _ = block(m.poll());
        take_sent(&w);
        let (mut r, w2) = new_mac_cfg(default_caps(), Some(&us), m.config(), FwCfg::default());
        let _ = block(r.poll());
        ensure!(
            take_sent(&w2) == [set_current_country_cmd(PDEV, *b"CA\0")],
            "rebuild re-sends the SMBIOS country"
        );
        // 11d learns DE: the rebuild carries DE.
        let cc = u32::from_le_bytes([b'D', b'E', 0, 0]);
        w.lock().events.push_back(event(
            WMI_11D_NEW_COUNTRY_EVENTID,
            &[tlv(WMI_TAG_11D_NEW_COUNTRY_EVENT, &le(&[cc]))],
        ));
        let _ = block(m.poll());
        ensure!(
            take_sent(&w) == [set_current_country_cmd(PDEV, *b"DE\0")],
            "11d country sent"
        );
        ensure!(
            m.config().alpha2 == Some(*b"DE"),
            "ar->alpha2 = 11d country"
        );
        let (mut r, w3) = new_mac_cfg(default_caps(), Some(&us), m.config(), FwCfg::default());
        let _ = block(r.poll());
        ensure!(
            take_sent(&w3) == [set_current_country_cmd(PDEV, *b"DE\0")],
            "rebuild re-sends the 11d country"
        );
        // Negative: no country yet → no resend; a registration country
        // with a zero second byte is sent once (Linux tests only
        // new_alpha2[0]) but not re-sent (both bytes needed).
        let (m, _) = new_mac(default_caps(), Some(&us), FwCfg::default());
        ensure!(
            m.config().alpha2.is_none(),
            "no ar->alpha2, nothing to re-send"
        );
        let half = MacConfig::wcn6855().with_country(Some([b'U', 0]));
        let (mut m, w) = new_mac_cfg(default_caps(), Some(&us), half, FwCfg::default());
        let _ = block(m.poll());
        ensure!(
            take_sent(&w) == [set_current_country_cmd(PDEV, [b'U', 0, 0])],
            "new_alpha2[0] alone is enough at registration"
        );
        ensure!(
            m.config().alpha2.is_none(),
            "resume / reconfig need both bytes"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_mac_country_resent_after_rebuild
);

/// F-INIT-02: `ath11k_mac_op_start` ignores `__ath11k_set_antenna`'s
/// result (mac.c:6698). A TX chain-mask failure warns and skips the RX
/// mask (mac.c:6095-6101), an RX failure warns (6105-6111); the start
/// goes on with the channel list, LRO and idle PS, and nothing latches.
/// Every other pdev parameter failure still fails the start (`goto err`).
fn smoke_ath11k_mac_start_ignores_chain_mask_failure() -> TestResult {
    run(|| {
        let reg = us_reg(false);
        // TX fails (-ETIMEDOUT from a credit wait, say): RX not sent.
        let tx = pdev(WMI_PDEV_PARAM_TX_CHAIN_MASK, 3);
        let rx = pdev(WMI_PDEV_PARAM_RX_CHAIN_MASK, 3);
        let ((r, sent, exp), err, _) = latched(|| {
            let (mut m, w) = new_mac(default_caps(), Some(&reg), FwCfg::default());
            w.lock().send_fail.push((tx.clone(), errno::ETIMEDOUT));
            let r = block(m.start());
            let exp: Vec<WmiCmd> = exp_start(&m, &SEEDS)
                .into_iter()
                .filter(|c| *c != tx && *c != rx)
                .collect();
            (r, take_sent(&w), exp)
        });
        ensure!(
            r.is_ok() && err == 0,
            "TX chain mask failure: start goes on"
        );
        ensure!(
            same_cmds(&sent, &exp),
            "no RX chain mask after TX failed; rest of start unchanged"
        );
        // RX fails: TX was sent, start goes on.
        let ((r, sent, exp), err, _) = latched(|| {
            let (mut m, w) = new_mac(default_caps(), Some(&reg), FwCfg::default());
            w.lock().send_fail.push((rx.clone(), errno::ETIMEDOUT));
            let r = block(m.start());
            let exp: Vec<WmiCmd> = exp_start(&m, &SEEDS)
                .into_iter()
                .filter(|c| *c != rx)
                .collect();
            (r, take_sent(&w), exp)
        });
        ensure!(
            r.is_ok() && err == 0,
            "RX chain mask failure: start goes on"
        );
        ensure!(same_cmds(&sent, &exp), "TX sent, RX dropped");
        // Negative: MESH_MCAST_ENABLE (just before) still aborts.
        let (r, err, _) = latched(|| {
            let (mut m, w) = new_mac(default_caps(), Some(&reg), FwCfg::default());
            w.lock()
                .send_fail
                .push((pdev(WMI_PDEV_PARAM_MESH_MCAST_ENABLE, 1), errno::ETIMEDOUT));
            let r = block(m.start());
            (r, m.is_started())
        });
        ensure!(
            matches!(r, (Err(e), false) if e.errno == errno::ETIMEDOUT)
                && err == step::START_PDEV_PARAM,
            "other pdev params still fail the start"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_mac_start_ignores_chain_mask_failure
);

/// REG-08: WMI_11D_NEW_COUNTRY is pdev-wide and reaches every vdev MAC of
/// the radio; Linux's `ath11k_update_11d` sends SET_CURRENT_COUNTRY once
/// per radio (core.c:2393-2414), so only the root MAC (slot 0) sends,
/// while every MAC records `ar->alpha2`. On a multi-pdev part each MAC is
/// its own radio's root.
fn smoke_ath11k_mac_11d_country_sent_once_per_radio() -> TestResult {
    run(|| {
        let us = us_reg(false);
        let cc = u32::from_le_bytes([b'D', b'E', 0, 0]);
        let ev = event(
            WMI_11D_NEW_COUNTRY_EVENTID,
            &[tlv(WMI_TAG_11D_NEW_COUNTRY_EVENT, &le(&[cc]))],
        );
        let mut sends = Vec::new();
        for mc in [
            MacConfig::wcn6855(),
            MacConfig::wcn6855().with_vdev(1),
            MacConfig::wcn6855().with_vdev(2),
        ] {
            let (mut m, w) = new_mac_cfg(default_caps(), Some(&us), mc, FwCfg::default());
            w.lock().events.push_back(ev.clone());
            let _ = block(m.poll());
            ensure!(m.state_11d() == State11d::Idle, "every vdev MAC: 11d idle");
            ensure!(
                m.config().alpha2 == Some(*b"DE"),
                "every vdev MAC records ar->alpha2"
            );
            sends.push(take_sent(&w));
        }
        ensure!(
            sends[0] == [set_current_country_cmd(PDEV, *b"DE\0")],
            "root MAC sends the country"
        );
        ensure!(
            sends[1].is_empty() && sends[2].is_empty(),
            "virtual vdev MACs do not repeat it"
        );
        // Multi-pdev (IPQ8074-style): radio 1's MAC on slot 1 is a root.
        let multi = MacConfig::for_hw(super::hw::HwRev::Ipq8074, 1, false).with_vdev(1);
        let (mut m, w) = new_mac_cfg(default_caps(), Some(&us), multi, FwCfg::default());
        w.lock().events.push_back(ev);
        let _ = block(m.poll());
        ensure!(
            take_sent(&w) == [set_current_country_cmd(PDEV, *b"DE\0")],
            "each radio of a multi-pdev part sends its own"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_mac_11d_country_sent_once_per_radio
);

/// REG-07: `ath11k_regd_update_chan_list_work` (reg.c:798-842) holds a
/// regd-driven WMI_SCAN_CHAN_LIST while an 11d scan is not IDLE, for at
/// most ATH11K_SCAN_TIMEOUT_HZ (20 s, core.h:64), then forces 11d IDLE
/// and sends; the wiphy itself takes the regd at once
/// (`regulatory_set_wiphy_regd` in `ath11k_regd_update`). An 11d
/// completion (11D_NEW_COUNTRY) releases it early.
fn smoke_ath11k_mac_reg_chan_list_waits_for_11d() -> TestResult {
    run(|| {
        let us = us_reg(false);
        let no_list = |s: &[WmiCmd]| s.iter().all(|c| c.cmd_id != WMI_SCAN_CHAN_LIST_CMDID);
        let (mut m, w) = started_mac(default_caps(), Some(&us), FwCfg::default());
        ensure!(
            m.state_11d() == State11d::Preparing,
            "11D_OFFLOAD: 11d PREPARING after add_interface"
        );
        w.lock().events.push_back(reg_cc_event(0, 0, *b"DE"));
        let _ = block(m.poll());
        ensure!(
            m.regd().alpha2 == *b"DE",
            "wiphy takes the new regd at once"
        );
        ensure!(no_list(&take_sent(&w)), "no channel list while 11d runs");
        w.lock().now += ATH11K_SCAN_TIMEOUT_MS - 1;
        let _ = block(m.poll());
        ensure!(no_list(&take_sent(&w)), "still waiting just before 20 s");
        w.lock().now += 1;
        let _ = block(m.poll());
        ensure!(m.state_11d() == State11d::Idle, "timeout forces 11d IDLE");
        ensure!(
            take_sent(&w) == chan_list_cmds(&m),
            "channel list sent at the timeout"
        );
        // The 11d scan completing releases the list at once.
        let (mut m, w) = started_mac(default_caps(), Some(&us), FwCfg::default());
        w.lock().events.push_back(reg_cc_event(0, 0, *b"DE"));
        let _ = block(m.poll());
        ensure!(no_list(&take_sent(&w)), "waiting for 11d");
        let cc = u32::from_le_bytes([b'D', b'E', 0, 0]);
        w.lock().events.push_back(event(
            WMI_11D_NEW_COUNTRY_EVENTID,
            &[tlv(WMI_TAG_11D_NEW_COUNTRY_EVENT, &le(&[cc]))],
        ));
        let _ = block(m.poll());
        let mut exp = vec![set_current_country_cmd(PDEV, *b"DE\0")];
        exp.extend(chan_list_cmds(&m));
        ensure!(take_sent(&w) == exp, "11d completion: country, then list");
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_mac_reg_chan_list_waits_for_11d
);

/// Unused helper kept for symmetry with the wiphy type in signatures.
fn _wiphy_type(_: &Wiphy) {}

fn smoke_ath11k_entropy_failure_never_sends_nonce_or_authorizes() -> TestResult {
    run(|| {
        let reg = us_reg(false);
        let (mut fresh, w) = new_mac(default_caps(), Some(&reg), FwCfg::default());
        w.lock().rng_error = true;
        let error = block(fresh.start()).unwrap_err();
        ensure!(
            error.step == step::ENTROPY && error.detail == 0 && error.errno == errno::EIO,
            "start entropy error propagated"
        );
        ensure!(
            !take_sent(&w)
                .iter()
                .any(|c| c.cmd_id == WMI_LRO_CONFIG_CMDID),
            "partial entropy never programs LRO hash seed"
        );
        let (mut m, w) = scanned_mac(FwCfg {
            eapol: true,
            ..Default::default()
        });
        w.lock().rng_error = true;
        let error = block(m.connect(&wpa2_req())).unwrap_err();
        ensure!(
            error.step == step::ENTROPY && error.detail == 1 && error.errno == errno::EIO,
            "SNonce entropy error propagated through real connect"
        );
        let state = w.lock();
        ensure!(
            state.eth_tx.is_empty() && state.ap.ptk.is_none() && state.authorized != Some(true),
            "partly filled failed RNG emitted M2, derived PTK or opened controlled port"
        );
        ensure!(
            m.link().is_none(),
            "failed entropy tears down prepared station"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_entropy_failure_never_sends_nonce_or_authorizes
);
fn smoke_ath11k_sae_entropy_failure_precedes_commit() -> TestResult {
    run(|| {
        let rsne = [
            0x30, 0x1a, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 8,
            0xcc, 0, 0, 0, 0, 0x0f, 0xac, 6,
        ];
        let cfg = FwCfg {
            beacons: vec![(6, 50, beacon_sec(&BSSID, SSID, 6, Some(&rsne)))],
            sae: Some(SaeAp {
                password: b"entropy-test-pass".to_vec(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let (mut m, w) = started_mac(default_caps(), Some(&us_reg(false)), cfg);
        block(m.hw_scan(&[], &[2437], None, false)).unwrap();
        take_sent(&w);
        w.lock().mgmt.clear();
        w.lock().rng_error = true;
        let mut req = wpa2_req();
        req.security = SecurityConfig::Wpa3 {
            password: b"entropy-test-pass".to_vec(),
        };
        let error = block(m.connect(&req)).unwrap_err();
        ensure!(
            error.step == step::ENTROPY && error.detail == 4 && error.errno == errno::EIO,
            "SAE seed failure reported"
        );
        ensure!(
            !w.lock()
                .mgmt
                .iter()
                .any(|f| f.len() >= 30 && f[0] == 0xb0 && f[24..26] == [3, 0]),
            "failed RNG published a deterministic SAE commit"
        );
        ensure!(
            w.lock().authorized != Some(true) && m.link().is_none(),
            "failed SAE entropy retained associated/authorized state"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_sae_entropy_failure_precedes_commit
);

fn smoke_ath11k_rekey_entropy_failure_closes_port_without_reply() -> TestResult {
    run(|| {
        let (mut m, w) = scanned_mac(FwCfg {
            eapol: true,
            ..Default::default()
        });
        block(m.connect(&wpa2_req())).unwrap();
        let sent = w.lock().eth_tx.len();
        let calls = w.lock().rng_calls;
        w.lock().rng_error = true;
        // Invalid native EAPOL from the right AP must be dropped before a
        // request for entropy. Exhausting entropy cannot turn garbage into a
        // forced disconnect or emit a protocol response.
        w.lock()
            .eapol_rx
            .push_back(frame::eapol_eth(&OWN, &BSSID, &[2, 0, 0, 0]));
        ensure!(
            block(m.poll()).is_none(),
            "discarded EAPOL closed healthy link"
        );
        {
            let state = w.lock();
            ensure!(
                state.rng_calls == calls
                    && state.eth_tx.len() == sent
                    && state.authorized == Some(true),
                "discarded EAPOL consumed nonce entropy, replied or changed port"
            );
        }
        let mut message = KeyFrame::empty(16);
        message.key_information = 0x8a;
        message.key_length = 16;
        message.replay_counter = 7;
        message.key_nonce = [0x33; 32];
        w.lock()
            .eapol_rx
            .push_back(frame::eapol_eth(&OWN, &BSSID, &message.into_eapol()));
        w.lock().rng_error = true;
        let loss = block(m.poll());
        ensure!(
            matches!(
                loss,
                Some(LinkLoss::Supplicant {
                    step: step::ENTROPY,
                    detail: 2,
                    ..
                })
            ),
            "rekey entropy failure reaches retained MAC link-loss path"
        );
        {
            let state = w.lock();
            ensure!(
                state.eth_tx.len() == sent && state.authorized == Some(false),
                "failed rekey RNG emitted reply or left data port authorized"
            );
        }
        ensure!(
            m.link().is_none(),
            "rekey entropy failure detached station state"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_rekey_entropy_failure_closes_port_without_reply
);

// ── Debugfs-class firmware diagnostics (TWT dialogs, radar) ─────────

/// A beaconing 5180 MHz AP on a radio that advertises the AP TWT service,
/// started with hostapd's `twt_responder` so ath11k's `BSS_CHANGED_TWT`
/// enabled the pdev TWT engine.
fn twt_ap_mac(twt_responder: bool) -> Result<(TestMac, Shared), &'static str> {
    let c = caps(
        false,
        &[
            WMI_TLV_SERVICE_SPOOF_MAC_SUPPORT,
            WMI_TLV_SERVICE_11D_OFFLOAD,
            WMI_TLV_SERVICE_AP_TWT,
        ],
    );
    let (mut m, w) = new_mac(c, Some(&us_reg(false)), FwCfg::default());
    block(m.start()).map_err(|_| "start")?;
    block(m.add_ap_interface()).map_err(|_| "add AP interface")?;
    let mut head = vec![0x80, 0, 0, 0];
    head.extend_from_slice(&[255; 6]);
    head.extend_from_slice(&OWN);
    head.extend_from_slice(&OWN);
    head.extend_from_slice(&[0; 10]);
    head.extend_from_slice(&100u16.to_le_bytes());
    head.extend_from_slice(&1u16.to_le_bytes());
    head.extend_from_slice(&[
        0, 3, b'a', b'p', b'1', 1, 8, 0x8c, 18, 0x98, 36, 0xb0, 72, 96, 108,
    ]);
    let cfg = narf_wireless::ApConfig {
        ssid: b"ap1".to_vec(),
        beacon_head: head,
        beacon_tail: vec![],
        probe_resp: None,
        beacon_interval: 100,
        dtim_period: 1,
        frequency_mhz: 5180,
        channel_width: 0,
        center_freq1_mhz: None,
        center_freq2_mhz: None,
        hidden_ssid: 0,
        privacy: false,
        mbssid: None,
        mbssid_elems: vec![],
        ema_rnr_elems: vec![],
        fils_discovery: None,
        unsol_bcast_probe_resp: None,
        ftm_responder: None,
        twt_responder,
        he_obss_pd: None,
        he_bss_color: None,
    };
    block(m.start_ap(cfg, MbssidParams::standalone(), None)).map_err(|_| "start AP")?;
    Ok((m, w))
}

fn smoke_ath11k_mac_twt_dialog_control() -> TestResult {
    run(|| {
        const PEER: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        // Without the TWT engine the debugfs writes are -EOPNOTSUPP.
        let (mut m, w) = twt_ap_mac(false)?;
        take_sent(&w);
        ensure!(
            block(m.twt_del_dialog(PEER, 1)) == Err(mac::errno::EOPNOTSUPP),
            "TWT engine off refuses"
        );
        ensure!(take_sent(&w).is_empty(), "nothing sent while refused");

        let (mut m, w) = twt_ap_mac(true)?;
        ensure!(
            w.lock()
                .sent
                .contains(&twt_enable_cmd(PDEV, &TwtEnableParams::default())),
            "START_AP twt_responder enabled the pdev engine"
        );
        take_sent(&w);
        // AP: add is sent as-is (no station re-arm); vdev_id is forced to
        // this vif's; the flag bits sit above the u8 TWT setup command.
        let p = TwtAddDialogParams {
            vdev_id: 7,
            peer_macaddr: PEER,
            dialog_id: 3,
            wake_intvl_us: 102_400,
            wake_intvl_mantis: 100,
            wake_dura_us: 8_192,
            sp_offset_us: 0,
            twt_cmd: 1, // SUGGEST_TWT
            flag_trigger: true,
            flag_protection: true,
            ..Default::default()
        };
        ensure!(block(m.twt_add_dialog(p)).is_ok(), "add dialog");
        let sent = take_sent(&w);
        ensure!(sent.len() == 1, "one add command");
        // struct wmi_twt_add_dialog_params_cmd, from Linux wmi.h.
        let mw = mac_words(&PEER);
        let want = le(&[
            ((WMI_TAG_TWT_ADD_DIALOG_CMD as u32) << 16) | 36,
            0, // this AP's vdev
            mw[0],
            mw[1],
            3,
            102_400,
            100,
            8_192,
            0,
            1 | 1 << 9 | 1 << 11,
        ]);
        ensure!(
            sent[0].cmd_id == WMI_TWT_ADD_DIALOG_CMDID && sent[0].buf == want,
            "add dialog bytes"
        );
        ensure!(block(m.twt_pause_dialog(PEER, 3)).is_ok(), "pause");
        ensure!(
            block(m.twt_resume_dialog(PEER, 3, 2048, 1)).is_ok(),
            "resume"
        );
        ensure!(block(m.twt_del_dialog(PEER, 3)).is_ok(), "delete");
        let sent = take_sent(&w);
        ensure!(
            sent == [
                twt_pause_dialog_cmd(0, &PEER, 3),
                twt_resume_dialog_cmd(0, &PEER, 3, 2048, 1),
                twt_del_dialog_cmd(0, &PEER, 3),
            ],
            "pause / resume / delete without a station re-arm"
        );
        ensure!(
            sent[0].buf
                == le(&[
                    ((WMI_TAG_TWT_PAUSE_DIALOG_CMD as u32) << 16) | 16,
                    0,
                    mw[0],
                    mw[1],
                    3,
                ])
                && sent[1].buf
                    == le(&[
                        ((WMI_TAG_TWT_RESUME_DIALOG_CMD as u32) << 16) | 24,
                        0,
                        mw[0],
                        mw[1],
                        3,
                        2048,
                        1,
                    ]),
            "pause / resume dialog bytes"
        );
        // The completion event: a failure status is retained for the vif.
        w.lock().events.push_back(event(
            WMI_TWT_ADD_DIALOG_EVENTID,
            &[tlv(
                WMI_TAG_TWT_ADD_DIALOG_COMPLETE_EVENT,
                &le(&[0, mw[0], mw[1], 3, twt_add_status::USED_DIALOG_ID]),
            )],
        ));
        // Another vdev's completion is not this vif's.
        w.lock().events.push_back(event(
            WMI_TWT_ADD_DIALOG_EVENTID,
            &[tlv(
                WMI_TAG_TWT_ADD_DIALOG_COMPLETE_EVENT,
                &le(&[1, mw[0], mw[1], 4, 0]),
            )],
        ));
        let _ = block(m.poll());
        let got = m.take_twt_add_dialog_events();
        ensure!(
            got == [TwtAddDialogEvent {
                vdev_id: 0,
                peer_macaddr: PEER,
                dialog_id: 3,
                status: twt_add_status::USED_DIALOG_ID,
            }],
            "add-dialog completion retained per vif"
        );
        ensure!(
            twt_add_dialog_status_str(twt_add_status::USED_DIALOG_ID) == "dialog id in use"
                && twt_add_dialog_status_str(42) == "unknown error",
            "Linux status strings"
        );
        // A missing TLV is an error (the policy table's tb[] lookup).
        ensure!(decode_twt_add_dialog_event(&[]).is_err(), "missing TLV");
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_mac_twt_dialog_control
);

fn smoke_ath11k_mac_radar_diagnostics() -> TestResult {
    run(|| {
        // No started AP vdev: ath11k_wmi_simulate_radar is -EINVAL.
        let (mut s, sw) = started_mac(default_caps(), Some(&us_reg(false)), FwCfg::default());
        ensure!(
            block(s.simulate_radar()) == Err(mac::errno::EINVAL),
            "simulate radar needs a started AP"
        );
        ensure!(take_sent(&sw).is_empty(), "nothing sent");

        let (mut m, w) = twt_ap_mac(false)?;
        take_sent(&w);
        ensure!(block(m.simulate_radar()).is_ok(), "simulate radar");
        let sent = take_sent(&w);
        // struct wmi_unit_test_cmd + WMI_TAG_ARRAY_UINT32 of DFS args.
        let want = le(&[
            ((WMI_TAG_UNIT_TEST_CMD as u32) << 16) | 16,
            0,    // vdev
            0x2b, // DFS_UNIT_TEST_MODULE
            3,    // DFS_MAX_TEST_ARGS
            0xAA, // DFS_UNIT_TEST_TOKEN
            ((WMI_TAG_ARRAY_UINT32 as u32) << 16) | 12,
            0,    // DFS_TEST_CMDID
            PDEV, // DFS_TEST_PDEV_ID
            0,    // DFS_TEST_RADAR_PARAM
        ]);
        ensure!(
            sent.len() == 1 && sent[0].cmd_id == WMI_UNIT_TEST_CMDID && sent[0].buf == want,
            "unit test command bytes"
        );

        // RadarDiagnostics: the runtime's per-report record.
        let ev = DfsRadarDetected {
            pdev_id: PDEV,
            detection_mode: 1,
            chan_freq: 5180,
            chan_width: 20,
            detector_id: 0,
            segment_id: 0,
            timestamp: 1234,
            is_chirp: true,
            freq_offset: -5,
            sidx: 17,
        };
        let mut d = diag::RadarDiagnostics::default();
        ensure!(d.record(&ev, Some(PDEV)), "acted on");
        ensure!(
            !d.record(&DfsRadarDetected { pdev_id: 3, ..ev }, Some(PDEV)),
            "invalid pdev"
        );
        ensure!(!d.record(&ev, None), "no radio yet");
        d.block_radar_events = true;
        ensure!(!d.record(&ev, Some(PDEV)), "blocked");
        ensure!(
            d.detected == 1 && d.invalid_pdev == 2 && d.ignored == 1 && d.last == Some(ev),
            "counts + latest detector report"
        );

        // The radar event moves the AP channel to NOP unless the radio
        // blocks radar events.
        let radar_ev = event(
            WMI_PDEV_DFS_RADAR_DETECTION_EVENTID,
            &[tlv(
                WMI_TAG_PDEV_DFS_RADAR_DETECTION_EVENT,
                &le(&[PDEV, 1, 5180, 20, 0, 0, 1234, 1, (-5i32) as u32, 17]),
            )],
        );
        ensure!(
            decode_dfs_radar_detected(&radar_ev[4..]) == Ok(ev),
            "detector fields decoded"
        );
        w.lock().radar_blocked = true;
        w.lock().events.push_back(radar_ev.clone());
        let _ = block(m.poll());
        ensure!(
            m.take_dfs_events().is_empty(),
            "blocked: no cfg80211 radar event"
        );
        w.lock().radar_blocked = false;
        w.lock().events.push_back(radar_ev);
        let _ = block(m.poll());
        ensure!(
            m.take_dfs_events().iter().any(|e| e.event == 0),
            "unblocked: NL80211_RADAR_DETECTED"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_mac_radar_diagnostics
);

fn smoke_ath11k_mac_bitrate_mask_ranges() -> TestResult {
    run(|| {
        use narf_wireless::TxBitrateBand;
        let vht = |m: [u16; 8]| TxBitrateBand {
            vht_mcs: Some(m),
            ..Default::default()
        };
        let he = |m: [u16; 8]| TxBitrateBand {
            he_mcs: Some(m),
            ..Default::default()
        };
        let one = |v: u16| [v, 0, 0, 0, 0, 0, 0, 0];
        // ath11k_mac_vht_mcs_range_present: 0-7 / 0-8 / 0-9 per NSS.
        for ok in [0x00ff, 0x01ff, 0x03ff] {
            ensure!(
                peer::validate_tx_bitrate_band(&vht(one(ok))).is_ok(),
                "VHT range"
            );
        }
        // ath11k_mac_he_mcs_range_present: 0-7 / 0-9 / 0-11 only.
        for ok in [0x00ff, 0x03ff, 0x0fff] {
            ensure!(
                peer::validate_tx_bitrate_band(&he(one(ok))).is_ok(),
                "HE range"
            );
        }
        // HE has no 0-8 / 0-10 MCS-map encoding: Linux refuses both.
        for bad in [0x01ff, 0x07ff] {
            ensure!(
                peer::validate_tx_bitrate_band(&he(one(bad))).is_err(),
                "HE 0-8 / 0-10"
            );
        }
        // Non-contiguous multi-rate sets need the RATEMASK command Linux
        // never sends: -EINVAL.
        ensure!(
            peer::validate_tx_bitrate_band(&vht(one(0x0005))).is_err(),
            "VHT MCS 0+2"
        );
        ensure!(
            peer::validate_tx_bitrate_band(&he(one(0x0300))).is_err(),
            "HE MCS 8+9"
        );
        // A single rate is the peer fixed-rate path, accepted.
        ensure!(
            peer::validate_tx_bitrate_band(&vht(one(0x0010))).is_ok(),
            "single VHT"
        );
        ensure!(
            peer::validate_tx_bitrate_band(&he(one(0x0800))).is_ok(),
            "single HE"
        );
        ensure!(
            peer::vht_mcs_range_present(&[0x03ff, 0x01ff, 0, 0, 0, 0, 0, 0])
                && !peer::he_mcs_range_present(&[0x03ff, 0x01ff, 0, 0, 0, 0, 0, 0]),
            "per-NSS range predicates"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_mac_bitrate_mask_ranges
);

#[path = "mac_sec_tests.rs"]
mod sec;
