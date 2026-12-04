// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! FTM initiator (`mvm/ftm-initiator.c`) for the families Linux drives
//! with mvm: AX200/AX201 (API77) and AX210 (API89). `iwl_mvm_pmsr_capa`
//! is advertised with `IWL_UCODE_TLV_CAPA_FTM_CALIBRATED`; Linux's mld
//! op mode (Bz/Sc) carries an FTM initiator but sets no
//! `wiphy->pmsr_capa`, so cfg80211 refuses PEER_MEASUREMENT_START there
//! and so does NARF.
//!
//! Firmware: TOF_RANGE_REQ_CMD (LOCATION_GROUP 0x8, 0x0) versions 7, 8,
//! 9/10, 11, 12, 13 and 14/15 (`IWL_UCODE_TLV_API_FTM_NEW_RANGE_REQ`),
//! TOF_RANGE_ABORT_CMD (0x2), TOF_RANGE_RESPONSE_NOTIF (0xff) versions
//! 6..9 and TOF_LC_NOTIF (0xfc). The pre-NEW_RANGE_REQ v5 layout (7000/
//! 8000/9000 firmware) is refused. PASN/secure ranging entries exist only
//! through Linux's debugfs/vendor paths, so no SECURED target is built;
//! RTT smoothing is compiled out in Linux (`IWL_MVM_FTM_INITIATOR_ENABLE_SMOOTH`).
use super::runtime::{Hardware, Packet};
use alloc::vec::Vec;
use narf_lib::sync::IrqSafeSpinLock;
use narf_wireless::pmsr::{
    self, Capabilities, FtmCapabilities, Peer, PmsrResult, Request, FAILURE_NO_RESPONSE,
    FAILURE_PEER_BUSY, FAILURE_UNSPECIFIED, STATUS_FAILURE, STATUS_SUCCESS, STATUS_TIMEOUT,
};

pub(in crate::iwlwifi) const LOCATION_GROUP: u8 = 0x08;
pub(in crate::iwlwifi) const TOF_RANGE_REQ_CMD: u8 = 0x00;
pub(in crate::iwlwifi) const TOF_RANGE_ABORT_CMD: u8 = 0x02;
const TOF_LC_NOTIF: u8 = 0xfc;
const TOF_RANGE_RESPONSE_NOTIF: u8 = 0xff;
/// `IWL_UCODE_TLV_CAPA_FTM_CALIBRATED`, `IWL_UCODE_TLV_API_FTM_NEW_RANGE_REQ`,
/// `IWL_UCODE_TLV_API_FTM_RTT_ACCURACY`.
const CAPA_FTM_CALIBRATED: usize = 47;
const API_FTM_NEW_RANGE_REQ: usize = 49;
const API_FTM_RTT_ACCURACY: usize = 54;
pub(in crate::iwlwifi) const EIO: i32 = 5;
pub(in crate::iwlwifi) const EBUSY: i32 = 16;
pub(in crate::iwlwifi) const EINVAL: i32 = 22;
pub(in crate::iwlwifi) const ENETDOWN: i32 = 100;
pub(in crate::iwlwifi) const EOPNOTSUPP: i32 = narf_wireless::EOPNOTSUPP;
/// `IWL_TOF_MAX_APS`.
const MAX_APS: usize = 5;
/// `IWL_INVALID_STA`.
const INVALID_STA: u8 = 0xff;

// enum iwl_tof_initiator_flags.
const INITIATOR_MACADDR_RANDOM: u32 = 1 << 7;
const INITIATOR_NON_ASAP_SUPPORT: u32 = 1 << 20;
// enum iwl_initiator_ap_flags.
const AP_ASAP: u32 = 1 << 1;
const AP_LCI_REQUEST: u32 = 1 << 2;
const AP_CIVIC_REQUEST: u32 = 1 << 3;
const AP_DYN_ACK: u32 = 1 << 4;
const AP_NON_TB: u32 = 1 << 9;
const AP_TB: u32 = 1 << 10;
const AP_LMR_FEEDBACK: u32 = 1 << 12;
const AP_PMF: u32 = 1 << 14;
// mvm/constants.h.
const R2I_MAX_REP: u8 = 7;
const I2R_MAX_REP: u8 = 7;
const R2I_MAX_STS: u8 = 1;
/// `IWL_MVM_FTM_I2R_MAX_STS > 1 ? 1 : IWL_MVM_FTM_I2R_MAX_STS`.
const I2R_MAX_STS: u8 = 1;
const R2I_MAX_TOTAL_LTF: u8 = 3;
const I2R_MAX_TOTAL_LTF: u8 = 3;
const NON_TB_MIN_TIME_BETWEEN_MSR: u16 = 7;
const NON_TB_MAX_TIME_BETWEEN_MSR: u16 = 1000;
/// `IWL_LOCATION_MAX_STS_POS`, `IWL_LOCATION_TOTAL_LTF_POS`.
const MAX_STS_POS: u8 = 3;
const TOTAL_LTF_POS: u8 = 6;

/// The TOF_RANGE_REQ_CMD layout `iwl_mvm_ftm_start` selects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::iwlwifi) enum Layout {
    V7,
    V8,
    V9,
    V11,
    V12,
    V13,
    V14,
}

impl Layout {
    /// (header length, AP entry length).
    fn geometry(self) -> (usize, usize) {
        match self {
            Layout::V7 => (36, 24),
            Layout::V8 => (36, 84),
            Layout::V9 => (32, 96),
            Layout::V11 => (32, 108),
            Layout::V12 => (32, 112),
            Layout::V13 => (32, 116),
            Layout::V14 => (32, 112),
        }
    }
}

/// The firmware facts the initiator is gated on.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(in crate::iwlwifi) struct Firmware {
    pub calibrated: bool,
    pub new_range_req: bool,
    pub rtt_accuracy: bool,
    /// `iwl_fw_lookup_cmd_ver(LOCATION_GROUP, TOF_RANGE_REQ_CMD)`.
    pub request_version: Option<u8>,
    /// `iwl_fw_lookup_notif_ver(LOCATION_GROUP, TOF_RANGE_RESPONSE_NOTIF)`.
    pub response_version: Option<u8>,
}

impl Firmware {
    pub(in crate::iwlwifi) fn of(hw: &Hardware) -> Self {
        Self {
            calibrated: hw.firmware_capa(CAPA_FTM_CALIBRATED),
            new_range_req: hw.firmware_api(API_FTM_NEW_RANGE_REQ),
            rtt_accuracy: hw.firmware_api(API_FTM_RTT_ACCURACY),
            request_version: hw.version(LOCATION_GROUP, TOF_RANGE_REQ_CMD).map(|v| v.0),
            response_version: hw
                .version(LOCATION_GROUP, TOF_RANGE_RESPONSE_NOTIF)
                .map(|v| v.1),
        }
    }

    /// `iwl_mvm_ftm_start`'s version switch. An absent version is
    /// IWL_FW_CMD_VER_UNKNOWN, which Linux sends as v7; any other version
    /// Linux has no layout for is refused here.
    pub(in crate::iwlwifi) fn layout(&self) -> Option<Layout> {
        if !self.new_range_req {
            return None; // the v5 (old API) layout is not carried
        }
        Some(match self.request_version {
            None | Some(7) => Layout::V7,
            Some(8) => Layout::V8,
            Some(9 | 10) => Layout::V9,
            Some(11) => Layout::V11,
            Some(12) => Layout::V12,
            Some(13) => Layout::V13,
            Some(14 | 15) => Layout::V14,
            Some(_) => return None,
        })
    }

    /// `iwl_mvm_ftm_get_range_resp_ver` (op mode init refuses > 9).
    fn response(&self) -> Option<u8> {
        if !self.new_range_req {
            return None;
        }
        let advertised = self.response_version.unwrap_or(5);
        match advertised {
            8 | 9 => Some(advertised),
            10.. => None,
            _ if self.rtt_accuracy => Some(7),
            _ => Some(6),
        }
    }

    /// `iwl_mvm_pmsr_capa`, set with `IWL_UCODE_TLV_CAPA_FTM_CALIBRATED`.
    pub(in crate::iwlwifi) fn capabilities(&self) -> Option<Capabilities> {
        if !self.calibrated || self.layout().is_none() || self.response().is_none() {
            return None;
        }
        Some(Capabilities {
            max_peers: MAX_APS as u32,
            report_ap_tsf: true,
            randomize_mac_addr: true,
            ftm: FtmCapabilities {
                asap: true,
                non_asap: true,
                request_lci: true,
                request_civicloc: true,
                trigger_based: true,
                non_trigger_based: true,
                max_bursts_exponent: -1,
                max_ftms_per_burst: 0,
                bandwidths: 1 << pmsr::WIDTH_20_NOHT
                    | 1 << pmsr::WIDTH_20
                    | 1 << pmsr::WIDTH_40
                    | 1 << pmsr::WIDTH_80
                    | 1 << pmsr::WIDTH_160,
                preambles: 1 << pmsr::PREAMBLE_LEGACY
                    | 1 << pmsr::PREAMBLE_HT
                    | 1 << pmsr::PREAMBLE_VHT
                    | 1 << pmsr::PREAMBLE_HE,
            },
        })
    }
}

/// The association `iwl_mvm_ftm_cmd_common` / `iwl_mvm_ftm_set_sta` read
/// (`vif->cfg.assoc`, `bss_conf.bssid`, `mvmvif->id`, the AP station).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::iwlwifi) struct Association {
    pub bssid: [u8; 6],
    pub mac_id: u32,
    pub ap_sta_id: u8,
    pub mfp: bool,
}

fn put16(out: &mut [u8], at: usize, value: u16) {
    out[at..at + 2].copy_from_slice(&value.to_le_bytes());
}
fn put32(out: &mut [u8], at: usize, value: u32) {
    out[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

/// `iwl_mvm_get_ctrl_pos`.
fn ctrl_pos(peer: &Peer) -> u8 {
    let offset = peer.chandef.center_freq as i32 - peer.chandef.center_freq1 as i32;
    if offset == 0 {
        return 0;
    }
    let index = ((offset.unsigned_abs() - 10) / 20) as u8;
    (index & 0x3) | ((index & 0x4) << 1) | if offset > 0 { 0x4 } else { 0 }
}

/// `iwl_mvm_ftm_target_chandef_v1` (TOF bandwidth enum) / `_v2`
/// (format | bandwidth << 4): (channel, bandwidth byte, ctrl position).
fn target_chandef(peer: &Peer, v2: bool, version: Option<u8>) -> Result<(u8, u8, u8), i32> {
    let width = peer.chandef.width;
    let bandwidth = if v2 {
        // (IWL_LOCATION_FRAME_FORMAT_*, IWL_LOCATION_BW_*)
        let (format, bw) = match width {
            pmsr::WIDTH_20_NOHT => (0, 0),
            pmsr::WIDTH_20 => (1, 0),
            pmsr::WIDTH_40 => (1, 1),
            pmsr::WIDTH_80 => (2, 2),
            pmsr::WIDTH_160 if version.is_some_and(|v| v >= 13) => (3, 3),
            _ => return Err(EINVAL),
        };
        let mut byte = format | bw << 4;
        // Non-EDCA ranging uses the HE preamble (ORed into the format).
        if peer.ftm.trigger_based || peer.ftm.non_trigger_based {
            byte |= 3;
        }
        byte
    } else {
        // IWL_TOF_BW_20_LEGACY / _20_HT / _40 / _80.
        match width {
            pmsr::WIDTH_20_NOHT => 0,
            pmsr::WIDTH_20 => 1,
            pmsr::WIDTH_40 => 2,
            pmsr::WIDTH_80 => 3,
            _ => return Err(EINVAL),
        }
    };
    let position = if width > pmsr::WIDTH_20 {
        ctrl_pos(peer)
    } else {
        0
    };
    Ok((peer.chandef.channel(), bandwidth, position))
}

/// `iwl_mvm_ftm_set_target_flags` (DYN_ACK always; the MAX_LIKE
/// algorithm sets neither ALGO_LR nor ALGO_FFT).
fn target_flags(peer: &Peer) -> u32 {
    let ftm = &peer.ftm;
    let mut flags = AP_DYN_ACK;
    if ftm.asap {
        flags |= AP_ASAP;
    }
    if ftm.request_lci {
        flags |= AP_LCI_REQUEST;
    }
    if ftm.request_civicloc {
        flags |= AP_CIVIC_REQUEST;
    }
    if ftm.trigger_based {
        flags |= AP_TB;
    } else if ftm.non_trigger_based {
        flags |= AP_NON_TB;
    }
    if (ftm.trigger_based || ftm.non_trigger_based) && ftm.lmr_feedback {
        flags |= AP_LMR_FEEDBACK;
    }
    flags
}

/// `iwl_mvm_ftm_set_sta`: the AP station when the peer is the associated
/// BSS (PMF for non-EDCA ranging with an MFP station). A peer that is not
/// the BSS gets IWL_INVALID_STA; Linux leaves that field of its stack
/// command unwritten.
fn target_sta(peer: &Peer, assoc: Option<&Association>, flags: &mut u32) -> u8 {
    match assoc {
        Some(assoc) if assoc.bssid == peer.addr => {
            if assoc.mfp && (peer.ftm.trigger_based || peer.ftm.non_trigger_based) {
                *flags |= AP_PMF;
            }
            assoc.ap_sta_id
        }
        _ => INVALID_STA,
    }
}

/// `iwl_mvm_phy_band_from_nl80211`: PHY_BAND_24 1, _5 0, _6 2.
fn phy_band(peer: &Peer) -> u8 {
    match peer.chandef.band() {
        pmsr::BAND_2GHZ => 1,
        pmsr::BAND_6GHZ => 2,
        _ => 0,
    }
}

/// One AP entry (`iwl_mvm_ftm_put_target_v3/_v4`, `iwl_mvm_ftm_put_target`
/// and its v7/v8 wrappers, `iwl_mvm_ftm_start_v13`'s additions,
/// `iwl_mvm_ftm_put_target_v10`).
fn put_target(
    out: &mut [u8],
    layout: Layout,
    version: Option<u8>,
    peer: &Peer,
    assoc: Option<&Association>,
) -> Result<(), i32> {
    let mut flags = target_flags(peer);
    if layout == Layout::V14 {
        let (channel, format_bw, position) = target_chandef(peer, true, version)?;
        out[4] = phy_band(peer);
        out[5] = channel;
        out[6] = format_bw;
        out[7] = position;
        out[8..14].copy_from_slice(&peer.addr);
        out[16] = peer.ftm.ftms_per_burst;
        out[17] = peer.ftm.num_bursts_exp;
        out[18] = target_sta(peer, assoc, &mut flags);
        put16(out, 94, 100); // beacon_interval: unknown, the common 100 TU
        out[108] = R2I_MAX_REP | R2I_MAX_STS << MAX_STS_POS | R2I_MAX_TOTAL_LTF << TOTAL_LTF_POS;
        out[109] = I2R_MAX_REP | I2R_MAX_STS << MAX_STS_POS | I2R_MAX_TOTAL_LTF << TOTAL_LTF_POS;
        let (min_time, period) = if peer.ftm.non_trigger_based {
            (NON_TB_MIN_TIME_BETWEEN_MSR, NON_TB_MAX_TIME_BETWEEN_MSR)
        } else {
            (0, peer.ftm.burst_period)
        };
        put16(out, 14, period);
        put16(out, 110, min_time);
        put32(out, 0, flags);
        return Ok(());
    }
    let (channel, bandwidth, position) = target_chandef(peer, layout != Layout::V7, version)?;
    out[4] = channel;
    out[5] = bandwidth;
    out[6] = position;
    out[7] = peer.ftm.ftmr_retries;
    out[8..14].copy_from_slice(&peer.addr);
    put16(out, 14, peer.ftm.burst_period);
    out[16] = peer.ftm.ftms_per_burst;
    out[17] = peer.ftm.num_bursts_exp;
    if matches!(layout, Layout::V7 | Layout::V8) {
        put32(out, 0, flags);
        return Ok(());
    }
    out[18] = target_sta(peer, assoc, &mut flags);
    put16(out, 94, 100);
    if matches!(layout, Layout::V12 | Layout::V13) {
        // iwl_mvm_ftm_set_ndp_params.
        out[108] = R2I_MAX_REP | R2I_MAX_STS << MAX_STS_POS;
        out[109] = I2R_MAX_REP | I2R_MAX_STS << MAX_STS_POS;
        out[110] = R2I_MAX_TOTAL_LTF;
        out[111] = I2R_MAX_TOTAL_LTF;
    }
    if layout == Layout::V13 {
        if peer.ftm.trigger_based || peer.ftm.non_trigger_based {
            out[112] = peer.ftm.bss_color;
        }
        out[113] = phy_band(peer);
        if peer.ftm.non_trigger_based {
            put16(out, 114, NON_TB_MIN_TIME_BETWEEN_MSR);
            put16(out, 14, NON_TB_MAX_TIME_BETWEEN_MSR);
        }
    }
    put32(out, 0, flags);
    Ok(())
}

/// TOF_RANGE_REQ_CMD for `request` (`iwl_mvm_ftm_cmd_common` and the
/// version's AP entries). `request_id` is the cookie's low byte.
pub(in crate::iwlwifi) fn range_request(
    fw: &Firmware,
    request: &Request,
    assoc: Option<&Association>,
) -> Result<Vec<u8>, i32> {
    let layout = fw.layout().ok_or(EOPNOTSUPP)?;
    if request.peers.is_empty() || request.peers.len() > MAX_APS {
        return Err(EINVAL);
    }
    let (header, entry) = layout.geometry();
    let mut out = alloc::vec![0u8; header + MAX_APS * entry];
    put32(
        &mut out,
        0,
        INITIATOR_MACADDR_RANDOM | INITIATOR_NON_ASAP_SUPPORT,
    );
    out[4] = request.cookie as u8;
    out[5] = request.peers.len() as u8;
    out[6..12].copy_from_slice(&assoc.map_or([0xff; 6], |assoc| assoc.bssid));
    for (index, keep) in request.mac_addr_mask.iter().enumerate() {
        out[12 + index] = !keep;
    }
    out[18..24].copy_from_slice(&request.mac_addr);
    // A large value for "no timeout", short of the firmware maximum.
    put32(
        &mut out,
        24,
        if request.timeout_ms != 0 {
            request.timeout_ms
        } else {
            0xfffff
        },
    );
    // The AP's TSF is only relevant while associated.
    let tsf_mac = match assoc {
        Some(assoc) if request.peers.iter().any(|peer| peer.report_ap_tsf) => assoc.mac_id,
        _ => 0xff,
    };
    put32(&mut out, 28, tsf_mac);
    for (index, peer) in request.peers.iter().enumerate() {
        let at = header + index * entry;
        put_target(
            &mut out[at..at + entry],
            layout,
            fw.request_version,
            peer,
            assoc,
        )?;
    }
    Ok(out)
}

/// `iwl_mvm_ftm_send_cmd`: the `iwl_cmd_response` status
/// (`iwl_ftm_range_request_status_to_err`).
pub(in crate::iwlwifi) fn command_status(payload: &[u8]) -> Result<(), i32> {
    let status: [u8; 4] = payload.try_into().map_err(|_| EIO)?;
    match u32::from_le_bytes(status) {
        0 => Ok(()),
        1 => Err(EBUSY),
        _ => Err(EIO),
    }
}

/// `struct iwl_tof_range_abort_cmd`.
pub(in crate::iwlwifi) fn abort_command(request_id: u8) -> [u8; 4] {
    [request_id, 0, 0, 0]
}

/// `iwl_mvm_ftm_get_host_time`: the boottime of a GP2 (µs) timestamp,
/// given a (GP2, boottime ns) sample taken now.
pub(in crate::iwlwifi) fn host_time(timestamp: u32, now: (u32, u64)) -> u64 {
    let diff = now.0.wrapping_sub(timestamp);
    now.1.wrapping_sub(u64::from(diff) * 1000)
}

/// One `iwl_mvm_loc_entry`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Location {
    addr: [u8; 6],
    lci: Vec<u8>,
    civic: Vec<u8>,
}

/// `mvm->ftm_initiator`: the one active request.
#[derive(Debug)]
struct Active {
    cookie: u64,
    peers: Vec<[u8; 6]>,
    responses: [i32; MAX_APS],
    locations: Vec<Location>,
}

/// A report for cfg80211, flushed outside the driver's state owner.
// Keep a single allocation for the report batch; boxing Result would
// require an additional allocation for each measurement report.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::iwlwifi) enum Event {
    Result(u64, PmsrResult),
    Complete(u64),
}

#[derive(Debug, Default)]
struct Inner {
    active: Option<Active>,
    events: Vec<Event>,
}

/// The initiator state a device owns (`mvm->ftm_initiator`).
pub(in crate::iwlwifi) struct Initiator {
    inner: IrqSafeSpinLock<Inner>,
}

/// `cfg80211_find_ie_match(WLAN_EID_MEASURE_REPORT, .., &type, 1, 4)`:
/// the body of the first Measurement Report element of `kind`.
fn measurement_report(mut ies: &[u8], kind: u8) -> Option<&[u8]> {
    while ies.len() >= 2 {
        let len = ies[1] as usize;
        let body = ies.get(2..2 + len)?;
        if ies[0] == 39 && len >= 3 && body[2] == kind {
            return Some(body);
        }
        ies = &ies[2 + len..];
    }
    None
}

impl Initiator {
    pub(in crate::iwlwifi) fn new() -> Self {
        Self {
            inner: IrqSafeSpinLock::new(Inner::default()),
        }
    }

    /// `mvm->ftm_initiator.req != NULL`.
    pub(in crate::iwlwifi) fn busy(&self) -> bool {
        self.inner.lock().active.is_some()
    }

    /// The request the firmware accepted (`iwl_mvm_ftm_start` success).
    pub(in crate::iwlwifi) fn begin(&self, request: &Request) {
        self.inner.lock().active = Some(Active {
            cookie: request.cookie,
            peers: request.peers.iter().map(|peer| peer.addr).collect(),
            responses: [0; MAX_APS],
            locations: Vec::new(),
        });
    }

    /// `iwl_mvm_ftm_abort`: forget `cookie` if it is the active request
    /// and return the TOF_RANGE_ABORT_CMD to send.
    pub(in crate::iwlwifi) fn abort(&self, cookie: u64) -> Option<[u8; 4]> {
        let mut inner = self.inner.lock();
        if inner.active.as_ref().map(|active| active.cookie) != Some(cookie) {
            return None;
        }
        inner.active = None;
        Some(abort_command(cookie as u8))
    }

    /// `iwl_mvm_ftm_restart`: a failed final result for every peer and the
    /// completion (firmware restart, interface stop).
    pub(in crate::iwlwifi) fn restart(&self) {
        let mut inner = self.inner.lock();
        let Some(active) = inner.active.take() else {
            return;
        };
        let now = narf_time::boottime_ns();
        for (index, addr) in active.peers.iter().enumerate() {
            let result = PmsrResult::failed(*addr, active.responses[index], now);
            inner.events.push(Event::Result(active.cookie, result));
        }
        inner.events.push(Event::Complete(active.cookie));
    }

    /// Consume a LOCATION_GROUP notification. `clock` is a (GP2, boottime)
    /// sample for `iwl_mvm_ftm_get_host_time`. Returns whether the packet
    /// belonged to the initiator.
    pub(in crate::iwlwifi) fn receive(
        &self,
        packet: &Packet,
        fw: &Firmware,
        clock: Option<(u32, u64)>,
    ) -> bool {
        if packet.header.group_id != LOCATION_GROUP {
            return false;
        }
        let mut inner = self.inner.lock();
        match packet.header.cmd {
            TOF_RANGE_RESPONSE_NOTIF => inner.range_response(&packet.payload, fw, clock),
            TOF_LC_NOTIF => inner.location(&packet.payload),
            _ => {}
        }
        true
    }

    /// Reports waiting for cfg80211.
    pub(in crate::iwlwifi) fn take_events(&self) -> Vec<Event> {
        core::mem::take(&mut self.inner.lock().events)
    }

    /// `cfg80211_pmsr_report` / `cfg80211_pmsr_complete` for the waiting
    /// reports. Called with no driver lock held.
    pub(in crate::iwlwifi) fn flush(&self, name: &str) {
        for event in self.take_events() {
            match event {
                Event::Result(cookie, result) => {
                    narf_wireless::nl80211::pmsr_report(name, cookie, &result)
                }
                Event::Complete(cookie) => narf_wireless::nl80211::pmsr_complete(name, cookie),
            }
        }
    }
}

impl Inner {
    /// `iwl_mvm_ftm_lc_notif`: an FTM action frame whose Measurement
    /// Report elements carry the responder's LCI / civic location.
    fn location(&mut self, frame: &[u8]) {
        // IEEE80211_MIN_ACTION_SIZE(ftm): 24 + category, action, dialog
        // token, follow-up, TOD, TOA, TOD/TOA errors.
        const BASE: usize = 44;
        let Some(active) = self.active.as_mut() else {
            return;
        };
        if frame.len() <= BASE {
            return;
        }
        let ies = &frame[BASE..];
        let mut addr = [0; 6];
        addr.copy_from_slice(&frame[16..22]);
        active.locations.push(Location {
            addr,
            lci: measurement_report(ies, 8).map_or_else(Vec::new, <[u8]>::to_vec),
            civic: measurement_report(ies, 11).map_or_else(Vec::new, <[u8]>::to_vec),
        });
    }

    /// `iwl_mvm_ftm_range_resp`.
    fn range_response(&mut self, payload: &[u8], fw: &Firmware, clock: Option<(u32, u64)>) {
        let Some(version) = fw.response() else {
            return;
        };
        let entry = match version {
            6 => 56,
            7 => 60,
            _ => 72,
        };
        // iwl_mvm_ftm_resp_size_validation: the exact structure size.
        if payload.len() != 4 + MAX_APS * entry {
            return;
        }
        let Some(active) = self.active.as_mut() else {
            return;
        };
        // iwl_mvm_ftm_range_resp_valid.
        let num_of_aps = payload[1] as usize;
        if payload[0] != active.cookie as u8 || num_of_aps > active.peers.len() {
            return;
        }
        let last_report = payload[2] != 0;
        let cookie = active.cookie;
        let mut results = Vec::new();
        for index in 0..num_of_aps.min(MAX_APS) {
            let ap = &payload[4 + index * entry..4 + (index + 1) * entry];
            let le32 = |at: usize| u32::from_le_bytes(ap[at..at + 4].try_into().unwrap());
            let mut addr = [0; 6];
            addr.copy_from_slice(&ap[..6]);
            let Some(peer) = active.peers.iter().position(|known| *known == addr) else {
                continue; // "Unknown address in FTM response"
            };
            let (status, failure_reason, busy_retry_time) = match ap[6] {
                0 => (STATUS_SUCCESS, 0, 0),
                5 => (STATUS_TIMEOUT, 0, 0),
                2 => (STATUS_FAILURE, FAILURE_NO_RESPONSE, 0),
                3 => (STATUS_FAILURE, FAILURE_PEER_BUSY, u32::from(ap[23])),
                _ => (STATUS_FAILURE, FAILURE_UNSPECIFIED, 0),
            };
            let timestamp = le32(24);
            let location = active
                .locations
                .iter()
                .find(|location| location.addr == addr);
            let mut result = PmsrResult {
                addr,
                status,
                host_time: clock
                    .map_or_else(narf_time::boottime_ns, |now| host_time(timestamp, now)),
                ap_tsf: Some(u64::from(le32(28))),
                final_: ap[22] != 0,
                ftm: Default::default(),
            };
            result.ftm.failure_reason = failure_reason;
            result.ftm.busy_retry_time = busy_retry_time;
            result.ftm.burst_index = active.responses[peer];
            active.responses[peer] += 1;
            result.ftm.rssi_avg = Some(i32::from(ap[20] as i8));
            result.ftm.rssi_spread = Some(i32::from(ap[21]));
            result.ftm.rtt_avg = Some(i64::from(le32(8) as i32));
            result.ftm.rtt_variance = Some(u64::from(le32(12)));
            result.ftm.rtt_spread = Some(u64::from(le32(16)));
            if let Some(location) = location {
                result.ftm.lci = location.lci.clone();
                result.ftm.civicloc = location.civic.clone();
            }
            results.push(Event::Result(cookie, result));
        }
        self.events.extend(results);
        if last_report {
            self.events.push(Event::Complete(cookie));
            self.active = None;
        }
    }
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "ftm_initiator_tests.rs"]
mod tests;
