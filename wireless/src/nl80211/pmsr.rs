// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! NL80211_CMD_PEER_MEASUREMENT_START and the peer-measurement events
//! (cfg80211 `net/wireless/pmsr.c`: `nl80211_pmsr_start`,
//! `pmsr_parse_peer`, `pmsr_parse_ftm`, `cfg80211_pmsr_report`,
//! `cfg80211_pmsr_complete`, `cfg80211_release_pmsr`,
//! `cfg80211_pmsr_wdev_down`; `nl80211.c` `nl80211_send_pmsr_capa`).
//!
//! The request list is cfg80211's `wdev->pmsr_list`: every started
//! request keeps the requesting socket's port id, results and the
//! completion are unicast to it (`genlmsg_unicast`), and that socket's
//! release or the interface going down aborts the request at the driver
//! (`rdev_abort_pmsr`) without a completion.
use super::*;
use crate::pmsr::{
    Capabilities, Chandef, FtmRequest, Peer, PmsrResult, Request, BAND_60GHZ, PREAMBLE_DMG,
    PREAMBLE_HE, STATUS_FAILURE, TYPE_FTM, WIDTH_10, WIDTH_160, WIDTH_20, WIDTH_20_NOHT, WIDTH_320,
    WIDTH_40, WIDTH_5, WIDTH_80, WIDTH_80P80,
};
use narf_lib::tcb_arena::TcbArc;
use narf_lib::tcb_map::TcbChunks;

pub(super) const PEER_MEASUREMENT_START: u8 = 131;
const PEER_MEASUREMENT_RESULT: u8 = 132;
const PEER_MEASUREMENT_COMPLETE: u8 = 133;
/// NL80211_ATTR_PEER_MEASUREMENTS / _TIMEOUT / _MAC_MASK.
pub(in crate::nl80211) const ATTR_PEER_MEASUREMENTS: u16 = 273;
const ATTR_TIMEOUT: u16 = 272;
const ATTR_MAC_MASK: u16 = 215;
const ATTR_COOKIE: u16 = 88;
const ATTR_WDEV: u16 = 153;

// enum nl80211_peer_measurement_attrs.
const PMSR_ATTR_MAX_PEERS: u16 = 1;
const PMSR_ATTR_REPORT_AP_TSF: u16 = 2;
const PMSR_ATTR_RANDOMIZE_MAC_ADDR: u16 = 3;
const PMSR_ATTR_TYPE_CAPA: u16 = 4;
const PMSR_ATTR_PEERS: u16 = 5;
// enum nl80211_peer_measurement_peer_attrs.
const PEER_ATTR_ADDR: u16 = 1;
const PEER_ATTR_CHAN: u16 = 2;
const PEER_ATTR_REQ: u16 = 3;
const PEER_ATTR_RESP: u16 = 4;
const PEER_ATTR_REQ_TYPE: u16 = 5;
// enum nl80211_peer_measurement_req / _resp.
const REQ_ATTR_DATA: u16 = 1;
const REQ_ATTR_GET_AP_TSF: u16 = 2;
const RESP_ATTR_DATA: u16 = 1;
const RESP_ATTR_STATUS: u16 = 2;
const RESP_ATTR_HOST_TIME: u16 = 3;
const RESP_ATTR_AP_TSF: u16 = 4;
const RESP_ATTR_FINAL: u16 = 5;
// enum nl80211_peer_measurement_ftm_capa.
const CAPA_ASAP: u16 = 1;
const CAPA_NON_ASAP: u16 = 2;
const CAPA_REQ_LCI: u16 = 3;
const CAPA_REQ_CIVICLOC: u16 = 4;
const CAPA_PREAMBLES: u16 = 5;
const CAPA_BANDWIDTHS: u16 = 6;
const CAPA_MAX_BURSTS_EXPONENT: u16 = 7;
const CAPA_MAX_FTMS_PER_BURST: u16 = 8;
const CAPA_TRIGGER_BASED: u16 = 9;
const CAPA_NON_TRIGGER_BASED: u16 = 10;
const CAPA_MAX_TX_LTF_REP: u16 = 12;
const CAPA_MAX_RX_LTF_REP: u16 = 13;
const CAPA_MAX_TX_STS: u16 = 14;
const CAPA_MAX_RX_STS: u16 = 15;
// enum nl80211_peer_measurement_ftm_req.
const FTM_REQ_ASAP: u16 = 1;
const FTM_REQ_PREAMBLE: u16 = 2;
const FTM_REQ_NUM_BURSTS_EXP: u16 = 3;
const FTM_REQ_BURST_PERIOD: u16 = 4;
const FTM_REQ_BURST_DURATION: u16 = 5;
const FTM_REQ_FTMS_PER_BURST: u16 = 6;
const FTM_REQ_NUM_FTMR_RETRIES: u16 = 7;
const FTM_REQ_REQUEST_LCI: u16 = 8;
const FTM_REQ_REQUEST_CIVICLOC: u16 = 9;
const FTM_REQ_TRIGGER_BASED: u16 = 10;
const FTM_REQ_NON_TRIGGER_BASED: u16 = 11;
const FTM_REQ_LMR_FEEDBACK: u16 = 12;
const FTM_REQ_BSS_COLOR: u16 = 13;
const FTM_REQ_RSTA: u16 = 14;
const FTM_REQ_MIN_TIME: u16 = 15;
const FTM_REQ_MAX_TIME: u16 = 16;
const FTM_REQ_NOMINAL_TIME: u16 = 17;
const FTM_REQ_AW_DURATION: u16 = 18;
const FTM_REQ_NUM_MEASUREMENTS: u16 = 19;
const FTM_REQ_INGRESS: u16 = 21;
const FTM_REQ_EGRESS: u16 = 22;
const FTM_REQ_PD_SUPPRESS_RESULTS: u16 = 23;
// enum nl80211_peer_measurement_ftm_resp.
const FTM_RESP_FAIL_REASON: u16 = 1;
const FTM_RESP_BURST_INDEX: u16 = 2;
const FTM_RESP_NUM_FTMR_ATTEMPTS: u16 = 3;
const FTM_RESP_NUM_FTMR_SUCCESSES: u16 = 4;
const FTM_RESP_BUSY_RETRY_TIME: u16 = 5;
const FTM_RESP_NUM_BURSTS_EXP: u16 = 6;
const FTM_RESP_BURST_DURATION: u16 = 7;
const FTM_RESP_FTMS_PER_BURST: u16 = 8;
const FTM_RESP_RSSI_AVG: u16 = 9;
const FTM_RESP_RSSI_SPREAD: u16 = 10;
const FTM_RESP_RTT_AVG: u16 = 13;
const FTM_RESP_RTT_VARIANCE: u16 = 14;
const FTM_RESP_RTT_SPREAD: u16 = 15;
const FTM_RESP_DIST_AVG: u16 = 16;
const FTM_RESP_DIST_VARIANCE: u16 = 17;
const FTM_RESP_DIST_SPREAD: u16 = 18;
const FTM_RESP_LCI: u16 = 19;
const FTM_RESP_CIVICLOC: u16 = 20;
const FTM_RESP_BURST_PERIOD: u16 = 22;

/// `NL80211_PMSR_FTM_REQ_TYPE_INFRA` / `_PD`.
const REQ_TYPE_INFRA: u32 = 0;
const REQ_TYPE_PD: u32 = 1;

static COOKIE: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);

/// One `wdev->pmsr_list` entry: the interface, its namespace, the
/// request cookie and the requesting socket (`req->nl_portid`, 0 once
/// that socket released it).
#[derive(Clone, Debug, PartialEq, Eq)]
struct Entry {
    name: String,
    namespace: u64,
    cookie: u64,
    portid: u32,
}

static REQUESTS: SharedRegistryLock<TcbChunks<Entry>> = SharedRegistryLock::new(TcbChunks::new());

/// `nl80211_send_pmsr_capa` (`nl80211_send_pmsr_ftm_capa`): the
/// NL80211_ATTR_PEER_MEASUREMENTS nest body of GET_WIPHY.
pub(in crate::nl80211) fn capability_attrs(capa: &Capabilities) -> Vec<u8> {
    let mut ftm = Vec::new();
    let flag = |out: &mut Vec<u8>, set: bool, kind: u16| {
        if set {
            push_attr(out, kind, &[]);
        }
    };
    flag(&mut ftm, capa.ftm.asap, CAPA_ASAP);
    flag(&mut ftm, capa.ftm.non_asap, CAPA_NON_ASAP);
    flag(&mut ftm, capa.ftm.request_lci, CAPA_REQ_LCI);
    flag(&mut ftm, capa.ftm.request_civicloc, CAPA_REQ_CIVICLOC);
    push_attr(&mut ftm, CAPA_PREAMBLES, &capa.ftm.preambles.to_ne_bytes());
    push_attr(
        &mut ftm,
        CAPA_BANDWIDTHS,
        &capa.ftm.bandwidths.to_ne_bytes(),
    );
    if capa.ftm.max_bursts_exponent >= 0 {
        push_attr(
            &mut ftm,
            CAPA_MAX_BURSTS_EXPONENT,
            &(capa.ftm.max_bursts_exponent as u32).to_ne_bytes(),
        );
    }
    if capa.ftm.max_ftms_per_burst != 0 {
        push_attr(
            &mut ftm,
            CAPA_MAX_FTMS_PER_BURST,
            &u32::from(capa.ftm.max_ftms_per_burst).to_ne_bytes(),
        );
    }
    flag(&mut ftm, capa.ftm.trigger_based, CAPA_TRIGGER_BASED);
    flag(&mut ftm, capa.ftm.non_trigger_based, CAPA_NON_TRIGGER_BASED);
    // The LTF repetition / STS maxima are always written (0: none).
    for kind in [
        CAPA_MAX_TX_LTF_REP,
        CAPA_MAX_RX_LTF_REP,
        CAPA_MAX_TX_STS,
        CAPA_MAX_RX_STS,
    ] {
        push_attr(&mut ftm, kind, &0u32.to_ne_bytes());
    }
    let mut types = Vec::new();
    push_attr(&mut types, TYPE_FTM | NLA_F_NESTED, &ftm);
    let mut pmsr = Vec::new();
    push_attr(
        &mut pmsr,
        PMSR_ATTR_MAX_PEERS,
        &capa.max_peers.to_ne_bytes(),
    );
    flag(&mut pmsr, capa.report_ap_tsf, PMSR_ATTR_REPORT_AP_TSF);
    flag(
        &mut pmsr,
        capa.randomize_mac_addr,
        PMSR_ATTR_RANDOMIZE_MAC_ADDR,
    );
    push_attr(&mut pmsr, PMSR_ATTR_TYPE_CAPA | NLA_F_NESTED, &types);
    pmsr
}

fn flag_attr(attrs: &[(u16, &[u8])], kind: u16) -> Result<bool, i32> {
    match attr(attrs, kind) {
        None => Ok(false),
        Some([]) => Ok(true),
        Some(_) => Err(EINVAL),
    }
}

/// `nl80211_parse_chandef` for a peer's NL80211_PMSR_PEER_ATTR_CHAN nest
/// (`cfg80211_chandef_create` / `cfg80211_chandef_valid`). A frequency
/// offset is S1G only; 5/10 MHz needs WIPHY_FLAG_SUPPORTS_5_10_MHZ, which
/// no NARF PMSR driver sets.
fn chandef(attrs: &[(u16, &[u8])]) -> Result<Chandef, i32> {
    let frequency = u32_attr(attrs, 38)?.ok_or(EINVAL)?;
    if u32_attr(attrs, 290)?.is_some_and(|offset| offset != 0) {
        return Err(EINVAL);
    }
    channel(frequency)?;
    let mut def = Chandef {
        center_freq: frequency,
        width: WIDTH_20_NOHT,
        center_freq1: frequency,
        center_freq2: 0,
    };
    if let Some(kind) = u32_attr(attrs, 39)? {
        (def.width, def.center_freq1) = match kind {
            0 => (WIDTH_20_NOHT, frequency),
            1 => (WIDTH_20, frequency),
            2 => (WIDTH_40, frequency - 10),
            3 => (WIDTH_40, frequency + 10),
            _ => return Err(EINVAL),
        };
        if u32_attr(attrs, 160)?.is_some_and(|c1| c1 != def.center_freq1)
            || u32_attr(attrs, 161)?.is_some_and(|c2| c2 != 0)
        {
            return Err(EINVAL);
        }
    } else if let Some(width) = u32_attr(attrs, 159)? {
        def.width = width;
        def.center_freq1 = u32_attr(attrs, 160)?.unwrap_or(frequency);
        def.center_freq2 = u32_attr(attrs, 161)?.unwrap_or(0);
    }
    if !chandef_valid(&def) || matches!(def.width, WIDTH_5 | WIDTH_10) {
        return Err(EINVAL);
    }
    Ok(def)
}

/// `cfg80211_chandef_valid` for the non-S1G widths: the control channel
/// is one of the 20 MHz subchannels of the span centred on center_freq1.
fn chandef_valid(def: &Chandef) -> bool {
    let span = match def.width {
        WIDTH_20_NOHT | WIDTH_20 | WIDTH_5 | WIDTH_10 => {
            return def.center_freq1 == def.center_freq && def.center_freq2 == 0
        }
        WIDTH_40 => 40,
        WIDTH_80 => 80,
        WIDTH_80P80 => {
            if def.center_freq2 == 0 || def.center_freq1.abs_diff(def.center_freq2) == 80 {
                return false;
            }
            80
        }
        WIDTH_160 => 160,
        WIDTH_320 => 320,
        _ => return false,
    };
    if def.width != WIDTH_80P80 && def.center_freq2 != 0 {
        return false;
    }
    let offset = def.center_freq.abs_diff(def.center_freq1);
    offset < span / 2 && offset % 20 == 10
}

/// `pmsr_parse_ftm`: the FTM request data of one peer.
fn parse_ftm(capa: &Capabilities, raw: &[u8], def: &Chandef) -> Result<FtmRequest, i32> {
    // An infrastructure request (PD is refused by the caller): the width
    // must be one the wiphy measures.
    if capa.ftm.bandwidths & 1u32.checked_shl(def.width).unwrap_or(0) == 0 {
        return Err(EINVAL);
    }
    let tb = attributes(raw)?;
    // nl80211_pmsr_ftm_req_attr_policy, strictly validated.
    if tb
        .iter()
        .any(|(kind, _)| *kind > FTM_REQ_PD_SUPPRESS_RESULTS)
    {
        return Err(EINVAL);
    }
    let preamble_attr = u32_attr(&tb, FTM_REQ_PREAMBLE)?;
    if preamble_attr.is_some_and(|preamble| preamble > PREAMBLE_HE) {
        return Err(ERANGE);
    }
    let bursts_exp = u8_attr(&tb, FTM_REQ_NUM_BURSTS_EXP)?;
    let burst_duration = u8_attr(&tb, FTM_REQ_BURST_DURATION)?;
    if bursts_exp.is_some_and(|v| v > 15) || burst_duration.is_some_and(|v| v > 15) {
        return Err(ERANGE);
    }
    if u32_attr(&tb, FTM_REQ_AW_DURATION)?.is_some_and(|v| v > 255) {
        return Err(ERANGE);
    }
    for kind in [FTM_REQ_MIN_TIME, FTM_REQ_MAX_TIME, FTM_REQ_NUM_MEASUREMENTS] {
        u32_attr(&tb, kind)?;
    }
    for kind in [FTM_REQ_INGRESS, FTM_REQ_EGRESS] {
        u64_attr(&tb, kind)?;
    }
    let preamble = match preamble_attr {
        Some(preamble) => preamble,
        // Only DMG may omit the preamble.
        None if def.band() == BAND_60GHZ => PREAMBLE_DMG,
        None => return Err(EINVAL),
    };
    if capa.ftm.preambles & 1u32.checked_shl(preamble).unwrap_or(0) == 0 {
        return Err(EINVAL);
    }
    let mut out = FtmRequest {
        preamble,
        burst_period: u16_attr(&tb, FTM_REQ_BURST_PERIOD)?.unwrap_or(0),
        asap: flag_attr(&tb, FTM_REQ_ASAP)?,
        num_bursts_exp: bursts_exp.unwrap_or(0),
        ftms_per_burst: u8_attr(&tb, FTM_REQ_FTMS_PER_BURST)?.unwrap_or(0),
        ftmr_retries: u8_attr(&tb, FTM_REQ_NUM_FTMR_RETRIES)?.unwrap_or(3),
        request_lci: flag_attr(&tb, FTM_REQ_REQUEST_LCI)?,
        request_civicloc: flag_attr(&tb, FTM_REQ_REQUEST_CIVICLOC)?,
        trigger_based: flag_attr(&tb, FTM_REQ_TRIGGER_BASED)?,
        non_trigger_based: flag_attr(&tb, FTM_REQ_NON_TRIGGER_BASED)?,
        lmr_feedback: flag_attr(&tb, FTM_REQ_LMR_FEEDBACK)?,
        ..FtmRequest::default()
    };
    if out.asap && !capa.ftm.asap || !out.asap && !capa.ftm.non_asap {
        return Err(EINVAL);
    }
    if capa.ftm.max_bursts_exponent >= 0 && out.num_bursts_exp > capa.ftm.max_bursts_exponent as u8
    {
        return Err(EINVAL);
    }
    if capa.ftm.max_ftms_per_burst != 0 && out.ftms_per_burst > capa.ftm.max_ftms_per_burst {
        return Err(EINVAL);
    }
    if out.request_lci && !capa.ftm.request_lci
        || out.request_civicloc && !capa.ftm.request_civicloc
    {
        return Err(EOPNOTSUPP);
    }
    if out.trigger_based && !capa.ftm.trigger_based
        || out.non_trigger_based && !capa.ftm.non_trigger_based
        || out.trigger_based && out.non_trigger_based
    {
        return Err(EINVAL);
    }
    let edca = !out.trigger_based && !out.non_trigger_based;
    if out.ftms_per_burst > 31 && edca {
        return Err(ERANGE);
    }
    if !edca && out.preamble != PREAMBLE_HE {
        return Err(EINVAL);
    }
    out.burst_duration = match burst_duration {
        Some(duration) => duration,
        None if edca => 15,
        None => 0,
    };
    if edca && out.lmr_feedback {
        return Err(EINVAL);
    }
    if let Some(color) = u8_attr(&tb, FTM_REQ_BSS_COLOR)? {
        if edca {
            return Err(EINVAL);
        }
        out.bss_color = color;
    }
    // No RSTA capability (capa->ftm.rsta.support_*) is modelled.
    if flag_attr(&tb, FTM_REQ_RSTA)? {
        return Err(EOPNOTSUPP);
    }
    u32_attr(&tb, FTM_REQ_NOMINAL_TIME)?;
    // The suppress-results flag is only valid for PD requests.
    if flag_attr(&tb, FTM_REQ_PD_SUPPRESS_RESULTS)? {
        return Err(EINVAL);
    }
    Ok(out)
}

/// `pmsr_parse_peer`.
fn parse_peer(capa: &Capabilities, raw: &[u8]) -> Result<Peer, i32> {
    let tb = attributes(raw)?;
    if attr(&tb, PEER_ATTR_RESP).is_some() || tb.iter().any(|(kind, _)| *kind > 5) {
        return Err(EINVAL); // NLA_REJECT / outside the peer policy.
    }
    let (Some(addr), Some(chan), Some(req)) = (
        mac_attr(&tb, PEER_ATTR_ADDR)?,
        attr(&tb, PEER_ATTR_CHAN),
        attr(&tb, PEER_ATTR_REQ),
    ) else {
        return Err(EINVAL);
    };
    let request_type = u32_attr(&tb, PEER_ATTR_REQ_TYPE)?.unwrap_or(REQ_TYPE_INFRA);
    if request_type > REQ_TYPE_PD {
        return Err(ERANGE);
    }
    // capa->ftm.type.pd_support is never set.
    if request_type == REQ_TYPE_PD {
        return Err(EINVAL);
    }
    let def = chandef(&attributes(chan)?)?;
    let req = attributes(req)?;
    if req.iter().any(|(kind, _)| *kind > REQ_ATTR_GET_AP_TSF) {
        return Err(EINVAL);
    }
    let data = attr(&req, REQ_ATTR_DATA).ok_or(EINVAL)?;
    let report_ap_tsf = flag_attr(&req, REQ_ATTR_GET_AP_TSF)?;
    if report_ap_tsf && !capa.report_ap_tsf {
        return Err(EINVAL);
    }
    let mut ftm = None;
    for (kind, body) in attributes(data)? {
        if ftm.is_some() {
            return Err(EINVAL); // multiple measurement types
        }
        if kind != TYPE_FTM {
            return Err(EINVAL);
        }
        ftm = Some(parse_ftm(capa, body, &def)?);
    }
    Ok(Peer {
        addr,
        chandef: def,
        report_ap_tsf,
        ftm: ftm.ok_or(EINVAL)?,
    })
}

/// `nl80211_pmsr_start` up to `rdev_start_pmsr`: the request with a zero
/// cookie, the local address (or the randomisation template) applied.
pub(super) fn parse(
    attrs: &[(u16, &[u8])],
    capa: &Capabilities,
    local: [u8; 6],
) -> Result<Request, i32> {
    let outer = attributes(attr(attrs, ATTR_PEER_MEASUREMENTS).ok_or(EINVAL)?)?;
    if [
        PMSR_ATTR_MAX_PEERS,
        PMSR_ATTR_REPORT_AP_TSF,
        PMSR_ATTR_RANDOMIZE_MAC_ADDR,
        PMSR_ATTR_TYPE_CAPA,
    ]
    .iter()
    .any(|kind| attr(&outer, *kind).is_some())
    {
        return Err(EINVAL); // NLA_REJECT
    }
    let peers = attributes(attr(&outer, PMSR_ATTR_PEERS).ok_or(EINVAL)?)?;
    if peers.len() as u32 > capa.max_peers || peers.is_empty() {
        return Err(EINVAL);
    }
    let timeout_ms = match u32_attr(attrs, ATTR_TIMEOUT)? {
        Some(0) => return Err(EINVAL), // NLA_POLICY_MIN(NLA_U32, 1)
        Some(timeout) => timeout,
        None => 0,
    };
    let (mac_addr, mac_addr_mask) = match attr(attrs, 6) {
        Some(_) if !capa.randomize_mac_addr => return Err(EINVAL),
        // nl80211_parse_random_mac: both or none, a unicast address
        // inside a mask that keeps the group bit.
        Some(_) => {
            let (Some(mut addr), Some(mask)) =
                (mac_attr(attrs, 6)?, mac_attr(attrs, ATTR_MAC_MASK)?)
            else {
                return Err(EINVAL);
            };
            if mask[0] & 1 == 0 || addr[0] & 1 != 0 {
                return Err(EINVAL);
            }
            for (byte, keep) in addr.iter_mut().zip(mask) {
                *byte &= keep;
            }
            (addr, mask)
        }
        None => (local, [0xff; 6]),
    };
    let peers = peers
        .iter()
        .map(|(_, raw)| parse_peer(capa, raw))
        .collect::<Result<Vec<_>, i32>>()?;
    Ok(Request {
        cookie: 0,
        timeout_ms,
        mac_addr,
        mac_addr_mask,
        peers,
    })
}

/// The wdev the request names: NL80211_ATTR_IFINDEX, else NL80211_ATTR_WDEV.
fn target(
    attrs: &[(u16, &[u8])],
    namespace: u64,
) -> Result<TcbArc<dyn crate::WirelessNetIface>, i32> {
    if attr(attrs, 3).is_some() {
        return netdev_from_attrs(attrs, namespace).map(|(_, iface)| iface);
    }
    let wdev = u64_attr(attrs, ATTR_WDEV)?.ok_or(EINVAL)?;
    crate::registry::list()
        .into_iter()
        .find(|iface| {
            super::super::in_namespace(iface.as_ref(), namespace)
                && super::super::interface_wdev(iface.as_ref()) == Some(wdev)
        })
        .ok_or(ENODEV)
}

/// NL80211_CMD_PEER_MEASUREMENT_START (`NL80211_FLAG_NEED_WDEV_UP`,
/// `GENL_UNS_ADMIN_PERM`). The extended ACK carries the cookie; the ACK
/// itself waits for the driver's `start_pmsr` (deferred), as cfg80211
/// returns its result.
pub(super) fn handle(
    bytes: &[u8],
    context: RequestContext<'_>,
    deferred: Option<&narf_net::netlink_generic::DeferredRequest>,
) -> Result<Vec<GenlReply>, i32> {
    let attrs = message_attributes(bytes)?;
    let iface = target(&attrs, context.net_ns_id)?;
    let _admin = authority(&context, iface.as_ref())?;
    station::netdev_up(iface.as_ref())?;
    let capa = iface.pmsr_capabilities().ok_or(EOPNOTSUPP)?;
    let mut request = parse(&attrs, &capa, iface.mac())?;
    let slot = deferred.ok_or(EOPNOTSUPP)?;
    // cfg80211_assign_cookie: never zero.
    let mut cookie = COOKIE.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    if cookie == 0 {
        cookie = COOKIE.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    }
    request.cookie = cookie;
    let name = String::from(iface.name());
    // Listed before the driver call: a completion may race its return.
    REQUESTS.lock().push(Entry {
        name: name.clone(),
        namespace: context.net_ns_id,
        cookie,
        portid: context.portid,
    });
    let owned = name.clone();
    let deferred = slot.defer(alloc::boxed::Box::pin(async move {
        let result = iface.start_pmsr(request).await;
        if result.is_err() {
            // An error return leaves the request owned by this path.
            remove(&owned, cookie);
        }
        result
    }));
    if let Err(error) = deferred {
        remove(&name, cookie);
        return Err(error);
    }
    if let Some(cell) = context.ack_cookie {
        cell.set(Some(cookie));
    }
    Ok(Vec::new())
}

fn remove(name: &str, cookie: u64) -> Option<Entry> {
    let mut requests = REQUESTS.lock();
    let index = requests
        .iter()
        .position(|entry| entry.cookie == cookie && entry.name == name)?;
    Some(requests.remove(index))
}

/// The WIPHY / WDEV / COOKIE header of a peer-measurement event.
fn header(name: &str, cookie: u64) -> Option<Vec<u8>> {
    let wiphy = super::super::wiphy_for_name(name)?;
    let iface = crate::registry::list()
        .into_iter()
        .find(|iface| iface.name() == name)?;
    let wdev = super::super::interface_wdev(iface.as_ref())?;
    let mut attrs = Vec::new();
    push_attr(&mut attrs, 1, &wiphy.to_ne_bytes());
    push_attr(&mut attrs, ATTR_WDEV, &wdev.to_ne_bytes());
    push_attr(&mut attrs, ATTR_COOKIE, &cookie.to_ne_bytes());
    Some(attrs)
}

/// `nl80211_pmsr_send_ftm_res`.
fn ftm_result_attrs(result: &PmsrResult) -> Vec<u8> {
    let ftm = &result.ftm;
    let mut out = Vec::new();
    if result.status == STATUS_FAILURE {
        push_attr(
            &mut out,
            FTM_RESP_FAIL_REASON,
            &ftm.failure_reason.to_ne_bytes(),
        );
        if ftm.failure_reason == crate::pmsr::FAILURE_PEER_BUSY && ftm.busy_retry_time != 0 {
            push_attr(
                &mut out,
                FTM_RESP_BUSY_RETRY_TIME,
                &ftm.busy_retry_time.to_ne_bytes(),
            );
        }
        return out;
    }
    if ftm.burst_index >= 0 {
        push_attr(
            &mut out,
            FTM_RESP_BURST_INDEX,
            &(ftm.burst_index as u32).to_ne_bytes(),
        );
    }
    if let Some(value) = ftm.num_ftmr_attempts {
        push_attr(&mut out, FTM_RESP_NUM_FTMR_ATTEMPTS, &value.to_ne_bytes());
    }
    if let Some(value) = ftm.num_ftmr_successes {
        push_attr(&mut out, FTM_RESP_NUM_FTMR_SUCCESSES, &value.to_ne_bytes());
    }
    push_attr(&mut out, FTM_RESP_NUM_BURSTS_EXP, &[ftm.num_bursts_exp]);
    push_attr(&mut out, FTM_RESP_BURST_DURATION, &[ftm.burst_duration]);
    push_attr(&mut out, FTM_RESP_FTMS_PER_BURST, &[ftm.ftms_per_burst]);
    push_attr(
        &mut out,
        FTM_RESP_BURST_PERIOD,
        &ftm.burst_period.to_ne_bytes(),
    );
    if let Some(value) = ftm.rssi_avg {
        push_attr(&mut out, FTM_RESP_RSSI_AVG, &value.to_ne_bytes());
    }
    if let Some(value) = ftm.rssi_spread {
        push_attr(&mut out, FTM_RESP_RSSI_SPREAD, &value.to_ne_bytes());
    }
    for (kind, value) in [
        (FTM_RESP_RTT_AVG, ftm.rtt_avg.map(|v| v as u64)),
        (FTM_RESP_RTT_VARIANCE, ftm.rtt_variance),
        (FTM_RESP_RTT_SPREAD, ftm.rtt_spread),
        (FTM_RESP_DIST_AVG, ftm.dist_avg.map(|v| v as u64)),
        (FTM_RESP_DIST_VARIANCE, ftm.dist_variance),
        (FTM_RESP_DIST_SPREAD, ftm.dist_spread),
    ] {
        if let Some(value) = value {
            push_attr(&mut out, kind, &value.to_ne_bytes());
        }
    }
    if !ftm.lci.is_empty() {
        push_attr(&mut out, FTM_RESP_LCI, &ftm.lci);
    }
    if !ftm.civicloc.is_empty() {
        push_attr(&mut out, FTM_RESP_CIVICLOC, &ftm.civicloc);
    }
    out
}

/// `nl80211_pmsr_send_result`: the PEER_MEASUREMENTS > PEERS > 1 > {ADDR,
/// RESP > {STATUS, HOST_TIME, AP_TSF?, FINAL?, DATA > FTM > ...}} nest.
pub(in crate::nl80211) fn result_attrs(result: &PmsrResult) -> Vec<u8> {
    let mut typedata = Vec::new();
    push_attr(
        &mut typedata,
        TYPE_FTM | NLA_F_NESTED,
        &ftm_result_attrs(result),
    );
    let mut resp = Vec::new();
    push_attr(&mut resp, RESP_ATTR_STATUS, &result.status.to_ne_bytes());
    push_attr(
        &mut resp,
        RESP_ATTR_HOST_TIME,
        &result.host_time.to_ne_bytes(),
    );
    if let Some(tsf) = result.ap_tsf {
        push_attr(&mut resp, RESP_ATTR_AP_TSF, &tsf.to_ne_bytes());
    }
    if result.final_ {
        push_attr(&mut resp, RESP_ATTR_FINAL, &[]);
    }
    push_attr(&mut resp, RESP_ATTR_DATA | NLA_F_NESTED, &typedata);
    let mut peer = Vec::new();
    push_attr(&mut peer, PEER_ATTR_ADDR, &result.addr);
    push_attr(&mut peer, PEER_ATTR_RESP | NLA_F_NESTED, &resp);
    let mut peers = Vec::new();
    push_attr(&mut peers, 1 | NLA_F_NESTED, &peer);
    let mut pmsr = Vec::new();
    push_attr(&mut pmsr, PMSR_ATTR_PEERS | NLA_F_NESTED, &peers);
    pmsr
}

fn unicast(entry: &Entry, command: u8, attrs: Vec<u8>) {
    if entry.portid == 0 {
        return;
    }
    let _ = narf_net::netlink_generic::unicast_event(
        NL80211_FAMILY_ID,
        entry.namespace,
        entry.portid,
        GenlReply { command, attrs },
    );
}

/// `cfg80211_pmsr_report`: unicast one peer's result to the socket that
/// started request `cookie` on `name`. Unknown (completed or aborted)
/// requests are ignored.
pub fn report(name: &str, cookie: u64, result: &PmsrResult) {
    let entry = REQUESTS
        .lock()
        .iter()
        .find(|entry| entry.cookie == cookie && entry.name == name)
        .cloned();
    let (Some(entry), Some(mut attrs)) = (entry, header(name, cookie)) else {
        return;
    };
    push_attr(
        &mut attrs,
        ATTR_PEER_MEASUREMENTS | NLA_F_NESTED,
        &result_attrs(result),
    );
    unicast(&entry, PEER_MEASUREMENT_RESULT, attrs);
}

/// `cfg80211_pmsr_complete`: unicast NL80211_CMD_PEER_MEASUREMENT_COMPLETE
/// and free the request.
pub fn complete(name: &str, cookie: u64) {
    let Some(entry) = remove(name, cookie) else {
        return;
    };
    if let Some(attrs) = header(name, cookie) {
        unicast(&entry, PEER_MEASUREMENT_COMPLETE, attrs);
    }
}

/// `cfg80211_pmsr_process_abort` for the entries `matches` selects:
/// `rdev_abort_pmsr`, then free without a completion.
fn abort_where(matches: impl Fn(&Entry) -> bool) {
    let aborted: TcbChunks<Entry> = {
        let mut requests = REQUESTS.lock();
        let (aborted, kept) = core::mem::take(&mut *requests)
            .into_iter()
            .partition(|entry| matches(entry));
        *requests = kept;
        aborted
    };
    for entry in aborted {
        if let Some(iface) = crate::registry::list()
            .into_iter()
            .find(|iface| iface.name() == entry.name)
        {
            iface.abort_pmsr(entry.cookie);
        }
    }
}

/// `cfg80211_release_pmsr` (nl80211_netlink_notify, NETLINK_URELEASE).
pub(crate) fn release(namespace: u64, portid: u32) {
    if portid != 0 {
        abort_where(|entry| entry.portid == portid && entry.namespace == namespace);
    }
}

/// `cfg80211_pmsr_wdev_down`, from `cfg80211_leave` on NETDEV_GOING_DOWN.
pub fn wdev_down(name: &str) {
    abort_where(|entry| entry.name == name);
}

fn netdev_event(event: u32, info: &narf_net::netdev_notifier::NetdevNotifierInfo<'_>) -> i32 {
    if matches!(
        event,
        narf_net::netdev_notifier::NETDEV_GOING_DOWN | narf_net::netdev_notifier::NETDEV_UNREGISTER
    ) && REQUESTS
        .lock()
        .iter()
        .any(|entry| entry.name == info.dev.name)
    {
        wdev_down(&info.dev.name);
    }
    0
}

/// cfg80211's netdev notifier, for the PMSR part of `cfg80211_leave`.
pub(in crate::nl80211) static NETDEV_NOTIFIER: narf_net::netdev_notifier::NotifierBlock =
    narf_net::netdev_notifier::NotifierBlock {
        notifier_call: netdev_event,
        priority: 0,
    };

/// The outstanding requests on `name` (cookie, port id).
#[cfg(feature = "kernel-test")]
pub(in crate::nl80211) fn outstanding(name: &str) -> Vec<(u64, u32)> {
    REQUESTS
        .lock()
        .iter()
        .filter(|entry| entry.name == name)
        .map(|entry| (entry.cookie, entry.portid))
        .collect()
}

/// Stage a started request directly (the list half of `nl80211_pmsr_start`).
#[cfg(feature = "kernel-test")]
pub(in crate::nl80211) fn insert_for_test(name: &str, namespace: u64, cookie: u64, portid: u32) {
    REQUESTS.lock().push(Entry {
        name: String::from(name),
        namespace,
        cookie,
        portid,
    });
}

#[cfg(feature = "kernel-test")]
#[path = "pmsr_tests.rs"]
mod tests;
