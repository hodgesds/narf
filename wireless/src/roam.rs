// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Roaming assistance shared by the in-kernel station SMEs: IEEE
//! 802.11k Neighbor Report, 802.11v BSS Transition Management (BTM)
//! and the 802.11r Mobility Domain / Fast BSS Transition elements.
//!
//! Linux leaves these to the SME: mac80211 delivers the Action frames
//! to wpa_supplicant (`ieee80211_rx_h_action` does not consume WNM or
//! Radio Measurement Neighbor Report frames), and the supplicant
//! answers BTM, requests Neighbor Reports and runs FT. NARF families
//! with an external SME inherit that through nl80211 management-frame
//! registration; families whose SME is in-kernel (the FullMAC pair,
//! mt76, ath11k, ath10k, rtw89, ...) have no supplicant to answer, so
//! the codecs and the candidate policy live here, once, for every
//! family to consume. This module is pure framing and policy: the
//! driver owns transmission, scanning and the reassociation itself.
//!
//! Wire formats (IEEE Std 802.11-2020):
//! - Neighbor Report Request/Response: Radio Measurement category
//!   (5), action 4/5 (9.6.7.10/9.6.7.11); the response carries
//!   Neighbor Report elements (9.4.2.36, element ID 52).
//! - BSS Transition Management Request/Response: WNM category (10),
//!   action 7/8 (9.6.13.9/9.6.13.10); the candidate list is Neighbor
//!   Report elements, each optionally carrying a BSS Transition
//!   Candidate Preference subelement (ID 3, one octet, higher wins).
//! - Mobility Domain element (9.4.2.46, ID 54, length 3: MDID +
//!   FT capability/policy octet) and Fast BSS Transition element
//!   (9.4.2.47, ID 55).
use alloc::vec::Vec;

/// `WLAN_CATEGORY_RADIO_MEASUREMENT`.
pub const CATEGORY_RADIO_MEASUREMENT: u8 = 5;
/// `WLAN_CATEGORY_WNM`.
pub const CATEGORY_WNM: u8 = 10;
/// Radio Measurement action: Neighbor Report Request.
pub const RM_NEIGHBOR_REPORT_REQUEST: u8 = 4;
/// Radio Measurement action: Neighbor Report Response.
pub const RM_NEIGHBOR_REPORT_RESPONSE: u8 = 5;
/// WNM action: BSS Transition Management Request.
pub const WNM_BTM_REQUEST: u8 = 7;
/// WNM action: BSS Transition Management Response.
pub const WNM_BTM_RESPONSE: u8 = 8;
/// Neighbor Report element ID.
pub const EID_NEIGHBOR_REPORT: u8 = 52;
/// Mobility Domain element ID.
pub const EID_MOBILITY_DOMAIN: u8 = 54;
/// Fast BSS Transition element ID.
pub const EID_FAST_BSS_TRANSITION: u8 = 55;
/// BSS Transition Candidate Preference subelement ID.
const SUBEID_CANDIDATE_PREFERENCE: u8 = 3;
/// BTM Request Mode bits (9.6.13.9).
pub const BTM_CANDIDATE_LIST_INCLUDED: u8 = 1 << 0;
pub const BTM_ABRIDGED: u8 = 1 << 1;
pub const BTM_DISASSOC_IMMINENT: u8 = 1 << 2;
pub const BTM_TERMINATION_INCLUDED: u8 = 1 << 3;
pub const BTM_ESS_DISASSOC_IMMINENT: u8 = 1 << 4;
/// BTM Response status codes (Table 9-428).
pub const BTM_STATUS_ACCEPT: u8 = 0;
pub const BTM_STATUS_REJECT_UNSPECIFIED: u8 = 1;
pub const BTM_STATUS_REJECT_NO_SUITABLE_CANDIDATE: u8 = 7;
/// A bound on candidates retained from one frame; a BTM/Neighbor
/// Report frame is at most a management MPDU and real APs list a
/// handful of neighbours.
pub const MAX_CANDIDATES: usize = 32;

/// One Neighbor Report element: a candidate BSS.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Neighbor {
    pub bssid: [u8; 6],
    /// BSSID Information field, verbatim (reachability, security,
    /// key scope, mobility domain, ...).
    pub bssid_info: u32,
    pub operating_class: u8,
    pub channel: u8,
    pub phy_type: u8,
    /// BSS Transition Candidate Preference, when present.
    pub preference: Option<u8>,
}

/// Iterate well-formed elements; a truncated tail ends iteration
/// (callers that must reject malformed frames check consumption).
fn elements(mut ies: &[u8]) -> impl Iterator<Item = (u8, &[u8])> {
    core::iter::from_fn(move || {
        let (&id, rest) = ies.split_first()?;
        let (&len, body) = rest.split_first()?;
        let (body, tail) = body.split_at_checked(usize::from(len))?;
        ies = tail;
        Some((id, body))
    })
}

/// Parse one Neighbor Report element body (13 fixed octets plus
/// subelements). `None` on any truncation.
pub fn parse_neighbor(body: &[u8]) -> Option<Neighbor> {
    if body.len() < 13 {
        return None;
    }
    let mut neighbor = Neighbor {
        bssid: body[0..6].try_into().ok()?,
        bssid_info: u32::from_le_bytes(body[6..10].try_into().ok()?),
        operating_class: body[10],
        channel: body[11],
        phy_type: body[12],
        preference: None,
    };
    for (id, sub) in elements(&body[13..]) {
        if id == SUBEID_CANDIDATE_PREFERENCE && sub.len() == 1 {
            neighbor.preference = Some(sub[0]);
        }
    }
    Some(neighbor)
}

/// Every Neighbor Report element in an IE blob, bounded.
pub fn neighbors(ies: &[u8]) -> Vec<Neighbor> {
    let mut out = Vec::new();
    for (id, body) in elements(ies) {
        if id == EID_NEIGHBOR_REPORT {
            if let Some(neighbor) = parse_neighbor(body) {
                out.push(neighbor);
                if out.len() == MAX_CANDIDATES {
                    break;
                }
            }
        }
    }
    out
}

/// Build a Neighbor Report Request Action frame body (category,
/// action, dialog token, optional SSID element). A zero dialog token
/// is never used by a requester (9.6.7.10 reserves it), so it is
/// refused rather than emitted.
pub fn neighbor_report_request(dialog_token: u8, ssid: Option<&[u8]>) -> Option<Vec<u8>> {
    if dialog_token == 0 || ssid.is_some_and(|s| s.len() > 32) {
        return None;
    }
    let mut frame = alloc::vec![
        CATEGORY_RADIO_MEASUREMENT,
        RM_NEIGHBOR_REPORT_REQUEST,
        dialog_token
    ];
    if let Some(ssid) = ssid {
        frame.push(0);
        frame.push(ssid.len() as u8);
        frame.extend_from_slice(ssid);
    }
    Some(frame)
}

/// Parse a Neighbor Report Response Action frame body into
/// (dialog token, candidates). `None` unless category/action match
/// and at least the dialog token is present.
pub fn parse_neighbor_report_response(body: &[u8]) -> Option<(u8, Vec<Neighbor>)> {
    let [CATEGORY_RADIO_MEASUREMENT, RM_NEIGHBOR_REPORT_RESPONSE, token, ies @ ..] = body else {
        return None;
    };
    Some((*token, neighbors(ies)))
}

/// A parsed BSS Transition Management Request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BtmRequest {
    pub dialog_token: u8,
    pub request_mode: u8,
    /// Disassociation Timer, in beacon intervals (0 = unspecified).
    pub disassoc_timer: u16,
    /// Validity Interval, in beacon intervals.
    pub validity_interval: u8,
    /// BSS Termination Duration (TSF + duration), when included.
    pub termination: Option<([u8; 8], u16)>,
    pub candidates: Vec<Neighbor>,
}

impl BtmRequest {
    pub fn disassoc_imminent(&self) -> bool {
        self.request_mode & BTM_DISASSOC_IMMINENT != 0
    }
    pub fn ess_disassoc_imminent(&self) -> bool {
        self.request_mode & BTM_ESS_DISASSOC_IMMINENT != 0
    }
}

/// Parse a BTM Request Action frame body. The fixed part is dialog
/// token, request mode, disassociation timer (LE16) and validity
/// interval; the termination duration follows only when its mode bit
/// is set, then the candidate list only when its bit is set.
pub fn parse_btm_request(body: &[u8]) -> Option<BtmRequest> {
    let [CATEGORY_WNM, WNM_BTM_REQUEST, token, mode, timer_lo, timer_hi, validity, rest @ ..] =
        body
    else {
        return None;
    };
    let (termination, rest) = if mode & BTM_TERMINATION_INCLUDED != 0 {
        let tsf: [u8; 8] = rest.get(..8)?.try_into().ok()?;
        let duration = u16::from_le_bytes(rest.get(8..10)?.try_into().ok()?);
        (Some((tsf, duration)), &rest[10..])
    } else {
        (None, rest)
    };
    let candidates = if mode & BTM_CANDIDATE_LIST_INCLUDED != 0 {
        neighbors(rest)
    } else {
        Vec::new()
    };
    Some(BtmRequest {
        dialog_token: *token,
        request_mode: *mode,
        disassoc_timer: u16::from_le_bytes([*timer_lo, *timer_hi]),
        validity_interval: *validity,
        termination,
        candidates,
    })
}

/// Build a BTM Response Action frame body: dialog token, status,
/// BSS termination delay (0 unless the status asks for one) and the
/// target BSSID (zero when rejecting without a target).
pub fn btm_response(dialog_token: u8, status: u8, target: Option<[u8; 6]>) -> Vec<u8> {
    let mut frame = alloc::vec![CATEGORY_WNM, WNM_BTM_RESPONSE, dialog_token, status, 0];
    frame.extend_from_slice(&target.unwrap_or([0; 6]));
    frame
}

/// Pick the candidate to roam to: highest preference wins (absent
/// preference counts as 0), ties keep list order, the current BSSID
/// and a zero channel are never candidates. This is the in-kernel
/// SME's default policy; a driver with scan results re-ranks by
/// signal before reassociating, as wpa_supplicant does.
pub fn best_candidate(candidates: &[Neighbor], current: [u8; 6]) -> Option<&Neighbor> {
    candidates
        .iter()
        .filter(|c| c.bssid != current && c.bssid != [0; 6] && c.channel != 0)
        .max_by_key(|c| c.preference.unwrap_or(0))
}

/// The Mobility Domain element of an IE blob: (MDID, FT
/// capability/policy octet). Well-formed means length exactly 3;
/// a malformed element is reported as absent, never guessed.
pub fn mobility_domain(ies: &[u8]) -> Option<(u16, u8)> {
    for (id, body) in elements(ies) {
        if id == EID_MOBILITY_DOMAIN {
            return match body {
                [lo, hi, policy] => Some((u16::from_le_bytes([*lo, *hi]), *policy)),
                _ => None,
            };
        }
    }
    None
}

/// Whether an FT AKM may be admitted toward a BSS advertising `ies`:
/// the BSS must carry a Mobility Domain element, and when the
/// station is already in a mobility domain (`current`), the MDID
/// must match for an FT reassociation to stay in-domain.
pub fn ft_admitted(ies: &[u8], current: Option<u16>) -> bool {
    match (mobility_domain(ies), current) {
        (Some((mdid, _)), Some(current)) => mdid == current,
        (Some(_), None) => true,
        (None, _) => false,
    }
}

/// The Fast BSS Transition element's fixed head: MIC Control,
/// MIC (16), ANonce (32) and SNonce (32) — 82 octets before the
/// optional subelements (R1KH-ID, GTK, ...). Returns the MIC
/// Control field; key derivation stays with the RSNA owner.
pub fn ft_element_mic_control(ies: &[u8]) -> Option<u16> {
    for (id, body) in elements(ies) {
        if id == EID_FAST_BSS_TRANSITION {
            return body
                .get(..82)
                .map(|head| u16::from_le_bytes([head[0], head[1]]));
        }
    }
    None
}

/// What an in-kernel SME answers to a BTM Request (#4068): accept
/// toward a named candidate, or reject with a status code. This is
/// the decision wpa_supplicant makes for external-SME families
/// (`wnm_bss_tm_req`); families with an in-kernel SME had the
/// codecs and candidate ranking but no shared decision, so each
/// would have invented its own reject semantics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BtmDecision {
    /// Roam to this candidate; answer Accept with its BSSID.
    Accept(Neighbor),
    /// Answer Reject with this BTM status code, no target.
    Reject(u8),
}

/// Decide a BTM Request against the current BSS:
///
/// - A candidate list that yields a usable candidate (see
///   [`best_candidate`]) accepts toward the best one.
/// - No candidate list, or none usable: reject
///   `BTM_STATUS_REJECT_NO_SUITABLE_CANDIDATE` — unless
///   disassociation is imminent, where staying is not an option
///   either; the SME still rejects with no suitable candidate
///   (never fabricates a target) and the driver treats the
///   imminent disassociation as a roam-to-scan trigger. The
///   `disassoc_imminent` fact is carried by the request, not
///   hidden in the decision.
/// - ESS disassociation imminent with no candidate is the same
///   reject: there is no BSS in the ESS to name.
pub fn btm_decision(request: &BtmRequest, current: [u8; 6]) -> BtmDecision {
    match best_candidate(&request.candidates, current) {
        Some(candidate) => BtmDecision::Accept(*candidate),
        None => BtmDecision::Reject(BTM_STATUS_REJECT_NO_SUITABLE_CANDIDATE),
    }
}

/// The BTM Response frame body answering `request` under
/// [`btm_decision`]: dialog token echoed, Accept carries the
/// target BSSID, Reject carries the status and no target.
pub fn btm_answer(request: &BtmRequest, current: [u8; 6]) -> (BtmDecision, Vec<u8>) {
    let decision = btm_decision(request, current);
    let frame = match decision {
        BtmDecision::Accept(candidate) => btm_response(
            request.dialog_token,
            BTM_STATUS_ACCEPT,
            Some(candidate.bssid),
        ),
        BtmDecision::Reject(status) => btm_response(request.dialog_token, status, None),
    };
    (decision, frame)
}

/// In-kernel SME roaming session (#4068 wiring): owns the
/// current BSS + mobility domain and turns BTM / Neighbor
/// Report action frames into driver actions, so a family SME
/// answers 802.11k/v the same way instead of inventing reject
/// semantics per driver. The driver owns TX, scan and the
/// reassociation itself; FT key derivation stays with the RSNA
/// owner — this session only admits FT when the target MDID
/// matches and the caller holds PMK-R1 material.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoamSession {
    current_bssid: [u8; 6],
    mdid: Option<u16>,
    pending_target: Option<Neighbor>,
}

/// What the driver must do after a roaming-assistance frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RoamAction {
    /// Transmit this BTM Response, then reassociate to `target`
    /// before `deadline_ms` (from receipt; `None` = no deadline).
    AnswerAndRoam {
        /// BTM Response action frame body.
        frame: Vec<u8>,
        /// Candidate to reassociate to.
        target: Neighbor,
        /// Roam completion deadline in ms from receipt.
        deadline_ms: Option<u64>,
    },
    /// Transmit this BTM Response and stay; `deadline_ms` set
    /// means disassociation is imminent with no suitable
    /// candidate — scan for a roam target before it expires.
    AnswerAndStay {
        /// BTM Response action frame body.
        frame: Vec<u8>,
        /// Disassociation deadline in ms from receipt, if any.
        deadline_ms: Option<u64>,
    },
    /// Neighbor Report candidates worth scanning/roaming to,
    /// best first by preference.
    Candidates(Vec<Neighbor>),
    /// Frame not understood / not roaming assistance: drop it.
    Ignore,
}

impl RoamSession {
    /// Session on `current_bssid`, optionally inside mobility
    /// domain `mdid` (from the current AP's MDIE).
    pub fn new(current_bssid: [u8; 6], mdid: Option<u16>) -> Self {
        Self {
            current_bssid,
            mdid,
            pending_target: None,
        }
    }

    /// Current BSSID.
    pub fn current_bssid(&self) -> [u8; 6] {
        self.current_bssid
    }

    /// Record a completed roam/reassociation.
    pub fn roamed_to(&mut self, bssid: [u8; 6], mdid: Option<u16>) {
        self.current_bssid = bssid;
        self.mdid = mdid;
        self.pending_target = None;
    }

    /// Build a Neighbor Report Request (802.11k) for the driver
    /// to transmit when CQM signals a weakening link.
    pub fn neighbor_report_request(
        &self,
        dialog_token: u8,
        ssid: Option<&[u8]>,
    ) -> Option<Vec<u8>> {
        neighbor_report_request(dialog_token, ssid)
    }

    /// Consume one action frame body (category + action + ...).
    pub fn on_action_frame(&mut self, body: &[u8], beacon_interval_ms: u32) -> RoamAction {
        match body {
            [CATEGORY_WNM, WNM_BTM_REQUEST, ..] => {
                let Some(request) = parse_btm_request(body) else {
                    return RoamAction::Ignore;
                };
                let deadline_ms = btm_disassoc_deadline_ms(&request, beacon_interval_ms);
                let (decision, frame) = btm_answer(&request, self.current_bssid);
                match decision {
                    BtmDecision::Accept(target) => {
                        self.pending_target = Some(target);
                        RoamAction::AnswerAndRoam {
                            frame,
                            target,
                            deadline_ms,
                        }
                    }
                    BtmDecision::Reject(_) => RoamAction::AnswerAndStay { frame, deadline_ms },
                }
            }
            [CATEGORY_RADIO_MEASUREMENT, RM_NEIGHBOR_REPORT_RESPONSE, ..] => {
                let Some((_, mut candidates)) = parse_neighbor_report_response(body) else {
                    return RoamAction::Ignore;
                };
                candidates.retain(|c| c.bssid != self.current_bssid && c.channel != 0);
                candidates.sort_by_key(|c| core::cmp::Reverse(c.preference.unwrap_or(0)));
                candidates.truncate(MAX_CANDIDATES);
                RoamAction::Candidates(candidates)
            }
            _ => RoamAction::Ignore,
        }
    }

    /// Whether an FT reassociation to a BSS advertising `ies`
    /// may proceed: MDID must match the current domain (or the
    /// station must be entering one) and the RSNA owner must
    /// hold PMK-R1 for the target. Without key material this
    /// refuses — an FT AKM is never advertised on hope.
    pub fn ft_reassociation_admitted(&self, ies: &[u8], pmk_r1_held: bool) -> bool {
        pmk_r1_held && ft_admitted(ies, self.mdid)
    }

    /// The pending BTM target, if a roam was accepted and not
    /// yet completed via [`RoamSession::roamed_to`].
    pub fn pending_target(&self) -> Option<Neighbor> {
        self.pending_target
    }
}

#[cfg(test)]
mod roam_session_tests {
    use super::*;
    use alloc::vec;

    fn neighbor(bssid: [u8; 6], preference: u8) -> Neighbor {
        Neighbor {
            bssid,
            bssid_info: 0,
            operating_class: 81,
            channel: 36,
            phy_type: 0,
            preference: Some(preference),
        }
    }

    #[test]
    fn btm_accept_and_reject_paths() {
        let current = [1, 2, 3, 4, 5, 6];
        let mut session = RoamSession::new(current, Some(0x1234));
        // Hand-build a BTM request with one candidate element.
        let target = neighbor([9, 9, 9, 9, 9, 9], 200);
        let mut frame = vec![
            CATEGORY_WNM,
            WNM_BTM_REQUEST,
            7,
            BTM_CANDIDATE_LIST_INCLUDED | BTM_DISASSOC_IMMINENT,
            10,
            0,
            0,
            EID_NEIGHBOR_REPORT,
            16,
        ];
        frame.extend_from_slice(&target.bssid);
        frame.extend_from_slice(&0u32.to_le_bytes());
        frame.extend_from_slice(&[81, 36, 0]);
        frame.extend_from_slice(&[3, 1, 200]);
        match session.on_action_frame(&frame, 100) {
            RoamAction::AnswerAndRoam {
                target: t,
                deadline_ms,
                ..
            } => {
                assert_eq!(t.bssid, target.bssid);
                assert_eq!(deadline_ms, Some(1000));
            }
            other => panic!("expected roam, got {other:?}"),
        }
        assert_eq!(
            session.pending_target().map(|n| n.bssid),
            Some(target.bssid)
        );
        // No candidates + imminent: stay answer with deadline.
        let frame = vec![
            CATEGORY_WNM,
            WNM_BTM_REQUEST,
            8,
            BTM_DISASSOC_IMMINENT,
            5,
            0,
            0,
        ];
        match session.on_action_frame(&frame, 100) {
            RoamAction::AnswerAndStay { deadline_ms, .. } => {
                assert_eq!(deadline_ms, Some(500));
            }
            other => panic!("expected stay, got {other:?}"),
        }
        assert_eq!(session.on_action_frame(&[0, 0], 100), RoamAction::Ignore);
    }

    #[test]
    fn ft_admission_needs_mdid_and_key() {
        let session = RoamSession::new([1; 6], Some(0x1234));
        let ies = [EID_MOBILITY_DOMAIN, 3, 0x34, 0x12, 0];
        assert!(session.ft_reassociation_admitted(&ies, true));
        assert!(!session.ft_reassociation_admitted(&ies, false));
        let other = [EID_MOBILITY_DOMAIN, 3, 0x99, 0x99, 0];
        assert!(!session.ft_reassociation_admitted(&other, true));
    }
}

#[cfg(feature = "kernel-test")]
#[path = "roam_tests.rs"]
mod tests;

/// When a BTM request forces the station off the current BSS
/// (#4068): the disassociation timer counts beacon intervals
/// from receipt. Pure decision for the in-kernel SME: only a
/// disassoc-imminent request with a nonzero timer imposes a
/// deadline; a timer of 0 is unspecified (802.11: the AP may
/// disassociate at any time, so the SME must roam now rather
/// than wait), and a non-imminent request imposes none.
/// Returns milliseconds from receipt by which roaming must
/// complete, `Some(0)` for roam-now, `None` for no deadline.
pub fn btm_disassoc_deadline_ms(request: &BtmRequest, beacon_interval_ms: u32) -> Option<u64> {
    if !request.disassoc_imminent() && !request.ess_disassoc_imminent() {
        return None;
    }
    if request.disassoc_timer == 0 || beacon_interval_ms == 0 {
        return Some(0);
    }
    Some(u64::from(request.disassoc_timer) * u64::from(beacon_interval_ms))
}

#[cfg(test)]
mod w2l5_btm_deadline_tests {
    use super::*;

    fn request(mode: u8, timer: u16) -> BtmRequest {
        BtmRequest {
            dialog_token: 1,
            request_mode: mode,
            disassoc_timer: timer,
            validity_interval: 0,
            termination: None,
            candidates: Vec::new(),
        }
    }

    #[test]
    fn deadline_only_when_imminent() {
        assert_eq!(btm_disassoc_deadline_ms(&request(0, 10), 100), None);
        assert_eq!(
            btm_disassoc_deadline_ms(&request(BTM_DISASSOC_IMMINENT, 10), 100),
            Some(1000)
        );
        assert_eq!(
            btm_disassoc_deadline_ms(&request(BTM_DISASSOC_IMMINENT, 0), 100),
            Some(0)
        );
        assert_eq!(
            btm_disassoc_deadline_ms(&request(BTM_ESS_DISASSOC_IMMINENT, 5), 102),
            Some(510)
        );
    }
}
