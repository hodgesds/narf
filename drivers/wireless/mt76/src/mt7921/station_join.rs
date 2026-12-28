// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/mediatek/mt76/. See LICENSES.md.

//! MT76 live station join and disassociate dispatch.
//! Channel/power authorization, MLME open authentication/association
//! request/response loops, and peer record installation.
use super::{
    scan::{
        rx_drop::{self, Reason},
        rx_on_channel,
    },
    station::Command,
    Backend, Error, RadioInfo, ScanBss, Session, Stage, State, TIMEOUT_MS,
};
use crate::mt7921::{
    association::{disconnect_record_on, JoinPlan, Security},
    cmd, packet_tx,
};
use alloc::{collections::VecDeque, vec, vec::Vec};
use narf_wireless::eapol::{EapolRx, EapolRxError, Gtk, RsnaParams, Supplicant};
use zeroize::{Zeroize, Zeroizing};

#[path = "wowlan_security.rs"]
mod wowlan;

// net/mac80211/mlme.c MLME retry policy (mt76 sets REPORTS_TX_ACK_STATUS).
/// `IEEE80211_AUTH_MAX_TRIES` and `IEEE80211_ASSOC_MAX_TRIES`.
pub(super) const MLME_MAX_TRIES: u8 = 3;
/// `IEEE80211_AUTH_TIMEOUT_SHORT` (HZ / 10): the wait for a reply to an
/// ACKed Open System (or PMKSA-caching) Authentication.
const AUTH_TIMEOUT_SHORT_MS: u64 = 100;
/// `IEEE80211_AUTH_TIMEOUT_SAE` (2 * HZ): the wait for a reply to an ACKed
/// SAE Commit or Confirm, and the SAE `drv_mgd_prepare_tx` duration.
const AUTH_TIMEOUT_SAE_MS: u64 = 2_000;
/// `IEEE80211_ASSOC_TIMEOUT_SHORT` (HZ / 10): the wait for a reply to an
/// ACKed (Re)Association Request.
const ASSOC_TIMEOUT_SHORT_MS: u64 = 100;
/// `mt7921_mgd_prepare_tx` grant when mac80211 names no duration:
/// `jiffies_to_msecs(HZ)`.
const JOIN_ROC_MS: u32 = 1_000;

/// Frames drained per packet step (Linux `NAPI_POLL_WEIGHT`, 64:
/// `include/linux/netdevice.h`, wired by `netif_napi_add` ->
/// `netif_napi_add_weight(..., NAPI_POLL_WEIGHT)`; `mt76_dma_rx_poll`
/// in `drivers/net/wireless/mediatek/mt76/dma.c` processes up to
/// `budget` frames per poll, and `mt792x_poll_rx` hands it the NAPI
/// budget). The old bound of 4 amortized the per-step owner lock and
/// session step over 4 frames; 64 matches Linux's per-poll
/// granularity. The softirq round budget (`NETDEV_BUDGET`, 300
/// packets / 2 ms) still caps each round, so this changes per-step
/// granularity, not the round cap.
pub(super) const RX_POLL_BUDGET: usize = 64;

/// `WLAN_REASON_DEAUTH_LEAVING`: this station leaves the BSS.
pub(super) const WLAN_REASON_DEAUTH_LEAVING: u16 = 3;
/// No association comeback time was offered (`mlme_exchange`).
const NO_COMEBACK: u64 = u64::MAX;
/// `WLAN_STATUS_ASSOC_REJECTED_TEMPORARILY`.
const WLAN_STATUS_ASSOC_REJECTED_TEMPORARILY: u8 = 30;

/// mac80211's info line for a link that ends without an operator request:
/// `deauthenticated from %pM (Reason: %u=%s)`, `disassociated from ...`, or
/// a local decision such as `AP %pM changed caps/bw ... - disconnect`.
#[cold]
#[inline(never)]
fn note_link_loss(peer: [u8; 6], why: &str, reason: u16, from_ap: bool) {
    use core::fmt::Write;
    let by = if from_ap { "by AP" } else { "locally" };
    let _ = writeln!(
        crate::platform::Console,
        "mt76: AP {} {why} - disconnect (Reason: {reason}, {by})",
        Mac(peer)
    );
}

/// The closing Deauthentication `ieee80211_send_deauth_disassoc` builds
/// (`ieee80211_mgd_deauth` / `ieee80211_set_disassoc`): to and from the AP,
/// with `reason`; the Protected bit marks a PMF frame the hardware
/// encrypts under the still-installed PTK.
fn closing_deauth(peer: [u8; 6], own: [u8; 6], reason: u16, protect: bool) -> [u8; 26] {
    let mut deauth = [0u8; 26];
    deauth[0] = 0xc0;
    deauth[1] = if protect { 0x40 } else { 0 };
    deauth[4..10].copy_from_slice(&peer);
    deauth[10..16].copy_from_slice(&own);
    deauth[16..22].copy_from_slice(&peer);
    deauth[24..26].copy_from_slice(&reason.to_le_bytes());
    deauth
}

/// The firmware reported no JOIN grant for the closing Deauthentication
/// (`drv_mgd_prepare_tx` has no failure path in mac80211): the frame still
/// goes out, and this names the missing grant should the AP miss it.
#[cold]
#[inline(never)]
fn note_closing_without_grant(frequency_mhz: u32) {
    use core::fmt::Write;
    let _ = writeln!(
        crate::platform::Console,
        "mt76: no join grant at {frequency_mhz} MHz for the closing deauthentication; sending it anyway"
    );
}

/// The station's TX grant failed its check without a policy change to
/// re-derive from (a cleared policy, a revoked device): the owner fails
/// closed for recovery. Logged once, on the transition.
#[cold]
#[inline(never)]
fn note_tx_grant_revoked(error: Error, step: &str) {
    use core::fmt::Write;
    let _ = writeln!(
        crate::platform::Console,
        "mt76: station TX grant revoked ({error:?}) at {step}; failing the station closed"
    );
}

/// The closing Deauthentication is not sent: the policy no longer permits
/// TX on the operating channel (or the device is gone). The AP learns of
/// the leave only from its own inactivity timer.
#[cold]
#[inline(never)]
fn note_closing_not_sent(channel: u8, error: Error) {
    use core::fmt::Write;
    let _ = writeln!(
        crate::platform::Console,
        "mt76: closing deauthentication not sent on channel {channel}: TX not permitted ({error:?})"
    );
}

/// What made an associated station's control work due
/// (`service_control_in`).
#[derive(Clone, Copy, Debug)]
struct ControlDue {
    switch: bool,
    width: bool,
    wmm: bool,
    beacon_timing: bool,
    policy: bool,
    power_save: bool,
    control: usize,
    rx_ba: bool,
    tx_ba: bool,
}
impl ControlDue {
    fn any(self) -> bool {
        self.switch
            || self.width
            || self.wmm
            || self.beacon_timing
            || self.policy
            || self.power_save
            || self.control != 0
            || self.rx_ba
            || self.tx_ba
    }
}

/// One line per control pass, before its first firmware command.
#[cold]
#[inline(never)]
fn note_control_due(due: ControlDue) {
    use core::fmt::Write;
    let _ = writeln!(
        crate::platform::Console,
        "mt76: station control work: switch={} width={} wmm={} beacon_timing={} policy={} ps={} control_frames={} rx_ba={} tx_ba={}",
        due.switch,
        due.width,
        due.wmm,
        due.beacon_timing,
        due.policy,
        due.power_save,
        due.control,
        due.rx_ba,
        due.tx_ba
    );
}

/// `%pM`.
pub(super) struct Mac(pub(super) [u8; 6]);
impl core::fmt::Display for Mac {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let m = self.0;
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            m[0], m[1], m[2], m[3], m[4], m[5]
        )
    }
}

/// mac80211 `ieee80211_rx_mgmt_assoc_resp`: `frame` is this join's
/// (Re)Association Response rejecting it temporarily
/// (`WLAN_STATUS_ASSOC_REJECTED_TEMPORARILY`) with a Timeout Interval
/// element of type `WLAN_TIMEOUT_ASSOC_COMEBACK`: the comeback time in TUs.
/// An AP with PMF answers so while its SA Query still checks the station's
/// previous association.
pub(super) fn association_comeback(
    frame: &[u8],
    own: [u8; 6],
    bssid: [u8; 6],
    reassociation: bool,
) -> Option<u32> {
    let subtype = if reassociation { 0x30 } else { 0x10 };
    if frame.len() < 30
        || frame[0] != subtype
        || frame[1] & 0xc7 != 0
        || frame[22] & 15 != 0
        || frame[4..10] != own
        || frame[10..16] != bssid
        || frame[16..22] != bssid
        || u16::from_le_bytes([frame[26], frame[27]])
            != u16::from(WLAN_STATUS_ASSOC_REJECTED_TEMPORARILY)
    {
        return None;
    }
    let mut ies = &frame[30..];
    while ies.len() >= 2 {
        let len = usize::from(ies[1]);
        let body = ies.get(2..2 + len)?;
        // WLAN_EID_TIMEOUT_INTERVAL, `sizeof(struct ieee80211_timeout_interval_ie)`.
        if ies[0] == 56 && len == 5 && body[0] == 3 {
            return Some(u32::from_le_bytes([body[1], body[2], body[3], body[4]]));
        }
        ies = &ies[2 + len..];
    }
    None
}

/// A failed join's facts for its in-place undo (`leave_failed_join`).
#[derive(Clone, Copy, Debug)]
struct FailedJoin {
    info: super::RadioInfo,
    /// The AP accepted the association response.
    associated: bool,
    installed_ptk: bool,
    protect_teardown: bool,
    /// The negotiated HE profile: its BSS HE record is cleared too.
    he: Option<crate::mt7921::he::Profile>,
    permission: Option<crate::mt7921::association::TxPermission>,
    error: Error,
}

/// Whether a failed join is undone in place rather than by firmware
/// recovery. A refusal (status code, unacknowledged frame), an unanswered
/// exchange or a bad frame from the AP leaves the firmware working; Linux
/// resets only when the MCU itself stops answering (`mt792x_reset` from
/// `mt7921_mcu_parse_response`), which the undo's own commands then show.
/// A gone, revoked or unprogrammable device cannot be undone in place, nor
/// a host without the entropy every handshake needs.
fn join_failure_leaves_cleanly(error: Error) -> bool {
    !matches!(
        error,
        Error::DeviceGone
            | Error::EntropyUnavailable
            | Error::Authority
            | Error::Register
            | Error::Ring
            | Error::Allocation
            | Error::DmaAddress
            | Error::InvalidIdentity
            | Error::Cancelled
    )
}

/// `%pM rejected association temporarily; comeback duration %u TU (%u ms)`.
#[cold]
#[inline(never)]
fn note_comeback(bssid: [u8; 6], tu: u32) {
    use core::fmt::Write;
    let ms = u64::from(tu) * 1024 / 1000;
    let _ = writeln!(
        crate::platform::Console,
        "mt76: {} rejected association temporarily; comeback duration {tu} TU ({ms} ms)",
        Mac(bssid)
    );
    // NL80211_CMD_ASSOC_COMEBACK: the WIFI family host (version 2) carries
    // no such event, so the module build reports the line above only.
    #[cfg(feature = "builtin")]
    crate::iface::report_assoc_comeback(bssid, tu);
}

/// mac80211's `authenticate with %pM` / `associate with %pM` info lines.
#[cold]
#[inline(never)]
pub(super) fn note_join_step(step: &str, bssid: [u8; 6]) {
    use core::fmt::Write;
    let _ = writeln!(crate::platform::Console, "mt76: {step} {}", Mac(bssid));
}

/// mac80211's per-try line (`send auth to %pM (try %d/%d)`), here only for a
/// try that is retried or the last one that failed.
#[cold]
#[inline(never)]
fn note_mlme_try(step: &str, attempt: u8, why: &str) {
    use core::fmt::Write;
    let next = if attempt < MLME_MAX_TRIES {
        "retrying"
    } else {
        "giving up"
    };
    let _ = writeln!(
        crate::platform::Console,
        "mt76: {step} try {attempt}/{MLME_MAX_TRIES}: {why}; {next}"
    );
}

/// Association-owned RSNA state. Key bytes are never included in driver
/// diagnostics. Keeping the same supplicant across RX permits PTK/GTK rekeys
/// and preserves its key-reinstallation and EAPOL replay checks.
pub(super) struct StationSecurity {
    supplicant: Supplicant,
    pub(super) port_open: bool,
    pub(super) pairwise: [u64; 17],
    group: [Option<[u64; 17]>; 4],
    pending: VecDeque<(Vec<u8>, bool)>,
    /// PMF negotiated (`JoinPlan::pmf()`): robust management frames are
    /// protected once the PTK is installed (mac80211 `sta->mfp`).
    pub(super) pmf: bool,
    /// The PTK is installed in WCID 1 (`ieee80211_drop_unencrypted_mgmt`
    /// requires `rx->sta->ptk_idx` / a pairwise key before it drops).
    ptk_installed: bool,
    /// Received unicast robust-management CCMP PN (mac80211 security_idx
    /// `IEEE80211_NUM_TIDS` for management frames).
    management_pn: u64,
    /// The installed IGTK for software BIP verification (mt76 hands BIP
    /// group management frames to mac80211 `ieee80211_crypto_aes_*_decrypt`).
    igtk: narf_wireless::mfp::BipKeyStore,
    /// The negotiated pairwise, group and group management ciphers.
    pub(super) ciphers: narf_wireless::rsn::Ciphers,
    /// The last installed CCMP group key index, repeated as `key[0]` of
    /// the IGTK record (`sta_key_conf`).
    gtk_id: u8,
}

impl core::fmt::Debug for StationSecurity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StationSecurity").finish_non_exhaustive()
    }
}

impl StationSecurity {
    fn port_open(&self) -> bool {
        self.port_open && self.pending.is_empty()
    }
    pub(super) fn has_pending(&self) -> bool {
        !self.port_open()
    }
    pub(super) fn new(
        bss: &ScanBss,
        plan: &JoinPlan,
        own: [u8; 6],
        pmk: &[u8; 32],
    ) -> Result<Self, Error> {
        let body = plan.rsn_body().ok_or(Error::Bounds)?;
        let mut assoc_ie = vec![48, body.len() as u8];
        assoc_ie.extend_from_slice(&body);
        // SAE repeats its RSNXE (SAE-H2E) in message 2/4 (wpa_supplicant
        // `wpa_sm_set_assoc_rsnxe`).
        if let Some(rsnxe) = plan.sae().and_then(|sae| sae.station_rsnxe()) {
            assoc_ie.extend_from_slice(&[244, rsnxe.len() as u8]);
            assoc_ie.extend_from_slice(&rsnxe);
        }
        let key_mgmt = plan.akm().ok_or(Error::Bounds)?;
        let pmf = plan.pmf();
        let ciphers = plan.ciphers();
        if crate::mt7921::association::mcu_data_cipher(ciphers.pairwise).is_none()
            || crate::mt7921::association::mcu_data_cipher(ciphers.group).is_none()
            || !ciphers.valid()
        {
            return Err(Error::Bounds);
        }
        let mut ies = &bss.information_elements[..];
        let mut ap_rsn_ie = None;
        let mut ap_rsnxe = None;
        while !ies.is_empty() {
            let header = ies.get(..2).ok_or(Error::Bounds)?;
            let ie = ies.get(..2 + usize::from(header[1])).ok_or(Error::Bounds)?;
            if header[0] == 48 {
                ap_rsn_ie = Some(ie.to_vec());
            }
            if header[0] == 244 {
                if ap_rsnxe.is_some() || ie.len() < 3 || usize::from(ie[2] & 15) + 3 != ie.len() {
                    return Err(Error::Bounds);
                }
                ap_rsnxe = Some(ie.to_vec());
            }
            ies = &ies[ie.len()..];
        }
        Ok(Self {
            port_open: false,
            supplicant: Supplicant::new(bss.bssid, own, [0; 32]).with_rsna(RsnaParams {
                key_mgmt,
                pmk: pmk.to_vec(),
                assoc_ie,
                ap_rsn_ie: ap_rsn_ie.ok_or(Error::Bounds)?,
                ap_rsnxe,
                pairwise_key_len: ciphers.pairwise_key_len(),
                group_key_len: ciphers.group_key_len(),
                mgmt_group_key_len: pmf.then_some(ciphers.mgmt_key_len()),
                pmf,
            }),
            pairwise: [0; 17],
            group: [None; 4],
            pending: VecDeque::new(),
            pmf,
            ptk_installed: false,
            management_pn: 0,
            igtk: narf_wireless::mfp::BipKeyStore::new(),
            ciphers,
            gtk_id: 0,
        })
    }

    fn process(
        &mut self,
        pdu: &[u8],
        encrypted: bool,
        mut fill: impl FnMut(&mut [u8]) -> Result<(), Error>,
    ) -> Result<Option<EapolRx>, Error> {
        let mut failure = None;
        let result = self.supplicant.rx_eapol_with_nonce(pdu, encrypted, || {
            let mut fresh = Zeroizing::new([0; 32]);
            match fill(&mut fresh[..]) {
                Ok(()) => Some(*fresh),
                Err(error) => {
                    failure = Some(error);
                    None
                }
            }
        });
        match result {
            Ok(rx) => {
                // Every accepted handshake step owns the closed port until
                // its real reply/key receipts explicitly authorize it below.
                self.port_open = false;
                Ok(Some(rx))
            }
            Err(EapolRxError::Drop(_)) => Ok(None),
            Err(EapolRxError::NonceUnavailable) => {
                Err(failure.unwrap_or(Error::EntropyUnavailable))
            }
            Err(_) => Err(Error::MalformedEvent),
        }
    }

    pub(super) fn commit_group(&mut self, gtk: &Gtk) -> Result<(), Error> {
        if gtk.key_id > 3 || gtk.key.len() != self.ciphers.group_key_len() {
            return Err(Error::MalformedEvent);
        }
        self.group[usize::from(gtk.key_id)] = Some([group_rsc(gtk); 17]);
        self.gtk_id = gtk.key_id;
        self.supplicant.group_keys_installed(Some(&gtk.key), None);
        Ok(())
    }

    /// The firmware accepted the PTK record: WCID 1 now protects robust
    /// management frames under PMF. A new PTK restarts the management PN.
    pub(super) fn commit_pairwise(&mut self) {
        self.supplicant.pairwise_key_installed();
        self.pairwise.fill(0);
        self.management_pn = 0;
        self.ptk_installed = true;
    }

    /// The firmware accepted the IGTK record. The KDE IPN is the AP's last
    /// IPN; mac80211 seeds the BIP replay counter with it.
    pub(super) fn commit_igtk(&mut self, igtk: &narf_wireless::eapol::Igtk) -> Result<(), Error> {
        let mut ipn = [0; 8];
        ipn[..6].copy_from_slice(&igtk.ipn);
        let key = narf_wireless::mfp::BipKey::new(
            self.ciphers.group_mgmt,
            &igtk.key,
            igtk.key_id,
            u64::from_le_bytes(ipn),
        )
        .map_err(|_| Error::MalformedEvent)?;
        self.igtk.install_active(key);
        self.supplicant.group_keys_installed(None, Some(&igtk.key));
        Ok(())
    }

    /// The hardware decrypted `rx` under the negotiated cipher of the key
    /// it names (pairwise key 0, else a GTK); mac80211 checks the RX key's
    /// cipher the same way before it trusts RX_FLAG_DECRYPTED.
    pub(super) fn decrypted_by(&self, rx: &super::scan::CcmpRx) -> bool {
        let suite = if rx.key_id == 0 {
            self.ciphers.pairwise
        } else {
            self.ciphers.group
        };
        crate::mt7921::association::mac_data_cipher(suite) == Some(rx.cipher)
    }

    /// The installed GTK, for the IGTK record's BIP batch `key[0]`.
    pub(super) fn gtk(&self) -> Option<(u8, &[u8])> {
        self.supplicant
            .gtk
            .as_deref()
            .filter(|gtk| gtk.len() == self.ciphers.group_key_len())
            .map(|gtk| (self.gtk_id, gtk))
    }

    /// Robust management frames are CCMP/BIP protected (mac80211
    /// `ieee80211_use_mfp` + an installed pairwise key).
    pub(super) fn protects_management(&self) -> bool {
        self.pmf && self.ptk_installed
    }

    /// mac80211 `ieee80211_drop_unencrypted_mgmt` and the CCMP/BIP
    /// management receive paths, for one native management MPDU from the
    /// AP. `None` drops the frame; `Some` is the admitted MPDU with the
    /// Protected bit cleared and any MMIE removed. Non-robust frames and
    /// frames before the PTK pass unchanged (protected ones are dropped).
    pub(super) fn admit_management(
        &mut self,
        frame: &[u8],
        ccmp: Option<super::scan::CcmpRx>,
    ) -> Option<Vec<u8>> {
        let protected = frame.get(1).is_some_and(|fc| fc & 0x40 != 0);
        if !self.protects_management() || !robust_management(frame) {
            return (!protected && ccmp.is_none()).then(|| frame.to_vec());
        }
        if frame[4] & 1 != 0 {
            // Group-addressed robust frames are never CCMP protected; BIP
            // (MMIE) under the installed IGTK (ieee80211_crypto_aes_cmac_decrypt).
            if protected || ccmp.is_some() {
                return None;
            }
            let body =
                narf_wireless::mfp::bip_verify(&mut self.igtk, &frame[..24], &frame[24..]).ok()?;
            let mut out = frame[..24].to_vec();
            out.extend_from_slice(body);
            return Some(out);
        }
        // Unicast: hardware-decrypted under the pairwise key only, with a
        // strictly increasing management PN (ieee80211_crypto_ccmp_decrypt).
        let ccmp = ccmp?;
        if !protected
            || ccmp.key_id != 0
            || !self.decrypted_by(&ccmp)
            || ccmp.pn <= self.management_pn
        {
            return None;
        }
        self.management_pn = ccmp.pn;
        let mut out = frame.to_vec();
        out[1] &= !0x40;
        Some(out)
    }
}

impl Drop for StationSecurity {
    fn drop(&mut self) {
        // Supplicant owns the only PMK/PTK/GTK copies retained by this driver.
        if let Some(params) = &mut self.supplicant.rsna {
            params.pmk.zeroize();
        }
        for ptk in [&mut self.supplicant.ptk, &mut self.supplicant.tptk]
            .into_iter()
            .flatten()
        {
            ptk.kck.zeroize();
            ptk.kek.zeroize();
            ptk.tk.zeroize();
        }
        for key in [&mut self.supplicant.gtk, &mut self.supplicant.igtk]
            .into_iter()
            .flatten()
        {
            key.zeroize();
        }
        // BipKey keys are Zeroizing: dropping them wipes the IGTKs.
        self.igtk = narf_wireless::mfp::BipKeyStore::new();
    }
}

/// The GTK's receive sequence counter as a 48-bit CCMP/GCMP packet number.
/// The Key RSC field is eight octets; wpa_supplicant (`wpa_sm_set_key`
/// with a 6-octet seq for CCMP/GCMP) and mac80211 (`ieee80211_key_alloc`
/// seq_len 6) use only the low six, so APs that leave junk in the upper two
/// still install.
fn group_rsc(gtk: &Gtk) -> u64 {
    let mut rsc = [0; 8];
    rsc[..6].copy_from_slice(&gtk.rsc[..6]);
    u64::from_le_bytes(rsc)
}

/// Linux v7.2 include/linux/ieee80211.h `_ieee80211_is_robust_mgmt_frame`:
/// Deauthentication, Disassociation and Action frames outside the
/// non-robust categories (Public 4, HT 7, Unprotected WNM 11,
/// Self-Protected 15, Unprotected DMG 20, VHT 21, Unprotected S1G 22,
/// Vendor-specific 127); a protected Action frame is always robust.
pub(crate) fn robust_management(frame: &[u8]) -> bool {
    if frame.len() < 24 || frame[0] & 0x0c != 0 {
        return false;
    }
    match frame[0] {
        0xa0 | 0xc0 => true,
        0xd0 => {
            frame[1] & 0x40 != 0
                || frame
                    .get(24)
                    .is_some_and(|c| !matches!(*c, 4 | 7 | 11 | 15 | 20 | 21 | 22 | 127))
        }
        _ => false,
    }
}

/// mac80211 rx.c `ieee80211_process_sa_query_req`: a station answers an
/// admitted SA Query Request (category 8, action 0) from its BSSID that is
/// addressed to it with an SA Query Response carrying the same transaction
/// identifier, DA = SA of the request and BSSID = the AP. `ieee80211_rx_h_action`
/// requires `IEEE80211_MIN_ACTION_SIZE + sizeof(sa_query)` (28) octets.
pub(crate) fn sa_query_response(frame: &[u8], own: [u8; 6], peer: [u8; 6]) -> Option<Vec<u8>> {
    if frame.len() < 28
        || frame[0] != 0xd0
        || frame[1] & 0x40 != 0
        || frame[4..10] != own
        || frame[10..16] != peer
        || frame[16..22] != peer
        || frame[24..26] != [8, 0]
    {
        return None;
    }
    let mut response = vec![0; 28];
    response[0] = 0xd0;
    response[4..10].copy_from_slice(&peer);
    response[10..16].copy_from_slice(&own);
    response[16..22].copy_from_slice(&peer);
    response[24..26].copy_from_slice(&[8, 1]);
    response[26..28].copy_from_slice(&frame[26..28]);
    Some(response)
}

/// Linux ieee80211_hdrlen for three-address data. The Order bit extends
/// only QoS headers. A-MSDU payloads take their own deaggregation path.
fn station_msdu_body(frame: &[u8], fc: u16) -> Option<&[u8]> {
    if fc & 0x80 == 0 {
        return frame.get(24..);
    }
    if frame.get(24)? & 0x80 != 0 {
        return None;
    }
    let header_len = if fc & 0x8000 != 0 { 30 } else { 26 };
    frame.get(header_len..)
}

pub(crate) fn extract_eapol(frame: &[u8]) -> Option<&[u8]> {
    extract_native_eapol(frame, false)
}
fn extract_native_eapol(frame: &[u8], decrypted: bool) -> Option<&[u8]> {
    let header = frame.get(..24)?;
    // Only validated native decrypt metadata can describe an IV/MIC-stripped
    // protected EAPOL body. This check leaves the original header untouched.
    let fc =
        u16::from_le_bytes([header[0], header[1]]) & if decrypted { !0x4000 } else { u16::MAX };
    if !matches!(fc & 0xff, 0x08 | 0x88)
        || !matches!(fc & 0x4700, 0x0100 | 0x0200)
        || header[22] & 15 != 0
    {
        return None;
    }
    let body = station_msdu_body(frame, fc)?;
    let pdu = body.strip_prefix(&[0xaa, 0xaa, 3, 0, 0, 0, 0x88, 0x8e])?;
    let eapol = pdu.get(..4)?;
    if !(1..=3).contains(&eapol[0]) || !matches!(eapol[1], 0 | 3) {
        return None;
    }
    pdu.get(..4 + usize::from(u16::from_be_bytes([eapol[2], eapol[3]])))
}

/// An authenticator EAPOL PDU must come from the negotiated AP to this
/// station, in a validated native FromDS MPDU. Ethernet/descriptor fallbacks
/// cannot establish peer identity for the controlled port.
pub(super) fn peer_eapol(
    packet: &[u8],
    own: [u8; 6],
    peer: [u8; 6],
    channel: u8,
    modern: bool,
) -> Option<&[u8]> {
    let frame = rx_on_channel(packet, channel, modern)?;
    let header = frame.get(..24)?;
    if header[1] & 3 != 2
        || header[4..10] != own
        || header[10..16] != peer
        || header[16..22] != peer
    {
        return None;
    }
    extract_eapol(frame)
}

pub(crate) fn wrap_eapol_frame(own: [u8; 6], peer: [u8; 6], eapol: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(24 + 8 + eapol.len());
    frame.extend_from_slice(&[0x08, 0x01]); // 802.11 Data to-DS
    frame.extend_from_slice(&[0x00, 0x00]); // duration
    frame.extend_from_slice(&peer); // Addr1: BSSID
    frame.extend_from_slice(&own); // Addr2: SA
    frame.extend_from_slice(&peer); // Addr3: DA
    frame.extend_from_slice(&[0x00, 0x00]); // seq ctrl
    frame.extend_from_slice(&[0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8e]); // LLC/SNAP EAPOL
    frame.extend_from_slice(eapol);
    frame
}

/// RFC1042 LLC/SNAP header (`rfc1042_header`, IEEE 802.1H selective translation).
const RFC1042: [u8; 6] = [0xaa, 0xaa, 3, 0, 0, 0];
/// IEEE 802.1H bridge-tunnel LLC/SNAP header (`bridge_tunnel_header`).
const BRIDGE_TUNNEL: [u8; 6] = [0xaa, 0xaa, 3, 0, 0, 0xf8];
/// Largest 802.3 length-framed MSDU (`ETH_DATA_LEN`). Values 1501..1535 are
/// neither lengths nor EtherTypes, so a longer LLC body cannot be framed.
const MAX_LLC_BODY: usize = 1500;

/// Linux `ieee80211_get_8023_tunnel_proto`: RFC1042 (except AARP/IPX, which
/// 802.1H keeps LLC-encapsulated) or bridge-tunnel SNAP yields its EtherType.
fn tunnel_protocol(body: &[u8]) -> Option<[u8; 2]> {
    let snap = body.get(..8)?;
    let protocol = [snap[6], snap[7]];
    let rfc1042 = snap[..6] == RFC1042 && !matches!(u16::from_be_bytes(protocol), 0x80f3 | 0x8137);
    // A tunnelled value below 0x0600 would be an 802.3 length, not an
    // EtherType; keep such bodies LLC-encapsulated rather than misframing.
    (rfc1042 || snap[..6] == BRIDGE_TUNNEL)
        .then_some(protocol)
        .filter(|protocol| u16::from_be_bytes(*protocol) >= 0x0600)
}

/// `ieee80211_build_hdr`: the LLC/SNAP header that the type of an Ethernet
/// frame asks for, and where the rest of the MSDU starts in the frame. An
/// 802.3 frame has a length there and brings its own LLC header.
pub(super) fn encapsulation(frame: &[u8]) -> (&'static [u8], usize) {
    match u16::from_be_bytes([frame[12], frame[13]]) {
        0x80f3 | 0x8137 => (&BRIDGE_TUNNEL, 12),
        0..=0x05ff => (&[], 14),
        _ => (&RFC1042, 12),
    }
}

/// The type or length field and the payload of the Ethernet frame for a
/// received MSDU: RFC1042/bridge-tunnel SNAP is replaced by its EtherType,
/// while any other LLC body (AARP/IPX SNAP, STP/NetBIOS LLC, other OUIs) is
/// delivered as an 802.3 length-framed MSDU with its LLC header intact.
pub(super) fn decapsulate(body: &[u8]) -> Option<([u8; 2], &[u8])> {
    let (type_or_length, payload) = match tunnel_protocol(body) {
        Some(protocol) => (protocol, &body[8..]),
        // An 802.3 MSDU carries at least the 802.2 DSAP/SSAP/control header.
        None if body.len() >= 3 => (u16::try_from(body.len()).ok()?.to_be_bytes(), body),
        None => return None,
    };
    (payload.len() <= MAX_LLC_BODY).then_some((type_or_length, payload))
}

/// Convert an unfragmented native station RX frame to an Ethernet/802.3 frame,
/// following Linux `ieee80211_data_to_8023_exthdr` for a non-A-MSDU, non-mesh
/// station (`decapsulate`).
/// The retained transport disables RX header translation. Rejected native
/// frames must never be reinterpreted as an already translated Ethernet frame.
pub fn to_ethernet(frame: &[u8]) -> Option<Vec<u8>> {
    let header = frame.get(..24)?;
    let fc = u16::from_le_bytes([header[0], header[1]]);
    if !matches!(fc & 0xff, 0x08 | 0x88)
        || fc & 0x4700 != 0x0200 // FromDS only, unfragmented and already decrypted.
        || header[22] & 15 != 0
    {
        return None;
    }
    let (type_or_length, payload) = decapsulate(station_msdu_body(frame, fc)?)?;
    let mut eth = Vec::with_capacity(14 + payload.len());
    eth.extend_from_slice(&header[4..10]);
    eth.extend_from_slice(&header[16..22]);
    eth.extend_from_slice(&type_or_length);
    eth.extend_from_slice(payload);
    Some(eth)
}

impl<B: Backend> Session<B> {
    pub(super) fn renew_receive_epoch(&mut self) -> Result<(), Error> {
        // A GO fence leaves the home station owner untouched.
        if self.go_role() {
            return self.renew_go_receive_epoch();
        }
        self.cancel_transmit_ba_restart();
        // No partial MSDU survives a key or association change.
        self.station.rx_fragments.clear();
        self.backend.close_receive_capture(0);
        self.receive_epoch = 0;
        self.receive_epoch = super::NEXT_RECEIVE_EPOCH
            .fetch_update(
                core::sync::atomic::Ordering::Relaxed,
                core::sync::atomic::Ordering::Relaxed,
                |epoch| epoch.checked_add(1),
            )
            .map_err(|_| Error::Bounds)?;
        self.station.epoch = self.receive_epoch;
        // A fence of this owner is not a fence of the other station owner:
        // the shared capture stays open while that owner is current, and
        // this owner moves its floor again before it next admits a copy.
        self.close_own_receive_capture();
        Ok(())
    }
    /// Close this owner's copy-time port. The shared capture stays open
    /// while the other station owner is current (its copies keep their
    /// copy-time port) and this owner is marked fenced instead
    /// (`sync_receive_capture`). Without a group owner: a plain close.
    pub(super) fn close_own_receive_capture(&mut self) {
        self.backend.close_receive_capture(self.receive_epoch);
        if self.other_receive_current().unwrap_or(false)
            && self
                .backend
                .open_receive_capture(self.receive_epoch)
                .is_ok()
        {
            self.station.fenced = true;
        }
    }
    /// Open the shared capture while either station owner is current.
    /// A copy's `port_open` is copy-time state of the shared capture, so an
    /// owner that was not current while the capture stayed open for the
    /// other owner is marked fenced, and on becoming current it renews the
    /// epoch (its floor) before admitting anything: no copy captured while
    /// its own port was closed can reach it. Single-owner sessions never
    /// open the capture for a non-current owner, so nothing changes there.
    pub(super) fn sync_receive_capture(&mut self) -> Result<bool, Error> {
        let mut own = self.receive_current(self.receive_epoch)?;
        if own && self.station.fenced {
            self.renew_receive_epoch()?;
            self.station.fenced = false;
            own = self.receive_current(self.receive_epoch)?;
        }
        let other = self.other_receive_current()?;
        if own || other {
            self.backend.open_receive_capture(self.receive_epoch)?;
            if !own {
                self.station.fenced = true;
            }
            if !other {
                if let Some(group) = self.group.as_mut() {
                    group.station.fenced = true;
                }
            }
            Ok(true)
        } else {
            self.backend.close_receive_capture(self.receive_epoch);
            Ok(false)
        }
    }
    pub(super) fn receive_current(&self, epoch: u64) -> Result<bool, Error> {
        self.owner_receive_current(&self.station, &self.state, epoch)
    }
    /// The swapped-out station owner (the group link, or the home link
    /// while a group operation runs) under the same shared capture epoch.
    pub(super) fn other_receive_current(&self) -> Result<bool, Error> {
        let group = match self.group.as_ref() {
            Some(other) => {
                self.owner_receive_current(&other.station, &other.state, self.receive_epoch)?
            }
            None => false,
        };
        // A live concurrent GO keeps the shared capture open too.
        Ok(group || self.go_receive_current(self.receive_epoch)?)
    }
    pub(super) fn owner_receive_current(
        &self,
        station: &super::StationLink,
        state: &State,
        epoch: u64,
    ) -> Result<bool, Error> {
        if !self.epoch_admits(station, epoch)
            || station.peer_lost
            || !matches!(state, State::Associated { .. })
            || station
                .security
                .as_ref()
                .is_some_and(|security| !security.port_open())
        {
            return Ok(false);
        }
        self.backend.check()?;
        // cfg80211 can install the AP's country IE immediately after CONNECT.
        // Close publication until service_regulatory has applied the new
        // limits or decided that this station must leave its channel.
        if self.policy_changed(station) {
            return Ok(false);
        }
        let Some(permission) = station.permission else {
            return Ok(false);
        };
        self.backend.check_tx_permission(permission)?;
        Ok(true)
    }
    pub(super) fn publish_receive(
        &self,
        epoch: u64,
        publish: impl FnOnce(),
    ) -> Result<bool, Error> {
        if !self.receive_current(epoch)? {
            return Ok(false);
        }
        publish();
        Ok(true)
    }
    pub(super) fn prepare_ht20_receive(
        &mut self,
        bss: &ScanBss,
    ) -> Result<super::Ht20ReceiveInfo, Error> {
        let info = match self.state {
            State::RadioReady(info) | State::ScanReady(info) => info,
            _ => return Err(Error::Busy),
        };
        self.backend.check()?;
        let receiver = super::amsdu::Receiver::prepare(info, bss)?;
        let info = receiver.info();
        self.station.ht20_rx = Some(receiver);
        self.station.received_msdu.clear();
        Ok(info)
    }

    pub(super) fn clear_aggregate_receive(&mut self) {
        if let Some(receiver) = &mut self.station.ht20_rx {
            receiver.clear();
        }
        self.station.received_msdu.clear();
        self.station.rx_fragments.clear();
    }

    /// Linux `ieee80211_rx_h_defragment` for the native station path. Each
    /// hardware-decrypted fragment must beat the current per-queue replay
    /// counter, and continuations must carry PN `last + 1`; only a complete
    /// MSDU advances the counter (to the last fragment's PN). Fragments
    /// bypass the BA reorder buffer, as in `ieee80211_rx_reorder_ampdu`.
    /// The controlled port never accepts a fragmented EAPOL PDU. `raw` is
    /// the RX packet, for drop accounting.
    fn receive_fragment(
        &mut self,
        native: &super::scan::NativeRx<'_>,
        raw: &[u8],
    ) -> Option<Vec<u8>> {
        let modern = self.firmware.connac3;
        let drop = |reason| {
            rx_drop::count(reason, raw, modern);
            None
        };
        let frame = native.frame;
        let header = frame.get(..24)?;
        let fragmented = header[1] & 0x04 != 0 || header[22] & 15 != 0;
        // Fragments are never A-MPDU subframes, and the RXD FRAG marker must
        // agree with the MAC header before any PN is trusted.
        if native.ampdu || native.amsdu != 0 || native.fragment != fragmented {
            return drop(Reason::Fragment);
        }
        let pn = match (native.ccmp, self.station.security.as_ref()) {
            (Some(ccmp), Some(security)) if ccmp.key_id == 0 && security.decrypted_by(&ccmp) => {
                Some(ccmp.pn)
            }
            (None, None) => None,
            (Some(_), _) => return drop(Reason::Cipher),
            (None, Some(_)) => return drop(Reason::Unprotected),
        };
        let Some((fragment, _)) = super::fragment::Cache::parse(frame, pn) else {
            return drop(Reason::Fragment);
        };
        if let (Some(pn), Some(security)) = (pn, self.station.security.as_ref()) {
            if pn <= security.pairwise[fragment.queue] {
                return drop(Reason::Replay);
            }
        }
        // An incomplete MSDU is held, not dropped.
        let complete = self
            .station
            .rx_fragments
            .insert(frame, pn, self.backend.now_ns())?;
        let ethernet = to_ethernet(&complete.frame)?;
        if ethernet[12..14] == [0x88, 0x8e] {
            return drop(Reason::Fragment);
        }
        if let (Some(security), Some((_, last))) = (self.station.security.as_mut(), complete.pn) {
            security.pairwise[complete.queue] = last;
        }
        Some(ethernet)
    }

    /// One hardware-deaggregated A-MSDU subframe (mt7921/mt7925
    /// `mac_fill_rx` -> `mt76_rx_release_burst`). `raw` is the RX packet,
    /// for drop accounting.
    fn receive_aggregate(
        &mut self,
        native: &super::scan::NativeRx<'_>,
        own: [u8; 6],
        peer: [u8; 6],
        channel: u8,
        raw: &[u8],
    ) -> Option<Vec<u8>> {
        let modern = self.firmware.connac3;
        let drop = |receiver: &mut super::amsdu::Receiver, reason| {
            receiver.clear();
            rx_drop::count(reason, raw, modern);
            None
        };
        let Some(receiver) = self.station.ht20_rx.as_mut() else {
            rx_drop::count(Reason::Amsdu, raw, modern);
            return None;
        };
        if !receiver.matches(own, peer, channel) {
            return drop(receiver, Reason::Amsdu);
        }
        // The A-MSDU receiver admits only FromDS QoS Data, whose QoS
        // Control follows the three addresses.
        let Some(&qos) = native.frame.get(24) else {
            return drop(receiver, Reason::Descriptor);
        };
        let tid = usize::from(qos & 15);
        let active = self.station.rx_ba.active(tid as u8);
        // A-MSDU inside an A-MPDU needs an agreement that negotiated it.
        if native.ampdu && active && !self.station.rx_ba.amsdu(tid as u8) {
            return drop(receiver, Reason::Amsdu);
        }
        if active
            && (native.wcid != u16::from(self.station.link.peer())
                || usize::from(native.tid) != tid)
        {
            return drop(receiver, Reason::Address);
        }
        // mt76 `mt76_rx_aggr_reorder`: with no active agreement the MPDU is
        // delivered unreordered (see `receive_ethernet`).
        if native.ampdu && !active && native.frame.get(4..10) == Some(&own[..]) {
            self.unexpected_aggregate(tid as u8, qos, own, peer);
        }
        let receiver = self.station.ht20_rx.as_mut()?;
        // A frame the hardware decrypted under another cipher is dropped.
        if let (Some(ccmp), Some(security)) = (native.ccmp, self.station.security.as_ref()) {
            if !security.decrypted_by(&ccmp) {
                return drop(receiver, Reason::Cipher);
            }
        }
        let floor = self
            .station
            .security
            .as_ref()
            .map(|security| security.pairwise[tid]);
        // mt76_rx_aggr_reorder: a No-Ack MPDU is not part of the BA session;
        // it bypasses the reorder buffer (and still meets the PN check).
        let block_ack = active && qos & 0x60 != 0x20;
        receiver.observe_with_ba(native, floor, self.backend.now_ns(), block_ack);
        for _ in 0..receiver.take_failures() {
            rx_drop::count(Reason::Amsdu, raw, modern);
        }
        self.deliver_aggregates(raw)
    }

    /// Deliver every released A-MSDU burst: under a BA agreement through
    /// its TID's reorder buffer, otherwise after its single PN check. Only
    /// a complete, checked MPDU consumes its PN, and only once for all
    /// hardware-deaggregated MSDUs sharing it.
    fn deliver_aggregates(&mut self, raw: &[u8]) -> Option<Vec<u8>> {
        let modern = self.firmware.connac3;
        let mut reordered = false;
        while let Some(complete) = self.station.ht20_rx.as_mut().and_then(|r| r.take()) {
            if complete.block_ack && self.station.rx_ba.active(complete.tid) {
                self.station.rx_ba.insert(
                    complete.tid,
                    super::ba::Packet::new(
                        complete.sequence,
                        complete.replay.map(|r| r.pn),
                        complete.frames,
                        None,
                    ),
                    self.backend.now_ns(),
                );
                reordered = true;
                continue;
            }
            match (complete.replay, self.station.security.as_mut()) {
                (Some(replay), Some(security)) if replay.pn > security.pairwise[replay.tid] => {
                    security.pairwise[replay.tid] = replay.pn;
                }
                (None, None) => {}
                _ => {
                    rx_drop::count(Reason::Replay, raw, modern);
                    continue;
                }
            }
            self.station.received_msdu.extend(complete.frames);
        }
        if let Some(frame) = self.station.received_msdu.pop_front() {
            return Some(frame);
        }
        if reordered {
            return self.receive_ba_ready();
        }
        None
    }

    fn receive_ba_ready(&mut self) -> Option<Vec<u8>> {
        let modern = self.firmware.connac3;
        // Replay validation follows sequence reordering, as mt76_rx_complete
        // calls mt76_check_ccmp_pn only after mt76_rx_aggr_reorder.
        for _ in 0..32 {
            let Some((tid, mut packet)) = self.station.rx_ba.pop() else {
                break;
            };
            // A queued ordinary packet cannot consume a PN or leave the
            // controlled port after an earlier ordered EAPOL closes it.
            if packet.eapol.is_none()
                && self
                    .station
                    .security
                    .as_ref()
                    .is_some_and(|security| !security.port_open())
            {
                rx_drop::count(Reason::PortClosed, &[], modern);
                continue;
            }
            match (self.station.security.as_mut(), packet.pn) {
                (Some(security), Some(pn)) if pn > security.pairwise[usize::from(tid)] => {
                    security.pairwise[usize::from(tid)] = pn
                }
                (None, None) => {}
                (Some(_), None) if packet.eapol.is_some() => {}
                _ => {
                    rx_drop::count(Reason::Replay, &[], modern);
                    continue;
                }
            }
            if let Some(pdu) = packet.eapol.take() {
                if let Some(security) = &mut self.station.security {
                    if security.pending.len() < 16 {
                        security.pending.push_back((pdu, packet.pn.is_some()));
                        self.close_own_receive_capture();
                    } else {
                        rx_drop::count(Reason::QueueFull, &[], modern);
                    }
                }
                continue;
            }
            self.station.received_msdu = packet.frames;
            if let Some(frame) = self.station.received_msdu.pop_front() {
                return Some(frame);
            }
        }
        None
    }

    pub(super) fn keys_pending(&self) -> bool {
        self.owner_keys_pending(&self.station, &self.state)
    }

    /// The earliest time the associated home station needs a service pass
    /// with no device interrupt and no host request: the work mac80211 and
    /// mt76 run from timers (the RX reorder and BA session timers, the
    /// announced channel switch time, the TX completion watchdog). `Some(0)`
    /// when work is already queued; `None` when nothing is timed, so an
    /// idle link is serviced only on interrupts.
    pub(super) fn service_deadline(&self) -> Option<u64> {
        if !matches!(self.state, State::Associated { .. }) {
            return None;
        }
        let station = &self.station;
        if station.peer_lost
            || self.keys_pending()
            || !station.control_pending.is_empty()
            || !station.received_msdu.is_empty()
            || !station.tx_fragments.is_empty()
            || station.transmit_waits()
            || station.wmm_pending.is_some()
            || station.bw_change.is_some()
            || station.ps_wanted != station.ps_applied
        {
            return Some(0);
        }
        [
            station.rx_ba.next_deadline(),
            station.tx_ba.next_deadline(),
            station.transmit_ba_deadline(),
            station.csa.map(|(_, at)| at),
            self.data_pending
                .oldest_for(station.link)
                .map(|started| started.saturating_add(TIMEOUT_MS * 1_000_000)),
        ]
        .into_iter()
        .flatten()
        .min()
    }
    /// Key/WMM/BA control work of one station owner (the current one, or
    /// the swapped-out group owner for `group_keys_pending`).
    pub(super) fn owner_keys_pending(&self, station: &super::StationLink, state: &State) -> bool {
        !station.peer_lost
            && !self.p2p_rf_busy()
            && matches!(state, State::Associated { .. })
            && self.data_pending.is_empty()
            && (station.next_beacon_timing.is_some()
                || station.wmm_pending.is_some()
                || station
                    .csa
                    .is_some_and(|(_, at)| self.backend.now_ns() >= at)
                || station.bw_change.is_some()
                || self.policy_changed(station)
                || station.ps_wanted != station.ps_applied
                || !station.control_pending.is_empty()
                || station.rx_ba.pending(self.backend.now_ns())
                || station.tx_ba.pending(self.backend.now_ns())
                || station.transmit_ba_answered(self.backend.now_ns())
                || station.tx_ba_wanted.is_some()
                || station
                    .tx_restart
                    .is_some_and(|request| request.waiting_receipt())
                || station
                    .security
                    .as_ref()
                    .is_some_and(|security| !security.pending.is_empty()))
    }
    /// Install `gtk` under the negotiated group `cipher`. `info` is
    /// the associated radio (the UNI/CONNAC3 dispatch) and `peer` the
    /// AP address (the group key's `peer_addr` on UNI).
    async fn install_group_key(
        &mut self,
        gtk: &Gtk,
        cipher: u8,
        info: RadioInfo,
        peer: [u8; 6],
    ) -> Result<(), Error> {
        // The RSC's upper two octets carry no CCMP/GCMP PN state; they are
        // ignored (see `group_rsc`), not a reason to fail the handshake.
        let record = if crate::mt7921::mlo::is_connac3(info) {
            crate::mt7921::association::JoinPlan::key_record_uni_on(
                self.station.link,
                self.station.link.bmc(),
                gtk.key_id,
                &gtk.key,
                cipher,
                peer,
            )
            .map_err(|_| Error::MalformedEvent)?
        } else {
            crate::mt7921::association::key_record_cipher_on(
                self.station.link,
                self.station.link.bmc(),
                gtk.key_id,
                Some(&gtk.key),
                cipher,
            )
            .map_err(|_| Error::MalformedEvent)?
        };
        self.exchange_station(Command::Unified { id: 3 }, &record)
            .await
            .map(|_| ())
    }

    /// mt7921_set_key(WLAN_CIPHER_SUITE_AES_CMAC) after the GTK: the IGTK
    /// record repeats the installed GTK as its BIP batch `key[0]`.
    /// `info` is the associated radio (the UNI/CONNAC3 dispatch)
    /// and `peer` the AP address (the IGTK's `peer_addr` on UNI).
    async fn install_igtk(
        &mut self,
        security: &StationSecurity,
        igtk: &narf_wireless::eapol::Igtk,
        info: RadioInfo,
        peer: [u8; 6],
    ) -> Result<(), Error> {
        // mt7921_set_key takes only the AES-CMAC IGTK; mac80211 verifies
        // the other BIP suites in software (`commit_igtk`'s key).
        if security.ciphers.group_mgmt != narf_wireless::rsn::CIPHER_BIP_CMAC_128 {
            return Ok(());
        }
        let (gtk_id, gtk) = security.gtk().ok_or(Error::MalformedEvent)?;
        let record = if crate::mt7921::mlo::is_connac3(info) {
            crate::mt7921::association::JoinPlan::igtk_record_uni_on(
                self.station.link,
                gtk_id,
                gtk,
                security.ciphers.group,
                &igtk.key,
                peer,
            )
            .map_err(|_| Error::MalformedEvent)?
        } else {
            crate::mt7921::association::igtk_record_cipher_on(
                self.station.link,
                gtk_id,
                gtk,
                security.ciphers.group,
                &igtk.key,
            )
            .map_err(|_| Error::MalformedEvent)?
        };
        self.exchange_station(Command::Unified { id: 3 }, &record)
            .await
            .map(|_| ())
    }

    /// Service authenticated PTK/GTK rekeys captured by the bounded RX step.
    /// The supplicant only reports a key when it differs from the installed
    /// one, so retransmissions cannot reset packet-number replay windows.
    pub(super) async fn service_keys(&mut self) -> Result<(), Error> {
        if self.p2p_rf_busy() {
            return Ok(());
        }
        let associated = self.state;
        self.service_keys_in(associated, associated).await
    }
    /// A scanning caller retains Running across every nested control/key
    /// await. The associated context is local input, never public state.
    pub(super) async fn service_keys_during_scan(
        &mut self,
        associated: State,
    ) -> Result<(), Error> {
        self.service_keys_in(associated, State::Running(Stage::ScanWait))
            .await
    }
    pub(super) async fn service_keys_during_wow(&mut self, associated: State) -> Result<(), Error> {
        self.service_keys_in(associated, State::Running(Stage::WowSuspend))
            .await
    }
    async fn service_keys_in(&mut self, associated: State, restore: State) -> Result<(), Error> {
        if self.station.transmit_ba_work() {
            self.service_transmit_ba_work(associated, restore).await?;
        }
        self.service_control_in(associated, restore).await?;
        let State::Associated { info, peer, .. } = associated else {
            return Ok(());
        };
        if !self.data_pending.is_empty() {
            return Ok(());
        }
        if self
            .station
            .security
            .as_ref()
            .is_none_or(|security| security.pending.is_empty())
        {
            return Ok(());
        }
        // A cancelled key operation cannot leave an authorized session with
        // its RSNA owner missing. The pending/running state survives cancellation.
        self.renew_receive_epoch()?;
        self.stage(Stage::EapolHandshake);
        self.clear_aggregate_receive();
        let Some(mut security) = self.station.security.take() else {
            return Ok(());
        };
        self.boot_started = Some(self.backend.now_ns());
        // `ieee80211_pairwise_rekey`: only a pairwise (PTK) handshake tears
        // the block-ack sessions down, and each recipient session's
        // originator is told with a DELBA; a Group Key Handshake leaves them
        // running. `ieee80211_sta_tear_down_BA_sessions` stops the recipient
        // sessions first, then the originator sessions.
        let pairwise = security.pending.iter().any(|(pdu, _)| {
            pdu.get(5..7).is_some_and(|ki| {
                u16::from_be_bytes([ki[0], ki[1]]) & narf_wireless::eapol::KI_KEY_TYPE_PAIRWISE != 0
            })
        });
        let result = async {
            if pairwise {
                self.retire_receive_ba_notify(info.capabilities.mac, peer)
                    .await?;
                self.retire_transmit_ba(true).await?;
            }
            for _ in 0..4 {
                let Some((pdu, protected)) = security.pending.pop_front() else {
                    break;
                };
                let Some(result) =
                    security.process(&pdu, protected, |out| self.backend.random_bytes(out))?
                else {
                    continue;
                };
                let (reply, tk, gtk, igtk, authorize) = match result {
                    EapolRx::Pairwise1(m1) => (m1.reply, None, None, None, false),
                    EapolRx::Pairwise3(m3) => {
                        if !m3.secure {
                            return Err(Error::MalformedEvent);
                        }
                        (m3.reply, m3.tk, m3.gtk, m3.igtk, true)
                    }
                    // An invalid IGTK KDE is "Failed to configure IGTK" and
                    // not fatal in wpa_supplicant; the old IGTK stays.
                    EapolRx::Group1(group) => (
                        group.reply,
                        None,
                        group.gtk,
                        group.igtk.and_then(|igtk| igtk.ok().flatten()),
                        true,
                    ),
                };
                // mac80211 `ieee80211_tx_h_select_key`: with a PTK installed
                // every frame to the AP, EAPOL included, takes it (only
                // userspace's DONT_ENCRYPT opts out), and
                // `ieee80211_tx_set_protected` marks the header; mt76 sets
                // MT_TXD3_PROTECT_FRAME and the hardware encrypts with the
                // peer WCID's key. A rekey's 2/4 and 4/4 therefore go out
                // under the old PTK, which is replaced only after 4/4
                // completes; the Group Key Handshake's 2/2 under the PTK.
                let mut frame = wrap_eapol_frame(info.capabilities.mac, peer, &reply);
                if security.ptk_installed {
                    frame[1] |= 0x40;
                }
                self.send_action(&frame, u16::from(self.station.link.peer()))
                    .await?;
                if let Some(tk) = tk {
                    let record = if crate::mt7921::mlo::is_connac3(info) {
                        crate::mt7921::association::pairwise_key_record_uni_on(
                            self.station.link,
                            &tk,
                            security.ciphers.pairwise,
                            peer,
                        )
                        .map_err(|_| Error::MalformedEvent)?
                    } else {
                        crate::mt7921::association::key_record_cipher_on(
                            self.station.link,
                            self.station.link.peer(),
                            0,
                            Some(&tk),
                            security.ciphers.pairwise,
                        )
                        .map_err(|_| Error::MalformedEvent)?
                    };
                    self.exchange_station(Command::Unified { id: 3 }, &record)
                        .await?;
                    security.commit_pairwise();
                }
                if let Some(gtk) = gtk {
                    self.install_group_key(&gtk, security.ciphers.group, info, peer)
                        .await?;
                    security.commit_group(&gtk)?;
                }
                if let Some(igtk) = igtk.filter(|_| security.pmf) {
                    self.install_igtk(&security, &igtk, info, peer).await?;
                    security.commit_igtk(&igtk)?;
                }
                security.port_open = authorize;
            }
            self.check_station_tx()?;
            Ok(())
        }
        .await;
        self.boot_started = None;
        if let Err(error) = result {
            self.station.wmm = None;
            self.station.wmm_pending = None;
            self.station.permission = None;
            self.station.ht20_rx = None;
            self.station.ht20_profile = None;
            self.station.vht_profile = None;
            self.station.he_profile = None;
            self.station.eht_profile = None;
            self.station.ap_phy = None;
            self.station.rx_ba.fence();
            self.station.tx_ba.fence();
            self.state = State::Failed {
                stage: Stage::EapolHandshake,
                error,
            };
            return Err(error);
        }
        self.station.security = Some(security);
        self.state = restore;
        if let Err(error) = self.sync_receive_capture() {
            return Err(self.fail_data(error));
        }
        Ok(())
    }

    /// Receive only validated native data from this station's associated AP.
    /// A rejected RX descriptor is discarded with its payload; it is never
    /// returned as a raw Ethernet frame. The budget also bounds malformed bursts.
    pub(super) fn receive_ethernet(&mut self) -> Result<Option<Vec<u8>>, Error> {
        if self.station.peer_lost {
            self.station.rx_ba.fence();
            self.station.tx_ba.fence();
            self.clear_aggregate_receive();
            return Err(Error::DeviceGone);
        }
        let (own, peer, channel) = match self.state {
            State::Associated {
                info,
                peer,
                channel,
                ..
            } => (info.capabilities.mac, peer, channel),
            _ => return Err(Error::Busy),
        };
        self.backend.check()?;
        if self
            .backend
            .beacon_monitor()
            .take_loss(self.station.link.bss())
        {
            return Err(self.lose_peer(peer, 4, false, "firmware reported beacon loss"));
        }
        if !self.sync_receive_capture()? {
            self.clear_aggregate_receive();
        }
        if self.station.rx_ba.tick(self.backend.now_ns()) {
            self.clear_aggregate_receive();
        }
        let modern = self.firmware.connac3;
        // A held A-MSDU burst whose successor frame never came is released.
        if let Some(receiver) = self.station.ht20_rx.as_mut() {
            let released = receiver.release_expired(self.backend.now_ns());
            for _ in 0..receiver.take_failures() {
                rx_drop::count(Reason::Amsdu, &[], modern);
            }
            if released {
                if let Some(frame) = self.deliver_aggregates(&[]) {
                    return Ok(Some(frame));
                }
            }
        }
        if let Some(frame) = self.station.received_msdu.pop_front() {
            return Ok(Some(frame));
        }
        if let Some(frame) = self.receive_ba_ready() {
            return Ok(Some(frame));
        }
        for _ in 0..16 {
            self.backend.check()?;
            let packet = if let Some(packet) = self.station.demuxed.pop_front() {
                Some(packet)
            } else if let Some(packet) = self.scan_packets.pop_front() {
                Some(packet)
            } else if self.scanning {
                None
            } else {
                self.backend.receive_data_captured()?
            };
            let Some(packet) = packet else {
                return Ok(None);
            };
            // The other station owner's copy (peer WCID or BSS): hand the
            // original to that link before this owner's epoch/channel
            // gates (Linux `mt792x_rx_get_wcid` -> its `mt792x_sta`); that
            // owner applies its own gates when it drains the queue.
            if self.group.is_some() || self.go.is_some() {
                let (group, go) = super::scan::station_rx(&packet.bytes, self.firmware.connac3)
                    .map_or((false, false), |native| {
                        (self.other_owns_rx(&native), self.go_owns_rx(&native))
                    });
                if group {
                    self.forward_to_other(packet);
                    continue;
                }
                // The concurrent GO's copy (a GO peer WCID, the GO address
                // or a broadcast probe request): queued for the GO step.
                if go {
                    self.forward_to_go(packet);
                    continue;
                }
            }
            if !self.epoch_admits(&self.station, packet.epoch) {
                rx_drop::count(Reason::Epoch, &packet.bytes, modern);
                self.clear_aggregate_receive();
                continue;
            }
            let Some(native) = super::scan::station_rx_counted(&packet.bytes, modern) else {
                self.clear_aggregate_receive();
                continue;
            };
            if native.channel != channel {
                rx_drop::count(Reason::Channel, &packet.bytes, modern);
                self.clear_aggregate_receive();
                continue;
            }
            // mt76_rx_release_burst: any other frame on the queue ends a held
            // A-MSDU burst, which is delivered first. This frame is retried
            // after the burst's MSDUs.
            if native.amsdu == 0 {
                if let Some(receiver) = self.station.ht20_rx.as_mut() {
                    let released = receiver.release();
                    for _ in 0..receiver.take_failures() {
                        rx_drop::count(Reason::Amsdu, &packet.bytes, modern);
                    }
                    if released {
                        if let Some(frame) = self.deliver_aggregates(&packet.bytes) {
                            self.station.demuxed.push_front(packet);
                            return Ok(Some(frame));
                        }
                    }
                }
            }
            // ieee80211_rx_h_check_dup: the AP missed our ACK and sent the frame
            // again. RXD4 bits 1:0 are 1 for the last piece of an A-MSDU.
            if native.frame.get(10..16) == Some(&peer[..])
                && self
                    .station
                    .repeats
                    .repeated_part(native.frame, native.amsdu <= 1)
            {
                continue;
            }
            // Only a Beacon of this associated AP can change its timing.
            if native.ccmp.is_none()
                && native.frame.first() == Some(&0x80)
                && native.frame.get(4..10) == Some(&[0xff; 6][..])
                && native.frame.get(10..16) == Some(&peer[..])
                && native.frame.get(16..22) == Some(&peer[..])
                && native.frame.len() >= 36
            {
                let interval = u16::from_le_bytes([native.frame[32], native.frame[33]]);
                if interval != 0 {
                    let timing = super::beacon::Timing::from_ies(interval, &native.frame[36..]);
                    self.station.next_beacon_timing =
                        (self.station.beacon_timing != Some(timing)).then_some(timing);
                }
            }
            // GET_STATION: every frame the AP sent on the operating channel
            // contributes its signal; data frames also their rate.
            if native.frame.get(10..16) == Some(&peer[..]) {
                let data = native.frame.first().is_some_and(|fc| fc & 0x0c == 0x08);
                let beacon = native.frame.first() == Some(&0x80);
                self.station
                    .link_stats
                    .observe(native.rcpi, native.phy, data, beacon);
            }
            // PMF management admission before any MLME/BA consumer: mac80211
            // `ieee80211_drop_unencrypted_mgmt` plus the CCMP (hardware) and
            // BIP (software, `ieee80211_crypto_aes_cmac_decrypt`) management
            // receive paths. Admitted frames continue as plain MPDUs.
            let admitted;
            let native = match self.station.security.as_mut() {
                Some(security)
                    if security.protects_management()
                        && native.frame.first().is_some_and(|fc| fc & 0x0c == 0)
                        && native.frame.get(10..16) == Some(&peer[..]) =>
                {
                    let Some(frame) = security.admit_management(native.frame, native.ccmp) else {
                        rx_drop::count(Reason::Management, &packet.bytes, modern);
                        self.clear_aggregate_receive();
                        continue;
                    };
                    admitted = frame;
                    super::scan::NativeRx {
                        frame: &admitted,
                        ccmp: None,
                        ..native
                    }
                }
                _ => native,
            };
            // A Protected frame the hardware did not decrypt (RXD1 CM/CLM: no
            // or another key on the WCID) has no RX_FLAG_DECRYPTED; mac80211
            // cannot decrypt it in software here and drops it. PMF-admitted
            // management above already had its Protected bit cleared.
            if native.ccmp.is_none() && native.frame.get(1).is_some_and(|fc| fc & 0x40 != 0) {
                rx_drop::count(Reason::Undecrypted, &packet.bytes, modern);
                self.clear_aggregate_receive();
                continue;
            }
            if native.ccmp.is_none() {
                if let Some(response) = sa_query_response(native.frame, own, peer) {
                    if self.station.control_pending.len() < 4 {
                        self.station.control_pending.push_back(response);
                    } else {
                        rx_drop::count(Reason::QueueFull, &packet.bytes, modern);
                    }
                    continue;
                }
            }
            // Management and the retained supplicant still make progress
            // while ordinary RX is closed. Admission is decided from the
            // original copy and current port before any aggregate/replay work.
            let ordinary = native.frame.first().is_some_and(|fc| fc & 12 == 8)
                && (native.amsdu != 0
                    || extract_native_eapol(native.frame, native.ccmp.is_some()).is_none());
            if ordinary && (!packet.port_open || !self.receive_current(packet.epoch)?) {
                rx_drop::count(Reason::PortClosed, &packet.bytes, modern);
                self.clear_aggregate_receive();
                continue;
            }
            // HE P-RXV modes (8..11) are admitted only by a negotiated HE
            // profile; EHT modes (13..15) only by a negotiated EHT
            // profile, and EHT_TRIG (14) is never admitted. Every other
            // mode keeps the HT/VHT checks below.
            let he_ppdu = native
                .phy
                .filter(|v| (8..=11).contains(&((v >> 24) & 15)))
                .map(|v| {
                    self.station.he_profile.is_some_and(|he| {
                        crate::mt7921::he::receive_allowed(he.width(), v, he.rx_limits())
                    })
                });
            if he_ppdu == Some(false) {
                rx_drop::count(Reason::Phy, &packet.bytes, modern);
                self.clear_aggregate_receive();
                continue;
            }
            let eht_ppdu = native
                .phy
                .filter(|v| (13..=15).contains(&((v >> 24) & 15)))
                .map(|v| {
                    self.station.eht_profile.is_some_and(|eht| {
                        crate::mt7921::eht::receive_allowed(eht.width(), v, eht.rx_limits())
                    })
                });
            if eht_ppdu == Some(false) {
                rx_drop::count(Reason::Phy, &packet.bytes, modern);
                self.clear_aggregate_receive();
                continue;
            }
            if let Some(profile) = self.station.vht_profile {
                if native.frame.len() > 3895
                    || he_ppdu.is_none()
                        && eht_ppdu.is_none()
                        && !profile.receive_allowed(native.phy)
                {
                    rx_drop::count(Reason::Phy, &packet.bytes, modern);
                    self.clear_aggregate_receive();
                    continue;
                }
                let f = native.frame;
                if native.ccmp.is_none()
                    && f.len() >= 26
                    && f[1] & 0xc7 == 0
                    && f[22] & 15 == 0
                    && f[10..16] == peer
                    && f[16..22] == peer
                    && (f[4..10] == own || f[4..10] == [255; 6])
                    && matches!(f[0], 0x50 | 0x80)
                    && f.get(36..).is_some_and(|ies| !profile.matches(ies))
                {
                    return Err(self.lose_peer(
                        peer,
                        WLAN_REASON_DEAUTH_LEAVING,
                        false,
                        "changed caps/bw in a way we can't support",
                    ));
                }
                // The AP's VHT Operating Mode Notification or HT Notify
                // Channel Width: mac80211 `ieee80211_vht_handle_opmode` /
                // `ieee80211_ht_handle_chanwidth_notif` update the AP
                // station's bandwidth and NSS for `rate_control_rate_update`.
                // mt7921 has hardware rate control and no `sta_rc_update`
                // op, so nothing is programmed; the link is kept.
                if native.ccmp.is_none()
                    && f.len() >= 26
                    && f[0] == 0xd0
                    && f[10..16] == peer
                    && (f[24..26] == [21, 2] || f[24..26] == [7, 0])
                {
                    continue;
                }
            }
            if let Some(ap) = self.station.ap_phy {
                if self.station.vht_profile.is_none()
                    && he_ppdu.is_none()
                    && eht_ppdu.is_none()
                    && !crate::mt7921::vht::receive_allowed(
                        u8::from(
                            self.station
                                .ht20_profile
                                .is_some_and(|p| p.negotiated_secondary().is_some()),
                        ),
                        native.phy,
                        false,
                        crate::mt7921::vht::RxLimits {
                            streams: self.station.ht20_profile.map_or(1, |p| p.receive_streams()),
                            ldpc: self.station.ht20_profile.is_some_and(|p| p.receive_ldpc()),
                            stbc: self.station.ht20_profile.is_some_and(|p| p.receive_stbc()),
                            greenfield: self
                                .station
                                .ht20_profile
                                .is_some_and(|p| p.receive_greenfield()),
                            cck: channel <= 14,
                        },
                    )
                {
                    rx_drop::count(Reason::Phy, &packet.bytes, modern);
                    self.clear_aggregate_receive();
                    continue;
                }
                let f = native.frame;
                if native.ccmp.is_none()
                    && f.len() >= 36
                    && matches!(f[0], 0x50 | 0x80)
                    && f[1] & 0xc7 == 0
                    && f[22] & 15 == 0
                    && f[10..16] == peer
                    && f[16..22] == peer
                    && (f[4..10] == own || f[4..10] == [255; 6])
                {
                    match crate::mt7921::csa::beacon_phy(&ap, &f[36..]) {
                        // The latest Beacon wins over a change not yet followed.
                        crate::mt7921::csa::BeaconPhy::Same => self.station.bw_change = None,
                        // mac80211 `ieee80211_config_bw`: the station follows
                        // a new width of the unchanged PHY (control work),
                        // unless an announced switch will rebind it first.
                        crate::mt7921::csa::BeaconPhy::Width(current) => {
                            if self.station.csa.is_none() {
                                self.station.bw_change = Some(*current);
                            }
                        }
                        crate::mt7921::csa::BeaconPhy::Changed => {
                            return Err(self.lose_peer(
                                peer,
                                WLAN_REASON_DEAUTH_LEAVING,
                                false,
                                "changed caps/bw in a way we can't support",
                            ));
                        }
                    }
                }
            }
            if native.amsdu != 0 {
                if let Some(frame) =
                    self.receive_aggregate(&native, own, peer, channel, &packet.bytes)
                {
                    return Ok(Some(frame));
                }
                continue;
            }
            // A held A-MSDU burst was already released above.
            let frame = native.frame;
            if self.receive_ba_control(&native, own, peer) {
                if let Some(frame) = self.receive_ba_ready() {
                    return Ok(Some(frame));
                }
                continue;
            }
            let Some(header) = frame.get(..24) else {
                continue;
            };
            if self.station.ht20_profile.is_some()
                && self.station.ap_phy.is_none()
                && matches!(header[0], 0x80 | 0x50)
                && header[1] & 0xc7 == 0
                && header[10..16] == peer
                && header[16..22] == peer
                && (header[4..10] == own || header[4..10] == [0xff; 6])
                && frame.get(36..).is_some_and(|ies| {
                    // `ieee80211_config_bw`: only a lost HT mode or a
                    // moved primary channel ends an HT connection; an
                    // unparseable Beacon changes nothing, and capability
                    // contents are not compared.
                    narf_wireless::association::phy::ApElements::parse(ies).is_ok_and(|ap| {
                        ap.ht_capability().is_none()
                            || ap.ht_operation().is_none_or(|op| op[0] != channel)
                    })
                })
            {
                return Err(self.lose_peer(
                    peer,
                    WLAN_REASON_DEAUTH_LEAVING,
                    false,
                    "changed HT operation in a way we can't support",
                ));
            }
            // The AP announces it is leaving this channel (Channel Switch
            // Announcement, element 37, or Extended CSA, element 60), on a
            // radar channel because it detected radar. mac80211
            // (`ieee80211_sta_process_chanswitch`) records the target and the
            // switch time (count x beacon interval), stops data at once for
            // Channel Switch Mode 1, and follows the AP at that time
            // (`service_channel_switch`).
            if native.ccmp.is_none()
                && matches!(header[0], 0x80 | 0x50)
                && header[1] & 0xc7 == 0
                && header[22] & 15 == 0
                && (header[4..10] == own || header[4..10] == [0xff; 6])
                && header[10..16] == peer
                && header[16..22] == peer
                && self.station.csa.is_none()
            {
                if let Some(switch) = frame
                    .get(36..)
                    .and_then(crate::mt7921::association::channel_switch)
                {
                    let interval_ns =
                        u64::from(u16::from_le_bytes([frame[32], frame[33]]).max(1)) * 1_024_000;
                    let at = self
                        .backend
                        .now_ns()
                        .saturating_add(u64::from(switch.count) * interval_ns);
                    self.station.csa = Some((switch, at));
                    self.station.csa_block_tx = switch.block_tx;
                }
            }
            if let Some(parameters) = self.station.wmm_pending.or(self.station.wmm) {
                if native.ccmp.is_none()
                    && matches!(header[0], 0x80 | 0x50)
                    && header[1] & 0xc7 == 0
                    && header[22] & 15 == 0
                    && (header[4..10] == own || header[4..10] == [0xff; 6])
                    && header[10..16] == peer
                    && header[16..22] == peer
                {
                    match frame.get(36..).and_then(|ies| {
                        crate::mt7921::association::wmm::Parameters::parse(ies)
                            .ok()
                            .flatten()
                    }) {
                        Some(updated) if updated == parameters => {}
                        Some(updated) if !updated.same_set(parameters) => {
                            // Copy the complete checked set, not an IE view.
                            // This blocks new DATA immediately; existing native
                            // tokens retain their original ownership until drain.
                            self.station.wmm_pending = Some(updated);
                        }
                        // mac80211 `ieee80211_sta_wmm_params`: a Beacon without
                        // (a parseable) WMM Parameter element, or with an
                        // unchanged parameter set count, keeps the current
                        // parameters.
                        _ => {}
                    }
                }
            }
            if native.ccmp.is_none()
                && matches!(header[0], 0xa0 | 0xc0)
                && header[1] & 0xc7 == 0
                && header[22] & 15 == 0
                && (header[4..10] == own || header[4..10] == [0xff; 6])
                && header[10..16] == peer
                && header[16..22] == peer
                && frame.len() >= 26
            {
                // mac80211 `ieee80211_rx_mgmt_deauth` / `_disassoc`: any
                // reason code, reserved 0 included, ends the association.
                let reason = u16::from_le_bytes([frame[24], frame[25]]);
                let why = if header[0] == 0xc0 {
                    "deauthenticated us"
                } else {
                    "disassociated us"
                };
                return Err(self.lose_peer(peer, reason, true, why));
            }
            if header[10..16] != peer
                || header[4..10] != own && header[4] & 1 == 0
                || header[16..22] == [0; 6]
                || header[16] & 1 != 0
                || header[4] & 1 != 0 && header[16..22] == own
            {
                // Not addressed from the AP to this station: a management
                // or control frame no consumer above took is not counted.
                if header[0] & 0x0c == 0x08 {
                    rx_drop::count(Reason::Address, &packet.bytes, modern);
                }
                continue;
            }
            if native.fragment || header[1] & 0x04 != 0 || header[22] & 15 != 0 {
                if let Some(ethernet) = self.receive_fragment(&native, &packet.bytes) {
                    return Ok(Some(ethernet));
                }
                continue;
            }
            let qos = (header[0] == 0x88).then(|| frame.get(24..26)).flatten();
            let tid = qos.map(|qos| qos[0] & 15);
            // mt76 `mt76_rx_aggr_reorder` (`status->aggr`: unicast QoS Data;
            // a No-Ack MPDU is "not part of a BA session"): group-addressed
            // and No-Ack MPDUs bypass the reorder buffer and are delivered
            // in arrival order after the PN check. QoS Control byte 1 (TXOP
            // / queue size) is not part of the decision.
            let aggregate = tid.is_some_and(|tid| self.station.rx_ba.active(tid))
                && header[4] & 1 == 0
                && qos.is_some_and(|q| q[0] & 0x60 != 0x20);
            if aggregate
                && (native.wcid != u16::from(self.station.link.peer()) || tid != Some(native.tid))
            {
                rx_drop::count(Reason::Address, &packet.bytes, modern);
                continue;
            }
            let reordered = aggregate;
            // mt76 `mt76_rx_aggr_reorder`: with no active agreement on the
            // TID (none, still being set up, or stopped) the subframe is
            // delivered unreordered and still meets the PN check below.
            if native.ampdu && !reordered && header[4..10] == own {
                if let (Some(tid), Some(q)) = (tid, qos) {
                    self.unexpected_aggregate(tid, q[0], own, peer);
                }
            }
            let protected = header[1] & 0x40 != 0;
            let mut normalized;
            let mut replay = None;
            let frame = if let Some(ccmp) = native.ccmp {
                let Some(security) = self.station.security.as_mut() else {
                    rx_drop::count(Reason::Cipher, &packet.bytes, modern);
                    continue;
                };
                if !protected || !security.decrypted_by(&ccmp) {
                    rx_drop::count(Reason::Cipher, &packet.bytes, modern);
                    continue;
                }
                let tid = if header[0] & 0x80 != 0 {
                    let Some(qos) = frame.get(24) else {
                        rx_drop::count(Reason::Descriptor, &packet.bytes, modern);
                        continue;
                    };
                    usize::from(qos & 15)
                } else {
                    16
                };
                let counter = if header[4] & 1 != 0 {
                    let Some(counters) = security.group[usize::from(ccmp.key_id)].as_ref() else {
                        rx_drop::count(Reason::Cipher, &packet.bytes, modern);
                        continue;
                    };
                    counters[tid]
                } else {
                    if ccmp.key_id != 0 {
                        rx_drop::count(Reason::Cipher, &packet.bytes, modern);
                        continue;
                    }
                    security.pairwise[tid]
                };
                if ccmp.pn <= counter {
                    rx_drop::count(Reason::Replay, &packet.bytes, modern);
                    continue;
                }
                replay = Some((tid, ccmp.pn, ccmp.key_id, header[4] & 1 != 0));
                // Native hardware-decrypted CCMP has IV/MIC stripped. Only
                // validated RX metadata authorizes removing the Protected bit.
                normalized = frame.to_vec();
                normalized[1] &= !0x40;
                &normalized[..]
            } else {
                // Not decrypted (checked above, kept for this local proof).
                if protected {
                    rx_drop::count(Reason::Undecrypted, &packet.bytes, modern);
                    continue;
                }
                frame
            };
            if let Some(ethernet) = to_ethernet(frame) {
                let eapol = ethernet[12..14] == [0x88, 0x8e];
                // mac80211 `ieee80211_drop_unencrypted` behind the control
                // port (`ieee80211_frame_allowed`): under an RSNA only the
                // AP's EAPOL may arrive in the clear.
                if self.station.security.is_some() && !protected && !eapol {
                    rx_drop::count(Reason::Unprotected, &packet.bytes, modern);
                    continue;
                }
                if reordered {
                    let pdu = if eapol {
                        if ethernet[..6] != own || ethernet[6..12] != peer {
                            rx_drop::count(Reason::Address, &packet.bytes, modern);
                            continue;
                        }
                        let Some(pdu) = extract_eapol(frame) else {
                            rx_drop::count(Reason::Descriptor, &packet.bytes, modern);
                            continue;
                        };
                        Some(pdu.to_vec())
                    } else {
                        None
                    };
                    let frames = if eapol {
                        VecDeque::new()
                    } else {
                        VecDeque::from([ethernet])
                    };
                    let sequence = u16::from_le_bytes([header[22], header[23]]) >> 4;
                    self.station.rx_ba.insert(
                        tid.unwrap(),
                        super::ba::Packet::new(sequence, replay.map(|r| r.1), frames, pdu),
                        self.backend.now_ns(),
                    );
                    if let Some(frame) = self.receive_ba_ready() {
                        return Ok(Some(frame));
                    }
                    continue;
                }
                if let Some(security) = self.station.security.as_mut() {
                    if let Some((tid, pn, key, group)) = replay {
                        if group {
                            security.group[usize::from(key)].as_mut().unwrap()[tid] = pn;
                        } else {
                            security.pairwise[tid] = pn;
                        }
                    }
                    if eapol {
                        if ethernet[..6] == own && ethernet[6..12] == peer {
                            if let Some(pdu) = extract_eapol(frame) {
                                if security.pending.len() < 16 {
                                    security.pending.push_back((pdu.to_vec(), protected));
                                    self.close_own_receive_capture();
                                } else {
                                    rx_drop::count(Reason::QueueFull, &packet.bytes, modern);
                                }
                            }
                        }
                        continue;
                    }
                }
                if eapol {
                    // Open enrollee (#2986): publish EAP-WSC
                    // ethernet to the userspace supplicant.
                    if ethernet[..6] == own
                        && ethernet[6..12] == peer
                        && extract_eapol(frame).is_some()
                    {
                        return Ok(Some(ethernet));
                    }
                    continue;
                }
                return Ok(Some(ethernet));
            }
        }
        Ok(None)
    }

    pub(super) async fn send_management(
        &mut self,
        frame: &[u8],
        wcid: u16,
    ) -> Result<packet_tx::Completion, Error> {
        self.check_station_tx()?;
        self.transmit_management(frame, wcid).await
    }

    /// [`Self::send_management`] for a frame whose status mac80211 ignores, as it
    /// does for Block Ack actions and key replies: the peer repeats what it
    /// still needs an answer to.
    pub(super) async fn send_action(&mut self, frame: &[u8], wcid: u16) -> Result<(), Error> {
        match self.send_management(frame, wcid).await {
            Ok(_) | Err(Error::Rejected(_)) => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// Only callers that just checked their station or one-shot closing
    /// permission may publish. The closing caller never restores a host grant.
    async fn transmit_management(
        &mut self,
        frame: &[u8],
        wcid: u16,
    ) -> Result<packet_tx::Completion, Error> {
        // mac80211 `ieee80211_tx_h_select_key`: under PMF every unicast
        // robust management frame (deauth/disassoc, BA/SA Query actions)
        // takes the pairwise key; mt76 then sets MT_TXD3_PROTECT_FRAME and
        // the hardware inserts the CCMP header and MIC.
        let protected;
        let frame = if frame.get(1).is_some_and(|fc| fc & 0x40 == 0)
            && frame.get(4).is_some_and(|a1| a1 & 1 == 0)
            && robust_management(frame)
            && self
                .station
                .security
                .as_ref()
                .is_some_and(StationSecurity::protects_management)
        {
            let mut copy = frame.to_vec();
            copy[1] |= 0x40;
            protected = copy;
            &protected[..]
        } else {
            frame
        };
        self.backend.submit_management(
            self.station.link.vif(),
            frame,
            wcid,
            self.station.management_rate,
        )?;
        let completion = self
            .wait(TIMEOUT_MS, |backend| backend.management_complete())
            .await?;
        if completion.status != 0 {
            return Err(Error::Rejected(completion.status));
        }
        Ok(completion)
    }

    pub(super) async fn send_ethernet(
        &mut self,
        frame: &[u8],
    ) -> Result<packet_tx::Completion, Error> {
        if !self.data_pending.is_empty() {
            return Err(Error::Busy);
        }
        self.start_ethernet(frame)?;
        loop {
            let result = self
                .wait(TIMEOUT_MS, |backend| backend.management_complete())
                .await;
            match result {
                Ok(completion) => {
                    let Some(completion) = self.retire_data(completion) else {
                        continue;
                    };
                    // `mt7921_mac_tx_free`: a frame the firmware gave up on is
                    // counted (`wcid->stats.tx_failed`) and freed; the link
                    // and the MSDU's remaining fragments go on.
                    if completion.status != 0 {
                        self.station.link_stats.count_tx_failure();
                    }
                    if self.station.tx_fragments.is_empty() {
                        return Ok(completion);
                    }
                    self.check_station_tx()?;
                    self.advance_fragment()?;
                }
                Err(error) => return Err(self.fail_data(error)),
            }
        }
    }

    pub(super) fn fail_data(&mut self, error: Error) -> Error {
        self.cancel_transmit_ba_restart();
        self.scan_packets.clear();
        self.scanning = false;
        self.station.clear_transmit();
        self.station.tx_credit.clear();
        self.close_own_receive_capture();
        self.station.security = None;
        self.station.permission = None;
        self.station.wmm = None;
        self.station.wmm_pending = None;
        self.station.ht20_rx = None;
        self.station.ht20_profile = None;
        self.station.vht_profile = None;
        self.station.he_profile = None;
        self.station.eht_profile = None;
        self.station.ap_phy = None;
        self.station.rx_ba.fence();
        self.station.tx_ba.fence();
        self.clear_aggregate_receive();
        self.state = State::Failed {
            stage: Stage::StaRecord,
            error,
        };
        error
    }

    fn data_capacity(&self) -> usize {
        if self.station.ht20_profile.is_some() && self.station.wmm.is_some() {
            self.station.tx_ba.capacity()
        } else {
            1
        }
    }
    pub(super) fn data_controls_pending(&self) -> bool {
        self.policy_changed(&self.station)
            || self.station.wmm_pending.is_some()
            || !self.station.control_pending.is_empty()
            || self.station.rx_ba.pending(self.backend.now_ns())
            || self.station.tx_ba.pending(self.backend.now_ns())
            || self.station.transmit_ba_answered(self.backend.now_ns())
            || self
                .station
                .security
                .as_ref()
                .is_some_and(|s| !s.port_open())
    }

    /// Publish one frame into this profile's bounded native ownership queue;
    /// synchronous network waiters advance the same completion proofs.
    pub(super) fn start_ethernet(&mut self, frame: &[u8]) -> Result<(), Error> {
        if self.station.peer_lost {
            return Err(Error::DeviceGone);
        }
        // Channel Switch Mode 1: no data until the switch.
        if self.station.csa_block_tx {
            return Err(Error::Busy);
        }
        let State::Associated { info, .. } = self.state else {
            return Err(Error::Busy);
        };
        if !crate::iface_station::transmit_admitted(frame, info.capabilities.mac) {
            return Err(Error::Bounds);
        }
        if self.data_pending.len() >= self.data_capacity()
            || self.data_controls_pending()
            || !self.station.tx_fragments.is_empty()
        {
            return Err(Error::Busy);
        }
        self.check_station_tx()?;
        let tid = self.station.data_tid(frame);
        if self.restart_blocks(tid) || self.station.transmit_ba_asks(tid) {
            return Err(Error::Busy);
        }
        if self.wants_transmit_ba(tid) {
            self.station.tx_ba_wanted = Some(tid);
            return Err(Error::Busy);
        }
        // wcid->amsdu: set by the STA_REC_HW_AMSDU record of an HT peer and
        // cleared by a TX BA agreement without the A-MSDU bit.
        let amsdu = self.station.wmm.is_some()
            && self.station.ht20_profile.is_some()
            && (!self.station.tx_ba.active_tid(tid) || self.station.tx_ba.amsdu_tid(tid));
        self.backend.set_hw_amsdu(amsdu);
        if let Some(fragments) = self.fragments(frame, tid) {
            return self.start_fragments(fragments, tid);
        }
        let result = if self.station.tx_ba.active_tid(tid) {
            self.backend.submit_data_tid_aggregated(
                self.station.link,
                frame,
                self.station.security.is_some(),
                tid,
            )
        } else if tid != 0 {
            self.backend.submit_data_tid(
                self.station.link,
                frame,
                self.station.security.is_some(),
                tid,
                self.data_capacity() > 1,
            )
        } else if self.data_capacity() > 1 {
            self.backend.submit_data_pipelined(
                self.station.link,
                frame,
                self.station.security.is_some(),
                true,
            )
        } else {
            self.backend.submit_data(
                self.station.link,
                frame,
                self.station.security.is_some(),
                self.station.wmm.is_some(),
            )
        };
        match result {
            Ok(()) => {}
            Err(Error::Busy) => return Err(Error::Busy),
            Err(error) => return Err(self.fail_data(error)),
        }
        self.data_pending
            .push_owned(self.backend.now_ns(), self.station.link);
        self.note_sequence_publication(tid);
        if self.station.wmm.is_some() {
            self.station.used_tids |= 1 << tid;
        }
        if self.station.tx_ba_failed == Some(tid) {
            self.station.tx_ba_failed = None;
        }
        self.station.tx_ba.touch_tid(tid, self.backend.now_ns());
        Ok(())
    }

    /// mac80211 `ieee80211_tx_h_fragment` / `ieee80211_fragment` for the
    /// native station: with a wiphy threshold set, Linux disables 802.3
    /// encapsulation offload (iface.c `ieee80211_set_sdata_offload_flags`:
    /// mt76 lacks `SUPPORTS_TX_FRAG`) and splits each unicast MSDU whose
    /// MPDU + FCS exceeds the threshold, unless it goes out as A-MPDU
    /// (`IEEE80211_TX_CTL_DONTFRAG`). Every fragment repeats the
    /// (QoS) DATA header with ToDS, Protected under a PTK, the fragment
    /// number and MoreFrags on all but the last; each carries
    /// `threshold - header - FCS` body octets (LLC/SNAP + payload).
    pub(super) fn fragments(&self, frame: &[u8], tid: u8) -> Option<Vec<Vec<u8>>> {
        let State::Associated { peer, .. } = self.state else {
            return None;
        };
        let qos = self.station.wmm.is_some();
        let header = if qos { 26 } else { 24 };
        let threshold = usize::try_from(self.frag_threshold).ok()?;
        let (encapsulation, skip) = encapsulation(frame);
        let body = encapsulation.len() + frame.len() - skip;
        if self.frag_threshold == u32::MAX
            || header + body + 4 <= threshold
            || self.station.tx_ba.active_tid(tid)
        {
            return None;
        }
        let per = threshold.checked_sub(header + 4).filter(|per| *per > 0)?;
        let mut msdu = Vec::with_capacity(body);
        msdu.extend_from_slice(encapsulation);
        msdu.extend_from_slice(&frame[skip..]);
        let count = msdu.len().div_ceil(per);
        let mut out = Vec::with_capacity(count);
        for (number, chunk) in msdu.chunks(per).enumerate() {
            let mut mpdu = vec![0; header];
            mpdu[0] = if qos { 0x88 } else { 0x08 };
            mpdu[1] =
                0x01 | if self.station.security.is_some() {
                    0x40
                } else {
                    0
                } | if number + 1 < count { 0x04 } else { 0 };
            mpdu[4..10].copy_from_slice(&peer);
            mpdu[10..16].copy_from_slice(&frame[6..12]);
            mpdu[16..22].copy_from_slice(&frame[..6]);
            mpdu[22] = number as u8;
            if qos {
                mpdu[24] = tid;
            }
            mpdu.extend_from_slice(chunk);
            out.push(mpdu);
        }
        Some(out)
    }

    fn start_fragments(&mut self, fragments: Vec<Vec<u8>>, tid: u8) -> Result<(), Error> {
        let mut fragments = VecDeque::from(fragments);
        let Some(first) = fragments.pop_front() else {
            return Err(Error::Bounds);
        };
        match self.backend.submit_fragment(self.station.link, &first) {
            Ok(()) => {}
            Err(Error::Busy) => return Err(Error::Busy),
            Err(error) => return Err(self.fail_data(error)),
        }
        self.station.tx_fragments = fragments;
        self.data_pending
            .push_owned(self.backend.now_ns(), self.station.link);
        self.note_sequence_publication(tid);
        if self.station.wmm.is_some() {
            self.station.used_tids |= 1 << tid;
        }
        if self.station.tx_ba_failed == Some(tid) {
            self.station.tx_ba_failed = None;
        }
        Ok(())
    }

    /// Submit this owner's next software fragment after its predecessor's
    /// terminal TX (the caller checked the station grant).
    fn advance_fragment(&mut self) -> Result<(), Error> {
        let Some(next) = self.station.tx_fragments.pop_front() else {
            return Ok(());
        };
        if let Err(error) = self.backend.submit_fragment(self.station.link, &next) {
            return Err(self.fail_data(error));
        }
        self.data_pending
            .push_owned(self.backend.now_ns(), self.station.link);
        let tid = if next.first() == Some(&0x88) {
            next[24] & 7
        } else {
            0
        };
        self.note_sequence_publication(tid);
        Ok(())
    }

    /// Apply terminal TX statuses the other station owner's waits retired
    /// for this owner (`retire_data`): a failure is counted, as
    /// `mt7921_mac_tx_free` does, and each status releases the next fragment.
    fn settle_tx_credit(&mut self) -> Result<(), Error> {
        while let Some(status) = self.station.tx_credit.pop_front() {
            if status != 0 {
                self.station.link_stats.count_tx_failure();
            }
            if !self.station.tx_fragments.is_empty() {
                if let Err(error) = self.check_station_tx() {
                    return Err(self.fail_data(error));
                }
                self.advance_fragment()?;
            }
        }
        Ok(())
    }

    pub(super) fn poll_data_tx(&mut self) -> Result<bool, Error> {
        self.settle_tx_credit()?;
        for _ in 0..packet_tx::PIPELINE {
            // Only this owner's oldest entry bounds its wait; the other
            // owner's entries ahead of it are credited to that owner.
            let Some(started) = self.data_pending.oldest_for(self.station.link) else {
                return Ok(!self.data_controls_pending());
            };
            if let Err(error) = self.backend.check() {
                return Err(self.fail_data(error));
            }
            let completion = match self.backend.management_complete() {
                Ok(value) => value,
                Err(error) => return Err(self.fail_data(error)),
            };
            if let Some(completion) = completion {
                let Some(completion) = self.retire_data(completion) else {
                    continue;
                };
                // `mt7921_mac_tx_free`: `wcid->stats.tx_failed += !!stat`;
                // the frame is freed and the link kept. Rate control is the
                // firmware's (`IEEE80211_HW_HAS_RATE_CONTROL`), fed by the
                // same TX status.
                if completion.status != 0 {
                    self.station.link_stats.count_tx_failure();
                }
                // The next fragment follows its predecessor's terminal TX.
                if !self.station.tx_fragments.is_empty() {
                    if let Err(error) = self.check_station_tx() {
                        return Err(self.fail_data(error));
                    }
                    self.advance_fragment()?;
                }
                continue;
            }
            if self.backend.now_ns().saturating_sub(started) >= TIMEOUT_MS * 1_000_000 {
                return Err(self.fail_data(Error::Timeout));
            }
            break;
        }
        Ok(self.data_pending.len() < self.data_capacity()
            && !self.data_controls_pending()
            && self.station.tx_fragments.is_empty())
    }

    pub(super) fn step_network(&mut self, tx: Option<&[u8]>) -> Result<super::PacketStep, Error> {
        if self.station.peer_lost || !matches!(self.state, State::Associated { .. }) {
            return Err(Error::DeviceGone);
        }
        self.adopt_identical_policy();
        let epoch = self.receive_epoch;
        let ready = !self.p2p_rf_busy() && !self.station.csa_block_tx && self.poll_data_tx()?;
        let mut again = ready && !self.send_waiting()?;
        let transmitted = match tx.filter(|_| ready) {
            None => false,
            Some(frame) => {
                let sent = match self.station.hold_transmit(frame) {
                    Some(true) => true,
                    Some(false) => self.offer_ethernet(frame)?,
                    None => false,
                };
                again |= !sent;
                sent
            }
        };
        let mut received = Vec::new();
        for _ in 0..RX_POLL_BUDGET {
            let Some(frame) = self.receive_ethernet()? else {
                break;
            };
            received.push(frame);
        }
        // An EAPOL/key challenge later in this same native drain closes the
        // earlier collected batch, even if TX still has independent credits.
        if !self.receive_current(epoch)? {
            received.clear();
        }
        // The home station's sampled TX status (rate, failures).
        if let Some(report) = self
            .backend
            .tx_rate_report()
            .filter(|report| report.wcid == u16::from(self.station.link.peer()))
        {
            self.station.link_stats.observe_txs(report);
        }
        Ok(super::PacketStep {
            dropped: false,
            transmitted,
            again: again || self.keys_pending(),
            received,
            link: Some(self.station.link_stats),
            receive_epoch: epoch,
        })
    }
    /// [`Self::start_ethernet`]. False: the frame has to wait, but what is
    /// received does not.
    fn offer_ethernet(&mut self, frame: &[u8]) -> Result<bool, Error> {
        match self.start_ethernet(frame) {
            Ok(()) => Ok(true),
            Err(Error::Busy) => Ok(false),
            Err(error) => Err(error),
        }
    }
    /// Send the frames that waited for an ADDBA answer, ahead of the later ones
    /// of their TID. False: some of them still wait.
    fn send_waiting(&mut self) -> Result<bool, Error> {
        while self.station.transmit_waits() {
            let Some(frame) = self.station.tx_ba_waiting.pop_front() else {
                break;
            };
            if !self.offer_ethernet(&frame)? {
                self.station.tx_ba_waiting.push_front(frame);
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// One mac80211 MLME frame exchange (`ieee80211_auth` /
    /// `ieee80211_do_assoc` driven by `ieee80211_sta_work`): up to
    /// `MLME_MAX_TRIES` sends of the same `frame`. Every try first renews
    /// the join grant (`drv_mgd_prepare_tx`). A TX status without ACK
    /// retries at once (`auth_data->timeout = jiffies - 1`); after an ACK
    /// the try waits `reply_ms` for `reply`, then retries. A reply that
    /// `reply` refuses ends the exchange. With no TX status, the original
    /// rounded half-second MLME timeout drives the next attempt.
    ///
    /// A (Re)Association Response rejecting the request temporarily with an
    /// association comeback time (`reply` stores it in `comeback` and
    /// refuses with status 30) is not a failure: as
    /// `ieee80211_rx_mgmt_assoc_resp` does, the join grant is completed
    /// (`drv_mgd_complete_tx`) and the next try (`ieee80211_do_assoc`, which
    /// counts it) follows after the comeback time.
    #[allow(clippy::too_many_arguments)]
    async fn mlme_exchange<T>(
        &mut self,
        join_roc: &mut Option<super::p2p::JoinRoc>,
        frequency_mhz: u32,
        roc_ms: u32,
        frame: &[u8],
        reply_ms: u64,
        steps: [&'static str; 3],
        comeback: Option<&core::sync::atomic::AtomicU64>,
        mut reply: impl FnMut(&mut B, &[u8]) -> Result<Option<T>, Error>,
    ) -> Result<T, Error> {
        let peer = u16::from(self.station.link.peer());
        for attempt in 1..=MLME_MAX_TRIES {
            self.associate_step = steps[0];
            self.prepare_join_tx(join_roc, frequency_mhz, roc_ms)
                .await?;
            self.associate_step = steps[1];
            // ieee80211_auth / ieee80211_do_assoc use a rounded HZ/2
            // timeout until ieee80211_sta_work receives an actual TX status.
            let now = self.backend.now_ns();
            let mut deadline =
                (now.saturating_add(500_000_000) / 1_000_000_000 + 1).saturating_mul(1_000_000_000);
            let sent = self.send_management(frame, peer).await;
            let mut ack = None;
            let why = match sent {
                Ok(_) => {
                    self.associate_step = steps[2];
                    let result = self
                        .wait_station_rx_until(1500 + reply_ms, &mut reply, |backend| {
                            let now = backend.now_ns();
                            if ack.is_none() {
                                ack = backend.mlme_ack();
                                match ack {
                                    Some(true) => {
                                        deadline = now.saturating_add(reply_ms * 1_000_000)
                                    }
                                    Some(false) => return Err(Error::Timeout),
                                    None => {}
                                }
                            }
                            if now >= deadline {
                                return Err(Error::Timeout);
                            }
                            Ok(())
                        })
                        .await;
                    self.backend.finish_mlme(true);
                    match result {
                        Err(Error::Timeout) => match ack {
                            Some(false) => "not acknowledged",
                            Some(true) => "acknowledged, no reply",
                            None => "no TX status or reply",
                        },
                        Err(Error::Rejected(WLAN_STATUS_ASSOC_REJECTED_TEMPORARILY))
                            if comeback.is_some_and(|tu| {
                                tu.load(core::sync::atomic::Ordering::Acquire) != NO_COMEBACK
                            }) =>
                        {
                            let tu = comeback.map_or(0, |tu| {
                                tu.swap(NO_COMEBACK, core::sync::atomic::Ordering::AcqRel)
                            });
                            self.abort_join_roc(join_roc).await?;
                            if attempt < MLME_MAX_TRIES {
                                // TU = 1024 us (`tu * 1024 / 1000` ms).
                                let ms = tu.saturating_mul(1024) / 1000;
                                match self
                                    .wait_station_rx(ms, |_, _| {
                                        Ok(None::<core::convert::Infallible>)
                                    })
                                    .await
                                {
                                    Err(Error::Timeout) => {}
                                    Err(error) => return Err(error),
                                    Ok(never) => match never {},
                                }
                            }
                            "rejected temporarily"
                        }
                        result => return result,
                    }
                }
                Err(Error::Rejected(_)) => {
                    self.backend.finish_mlme(true);
                    "transmit failed"
                }
                Err(error) => {
                    self.backend.finish_mlme(false);
                    return Err(error);
                }
            };
            // The operation's 30 s budget also ends a try with Timeout;
            // it is never retried.
            if self
                .boot_started
                .is_some_and(|began| self.backend.now_ns().saturating_sub(began) >= 30_000_000_000)
            {
                return Err(Error::Timeout);
            }
            note_mlme_try(steps[1], attempt, why);
        }
        Err(Error::Timeout)
    }

    /// WPA3-SAE Authentication (Linux leaves it to wpa_supplicant
    /// `sme_sae_auth` over mac80211 `ieee80211_rx_mgmt_auth`, algorithm 3):
    /// a Commit from the device CSPRNG, bounded anti-clogging retries,
    /// Confirm, then the association request carrying the SAE PMKID. The
    /// session (password element, scalars, PMK) stays boxed and is dropped
    /// here; only the PMK leaves, zeroized on drop.
    ///
    /// Each Commit or Confirm is one `NL80211_CMD_AUTHENTICATE` for
    /// mac80211: its own `mlme_exchange` (fresh tries, a 2 s SAE join grant
    /// and reply wait). A retry re-sends the identical frame, as
    /// `ieee80211_auth` re-sends `auth_data->data`: the Commit keeps its
    /// scalar and element, the Confirm its send-confirm counter.
    #[allow(clippy::too_many_arguments)]
    async fn authenticate_sae(
        &mut self,
        plan: &mut JoinPlan,
        bss: &ScanBss,
        ssid: &[u8],
        own: [u8; 6],
        password: crate::mt7921::association::SaePassword,
        rx_channel: u8,
        join_roc: &mut Option<super::p2p::JoinRoc>,
        frequency_mhz: u32,
    ) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>), Error> {
        use narf_wireless::sae::{SaeError, SaeSession};
        let modern = self.firmware.connac3;
        let join = plan.sae().ok_or(Error::MalformedEvent)?;
        let (h2e, selector) = (join.h2e(), join.akm_suite_selector());
        let mut session = if h2e {
            SaeSession::new_h2e_bytes(ssid, password.as_bytes(), own, bss.bssid)
        } else {
            SaeSession::new_hunt_and_peck(password.as_bytes(), own, bss.bssid)
        };
        if let Some(selector) = selector {
            session = session
                .with_akm_suite_selector(selector)
                .map_err(|_| Error::MalformedEvent)?;
        }
        let mut session = alloc::boxed::Box::new(session);
        let mut failure = None;
        session
            .try_build_commit_with_entropy(|out| {
                self.backend.random_bytes(out).map_err(|error| {
                    failure = Some(error);
                    SaeError::EntropyUnavailable
                })
            })
            .map_err(|_| failure.unwrap_or(Error::EntropyUnavailable))?;
        let mut frame = plan
            .start_sae_authentication(&session)
            .map_err(|_| Error::MalformedEvent)?
            .to_vec();
        // Commit, at most the shared plan's MAX_ANTI_CLOGGING (3) token
        // retries, then Confirm; the plan fails any further token request.
        for _ in 0..5 {
            let step = self
                .mlme_exchange(
                    join_roc,
                    frequency_mhz,
                    AUTH_TIMEOUT_SAE_MS as u32,
                    &frame,
                    AUTH_TIMEOUT_SAE_MS,
                    ["auth-roc", "auth-sae-tx", "auth-sae-rx"],
                    None,
                    |_, packet| {
                        if let Some(reply) = rx_on_channel(packet, rx_channel, modern) {
                            if let Some(step) = plan
                                .sae_authentication_response(reply, &mut session)
                                .map_err(|_| Error::MalformedEvent)?
                            {
                                return Ok(Some(step));
                            }
                        }
                        Ok(None)
                    },
                )
                .await?;
            match step {
                crate::mt7921::association::SaeOutcome::Transmit(next) => frame = next,
                crate::mt7921::association::SaeOutcome::Associate(request) => {
                    let pmk = Zeroizing::new(*session.pmk().ok_or(Error::MalformedEvent)?);
                    return Ok((request, pmk));
                }
            }
        }
        Err(Error::MalformedEvent)
    }

    /// Open System Authentication (`frame`, also the PMKSA-caching request)
    /// through `mlme_exchange`; returns the association request the AP's
    /// response releases.
    async fn open_authentication(
        &mut self,
        plan: &mut JoinPlan,
        frame: &[u8],
        rx_channel: u8,
        join_roc: &mut Option<super::p2p::JoinRoc>,
        frequency_mhz: u32,
        steps: [&'static str; 3],
    ) -> Result<Vec<u8>, Error> {
        let modern = self.firmware.connac3;
        let trace = modern && crate::mt7921::debug::enabled();
        let (mut received, mut admitted, mut auth) = (0u32, 0u32, 0u32);
        let mut first_rejected_rxd = None;
        let mut frame_types = [0u8; 16];
        let result = self
            .mlme_exchange(
                join_roc,
                frequency_mhz,
                JOIN_ROC_MS,
                frame,
                AUTH_TIMEOUT_SHORT_MS,
                steps,
                None,
                |_, packet| {
                    if trace {
                        received += 1;
                    }
                    if let Some(frame) = rx_on_channel(packet, rx_channel, modern) {
                        if trace {
                            admitted += 1;
                            if let Some(&fc) = frame.first() {
                                if let Some(slot) = frame_types.get_mut(admitted as usize - 1) {
                                    *slot = fc;
                                }
                                auth += u32::from(fc == 0xb0);
                            }
                        }
                        if let Some(assoc) = plan
                            .authentication_response(frame)
                            .map_err(|_| Error::MalformedEvent)?
                        {
                            return Ok(Some(assoc.to_vec()));
                        }
                    } else if trace && first_rejected_rxd.is_none() && packet.len() >= 20 {
                        let mut rxd = [0u32; 5];
                        for (word, bytes) in rxd.iter_mut().zip(packet.chunks_exact(4)) {
                            *word = u32::from_le_bytes(bytes.try_into().unwrap());
                        }
                        first_rejected_rxd = Some(rxd);
                    }
                    Ok(None)
                },
            )
            .await;
        if trace && matches!(result, Err(Error::Timeout)) {
            use core::fmt::Write;
            let n = (admitted as usize).min(frame_types.len());
            let _ = writeln!(crate::platform::PriorityConsole::<7>, "mt7925: auth RX channel={rx_channel} packets={received} admitted={admitted} auth={auth} fc={:x?} first_rejected_rxd={first_rejected_rxd:x?}", &frame_types[..n]);
        }
        result
    }

    fn bind_station_bss(&mut self, record: &mut [u8]) -> Result<(), Error> {
        crate::mt7921::p2p_wire::group_bss(record, self.station.network)?;
        if record[16] == 0 {
            if let Some(t) = self.station.beacon_timing {
                record[26..28].copy_from_slice(&t.interval.to_le_bytes());
                record[28] = t.dtim;
            }
        }
        if self.firmware.connac3 {
            let vif = self.station.link.vif().index();
            record[11] = self.backend.vif_bands()[usize::from(vif)];
        }
        Ok(())
    }

    pub(super) async fn associate_station(
        &mut self,
        bss: &ScanBss,
        ssid: &[u8],
        security: Security,
        permission: crate::mt7921::association::TxPermission,
        extra_ies: &[u8],
    ) -> Result<u16, Error> {
        self.associate_station_as(
            bss,
            ssid,
            security,
            permission,
            extra_ies,
            crate::mt7921::p2p_wire::Network::Infrastructure,
        )
        .await
    }

    /// Linux `mt7921_mac_sta_add`/`mt7921_bss_info_changed` for a STATION
    /// vif, with `vif->p2p` selecting the P2P-client BSS connection type.
    pub(super) async fn associate_station_as(
        &mut self,
        bss: &ScanBss,
        ssid: &[u8],
        security: Security,
        permission: crate::mt7921::association::TxPermission,
        extra_ies: &[u8],
        network: crate::mt7921::p2p_wire::Network,
    ) -> Result<u16, Error> {
        if self.p2p_rf_busy() || self.sched_scan_running() {
            return Err(Error::Busy);
        }
        let (info, setup) = match self.state {
            // A group vif publishes its DEV_INFO/BSS at start_group_link;
            // the passive scan setup is the home vif's own.
            State::RadioReady(info) if !self.group_role() => (info, true),
            State::ScanReady(info) => (info, false),
            State::Associated { .. } => return Err(Error::Busy),
            _ => return Err(Error::Busy),
        };
        // No station BSS is live here, so the role cannot change under an
        // already published BSS record.
        self.station.network = network;
        let timing = self.station.beacon_timings.for_bss(bss);
        self.station.beacon_timing = Some(timing);
        self.station.next_beacon_timing = None;
        // The UNI BSS SEC identity for this join, retained for the
        // exact BSS-disable record at teardown (see
        // `StationLink::bss_sec`). Set for every radio; only the
        // 7925 teardown reads it. Cleared with the rest of the
        // join state on failure (below).
        // mt7925_set_key publishes the cipher when the first key is installed.
        // Open-system authentication and the initial EAPOL frames precede it.
        let initial_sec = crate::mt7921::association::uni_bss_sec_for(Security::Open);
        let negotiated_sec = crate::mt7921::association::uni_bss_sec_for(security);
        self.station.bss_sec = Some(initial_sec);
        let six = crate::mt7921::association::is_six_ghz(bss);
        let band = if six {
            // MT_NIC_CAP_6G gates the 6 GHz band (mt7921/mcu.c:595).
            if !crate::mt7921::six_ghz::qualified(info) {
                return Err(Error::InvalidIdentity);
            }
            crate::mt7921::channel::Band::Ghz6
        } else {
            crate::mt7921::channel::band(bss.channel).ok_or(Error::Bounds)?
        };
        if !permission.permits_bss(bss) || permission.band() != Some(band) {
            return Err(Error::Authority);
        }
        // One shared channel context (mac80211 chanctx reuse): the other
        // live station owner's exact channel/width/power grant.
        if !self.shares_channel_context(permission) {
            return Err(Error::Busy);
        }
        if !six && info.capabilities.phy.bands & band.capability() == 0 {
            return Err(Error::InvalidIdentity);
        }
        // RXD3 CH_FREQ of the operating channel (mt792x_get_status_freq_info).
        let rx_channel =
            crate::mt7921::channel::rx_channel(band, bss.channel).ok_or(Error::Bounds)?;
        let frequency_mhz =
            crate::mt7921::channel::frequency_in(band, bss.channel).ok_or(Error::Bounds)?;
        let own = info.capabilities.mac;
        // Reject an unrepresentable per-chain ceiling before opening the VIF
        // or publishing any part of a new station session.
        permission
            .rate_ceiling_for_paths(info.capabilities.phy.spatial_streams)
            .ok_or(Error::Bounds)?;
        let modern = self.firmware.connac3;
        let ciphers = crate::mt7921::association::supplicant_ciphers(extra_ies);
        let mut plan =
            JoinPlan::prepare_native(bss, own, ssid, security, info, permission, ciphers)?;
        plan.append_sme_ies(extra_ies).map_err(|_| Error::Bounds)?;
        self.backend.check_tx_permission(permission)?;
        if !self.station.rx_ba.begin_connection() || !self.station.tx_ba.begin_connection() {
            return Err(Error::Busy);
        }
        self.renew_receive_epoch()?;
        self.station.used_tids = 0;
        self.station.tx_ba_failed = None;
        self.station.repeats = narf_wireless::reorder::Repeats::default();

        self.station.management_rate = plan.management_rate();
        // Discard idle receive preparation. Any HT activation below must be
        // rebuilt from the bound AP response and completed native receipts.
        self.station.ht20_rx = None;
        self.station.ht20_profile = None;
        self.station.vht_profile = None;
        self.station.he_profile = None;
        self.station.eht_profile = None;
        self.station.ap_phy = None;
        self.station.control_pending.clear();
        self.station.clear_transmit();
        self.station.received_msdu.clear();
        self.station.demuxed.clear();
        self.station.tx_credit.clear();
        // A channel switch or width change of an earlier association is
        // not this one's.
        self.station.csa = None;
        self.station.csa_block_tx = false;
        self.station.bw_change = None;
        self.boot_started = Some(self.backend.now_ns());
        self.station.security = None;
        self.station.wmm = None;
        self.station.wmm_pending = None;
        self.station.permission = Some(permission);
        let mut sae_pmk: Option<Zeroizing<[u8; 32]>> = None;
        // The SAE network's credentials, and its live cached PMKSA for this
        // BSS (wpa_supplicant `pmksa_cache_get`).
        let credentials = match security {
            Security::Wpa3Sae { password } => {
                Some(crate::mt7921::pmksa::binding(ssid, password.as_bytes()))
            }
            _ => None,
        };
        let mut cached = credentials.and_then(|binding| {
            let now = self.backend.now_ns();
            self.pmksa.lookup(bss.bssid, binding, now)
        });
        // The PMKSA a full SAE exchange produced, recorded on success.
        let mut new_pmksa: Option<([u8; 16], Zeroizing<[u8; 32]>)> = None;
        // Roaming: this join is a reassociation away from that AP.
        let reassociate_from = self.station.reassociate_from.take();
        let mut join_roc: Option<super::p2p::JoinRoc> = None;
        let mut ap_associated = false;
        let mut installed_ptk = false;
        let mut protect_teardown = false;
        let result = crate::future_heap::build(|| async {
            if setup {
                self.stage(Stage::ScanSetup);
                self.scan_setup(info).await?;
            }
            self.stage(Stage::ChannelSwitch);
            self.check_station_tx()?;
            if let Some(grant) = permission.six {
                // mt7921_mac_sta_add -> mt7921_regd_set_6ghz_power_type: the
                // AP's power type reaches the CLC as env_6g before the peer.
                self.program_6ghz_power_type(info, crate::mt7921::six_ghz::env_6g(grant.power))
                    .await?;
                self.check_station_tx()?;
            }
            // A join and a response-bound width change use the same firmware
            // channel policy. On MT7925 set_chctx uses UNI BSS_INFO_RLM.
            self.reconfigure_station_channel(info, bss.channel, permission, 1)
                .await?;
            if !self.firmware.connac3 {
                // Match Linux `mt7921_set_channel` -> `mt792x_mac_set_timeing`:
                // update TMAC/SIFS/slot/CF-END and clear ARB TX/RX disable.
                self.backend.pause_ap_timing()?;
                let paused = self.backend.now_ns();
                self.wait(20, |backend| {
                    Ok((backend.now_ns().saturating_sub(paused) >= 1_000).then_some(()))
                })
                .await?;
                self.check_station_tx()?;
                self.backend
                    .finish_ap_timing(!matches!(band, crate::mt7921::channel::Band::Ghz2), false)?;
                self.check_station_tx()?;
            }

            // Publish BSSID and enable the firmware AP WCID before management
            // or EAPOL RX, like Linux sta_add. Host data authorization remains
            // closed until MLME/RSNA completes; a scan-only BSS has no peer.
            let mut bss_record = if crate::mt7921::mlo::is_connac3(info) {
                // UNI BSS record (pre-auth: no HE/RLM — the channel
                // context was installed by set_chctx).
                crate::mt7921::mlo::uni_bss_record(
                    &plan,
                    self.station.link,
                    bss,
                    initial_sec,
                    false,
                    permission,
                    info,
                )
                .map_err(|_| Error::Bounds)?
            } else {
                crate::mt7921::association::bss_record_qos_on(self.station.link, bss, false, false)
                    .map_err(|_| Error::Bounds)?
            };
            self.bind_station_bss(&mut bss_record)?;
            self.associate_step = "bss-record";
            self.exchange_station(Command::Unified { id: 2 }, &bss_record)
                .await?;
            if !crate::mt7921::mlo::is_connac3(info) {
                // Match Linux `mt76_connac_mcu_uni_add_bss` -> `uni_set_chctx`.
                // Skipped on 7925: the pre-auth RLM append is CONNAC2-only;
                // the 7925 channel context uses the separate RLM
                // update and is included again in the assoc-time record.
                let tx_streams = info.capabilities.phy.spatial_streams.min(2);
                let chains = (1 << tx_streams) - 1;
                let pre_auth_rlm = if six {
                    crate::mt7921::six_ghz::rlm(
                        bss.channel,
                        permission.center_channel(),
                        permission.native_width(),
                        tx_streams,
                        chains,
                    )
                } else {
                    crate::mt7921::csa::rlm(permission.chandef(), tx_streams, chains)
                };
                self.exchange_station(
                    Command::Unified { id: 2 },
                    &crate::mt7921::vif_slots::on_bss(self.station.link.vif(), pre_auth_rlm),
                )
                .await?;
            }
            let peer_record = if crate::mt7921::mlo::is_connac3(info) {
                plan.peer_record_uni_on(self.station.link, 0, false, None)
                    .map_err(|_| Error::Bounds)?
            } else {
                plan.peer_record_on(self.station.link, 0, false)
                    .map_err(|_| Error::Bounds)?
            };
            self.associate_step = "peer-record";
            self.exchange_station(Command::Unified { id: 3 }, &peer_record)
                .await?;

            // Linux interface open -> ieee80211_set_wmm_default ->
            // BSS_CHANGED_QOS -> mt7921_mcu_set_tx initializes TXCMD after
            // BSS_INFO, before authentication. Waiting for negotiated WMM
            // left the first authentication frame without this setup.
            self.associate_step = "initial-edca";
            self.check_station_tx()?;
            self.set_station_edca(
                crate::mt7921::association::wmm::initial_parameters(
                    self.station.permission.and_then(|p| p.wmm_rule()),
                ),
                false,
            )
            .await?;

            self.check_station_tx()?;

            // Enable standard STA RX filter (`MT7921_FILTER_ENABLE` without
            // monitor promiscuity) before sending Authentication, matching
            // Linux `mt7921_configure_filter`.
            self.set_station_rx_filter().await?;

            // 3. Send Authentication Request:
            self.stage(Stage::Authenticate);
            note_join_step("authenticate with", bss.bssid);
            let aid = loop {
                let _ = self.abort_join_roc(&mut join_roc).await;
                // Keep the exchange's temporary frames separate from the
                // join and its retry plan, including on PMKSA fallback.
                let attempt = crate::future_heap::build(|| async {
                    // Each try's `drv_mgd_prepare_tx` renews the join grant
                    // inside `mlme_exchange`.
                    let auth_result: Result<_, Error> = async {
                        let assoc_req = match (security, cached.as_ref()) {
                            // PMKSA caching: Open System authentication and the
                            // cached PMKID instead of a new SAE exchange.
                            (Security::Wpa3Sae { .. }, Some((pmkid, pmk))) => {
                                let auth_req = plan
                                    .start_pmksa_authentication(*pmkid)
                                    .map_err(|_| Error::Busy)?
                                    .to_vec();
                                let request = self
                                    .open_authentication(
                                        &mut plan,
                                        &auth_req,
                                        rx_channel,
                                        &mut join_roc,
                                        frequency_mhz,
                                        ["auth-roc", "auth-pmksa-tx", "auth-pmksa-rx"],
                                    )
                                    .await?;
                                sae_pmk = Some(Zeroizing::new(**pmk));
                                request
                            }
                            (Security::Wpa3Sae { password }, None) => {
                                let (request, pmk) = self
                                    .authenticate_sae(
                                        &mut plan,
                                        bss,
                                        ssid,
                                        own,
                                        password,
                                        rx_channel,
                                        &mut join_roc,
                                        frequency_mhz,
                                    )
                                    .await?;
                                new_pmksa = plan
                                    .sae()
                                    .and_then(|join| join.pmkid())
                                    .map(|pmkid| (pmkid, Zeroizing::new(*pmk)));
                                sae_pmk = Some(pmk);
                                request
                            }
                            _ => {
                                let auth_req = plan
                                    .start_authentication()
                                    .map_err(|_| Error::Busy)?
                                    .to_vec();
                                // 4. Wait for Authentication Response:
                                self.open_authentication(
                                    &mut plan,
                                    &auth_req,
                                    rx_channel,
                                    &mut join_roc,
                                    frequency_mhz,
                                    ["auth-roc", "auth-open-tx", "auth-open-rx"],
                                )
                                .await?
                            }
                        };
                        Ok(assoc_req)
                    }
                    .await;
                    // `ieee80211_rx_mgmt_auth` -> `drv_mgd_complete_tx`.
                    let abort = self.abort_join_roc(&mut join_roc).await;
                    let assoc_req = auth_result?;
                    abort?;

                    // 5. Send Association Request (a Reassociation Request
                    // when roaming within the ESS):
                    let assoc_req = match reassociate_from {
                        Some(current_ap) => {
                            plan.expect_reassociation();
                            narf_wireless::association::reassociation_request(
                                &assoc_req, current_ap,
                            )
                            .ok_or(Error::Bounds)?
                        }
                        None => assoc_req,
                    };
                    self.stage(Stage::Associate);
                    note_join_step("associate with", bss.bssid);
                    // 6. Wait for Association Response (`ieee80211_do_assoc`):
                    let comeback = core::sync::atomic::AtomicU64::new(NO_COMEBACK);
                    let reassociation = reassociate_from.is_some();
                    self.mlme_exchange(
                        &mut join_roc,
                        frequency_mhz,
                        JOIN_ROC_MS,
                        &assoc_req,
                        ASSOC_TIMEOUT_SHORT_MS,
                        ["assoc-roc", "assoc-tx", "assoc-rx"],
                        Some(&comeback),
                        |_, packet| {
                            if let Some(frame) = rx_on_channel(packet, rx_channel, modern) {
                                if let Some(tu) =
                                    association_comeback(frame, own, bss.bssid, reassociation)
                                {
                                    note_comeback(bss.bssid, tu);
                                    comeback.store(
                                        u64::from(tu),
                                        core::sync::atomic::Ordering::Release,
                                    );
                                    return Err(Error::Rejected(
                                        WLAN_STATUS_ASSOC_REJECTED_TEMPORARILY,
                                    ));
                                }
                                if let Some(aid) = plan.association_response(frame).map_err(
                                    |error| match error {
                                        // The status itself only selects the
                                        // PMKSA fallback below.
                                        narf_wireless::association::Error::Rejected(status) => {
                                            Error::Rejected(u8::try_from(status).unwrap_or(u8::MAX))
                                        }
                                        _ => Error::MalformedEvent,
                                    },
                                )? {
                                    return Ok(Some(aid));
                                }
                            }
                            Ok(None)
                        },
                    )
                    .await
                })
                .await;
                match attempt {
                    Ok(aid) => {
                        ap_associated = true;
                        break aid;
                    }
                    // wpa_supplicant: "PMKSA caching attempt rejected - drop
                    // PMKSA cache entry and fall back to SAE authentication"
                    // (WLAN_STATUS_INVALID_PMKID, or no answer to it).
                    Err(_) if cached.take().is_some() => {
                        self.pmksa.remove(bss.bssid);
                        sae_pmk = None;
                        plan = JoinPlan::prepare_native(
                            bss,
                            own,
                            ssid,
                            security,
                            info,
                            permission,
                            crate::mt7921::association::supplicant_ciphers(extra_ies),
                        )?;
                        plan.append_sme_ies(extra_ies).map_err(|_| Error::Bounds)?;
                        self.stage(Stage::Authenticate);
                    }
                    Err(error) => return Err(error),
                }
            };

            self.station.management_rate = plan.management_rate();
            if let Some((width, center)) = plan.phy_channel() {
                let narrower = permission.narrow(width, center).ok_or(Error::Bounds)?;
                if width != permission.native_width()
                    || center != permission.center_channel()
                    || plan.transmit_streams() > 1
                {
                    // The radio's channel is shared with the other live
                    // station owner; no single-channel narrowing moves it.
                    if self.other_station_permission().is_some() || self.go_plan().is_some() {
                        return Err(Error::Busy);
                    }
                    self.station.permission = Some(narrower);
                    self.reconfigure_station_channel(
                        info,
                        bss.channel,
                        narrower,
                        plan.transmit_streams(),
                    )
                    .await?;
                }
            }
            if let Some(profile) = plan.ht20() {
                let mut response_bss = bss.clone();
                response_bss.information_elements = profile.received_ies();
                self.station.ht20_rx = Some(super::amsdu::Receiver::prepare_with_streams(
                    info,
                    &response_bss,
                    profile.receive_streams(),
                )?);
            }
            if let Some(parameters) = plan.wmm() {
                self.check_station_tx()?;
                // Native SET_EDCA_PARMS has no firmware reply. The following
                // matching PSE read bounds command progress before QoS WCID
                // publication; it is not an invented EDCA acceptance event.
                self.set_station_edca(
                    parameters.limited(self.station.permission.and_then(|p| p.wmm_rule())),
                    true,
                )
                .await?;

                self.check_station_tx()?;
                // mt7921_mcu_set_tx: SET_MU_EDCA_PARMS follows SET_EDCA_PARMS
                // whenever he_support is set (no firmware reply either).
                if let Some(he) = plan.he().filter(|_| !self.firmware.connac3) {
                    self.notify(
                        Command::Ce {
                            id: crate::mt7921::he::SET_MU_EDCA_PARMS,
                            query: false,
                        },
                        &he.mu_edca_request(true),
                    )
                    .await?;
                    self.confirm_command_progress().await?;
                    self.check_station_tx()?;
                }
            }
            let mut bss_record = if crate::mt7921::mlo::is_connac3(info) {
                // One UNI BSS record (enable): BASIC/SEC/RATE/QoS/
                // MLD/IFS + HE/COLOR + RLM. The CONNAC2 HE/VHT/HT/6G
                // follow-ups below are subsumed by its he/rlm
                // parameters — and the CONNAC2 phy_mode patch at
                // offset 29 must not touch the UNI BASIC TLV.
                crate::mt7921::mlo::uni_bss_record(
                    &plan,
                    self.station.link,
                    bss,
                    initial_sec,
                    true,
                    permission,
                    info,
                )
                .map_err(|_| Error::Bounds)?
            } else {
                let mut record = crate::mt7921::association::bss_record_ht20_on(
                    self.station.link,
                    bss,
                    plan.wmm().is_some(),
                    plan.ht20().is_some(),
                )
                .map_err(|_| Error::Bounds)?;
                if plan.vht().is_some() {
                    record[29] |= 1 << 5;
                } // PHY_MODE_AC.
                if let Some(he) = plan.he() {
                    record[29] |= he.phy_mode();
                }
                record
            };
            self.bind_station_bss(&mut bss_record)?;
            self.associate_step = "bss-record";
            self.exchange_station(Command::Unified { id: 2 }, &bss_record)
                .await?;
            self.abort_join_roc(&mut join_roc).await?;
            if !crate::mt7921::mlo::is_connac3(info) {
                if let Some(he) = plan.he() {
                    // mt7921_mac_sta_event(ASSOC) -> uni_add_bss(enable = true):
                    // HE_BASIC + BSS_COLOR follow BASIC/QBSS once he_support is set.
                    self.exchange_station(
                        Command::Unified { id: 2 },
                        &crate::mt7921::vif_slots::on_bss(self.station.link.vif(), he.bss(true)),
                    )
                    .await?;
                }
                if let Some(profile) = plan.vht() {
                    self.exchange_station(
                        Command::Unified { id: 2 },
                        &crate::mt7921::vif_slots::on_bss(
                            self.station.link.vif(),
                            profile.rlm(
                                bss.channel,
                                (1 << info.capabilities.phy.spatial_streams.min(2)) - 1,
                            ),
                        ),
                    )
                    .await?;
                } else if let Some(profile) = plan.ht20() {
                    self.exchange_station(
                        Command::Unified { id: 2 },
                        &crate::mt7921::vif_slots::on_bss(
                            self.station.link.vif(),
                            profile.rlm(
                                bss.channel,
                                (1 << info.capabilities.phy.spatial_streams.min(2)) - 1,
                            ),
                        ),
                    )
                    .await?;
                } else if six {
                    // mt76_connac_mcu_uni_set_chctx with band = NL80211_BAND_6GHZ.
                    self.exchange_station(
                        Command::Unified { id: 2 },
                        &crate::mt7921::vif_slots::on_bss(
                            self.station.link.vif(),
                            crate::mt7921::six_ghz::rlm(
                                bss.channel,
                                permission.center_channel(),
                                permission.native_width(),
                                plan.transmit_streams(),
                                (1 << info.capabilities.phy.spatial_streams.min(2)) - 1,
                            ),
                        ),
                    )
                    .await?;
                }
            }
            let peer_record = if crate::mt7921::mlo::is_connac3(info) {
                plan.peer_record_uni_on(self.station.link, aid, true, None)
                    .map_err(|_| Error::Bounds)?
            } else {
                plan.peer_record_on(self.station.link, aid, true)
                    .map_err(|_| Error::Bounds)?
            };
            self.associate_step = "peer-record";
            self.exchange_station(Command::Unified { id: 3 }, &peer_record)
                .await?;
            let link = self.station.link;
            let group_record = if crate::mt7921::mlo::is_connac3(info) {
                crate::mt7925::mcu::station_bmc_update(link.bss(), link.bmc())
            } else {
                crate::mt7921::association::group_record_on(link, bss.bssid, aid)
                    .map_err(|_| Error::Bounds)?
            };
            self.exchange_station(Command::Unified { id: 3 }, &group_record)
                .await?;

            // BSS_CHANGED_ASSOC: publish the VIF station then enable BCNFT.
            self.start_beacon_monitor(timing).await?;
            // 7. Update STA_REC / perform WPA2 4-way handshake:
            match security {
                Security::Open => {
                    self.stage(Stage::StaRecord);
                    let sta_rec = if crate::mt7921::mlo::is_connac3(info) {
                        plan.peer_record_uni_on(self.station.link, aid, true, None)
                            .map_err(|_| Error::MalformedEvent)?
                    } else {
                        plan.peer_record_on(self.station.link, aid, true)
                            .map_err(|_| Error::MalformedEvent)?
                    };
                    self.exchange_station(Command::Unified { id: 3 }, &sta_rec)
                        .await?;
                }
                Security::Wpa2Psk { .. }
                | Security::Wpa2PskPmf { .. }
                | Security::Wpa2PskSelected { .. }
                | Security::Wpa3Sae { .. } => {
                    self.stage(Stage::EapolHandshake);
                    let pmk = match security {
                        Security::Wpa2Psk { psk }
                        | Security::Wpa2PskPmf { psk, .. }
                        | Security::Wpa2PskSelected { psk, .. } => Zeroizing::new(psk),
                        _ => sae_pmk.take().ok_or(Error::MalformedEvent)?,
                    };
                    let mut security = StationSecurity::new(bss, &plan, own, &pmk)?;
                    let mut established = false;
                    // Retry replies remain bounded by the operation's 30 s budget.
                    for _ in 0..16 {
                        self.associate_step = "eapol-rx";
                        let result = self
                            .wait_station_rx(3_000, |backend, packet| {
                                if let Some(pdu) =
                                    peer_eapol(packet, own, bss.bssid, rx_channel, modern)
                                {
                                    if let Some(result) = security
                                        .process(pdu, false, |out| backend.random_bytes(out))?
                                    {
                                        return Ok(Some(result));
                                    }
                                }
                                Ok(None)
                            })
                            .await?;
                        match result {
                            EapolRx::Pairwise1(m1) => {
                                self.associate_step = "eapol-m1-tx";
                                self.send_management(
                                    &wrap_eapol_frame(own, bss.bssid, &m1.reply),
                                    u16::from(self.station.link.peer()),
                                )
                                .await?;
                            }
                            EapolRx::Pairwise3(m3) => {
                                // PMF requires the IGTK KDE in message 3
                                // (wpa_supplicant `ieee80211w_set_keys`; the
                                // shared supplicant reports it when not in use).
                                if !m3.secure
                                    || m3.tk.is_none()
                                    || m3.gtk.is_none()
                                    || security.pmf && m3.igtk.is_none()
                                {
                                    return Err(Error::MalformedEvent);
                                }
                                self.associate_step = "eapol-m3-tx";
                                self.send_management(
                                    &wrap_eapol_frame(own, bss.bssid, &m3.reply),
                                    u16::from(self.station.link.peer()),
                                )
                                .await?;
                                self.stage(Stage::StaRecord);
                                let record = if crate::mt7921::mlo::is_connac3(info) {
                                    let mut bss_record = crate::mt7921::mlo::uni_bss_record(
                                        &plan,
                                        self.station.link,
                                        bss,
                                        negotiated_sec,
                                        true,
                                        permission,
                                        info,
                                    )?;
                                    self.bind_station_bss(&mut bss_record)?;
                                    self.exchange_station(Command::Unified { id: 2 }, &bss_record)
                                        .await?;
                                    self.station.bss_sec = Some(negotiated_sec);
                                    // UNI pairwise key: its own STA_REC_UPDATE
                                    // with one STA_REC_KEY_V3 (no full station
                                    // record re-emission).
                                    plan.secure_peer_record_uni_on(
                                        self.station.link,
                                        aid,
                                        m3.tk.as_deref().unwrap(),
                                        security.ciphers.pairwise,
                                    )
                                    .map_err(|_| Error::MalformedEvent)?
                                } else {
                                    plan.secure_peer_record_cipher_on(
                                        self.station.link,
                                        aid,
                                        m3.tk.as_deref().unwrap(),
                                        security.ciphers.pairwise,
                                    )
                                    .map_err(|_| Error::MalformedEvent)?
                                };
                                self.exchange_station(Command::Unified { id: 3 }, &record)
                                    .await?;
                                security.commit_pairwise();
                                installed_ptk = true;
                                protect_teardown = security.protects_management();
                                let gtk = m3.gtk.as_ref().unwrap();
                                self.install_group_key(
                                    gtk,
                                    security.ciphers.group,
                                    info,
                                    bss.bssid,
                                )
                                .await?;
                                security.commit_group(gtk)?;
                                if let Some(igtk) = m3.igtk.as_ref().filter(|_| security.pmf) {
                                    self.install_igtk(&security, igtk, info, bss.bssid).await?;
                                    security.commit_igtk(igtk)?;
                                }
                                security.port_open = true;
                                established = true;
                                break;
                            }
                            EapolRx::Group1(_) => return Err(Error::MalformedEvent),
                        }
                    }
                    if !established {
                        return Err(Error::Timeout);
                    }
                    self.station.security = Some(security);
                }
            }

            self.check_station_tx()?;
            Ok(aid)
        })
        .await;

        match result {
            Ok(aid) => {
                note_join_step("associated with", bss.bssid);
                self.boot_started = None;
                self.station.peer_lost = false;
                self.station.loss = None;
                if self.station.link == crate::mt7921::vif_slots::Link::HOME {
                    self.backend.record_link_loss(None);
                }
                // A report from before this association is not its own.
                self.station.link_stats = crate::mt7921::link_stats::LinkStats::starting_after(
                    self.backend.tx_rate_report().map(|report| report.sequence),
                );
                self.station.ps_applied = false;
                self.station.applied_policy = self.backend.regulatory_domain().ok();
                if let (Some(binding), Some((pmkid, pmk))) = (credentials, new_pmksa.take()) {
                    let now = self.backend.now_ns();
                    self.pmksa.insert(bss.bssid, binding, pmkid, &pmk, now);
                }
                self.station.bss = Some(bss.clone());
                self.station.wmm = plan.wmm();
                self.station.ht20_profile = plan.ht20();
                self.station.vht_profile = plan.vht();
                self.station.he_profile = plan.he();
                self.station.eht_profile = plan.eht();
                self.station.ap_phy = plan.ap_phy();
                if let Some(receiver) = &mut self.station.ht20_rx {
                    receiver.active = true;
                }
                self.state = State::Associated {
                    info,
                    peer: bss.bssid,
                    channel: rx_channel,
                    aid,
                };
                if let Err(error) = self.sync_receive_capture() {
                    return Err(self.fail_data(error));
                }
                Ok(aid)
            }
            Err(error) => {
                // A join that used a cached PMKSA and still failed (a 4-way
                // handshake the AP's PMK did not match) drops the entry, as
                // wpa_supplicant clears the current PMKSA on that failure.
                if cached.is_some() {
                    self.pmksa.remove(bss.bssid);
                }
                let _ = self.abort_join_roc(&mut join_roc).await;
                let stage = match self.state {
                    State::Running(stage) | State::Failed { stage, .. } => stage,
                    _ => Stage::Associate,
                };
                // A refused or unanswered join on a working firmware is no
                // firmware failure: it is undone in place and the radio
                // stays usable (no recovery), as mac80211 and mt7921 do.
                let left = if join_failure_leaves_cleanly(error) {
                    let join = FailedJoin {
                        info,
                        associated: ap_associated,
                        installed_ptk,
                        protect_teardown,
                        he: plan.he(),
                        permission: self.station.permission,
                        error,
                    };
                    self.leave_failed_join(bss, join).await.is_ok()
                } else {
                    false
                };
                self.station.security = None;
                self.station.wmm = None;
                self.station.wmm_pending = None;
                self.station.permission = None;
                self.station.bss_sec = None;
                self.station.ht20_rx = None;
                self.station.ht20_profile = None;
                self.station.vht_profile = None;
                self.station.he_profile = None;
                self.station.eht_profile = None;
                self.station.ap_phy = None;
                plan.cancel();
                if left {
                    self.station.bss = None;
                    self.station.network = crate::mt7921::p2p_wire::Network::Infrastructure;
                    self.station.peer_lost = false;
                    self.station.loss = None;
                    self.state = State::ScanReady(info);
                } else {
                    self.state = State::Failed { stage, error };
                }
                Err(error)
            }
        }
    }

    /// Undo a failed join (`FailedJoin`) on firmware that still answers:
    /// mac80211 `ieee80211_destroy_assoc_data` (or, for a join the AP had
    /// accepted, the Deauthentication wpa_supplicant sends after a failed
    /// 4-way handshake), then what mt7921 does for the removed station
    /// (`mt7921_mac_sta_remove`, `mt76_connac_mcu_uni_add_bss(enable =
    /// false)`, `mt7921_mcu_set_tx` back to the legacy EDCA, and the 6 GHz
    /// power type unset). Any failure here leaves the owner Failed, and so
    /// for recovery, exactly as an unanswered teardown always did.
    async fn leave_failed_join(&mut self, bss: &ScanBss, join: FailedJoin) -> Result<(), Error> {
        let peer = bss.bssid;
        let keys = join.installed_ptk;
        let protect = join.protect_teardown;
        self.close_own_receive_capture();
        self.station.rx_ba.fence();
        self.station.tx_ba.fence();
        while !self.data_pending.is_empty() {
            let completion = self
                .wait(TIMEOUT_MS, |backend| backend.management_complete())
                .await?;
            let _ = self.retire_data(completion);
        }
        self.retire_transmit_ba(false).await?;
        self.retire_receive_ba(peer).await?;
        if join.associated {
            // WLAN_REASON_4WAY_HANDSHAKE_TIMEOUT for an unanswered handshake.
            let reason: u16 = if join.error == Error::Timeout { 15 } else { 1 };
            let deauth = closing_deauth(peer, join.info.capabilities.mac, reason, protect);
            if let Some(permission) = join.permission {
                self.send_closing_deauth(
                    &deauth,
                    permission,
                    bss.channel,
                    crate::mt7921::mlo::is_connac3(join.info),
                )
                .await?;
            }
        }
        self.remove_station_firmware(join.info, peer, Some(bss.clone()), keys, join.he)
            .await?;
        self.set_station_edca(crate::mt7921::association::wmm::legacy_parameters(), false)
            .await?;

        if join.permission.is_some_and(|p| p.six.is_some()) {
            self.program_6ghz_power_type(join.info, crate::mt7921::six_ghz::MT_AP_UNSET)
                .await?;
        }
        self.backend.check()
    }

    /// `ieee80211_set_disassoc(..., tx = true)` after its queue flush:
    /// `drv_mgd_prepare_tx` (`mt7925_mgd_prepare_tx`: a JOIN grant on the
    /// operating channel, the grant each MLME try renews), the closing
    /// Deauthentication, the flush that waits for its TX status, then
    /// `drv_mgd_complete_tx` (`mt7925_abort_roc`). `permission` is the
    /// one-shot closing grant: a policy that no longer permits TX on the
    /// channel sends nothing. `drv_mgd_prepare_tx` returns nothing in Linux,
    /// so a grant the firmware never reports does not hold the frame back.
    async fn send_closing_deauth(
        &mut self,
        deauth: &[u8],
        permission: crate::mt7921::association::TxPermission,
        channel: u8,
        grant: bool,
    ) -> Result<(), Error> {
        let check = move |session: &mut Self| session.backend.check_tx_permission(permission);
        if let Err(error) = check(self) {
            note_closing_not_sent(channel, error);
            return Ok(());
        }
        let mut roc = None;
        let frequency = permission
            .band()
            .and_then(|band| crate::mt7921::channel::frequency_in(band, channel));
        if let (true, Some(frequency_mhz)) = (grant, frequency) {
            match self
                .acquire_join_roc_under(&mut roc, frequency_mhz, JOIN_ROC_MS, check)
                .await
            {
                Ok(()) => {}
                Err(Error::Authority) => return self.abort_join_roc(&mut roc).await,
                Err(Error::Timeout) => note_closing_without_grant(frequency_mhz),
                Err(error) => return Err(error),
            }
        }
        let sent = if check(self).is_ok() {
            self.transmit_management(deauth, u16::from(self.station.link.peer()))
                .await
                .map(|_| ())
        } else {
            Ok(())
        };
        let completed = self.abort_join_roc(&mut roc).await;
        match sent {
            Ok(()) | Err(Error::Rejected(_)) => completed,
            Err(error) => Err(error),
        }
    }

    /// The firmware half of removing the AP station, after its closing
    /// Deauthentication: mac80211 `sta_info_flush` (`ieee80211_free_sta_keys`,
    /// then `drv_sta_state(NONE -> NOTEXIST)`), then `BSS_CHANGED_ASSOC`.
    ///
    /// - MT7925: `mt7925_set_key(DISABLE_KEY)` per key (KEY_V3 removals);
    ///   `mt7925_mac_sta_remove_links` disables the BSS before the STA_REC
    ///   ("clean up bss before starec"); `mt7925_mac_link_sta_remove` then
    ///   removes the STA_REC (REMOVE + MLD_OFF), clears the peer WCID's
    ///   admission counters (`mt7925_mac_wtbl_update(ADM_COUNT_CLEAR)`) and,
    ///   for a non-MLD station, sends `mt7925_mcu_add_bss_info(false)` once
    ///   more. No BMC STA_REC exists on UNI.
    /// - MT7921: key removals; `mt7921_mac_sta_remove` removes the peer
    ///   (and NARF's group) STA_REC, clears the ADM counters
    ///   (`mt7921_mac_wtbl_update`), then `mt76_connac_mcu_uni_add_bss(enable
    ///   = false)` with its HE request.
    ///
    /// Both then stop beacon monitoring (`vif_cfg_changed(BSS_CHANGED_ASSOC)`
    /// -> `mt79xx_mcu_set_beacon_filter(false)`), which mac80211 notifies
    /// only after the AP station is flushed. No cleanup ACK is optional:
    /// uncertainty cannot become a reusable ready radio.
    async fn remove_station_firmware(
        &mut self,
        info: super::RadioInfo,
        peer: [u8; 6],
        bss: Option<ScanBss>,
        keys: bool,
        he: Option<crate::mt7921::he::Profile>,
    ) -> Result<(), Error> {
        let link = self.station.link;
        if crate::mt7921::mlo::is_connac3(info) {
            if keys {
                for wcid in [link.peer(), link.bmc()] {
                    let record =
                        crate::mt7921::association::JoinPlan::key_remove_uni_on(link, wcid, peer);
                    self.exchange(Command::Unified { id: 3 }, &record).await?;
                }
            }
            // The retained BSS SEC is required: fail closed when it is
            // missing rather than guess it. HE rides the disable record with
            // the color cleared.
            let disable = match &bss {
                Some(bss) => {
                    let sec = self.station.bss_sec.ok_or(Error::Bounds)?;
                    let mut record = crate::mt7921::mlo::uni_bss_disable(
                        link,
                        bss,
                        sec,
                        he.map(|he| he.uni_bss_he(false)),
                        info.capabilities.mac,
                        false,
                        link.bss(),
                    )
                    .map_err(|_| Error::Bounds)?;
                    self.bind_station_bss(&mut record)?;
                    Some(record)
                }
                None => None,
            };
            if let Some(record) = &disable {
                self.exchange(Command::Unified { id: 2 }, record).await?;
            }
            let record = crate::mt7921::association::sta_remove_uni_record(link);
            self.exchange(Command::Unified { id: 3 }, &record).await?;
            self.clear_peer_admission().await?;
            if let Some(record) = &disable {
                self.exchange(Command::Unified { id: 2 }, record).await?;
            }
        } else {
            if keys {
                for wcid in [link.peer(), link.bmc()] {
                    let record = crate::mt7921::association::key_record_on(link, wcid, 0, None)
                        .map_err(|_| Error::Bounds)?;
                    self.exchange(Command::Unified { id: 3 }, &record).await?;
                }
            }
            for record in [
                disconnect_record_on(link, peer),
                crate::mt7921::association::group_disconnect_record_on(link),
            ] {
                self.exchange(Command::Unified { id: 3 }, &record).await?;
            }
            self.clear_peer_admission().await?;
            if let Some(bss) = &bss {
                let mut record =
                    crate::mt7921::association::bss_record_qos_on(link, bss, false, false)
                        .map_err(|_| Error::Bounds)?;
                self.bind_station_bss(&mut record)?;
                self.exchange(Command::Unified { id: 2 }, &record).await?;
                // mt76_connac_mcu_uni_add_bss(enable = false) still sends the
                // HE request while he_support is set, with BSS color disabled.
                if let Some(he) = he {
                    self.exchange(
                        Command::Unified { id: 2 },
                        &crate::mt7921::vif_slots::on_bss(link.vif(), he.bss(false)),
                    )
                    .await?;
                }
            }
        }
        self.stop_beacon_monitor().await
    }

    /// `mt79xx_mac_wtbl_update(dev, wcid, MT_WTBL_UPDATE_ADM_COUNT_CLEAR)`
    /// for the removed peer WCID, polled idle as `mt76_poll(..., 5000)`.
    async fn clear_peer_admission(&mut self) -> Result<(), Error> {
        self.backend.clear_wtbl(self.station.link.peer())?;
        self.wait(5, |backend| {
            backend.wtbl_idle().map(|idle| idle.then_some(()))
        })
        .await
    }

    pub(super) async fn disassociate_station(&mut self) -> Result<(), Error> {
        if self.p2p_rf_busy() {
            return Err(Error::Busy);
        }
        let (info, peer) = match self.state {
            State::Associated { info, peer, .. } => (info, peer),
            State::RadioReady(_) | State::ScanReady(_) | State::Suspended(_) | State::Stopped => {
                return Ok(())
            }
            _ => return Err(Error::Busy),
        };
        self.cancel_transmit_ba_restart();
        self.close_own_receive_capture();
        self.boot_started = Some(self.backend.now_ns());
        // ieee80211_set_disassoc sends the deauthentication before the
        // station's keys are flushed: under PMF it is CCMP protected.
        let protect_deauth = self
            .station
            .security
            .as_ref()
            .is_some_and(StationSecurity::protects_management);
        let secure = self.station.security.take().is_some();
        let had_wmm = self.station.wmm.take().is_some();
        self.station.wmm_pending = None;
        // Retire the host grant before the first wait. This local copy can
        // authorize only the closing deauth; a dropped waiter cannot leave a
        // reusable station permission in the retained running owner.
        let closing_permission = self.station.permission.take();
        self.station.rx_ba.fence();
        self.station.tx_ba.fence();
        self.station.ht20_rx = None;
        self.station.ht20_profile = None;
        self.station.vht_profile = None;
        let had_he = self.station.he_profile.take();
        // No BSS EHT record to clear: the BSS EHT TLV is slice (6)'s
        // per-link BSS info and is not programmed by this slice, so the
        // peer record (including STA_REC_EHT) is removed with the peer.
        self.station.eht_profile.take();
        self.station.ap_phy = None;
        self.station.control_pending.clear();
        self.station.clear_transmit();
        self.station.received_msdu.clear();
        self.station.demuxed.clear();
        self.station.tx_credit.clear();
        // Only a link the AP itself ended goes without the closing
        // Deauthentication; a local decision sends it as mac80211's
        // `ieee80211_set_disassoc(..., tx = true)` does.
        let peer_lost = self.station.peer_lost && self.station.loss.is_none_or(|loss| loss.from_ap);
        let bss = self.station.bss.clone();
        self.stage(Stage::StaRecord);
        let result = async {
            // Drain the device FIFO (`ieee80211_flush_queues`); the other
            // owner's entries are credited to it, never consumed as this
            // owner's. Nothing is sent before every queued packet retires.
            while !self.data_pending.is_empty() {
                let completion = self
                    .wait(TIMEOUT_MS, |backend| backend.management_complete())
                    .await?;
                let _ = self.retire_data(completion);
            }
            self.retire_transmit_ba(false).await?;
            self.retire_receive_ba(peer).await?;
            if !peer_lost {
                let reason = self
                    .station
                    .loss
                    .filter(|loss| !loss.from_ap)
                    .map_or(WLAN_REASON_DEAUTH_LEAVING, |loss| loss.reason);
                let deauth = closing_deauth(peer, info.capabilities.mac, reason, protect_deauth);
                // A leave the policy no longer permits to transmit on (a
                // regulatory change) goes without its Deauthentication.
                if let Some(permission) = closing_permission {
                    let channel = bss.as_ref().map_or(0, |bss| bss.channel);
                    self.send_closing_deauth(
                        &deauth,
                        permission,
                        channel,
                        crate::mt7921::mlo::is_connac3(info),
                    )
                    .await?;
                }
                self.backend.check()?;
            }
            self.remove_station_firmware(info, peer, bss, secure, had_he)
                .await?;
            if had_wmm {
                self.set_station_edca(crate::mt7921::association::wmm::legacy_parameters(), false)
                    .await?;
            }
            if closing_permission.is_some_and(|p| p.six.is_some()) {
                // mt7921_mac_sta_remove -> mt7921_regd_set_6ghz_power_type
                // (is_add = false): IEEE80211_REG_UNSET_AP -> MT_AP_UNSET.
                self.program_6ghz_power_type(info, crate::mt7921::six_ghz::MT_AP_UNSET)
                    .await?;
            }
            Ok(())
        }
        .await;
        self.boot_started = None;
        self.station.permission = None;
        if let Err(error) = result {
            self.state = State::Failed {
                stage: Stage::StaRecord,
                error,
            };
            return Err(error);
        }
        self.station.bss = None;
        self.station.bss_sec = None;
        self.station.network = crate::mt7921::p2p_wire::Network::Infrastructure;
        self.station.peer_lost = false;
        self.station.loss = None;
        self.state = State::ScanReady(info);
        Ok(())
    }

    pub(super) fn check_station_tx(&mut self) -> Result<(), Error> {
        // A retained off-channel owner pauses home TX. It does not revoke
        // the association, keys, BA state or controlled-port grant.
        if self.p2p_rf_busy() {
            return Err(Error::Busy);
        }
        let result = self
            .station
            .permission
            .ok_or(Error::Authority)
            .and_then(|permission| self.backend.check_tx_permission(permission));
        if let Err(error) = result {
            // A newly installed policy (a Country element hint, a user
            // country) the established association's grant does not meet.
            // cfg80211 applies it through the reg notifier first
            // (`service_regulatory`, which `service_control_in` runs before
            // other control work); a check that still fails here is
            // `reg_leave_invalid_chans` -> `cfg80211_leave` ->
            // `cfg80211_disconnect(WLAN_REASON_DEAUTH_LEAVING)`: a logged,
            // decided leave whose teardown removes keys and the peer and
            // reports the disconnect, not a silent firmware failure.
            if error == Error::Authority
                && self.station.permission.is_some()
                && matches!(self.state, State::Associated { .. } | State::Running(_))
                && self.policy_changed(&self.station)
            {
                if let Some(peer) = self.station.bss.as_ref().map(|bss| bss.bssid) {
                    if !self.station.peer_lost {
                        let _ = self.lose_peer(
                            peer,
                            WLAN_REASON_DEAUTH_LEAVING,
                            false,
                            "is no longer covered by the new regulatory policy",
                        );
                    }
                    return Err(Error::DeviceGone);
                }
            }
            if self.station.permission.is_some() {
                note_tx_grant_revoked(error, self.associate_step);
            }
            self.station.permission = None;
            self.station.bss_sec = None;
            self.station.wmm = None;
            self.station.wmm_pending = None;
            self.station.security = None;
            self.station.ht20_rx = None;
            self.station.ht20_profile = None;
            self.station.vht_profile = None;
            self.station.he_profile = None;
            self.station.eht_profile = None;
            self.station.ap_phy = None;
            self.station.rx_ba.fence();
            self.station.tx_ba.fence();
            self.station.control_pending.clear();
            self.station.clear_transmit();
            self.clear_aggregate_receive();
            let stage = match self.state {
                State::Running(stage) | State::Failed { stage, .. } => stage,
                _ => Stage::StaRecord,
            };
            self.state = State::Failed { stage, error };
        }
        result
    }

    /// Complete response-bound occupied-channel shrink before native peer,
    /// keys or controlled-port publication. The old broader grant can only
    /// lose constituents; each command earns the current narrower grant.
    async fn reconfigure_station_channel(
        &mut self,
        info: super::RadioInfo,
        channel: u8,
        permission: crate::mt7921::association::TxPermission,
        tx_streams: u8,
    ) -> Result<(), Error> {
        if !(1..=info.capabilities.phy.spatial_streams).contains(&tx_streams) {
            return Err(Error::Bounds);
        }
        let band = permission.band().ok_or(Error::Bounds)?;
        self.check_station_tx()?;
        self.associate_step = "channel-domain";
        self.set_channel_domain(&station_channel_domain(permission, band))
            .await?;
        self.check_station_tx()?;
        self.associate_step = "channel-power";
        self.set_channel_power(permission, info.capabilities.phy.spatial_streams, true)
            .await?;
        self.check_station_tx()?;
        self.associate_step = "channel-context";
        if self.firmware.connac3 {
            use crate::mt7925::mcu;
            let mut body = [0; mcu::BSS_REQ_HDR_SIZE + mcu::UNI_BSS_RLM_TLV_SIZE];
            mcu::encode_bss_req_hdr(self.station.link.bss(), &mut body).ok_or(Error::Bounds)?;
            let rlm = crate::mt7921::mlo::uni_rlm(
                channel,
                permission,
                info.capabilities.phy.spatial_streams.min(2),
            )?;
            mcu::encode_uni_bss_rlm_tlv(&rlm, &mut body[mcu::BSS_REQ_HDR_SIZE..])
                .ok_or(Error::Bounds)?;
            self.exchange_station(Command::Unified { id: 2 }, &body)
                .await?;
            return Ok(());
        }
        let mut switch = [0; cmd::CHANNEL_SWITCH_SIZE];
        cmd::encode_channel_switch(
            channel,
            permission.center_channel(),
            permission.native_width(),
            tx_streams,
            (1 << info.capabilities.phy.spatial_streams.min(2)) - 1,
            band.switch_tag(),
            &mut switch,
        )
        .ok_or(Error::Bounds)?;
        self.exchange_station(
            Command::Extended {
                id: crate::mt7921::regs::MCU_EXT_CMD_CHANNEL_SWITCH,
                query: false,
            },
            &switch,
        )
        .await?;
        Ok(())
    }

    /// Advance recipient BA and declined requests under the retained control
    /// owner. Dropping this future cannot restore an associated producer.
    async fn service_control_in(&mut self, associated: State, restore: State) -> Result<(), Error> {
        // A switch falls due only in the ordinary associated state: an
        // associated scan restores its own state and retries afterwards.
        let switch_due = matches!(restore, State::Associated { .. })
            && self
                .station
                .csa
                .is_some_and(|(_, at)| self.backend.now_ns() >= at);
        // A width change in the AP's Beacons is followed the same way; an
        // announced switch rebinds the AP's elements itself.
        let width_due = matches!(restore, State::Associated { .. })
            && self.station.bw_change.is_some()
            && self.station.csa.is_none();
        let mut restore = restore;
        // While Channel Switch Mode 1 holds data, other control work waits
        // for the switch: nothing may be sent on the old channel.
        if self.station.csa_block_tx && !switch_due {
            return Ok(());
        }
        let now = self.backend.now_ns();
        let due = ControlDue {
            switch: switch_due,
            width: width_due,
            wmm: self.station.wmm_pending.is_some(),
            beacon_timing: self.station.next_beacon_timing.is_some(),
            policy: self.policy_changed(&self.station),
            power_save: self.station.ps_wanted != self.station.ps_applied,
            control: self.station.control_pending.len(),
            rx_ba: self.station.rx_ba.pending(now),
            tx_ba: self.station.tx_ba.pending(now),
        };
        if !due.any() || !self.data_pending.is_empty() {
            return Ok(());
        }
        let State::Associated { info, peer, .. } = associated else {
            return Ok(());
        };
        if self.station.peer_lost
            || self
                .station
                .security
                .as_ref()
                .is_some_and(|security| security.has_pending())
        {
            return Ok(());
        }
        // The firmware's next line is `StaRecord`'s; name what made the
        // control work due so a later failure there has its cause.
        note_control_due(due);
        self.stage(Stage::StaRecord);
        self.boot_started = Some(self.backend.now_ns());
        let result = async {
            // cfg80211's reg notifier (`mt79xx_regd_notifier`) applies a
            // policy change before anything else is published under it:
            // every later command's TX check runs against the re-derived
            // grant, and a channel the policy no longer permits is left.
            self.service_regulatory(info).await?;
            if switch_due {
                if let Some(channel) = self.service_channel_switch(info, associated).await? {
                    // The state restored after the control work is the
                    // association on its new channel.
                    if let State::Associated {
                        info, peer, aid, ..
                    } = restore
                    {
                        restore = State::Associated {
                            info,
                            peer,
                            channel,
                            aid,
                        };
                    }
                }
            }
            if width_due {
                self.service_width_change(info, associated).await?;
            }
            self.service_wmm_update().await?;
            if let Some(timing) = self.station.next_beacon_timing.take() {
                self.program_beacon_timing(timing).await?;
            }
            self.service_power_save().await?;
            self.service_transmit_ba().await?;
            self.service_receive_ba(info.capabilities.mac, peer).await?;
            for _ in 0..4 {
                let Some(frame) = self.station.control_pending.pop_front() else {
                    break;
                };
                self.send_action(&frame, u16::from(self.station.link.peer()))
                    .await?;
            }
            self.check_station_tx()
        }
        .await;
        self.boot_started = None;
        if let Err(error) = result {
            if self.station.peer_lost {
                // A decided leave (`ieee80211_sta_connection_lost`), not a
                // firmware failure: the association stays published for
                // the teardown that sends its Deauthentication and reports
                // the disconnect. No recovery follows a healthy firmware.
                self.state = restore;
                return Err(Error::DeviceGone);
            }
            self.station.security = None;
            self.station.wmm = None;
            self.station.wmm_pending = None;
            self.station.permission = None;
            self.station.ht20_profile = None;
            self.station.vht_profile = None;
            self.station.he_profile = None;
            self.station.eht_profile = None;
            self.station.ap_phy = None;
            self.station.ht20_rx = None;
            self.station.rx_ba.fence();
            self.station.tx_ba.fence();
            self.station.control_pending.clear();
            self.station.clear_transmit();
            self.station.received_msdu.clear();
            self.state = State::Failed {
                stage: Stage::StaRecord,
                error,
            };
            return Err(error);
        }
        self.state = restore;
        Ok(())
    }

    /// Native SET_EDCA_PARMS is a no-reply command. Order it with Linux's
    /// matching PSE read, preserving the current grant around both waits.
    /// The caller already drained all native DATA tokens and moved the owner
    /// out of Associated before its first await; cancellation leaves it closed.
    async fn service_wmm_update(&mut self) -> Result<(), Error> {
        let Some(parameters) = self.station.wmm_pending else {
            return Ok(());
        };
        self.check_station_tx()?;
        self.set_station_edca(
            parameters.limited(self.station.permission.and_then(|p| p.wmm_rule())),
            true,
        )
        .await?;

        self.check_station_tx()?;
        self.station.wmm = Some(parameters);
        self.station.wmm_pending = None;
        Ok(())
    }

    /// Follow the AP's announced channel switch in place (mac80211
    /// `ieee80211_sta_process_chanswitch` / `ieee80211_chswitch_work`;
    /// `mt7921_csa_work` sends the new channel context's RLM): the same BSS
    /// on the new channel, at the width the CSA, Secondary Channel Offset,
    /// Wide Bandwidth Channel Switch element or ECSA operating class names
    /// (`ieee80211_parse_ch_switch_ie`), no wider than the connection's
    /// limit, narrowed to what the policy allows ([`Self::follow_ap`]). The
    /// association, keys, BA sessions and PHY profiles carry over. A switch
    /// it cannot follow ends the link (`ieee80211_sta_connection_lost`):
    /// another band, 6 GHz, inconsistent channel data, or a channel the
    /// policy forbids at any width. Returns the new primary channel.
    async fn service_channel_switch(
        &mut self,
        info: super::RadioInfo,
        associated: State,
    ) -> Result<Option<u8>, Error> {
        let Some((switch, _)) = self.station.csa.take() else {
            return Ok(None);
        };
        self.station.csa_block_tx = false;
        self.station.bw_change = None;
        let State::Associated { .. } = associated else {
            return Err(Error::Busy);
        };
        let (Some(old), Some(bss)) = (self.station.permission, self.station.bss.as_ref()) else {
            return Err(Error::Authority);
        };
        let target = (!crate::mt7921::association::is_six_ghz(bss)
            && crate::mt7921::csa::switch_band(&switch) == old.band())
        .then(|| {
            crate::mt7921::csa::switch_target(
                &switch,
                self.width_limit(),
                self.station.vht_profile.is_some(),
            )
        })
        .flatten();
        let Some((ap, used)) = target else {
            return Err(self.leave_ap());
        };
        // mac80211 ignores a switch to the channel it already uses.
        if used == old.chandef() {
            return Ok(None);
        }
        self.follow_ap(info, ap, None).await?;
        Ok(Some(switch.channel))
    }

    /// mac80211 `ieee80211_config_bw` for a Beacon whose PHY changed only in
    /// its width (`csa::beacon_phy`): the AP's new channel, at most the
    /// connection's limit and narrowed to what the policy allows. A
    /// Beacon whose operation elements are inconsistent ends the link.
    async fn service_width_change(
        &mut self,
        info: super::RadioInfo,
        associated: State,
    ) -> Result<(), Error> {
        let Some(elements) = self.station.bw_change.take() else {
            return Ok(());
        };
        let State::Associated { channel, .. } = associated else {
            return Err(Error::Busy);
        };
        let Some(ap) = crate::mt7921::csa::ap_chandef(&elements, channel) else {
            return Err(self.leave_ap());
        };
        self.follow_ap(info, ap, Some(elements)).await
    }

    /// The connection's channel width limit (mac80211 `conn->bw_limit`):
    /// 160 or 80 MHz for VHT, 40 MHz for HT when both sides support it,
    /// else 20 MHz.
    fn width_limit(&self) -> u8 {
        match (self.station.vht_profile, self.station.ht20_profile) {
            (Some(vht), _) if vht.wide160() => cmd::CH_BW_160,
            (Some(_), _) => cmd::CH_BW_80,
            (None, Some(ht)) if ht.forty() => cmd::CH_BW_40,
            _ => cmd::CH_BW_20,
        }
    }

    /// End the link: the AP moved somewhere this station cannot follow
    /// (`ieee80211_sta_connection_lost(sdata, WLAN_REASON_DEAUTH_LEAVING)`).
    fn leave_ap(&mut self) -> Error {
        let peer = self.station.bss.as_ref().map_or([0; 6], |bss| bss.bssid);
        let _ = self.lose_peer(
            peer,
            WLAN_REASON_DEAUTH_LEAVING,
            false,
            "moved to a channel we can't follow",
        );
        Error::Authority
    }

    /// The associated link ends without an operator request: the AP's
    /// Deauthentication / Disassociation (`from_ap`), or this station's own
    /// `ieee80211_set_disassoc` decision. Records the reason the disconnect
    /// report carries, logs it as mac80211 does, and fences BA/RX state.
    /// A local decision still sends its Deauthentication from
    /// `disassociate_station` (`ieee80211_set_disassoc(..., tx = true)`),
    /// so an AP with PMF does not keep the stale association.
    pub(super) fn lose_peer(
        &mut self,
        peer: [u8; 6],
        reason: u16,
        from_ap: bool,
        why: &str,
    ) -> Error {
        note_link_loss(peer, why, reason, from_ap);
        self.station.peer_lost = true;
        let loss = super::LinkLoss { reason, from_ap };
        self.station.loss = Some(loss);
        if self.station.link == crate::mt7921::vif_slots::Link::HOME {
            self.backend.record_link_loss(Some(loss));
        }
        self.station.rx_ba.fence();
        self.station.tx_ba.fence();
        self.clear_aggregate_receive();
        Error::DeviceGone
    }

    /// Move the association to the AP's channel `ap`: the station uses it
    /// at most at the connection's width limit and, while the policy does
    /// not allow that width, one step narrower (`ieee80211_chandef_downgrade`;
    /// mac80211 would disconnect where cfg80211 refuses the AP's width, but
    /// this owner's grant is stricter than `cfg80211_chandef_usable`, so it
    /// keeps the link at a width it may use). The BSS's elements are
    /// rewritten for `ap` and the tracked AP elements become `elements` (a
    /// Beacon's) or those rewritten ones. The HT/VHT/HE profiles follow the
    /// used width; the radio retunes (channel domain, power limits,
    /// CHANNEL_SWITCH) and the BSS RLM record carries the new channel
    /// context (`mt76_connac_mcu_uni_set_chctx`). The STA record is not
    /// resent: Linux mt7921 has no `sta_rc_update`.
    async fn follow_ap(
        &mut self,
        info: super::RadioInfo,
        ap: crate::mt7921::csa::Chandef,
        elements: Option<narf_wireless::association::phy::ApElements>,
    ) -> Result<(), Error> {
        let (Some(old), Some(mut bss)) = (self.station.permission, self.station.bss.clone()) else {
            return Err(Error::Authority);
        };
        bss.information_elements =
            crate::mt7921::csa::describe(&bss.information_elements, ap).ok_or(Error::Bounds)?;
        bss.channel = ap.primary;
        let elements = match (self.station.ap_phy, elements) {
            (_, Some(elements)) => Some(elements),
            (Some(_), None) => Some(
                narf_wireless::association::phy::ApElements::parse(&bss.information_elements)
                    .map_err(|_| Error::Bounds)?,
            ),
            (None, None) => None,
        };
        let vht = self.station.vht_profile.is_some();
        let domain = self.backend.regulatory_domain()?;
        let mut used = ap.limited(self.width_limit());
        let grant = loop {
            if let Some(grant) =
                crate::mt7921::association::TxPermission::following_ap(&domain, used, vht)
            {
                break grant;
            }
            if used.width == cmd::CH_BW_20 {
                return Err(self.leave_ap());
            }
            used = used.downgrade();
        };
        let moved = grant.chandef() != old.chandef();
        // The radio's channel is shared with the other live station owner
        // or the GO; mac80211 cannot reserve a channel context for the move
        // and disconnects.
        if moved && (self.other_station_permission().is_some() || self.go_plan().is_some()) {
            return Err(self.leave_ap());
        }
        let operation = elements
            .and_then(|elements| elements.ht_operation())
            .or_else(|| {
                narf_wireless::association::phy::ApElements::parse(&bss.information_elements)
                    .ok()
                    .and_then(|elements| elements.ht_operation())
            });
        if let (Some(profile), Some(operation)) = (self.station.ht20_profile, operation) {
            self.station.ht20_profile = Some(profile.retuned(operation, used.secondary()));
        }
        if let (Some(profile), Some(elements)) = (self.station.vht_profile, elements) {
            self.station.vht_profile = Some(profile.retuned(used.width, used.center, elements));
        }
        if let Some(profile) = self.station.he_profile {
            self.station.he_profile = Some(profile.retuned(used.width));
        }
        if let Some(profile) = self.station.eht_profile {
            self.station.eht_profile = Some(profile.retuned(used.width));
        }
        self.station.ap_phy = elements;
        if let Some(receiver) = &mut self.station.ht20_rx {
            receiver.retune(ap.primary);
        }
        self.station.bss = Some(bss);
        self.station.permission = Some(if moved { grant } else { old });
        self.clear_aggregate_receive();
        if !moved {
            return Ok(());
        }
        let tx_streams = self.station.vht_profile.map_or_else(
            || {
                self.station
                    .ht20_profile
                    .map_or(1, crate::mt7921::ht20::Profile::transmit_streams)
            },
            crate::mt7921::vht::Profile::transmit_streams,
        );
        self.reconfigure_station_channel(info, used.primary, grant, tx_streams)
            .await?;
        if self.firmware.connac3 {
            // `reconfigure_station_channel` already sent the CONNAC3
            // `bss_rlm_tlv` (`mt7925_change_chanctx` ->
            // `mt7925_mcu_set_chctx`). The CONNAC2 RLM below carries
            // `short_st` before `ht_op_info`: read as `bss_rlm_tlv`
            // (mt7925/mcu.h) every later field slides one byte and the
            // band lands as 0 at 20 MHz.
            return Ok(());
        }
        let chains = (1 << info.capabilities.phy.spatial_streams.min(2)) - 1;
        self.exchange_station(
            Command::Unified { id: 2 },
            &crate::mt7921::vif_slots::on_bss(
                self.station.link.vif(),
                crate::mt7921::csa::rlm(used, tx_streams, chains),
            ),
        )
        .await?;
        Ok(())
    }

    /// Every association/key/port publication earns fresh authority after
    /// the preceding wait. Cleanup deliberately uses plain exchange instead.
    /// The installed regulatory policy is no longer the one this station's
    /// grant and firmware limits were programmed from.
    /// cfg80211 runs the regulatory notifier only when the rules change: a
    /// reinstall of identical rules is adopted as the applied policy, so
    /// [`Self::policy_changed`] compares it by identity, not by value, on
    /// every later pass.
    fn adopt_identical_policy(&mut self) {
        let Some(applied) = self.station.applied_policy.as_ref() else {
            return;
        };
        let Ok(now) = self.backend.regulatory_domain() else {
            return;
        };
        if !alloc::sync::Arc::ptr_eq(applied, &now) && **applied == *now {
            self.station.applied_policy = Some(now);
        }
    }

    pub(super) fn policy_changed(&self, station: &super::StationLink) -> bool {
        // Compared by value: reinstalling identical rules is no change.
        station.applied_policy.as_ref().is_some_and(|applied| {
            self.backend
                .regulatory_domain()
                .is_ok_and(|now| !alloc::sync::Arc::ptr_eq(applied, &now) && **applied != *now)
        })
    }

    /// cfg80211's `reg_notifier` -> `mt7921_regd_notifier` for an associated
    /// station: the same BSS is re-admitted under the new policy and its
    /// channel domain and power limits are programmed again
    /// (`mt76_connac_mcu_set_channel_domain`, `mt76_connac_mcu_set_rate_txpower`).
    /// A policy that no longer permits the operating channel at the same
    /// width ends the link (`reg_leave_invalid_chans`).
    async fn service_regulatory(&mut self, info: super::RadioInfo) -> Result<(), Error> {
        if !self.policy_changed(&self.station) {
            return Ok(());
        }
        let now = self.backend.regulatory_domain()?;
        let (Some(old), Some(bss)) = (self.station.permission, self.station.bss.clone()) else {
            return Err(Error::Authority);
        };
        let new = crate::mt7921::association::TxPermission::from_ap_heard(
            &now,
            info,
            &bss,
            old.follows_heard_ap(),
        )
        .filter(|new| new.same_operation(old));
        let Some(new) = new else {
            let _ = self.lose_peer(
                bss.bssid,
                WLAN_REASON_DEAUTH_LEAVING,
                false,
                "is no longer permitted by the regulatory policy",
            );
            return Err(Error::Authority);
        };
        let band = new.band().ok_or(Error::Bounds)?;
        new.rate_ceiling_for_paths(info.capabilities.phy.spatial_streams)
            .ok_or(Error::Bounds)?;
        // The new grant is current under the new policy; the old one may
        // not be (a lower power ceiling).
        self.renew_receive_epoch()?;
        self.station.permission = Some(new);
        self.check_station_tx()?;
        self.set_channel_domain(&station_channel_domain(new, band))
            .await?;
        self.check_station_tx()?;
        self.set_channel_power(new, info.capabilities.phy.spatial_streams, true)
            .await?;
        self.station.applied_policy = Some(now);
        self.check_station_tx()
    }

    /// mt7921_mcu_uni_bss_ps (`BSS_CHANGED_PS`): UNI_CMD BSS_INFO_UPDATE
    /// with the `UNI_BSS_INFO_PS` (21) TLV, `ps_state` 2 (dynamic power
    /// save, firmware-timed) or 0 (awake), for this link's BSS.
    async fn service_power_save(&mut self) -> Result<(), Error> {
        if self.station.ps_wanted == self.station.ps_applied {
            return Ok(());
        }
        let body = bss_power_save(self.station.link.bss(), self.station.ps_wanted);
        self.exchange_station(Command::Unified { id: 2 }, &body)
            .await?;
        self.station.ps_applied = self.station.ps_wanted;
        Ok(())
    }

    async fn set_station_edca(
        &mut self,
        parameters: crate::mt7921::association::wmm::Parameters,
        qos: bool,
    ) -> Result<(), Error> {
        let vif = self.station.link.vif();
        if self.firmware.connac3 {
            // `mt7925_mcu_set_tx`: `hdr.bss_idx = mconf->mt76.idx`.
            self.exchange(
                Command::Unified { id: 4 },
                &parameters.encode_uni(self.station.link.bss()),
            )
            .await?;
        } else {
            let body = crate::mt7921::association::wmm::on_vif(vif, parameters.encode(qos));
            self.notify(
                Command::Ce {
                    id: 0x1d,
                    query: false,
                },
                &body,
            )
            .await?;
            if qos {
                self.check_station_tx()?;
            }
            self.confirm_command_progress().await?;
        }
        Ok(())
    }

    pub(super) async fn exchange_station(
        &mut self,
        command: Command,
        body: &[u8],
    ) -> Result<Vec<u8>, Error> {
        self.check_station_tx()?;
        let reply = self.exchange(command, body).await?;
        self.check_station_tx()?;
        Ok(reply)
    }

    /// Linux drains the SKU command through MCU's PSE register read. Match
    /// the actual register identity and exact native receipt, not merely any
    /// command reply. The same bounded operation orders EDCA before QoS TX.
    pub(super) async fn confirm_command_progress(&mut self) -> Result<(), Error> {
        let mut request = [0; 8];
        request[..4].copy_from_slice(&0x820c8000u32.to_le_bytes());
        let reply = self
            .exchange(
                Command::Ce {
                    id: 0xc0,
                    query: true,
                },
                &request,
            )
            .await?;
        if reply.len() != 8 || reply[..4] != request[..4] {
            return Err(Error::MalformedEvent);
        }
        Ok(())
    }
}

/// The `mt7921_mcu_uni_bss_ps` request: `{ bss_idx, pad[3] }` then the
/// `UNI_BSS_INFO_PS` TLV `{ tag 21, len 8, ps_state, pad[3] }`.
pub(super) fn bss_power_save(bss: u8, enabled: bool) -> [u8; 12] {
    let mut body = [0; 12];
    body[0] = bss;
    body[4..6].copy_from_slice(&21u16.to_le_bytes());
    body[6..8].copy_from_slice(&8u16.to_le_bytes());
    body[8] = if enabled { 2 } else { 0 };
    body
}

/// The station's channel domain (`mt76_connac_mcu_set_channel_domain`):
/// the occupied channels of `permission` with NO_IR cleared, everything
/// else absent.
pub(super) fn station_channel_domain(
    permission: crate::mt7921::association::TxPermission,
    band: crate::mt7921::channel::Band,
) -> Vec<u8> {
    let channels = permission.channels();
    let mut domain = vec![0u8; 12 + 8 * channels.len()];
    domain[..2].copy_from_slice(&permission.country);
    domain[4..7].fill(1); // 20 MHz
    domain[3 + usize::from(band.scan_tag())] = permission.domain_width();
    domain[7 + usize::from(band.scan_tag())] = channels.len() as u8;
    for (index, channel) in channels.into_iter().enumerate() {
        domain[12 + index * 8..14 + index * 8].copy_from_slice(&u16::from(channel).to_le_bytes());
        // Flags zero only after complete occupied-channel admission.
    }
    domain
}

/// RX checksum-offload propagation (issue #2937 divergence
/// 5): Linux mt76 marks `CHECKSUM_UNNECESSARY` only when
/// the hardware verified the checksum; an unchecked frame
/// stays unverified for the stack, and a hardware-reported
/// bad checksum is never upgraded by a later software pass
/// claim. This is the decision the RX path propagates.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RxChecksum {
    Verified,
    Unverified,
    Bad,
}

/// Decide the propagated checksum state for one RX frame.
#[allow(dead_code)] // wired by the RX status slice under #2937
pub fn rx_checksum_state(hw_checked: bool, hw_ok: bool) -> RxChecksum {
    if !hw_checked {
        RxChecksum::Unverified
    } else if hw_ok {
        RxChecksum::Verified
    } else {
        RxChecksum::Bad
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod flood2_2937_tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_mt76_rx_checksum_state() -> TestResult {
        if rx_checksum_state(true, true) != RxChecksum::Verified
            || rx_checksum_state(true, false) != RxChecksum::Bad
            || rx_checksum_state(false, true) != RxChecksum::Unverified
            || rx_checksum_state(false, false) != RxChecksum::Unverified
        {
            return TestResult::Fail("verified only on a hardware-checked good frame");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/wireless/mt76", smoke_mt76_rx_checksum_state);
}
