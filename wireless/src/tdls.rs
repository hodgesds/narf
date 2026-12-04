// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! TDLS (IEEE 802.11z) rules shared by mac80211-style drivers with
//! external setup (`WIPHY_FLAG_TDLS_EXTERNAL_SETUP`, wpa_supplicant runs
//! the TPK handshake):
//!
//! - the request contract nl80211 hands a driver (`nl80211_tdls_mgmt`,
//!   `nl80211_tdls_oper`, the TDLS-peer cases of `nl80211_new_station`,
//!   `nl80211_set_station` / `cfg80211_check_station_change` and a TPK
//!   NEW_KEY naming the peer);
//! - mac80211 tdls.c: `ieee80211_tdls_mgmt` (setup / teardown / confirm /
//!   discovery, the single concurrent setup peer and
//!   `TDLS_PEER_SETUP_TIMEOUT`), `ieee80211_tdls_oper` (ENABLE_LINK /
//!   DISABLE_LINK) and the frame builder
//!   (`ieee80211_tdls_build_mgmt_packet_data` and its IE helpers);
//! - the TDLS peer table rules of cfg.c (`ieee80211_add_station`,
//!   `ieee80211_change_station`, `sta_apply_auth_flags`), tx.c
//!   (`ieee80211_lookup_ra_sta`: direct only to an enabled link, setup
//!   frames through the AP, other frames to a peer in setup dropped) and
//!   rx.c (no-DS data from an authorized peer, DA = addr1, SA = addr2).
//!
//! These are pure state and codecs. The driver owns firmware stations,
//! queues and keys, and applies the outcomes in order.

use crate::{KeyParams, StationConfig};
use alloc::vec::Vec;

/// `ETH_P_TDLS`.
pub const ETH_P_TDLS: u16 = 0x890d;
/// `WLAN_TDLS_SNAP_RFTYPE`.
pub const SNAP_RFTYPE: u8 = 2;
/// `WLAN_CATEGORY_TDLS` / `WLAN_CATEGORY_PUBLIC`.
pub const CATEGORY_TDLS: u8 = 12;
pub const CATEGORY_PUBLIC: u8 = 4;
/// `enum ieee80211_tdls_actioncode`.
pub const SETUP_REQUEST: u8 = 0;
pub const SETUP_RESPONSE: u8 = 1;
pub const SETUP_CONFIRM: u8 = 2;
pub const TEARDOWN: u8 = 3;
pub const CHANNEL_SWITCH_REQUEST: u8 = 5;
pub const CHANNEL_SWITCH_RESPONSE: u8 = 6;
pub const DISCOVERY_REQUEST: u8 = 10;
/// `WLAN_PUB_ACTION_TDLS_DISCOVER_RES`.
pub const PUB_ACTION_DISCOVER_RES: u8 = 14;
/// `WLAN_REASON_TDLS_TEARDOWN_UNREACHABLE` / `_UNSPECIFIED`.
pub const REASON_TEARDOWN_UNREACHABLE: u16 = 25;
pub const REASON_TEARDOWN_UNSPECIFIED: u16 = 26;
/// `TDLS_PEER_SETUP_TIMEOUT` (mac80211 ieee80211_i.h, 15 s).
pub const SETUP_TIMEOUT_MS: u64 = 15_000;
/// Linux errno values the TDLS contract returns.
pub const ENOENT: i32 = 2;
pub const EBUSY: i32 = 16;
pub const EEXIST: i32 = 17;
pub const EINVAL: i32 = 22;
pub const ENOLINK: i32 = 67;
pub const EOPNOTSUPP: i32 = 95;
/// `NL80211_STA_FLAG_AUTHORIZED` / `_WME` / `_TDLS_PEER` bits.
pub const STA_FLAG_AUTHORIZED: u32 = 1 << 1;
pub const STA_FLAG_WME: u32 = 1 << 3;
pub const STA_FLAG_TDLS_PEER: u32 = 1 << 6;

/// `enum nl80211_tdls_operation`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Oper {
    DiscoveryReq = 0,
    Setup = 1,
    Teardown = 2,
    EnableLink = 3,
    DisableLink = 4,
}

impl Oper {
    pub fn from_u8(value: u8) -> Option<Self> {
        Some(match value {
            0 => Self::DiscoveryReq,
            1 => Self::Setup,
            2 => Self::Teardown,
            3 => Self::EnableLink,
            4 => Self::DisableLink,
            _ => return None,
        })
    }
}

/// `rdev_tdls_mgmt` arguments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mgmt {
    pub peer: [u8; 6],
    /// `NL80211_ATTR_MLO_LINK_ID`, if present.
    pub link_id: Option<u8>,
    pub action: u8,
    pub dialog_token: u8,
    pub status: u16,
    pub peer_capability: u32,
    pub initiator: bool,
    /// `NL80211_ATTR_IE` (RSN, Timeout Interval, FTE from wpa_supplicant).
    pub ies: Vec<u8>,
}

/// What nl80211 hands the driver (`WirelessNetIface::tdls`).
pub enum Request {
    /// NL80211_CMD_TDLS_MGMT.
    Mgmt(Mgmt),
    /// NL80211_CMD_TDLS_OPER.
    Oper([u8; 6], Oper),
    /// NL80211_CMD_NEW_STATION with `NL80211_STA_FLAG_TDLS_PEER` on a
    /// station interface. `authorized` is always `None` (cfg80211 clears
    /// it from the mask: a new TDLS peer is never authorized).
    AddPeer(alloc::boxed::Box<StationConfig>),
    /// NL80211_CMD_SET_STATION for a TDLS peer. cfg80211 already removed
    /// the TDLS_PEER bit and refused flags other than AUTHORIZED / WME.
    ChangePeer(alloc::boxed::Box<StationConfig>),
    /// NL80211_CMD_NEW_KEY with a peer that is not the AP (the TPK).
    AddKey(KeyParams),
    /// NL80211_CMD_DEL_KEY with a peer that is not the AP.
    DelKey { peer: [u8; 6], idx: u8 },
}

/// One BSS EDCA access category (`struct ieee80211_tx_queue_params`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Edca {
    pub aifsn: u8,
    pub acm: bool,
    pub cw_min: u16,
    pub cw_max: u16,
    /// TXOP limit in units of 32 us.
    pub txop: u16,
}

/// The station link facts tdls.c reads (`link->conf`, the link's sband,
/// `deflink.tx_conf`). The builder carries no PHY capability elements:
/// frames are what mac80211 builds for a band without HT/VHT/HE/EHT
/// (hence also no 20/40 coexistence and no AID element).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Local {
    pub own: [u8; 6],
    pub bssid: [u8; 6],
    pub frequency_mhz: u32,
    /// The band's bitrates in 500 kbps units (`ieee80211_put_srates_elem`
    /// with no basic rates).
    pub rates: Vec<u8>,
    /// 20 MHz channel frequencies this device may be active on
    /// (`ieee80211_tdls_add_subband`, `cfg80211_reg_can_beacon_relax`).
    pub channels: Vec<u32>,
    /// `ieee80211_chandef_to_operating_class` of the link chandef.
    pub oper_class: Option<u8>,
    /// `hw.queues >= IEEE80211_NUM_ACS`.
    pub wmm: bool,
    /// The BSS EDCA by WMM ACI order (BE, BK, VI, VO).
    pub edca: [Edca; 4],
}

/// A built TDLS frame and where the data path must send it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Frame {
    /// An Ethernet frame (DA, SA, ETH_P_TDLS, payload) for the station
    /// data path at `tid` (`skb->priority`). `direct` is
    /// `ieee80211_lookup_ra_sta` at transmit: the peer's link is enabled.
    Data {
        ethernet: Vec<u8>,
        tid: u8,
        direct: bool,
    },
    /// A management frame for the peer (`ieee80211_tx_skb_tid(.., 7)`).
    Management(Vec<u8>),
}

/// The outcome of [`Peers::mgmt`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transmit {
    pub frame: Frame,
    /// `drv_mgd_protect_tdls_discover` before the discovery request.
    pub protect_discovery: bool,
    /// The teardown cleared the peer's link (`WLAN_STA_TDLS_PEER_AUTH`)
    /// after queueing this frame: later traffic goes through the AP.
    pub link_cleared: bool,
}

/// `ieee80211_lookup_ra_sta` for a station interface.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    /// To the AP (ToDS), the default.
    Ap,
    /// Directly to an enabled TDLS peer (no DS bits).
    Direct,
    /// A non-setup frame to a peer whose link is in setup (-EINVAL).
    Drop,
}

/// One TDLS peer station (`sta_info` with `WLAN_STA_TDLS_PEER`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Peer {
    pub mac: [u8; 6],
    /// `WLAN_STA_AUTHORIZED` (and, for TDLS, AUTH/ASSOC).
    pub authorized: bool,
    /// `WLAN_STA_TDLS_PEER_AUTH`: ENABLE_LINK was accepted.
    pub link: bool,
    /// `WLAN_STA_TDLS_INITIATOR`: we sent the setup request.
    pub we_initiated: bool,
    /// `sta->sta.tdls_initiator`: the peer initiated the setup.
    pub peer_initiator: bool,
    /// `sta->sta.wme`.
    pub wme: bool,
    pub aid: u16,
    /// Supported rates octets (500 kbps units, basic bit possible).
    pub rates: Vec<u8>,
    pub capability: u16,
    pub ext_capability: Vec<u8>,
    /// `NL80211_STA_WME_UAPSD_QUEUES` / `_MAX_SP`.
    pub uapsd_queues: u8,
    pub max_sp: u8,
}

impl Peer {
    /// mac80211 cfg.c: TDLS channel switch is marked only when the AP
    /// allows it and the peer's Extended Capabilities carry bit 30.
    pub fn channel_switch_capable(&self) -> bool {
        self.ext_capability
            .get(3)
            .is_some_and(|byte| byte & (1 << 6) != 0)
    }
}

/// What the driver must do after [`Peers::change`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Change {
    /// The peer moved NONE -> AUTHORIZED in this request
    /// (`sta_apply_auth_flags`): update the firmware station and rates.
    pub authorized: bool,
}

/// What the driver must do after [`Peers::oper`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OperOutcome {
    /// ENABLE_LINK: direct transmission to the peer may start.
    Enabled([u8; 6]),
    /// DISABLE_LINK: the station was destroyed (`sta_info_destroy_addr`).
    Removed(Peer),
}

/// The TDLS peers of one station interface (`sdata->u.mgd` TDLS state
/// plus the TDLS `sta_info` entries). cfg80211 refuses DEL_STATION on a
/// station interface, so a peer leaves through DISABLE_LINK, the setup
/// timeout or disassociation.
#[derive(Clone, Debug, Default)]
pub struct Peers {
    peers: Vec<Peer>,
    /// `sdata->u.mgd.tdls_peer` and the `tdls_peer_del_work` deadline.
    setup: Option<([u8; 6], u64)>,
}

fn valid_unicast(mac: [u8; 6]) -> bool {
    mac[0] & 1 == 0 && mac != [0; 6]
}

/// `ieee80211_is_tdls_setup` (tx.c): ETH_P_TDLS with the TDLS RF type.
pub fn is_setup(ethernet: &[u8]) -> bool {
    ethernet.get(12..14) == Some(&ETH_P_TDLS.to_be_bytes()[..])
        && ethernet.get(14) == Some(&SNAP_RFTYPE)
}

impl Peers {
    pub const fn new() -> Self {
        Self {
            peers: Vec::new(),
            setup: None,
        }
    }

    pub fn len(&self) -> usize {
        self.peers.len()
    }

    pub fn is_empty(&self) -> bool {
        self.peers.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = &Peer> {
        self.peers.iter()
    }

    pub fn get(&self, mac: [u8; 6]) -> Option<&Peer> {
        self.peers.iter().find(|peer| peer.mac == mac)
    }

    fn get_mut(&mut self, mac: [u8; 6]) -> Option<&mut Peer> {
        self.peers.iter_mut().find(|peer| peer.mac == mac)
    }

    /// `ieee80211_add_station` for a TDLS peer, with the driver's table
    /// bound (mvm/mld `IWL_TDLS_STA_COUNT`: -EBUSY when full).
    pub fn add(
        &mut self,
        config: &StationConfig,
        own: [u8; 6],
        associated: bool,
        max: usize,
    ) -> Result<(), i32> {
        if config.mac == own || !valid_unicast(config.mac) || !associated {
            return Err(EINVAL);
        }
        if self.get(config.mac).is_some() {
            return Err(EEXIST);
        }
        if self.peers.len() >= max {
            return Err(EBUSY);
        }
        let mut peer = Peer {
            mac: config.mac,
            authorized: false,
            link: false,
            we_initiated: false,
            peer_initiator: false,
            wme: false,
            aid: config.aid,
            rates: Vec::new(),
            capability: 0,
            ext_capability: Vec::new(),
            uapsd_queues: 0,
            max_sp: 0,
        };
        apply(&mut peer, config);
        self.peers.push(peer);
        Ok(())
    }

    /// `ieee80211_change_station` with statype TDLS_PEER_SETUP / _ACTIVE
    /// (`cfg80211_check_station_change`).
    pub fn change(&mut self, config: &StationConfig) -> Result<Change, i32> {
        let peer = self.get_mut(config.mac).ok_or(ENOENT)?;
        if peer.authorized {
            // CFG80211_STA_TDLS_PEER_ACTIVE: reject any changes.
            return Err(EINVAL);
        }
        if config.authorized == Some(true) && config.supported_rates.is_empty() {
            // "force (at least) rates when authorizing".
            return Err(EINVAL);
        }
        apply(peer, config);
        // TDLS: everything follows AUTHORIZED, and only becoming
        // authorized is possible.
        let authorized = config.authorized == Some(true);
        if authorized {
            peer.authorized = true;
        }
        Ok(Change { authorized })
    }

    /// `sta_info_destroy_addr` for a TDLS peer (DEL_STATION or
    /// DISABLE_LINK). Clears the setup peer if it is this one.
    pub fn remove(&mut self, mac: [u8; 6]) -> Option<Peer> {
        let index = self.peers.iter().position(|peer| peer.mac == mac)?;
        if self.setup.is_some_and(|(setup, _)| setup == mac) {
            self.setup = None;
        }
        Some(self.peers.remove(index))
    }

    /// Every peer, as on disassociation (`sta_info_flush`).
    pub fn clear(&mut self) -> Vec<Peer> {
        self.setup = None;
        core::mem::take(&mut self.peers)
    }

    /// `ieee80211_tdls_oper`.
    pub fn oper(
        &mut self,
        mac: [u8; 6],
        oper: Oper,
        associated: bool,
        csa_active: bool,
    ) -> Result<OperOutcome, i32> {
        if !associated {
            return Err(EINVAL);
        }
        if matches!(oper, Oper::Teardown | Oper::Setup | Oper::DiscoveryReq) {
            // "We don't support in-driver setup/teardown/discovery".
            return Err(EOPNOTSUPP);
        }
        if self.get(mac).is_none() {
            return Err(ENOLINK);
        }
        let outcome = match oper {
            Oper::EnableLink => {
                if csa_active {
                    return Err(EBUSY);
                }
                self.get_mut(mac).unwrap().link = true;
                OperOutcome::Enabled(mac)
            }
            _ => OperOutcome::Removed(self.remove(mac).unwrap()),
        };
        if self.setup.is_some_and(|(setup, _)| setup == mac) {
            self.setup = None;
        }
        Ok(outcome)
    }

    /// `ieee80211_tdls_peer_del_work`: a setup not completed within
    /// `TDLS_PEER_SETUP_TIMEOUT` destroys the setup peer's station.
    pub fn expire(&mut self, now_ms: u64) -> Option<Peer> {
        let (mac, deadline) = self.setup?;
        if now_ms < deadline {
            return None;
        }
        self.setup = None;
        self.remove(mac)
    }

    /// `ieee80211_lookup_ra_sta` on a station interface with
    /// `WIPHY_FLAG_SUPPORTS_TDLS`.
    pub fn route(&self, ethernet: &[u8]) -> Route {
        let Some(da) = ethernet
            .get(..6)
            .and_then(|da| <[u8; 6]>::try_from(da).ok())
        else {
            return Route::Ap;
        };
        match self.get(da) {
            Some(peer) if peer.link => Route::Direct,
            Some(_) if !is_setup(ethernet) => Route::Drop,
            _ => Route::Ap,
        }
    }

    /// A no-DS data frame from `addr2` is a TDLS peer's when that peer is
    /// authorized (`ieee80211_frame_allowed` on its `sta_info`).
    pub fn receives_from(&self, addr2: [u8; 6]) -> bool {
        self.get(addr2).is_some_and(|peer| peer.authorized)
    }

    /// `ieee80211_tdls_mgmt`, then `ieee80211_tdls_prep_mgmt_packet`.
    /// `smps_forced` is a forced SMPS mode other than off
    /// (`driver_smps_mode` neither AUTOMATIC nor OFF).
    pub fn mgmt(
        &mut self,
        local: &Local,
        request: &Mgmt,
        associated: bool,
        smps_forced: bool,
        now_ms: u64,
    ) -> Result<Transmit, i32> {
        if !associated {
            return Err(EINVAL);
        }
        let mut link_cleared = false;
        let mut protect_discovery = false;
        match request.action {
            SETUP_REQUEST | SETUP_RESPONSE => {
                if smps_forced {
                    return Err(EOPNOTSUPP);
                }
                if self.setup.is_some_and(|(setup, _)| setup != request.peer) {
                    return Err(EBUSY);
                }
                if request.status == 0 && self.get(request.peer).is_none() {
                    return Err(ENOLINK);
                }
            }
            SETUP_CONFIRM => {
                if self.get(request.peer).is_none() {
                    return Err(ENOLINK);
                }
            }
            TEARDOWN | PUB_ACTION_DISCOVER_RES => {}
            DISCOVERY_REQUEST => protect_discovery = true,
            _ => return Err(EOPNOTSUPP),
        }
        let initiator = self.infer_initiator(request);
        let peer_wme = self.get(request.peer).is_some_and(|peer| peer.wme);
        let frame = build(local, request, initiator, peer_wme)?;
        if matches!(request.action, SETUP_REQUEST | SETUP_RESPONSE) {
            self.setup = Some((request.peer, now_ms.saturating_add(SETUP_TIMEOUT_MS)));
        }
        let direct = self.get(request.peer).is_some_and(|peer| peer.link);
        let frame = match frame {
            Built::Data(ethernet) => Frame::Data {
                ethernet,
                // 802.11z: setup request/response in AC_BK, else AC_VI.
                tid: if matches!(request.action, SETUP_REQUEST | SETUP_RESPONSE) {
                    2
                } else {
                    5
                },
                direct,
            },
            Built::Management(frame) => Frame::Management(frame),
        };
        if request.action == TEARDOWN {
            // ieee80211_tdls_mgmt_teardown: remove the STA AUTH flag to
            // force further traffic through the AP.
            if let Some(peer) = self.get_mut(request.peer) {
                link_cleared = peer.link;
                peer.link = false;
            }
        }
        Ok(Transmit {
            frame,
            protect_discovery,
            link_cleared,
        })
    }

    /// The initiator inference of `ieee80211_tdls_prep_mgmt_packet`.
    fn infer_initiator(&mut self, request: &Mgmt) -> bool {
        let mut initiator = request.initiator;
        let peer = self.get_mut(request.peer);
        match request.action {
            SETUP_REQUEST => {
                if let Some(peer) = peer {
                    peer.we_initiated = true;
                    peer.peer_initiator = false;
                }
                initiator = true;
            }
            SETUP_CONFIRM | DISCOVERY_REQUEST => initiator = true,
            SETUP_RESPONSE => {
                if let Some(peer) = peer {
                    peer.we_initiated = false;
                    peer.peer_initiator = true;
                }
                initiator = false;
            }
            PUB_ACTION_DISCOVER_RES => initiator = false,
            _ => {}
        }
        if self.get(request.peer).is_some_and(|peer| peer.we_initiated) {
            initiator = true;
        }
        initiator
    }
}

/// `sta_apply_parameters` fields a TDLS peer accepts.
fn apply(peer: &mut Peer, config: &StationConfig) {
    if let Some(wme) = config.wme {
        peer.wme = wme;
    }
    if config.aid != 0 {
        peer.aid = config.aid;
    }
    if !config.supported_rates.is_empty() {
        peer.rates = config.supported_rates.clone();
    }
    if let Some(capability) = config.capability {
        peer.capability = capability;
    }
    if let Some(ext) = &config.ext_capability {
        peer.ext_capability = ext.clone();
    }
    if let Some(queues) = config.uapsd_queues {
        peer.uapsd_queues = queues;
    }
    if let Some(max_sp) = config.uapsd_max_sp {
        peer.max_sp = max_sp;
    }
}

enum Built {
    Data(Vec<u8>),
    Management(Vec<u8>),
}

/// `ieee80211_frequency_to_channel` for 2.4 / 5 / 6 GHz.
pub fn frequency_to_channel(frequency: u32) -> u8 {
    match frequency {
        2484 => 14,
        f if f < 2484 => (f.saturating_sub(2407) / 5) as u8,
        f if (5955..=7115).contains(&f) => ((f - 5950) / 5) as u8,
        5935 => 2,
        f if (4910..=4980).contains(&f) => ((f - 4000) / 5) as u8,
        f => (f.saturating_sub(5000) / 5) as u8,
    }
}

/// `ieee80211_chandef_to_operating_class` for 2.4 and 5 GHz. `width` is
/// `enum nl80211_chan_width` (0 = 20 no-HT, 1 = 20, 2 = 40, 3 = 80,
/// 4 = 80+80, 5 = 160); 6 GHz is "not supported yet", as in Linux.
pub fn operating_class(width: u32, center1: u32, control: u32) -> Option<u8> {
    let upper = center1 > control;
    if (2412..=2472).contains(&center1) {
        return match width {
            0 | 1 => Some(81),
            2 => Some(if upper { 83 } else { 84 }),
            _ => None,
        };
    }
    if center1 == 2484 {
        return (width == 0).then_some(82);
    }
    let vht = match width {
        3 => 128,
        5 => 129,
        4 => 130,
        _ => 0,
    };
    let class = |base: u8, plus: u8, minus: u8| -> u8 {
        if vht != 0 {
            vht
        } else if width == 2 {
            if upper {
                plus
            } else {
                minus
            }
        } else {
            base
        }
    };
    match center1 {
        5180..=5240 => Some(class(115, 116, 117)),
        5260..=5320 => Some(class(118, 119, 120)),
        5500..=5720 => Some(class(121, 122, 123)),
        5745..=5845 => Some(if vht == 0 && width != 2 && center1 > 5805 {
            125
        } else {
            class(124, 126, 127)
        }),
        _ => None,
    }
}

/// `ieee80211_get_tdls_sta_capab`.
fn capability(local: &Local, status: u16) -> u16 {
    if status != 0 {
        return 0;
    }
    if local.frequency_mhz < 3000 {
        // WLAN_CAPABILITY_SHORT_SLOT_TIME | WLAN_CAPABILITY_SHORT_PREAMBLE
        0x0400 | 0x0020
    } else {
        0
    }
}

/// `ieee80211_id_in_list` (cfg80211 util.c): a WLAN_EID_EXTENSION entry
/// names the extension id that follows it.
fn id_in_list(ids: &[u8], id: u8, ext: bool) -> bool {
    let mut i = 0;
    while i < ids.len() {
        if ids[i] == 255 {
            if ext && ids.get(i + 1) == Some(&id) {
                return true;
            }
            i += 2;
            continue;
        }
        if ids[i] == id && !ext {
            return true;
        }
        i += 1;
    }
    false
}

/// `skip_ie` (with element fragments).
fn skip_ie(ies: &[u8], mut pos: usize) -> usize {
    let len = ies.get(pos + 1).copied().unwrap_or(0);
    pos += 2 + usize::from(len);
    if len < 255 {
        return pos;
    }
    while pos + 1 < ies.len() && ies[pos] == 242 {
        let len = ies[pos + 1];
        pos += 2 + usize::from(len);
    }
    pos
}

/// `ieee80211_ie_split` (no RIC handling: none of tdls.c's lists names
/// RIC data).
pub fn ie_split(ies: &[u8], ids: &[u8], offset: usize) -> usize {
    let mut pos = offset;
    while pos < ies.len() {
        let ext = if ies[pos] == 255 { 2 } else { 0 };
        if pos + ext >= ies.len() {
            break;
        }
        if !id_in_list(ids, ies[pos + ext], ies[pos] == 255) {
            break;
        }
        pos = skip_ie(ies, pos);
    }
    pos.min(ies.len())
}

struct Extra<'a> {
    ies: &'a [u8],
    offset: usize,
}

impl Extra<'_> {
    fn before(&mut self, out: &mut Vec<u8>, ids: &[u8]) {
        if self.ies.is_empty() {
            return;
        }
        let next = ie_split(self.ies, ids, self.offset);
        out.extend_from_slice(&self.ies[self.offset..next]);
        self.offset = next;
    }
    fn rest(&mut self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.ies[self.offset..]);
        self.offset = self.ies.len();
    }
}

fn add_srates(out: &mut Vec<u8>, rates: &[u8], element: u8) {
    let (skip, count) = if element == 1 {
        (0, rates.len().min(8))
    } else {
        if rates.len() <= 8 {
            return;
        }
        (8, rates.len() - 8)
    };
    out.push(element);
    out.push(count as u8);
    out.extend(rates.iter().skip(skip).take(count).map(|rate| rate & 0x7f));
}

/// `ieee80211_tdls_add_subband`.
fn add_subband(out: &mut Vec<u8>, allowed: &[u32], start: u32, end: u32, spacing: u32) -> u8 {
    let (mut subbands, mut count, mut first) = (0u8, 0u8, start);
    let mut frequency = start;
    while frequency <= end {
        if count == 0 {
            first = frequency;
        }
        if allowed.contains(&frequency) {
            count += 1;
        } else if count != 0 {
            out.push(frequency_to_channel(first));
            out.push(count);
            subbands += 1;
            count = 0;
        }
        frequency += spacing;
    }
    if count != 0 {
        out.push(frequency_to_channel(first));
        out.push(count);
        subbands += 1;
    }
    subbands
}

/// `ieee80211_tdls_add_supp_channels`.
fn add_supported_channels(out: &mut Vec<u8>, allowed: &[u32]) {
    out.push(36);
    let at = out.len();
    out.push(0);
    let mut subbands = add_subband(out, allowed, 2412, 2472, 5);
    subbands += add_subband(out, allowed, 5000, 5825, 20);
    out[at] = 2 * subbands;
}

/// `ieee80211_tdls_add_ext_capab`: TDLS support; no channel switch,
/// buffer STA or wider bandwidth (the NARF wiphy claims none of them).
fn add_ext_capab(out: &mut Vec<u8>) {
    out.extend_from_slice(&[127, 8, 0, 0, 0, 0, 1 << 5, 0, 0, 0]);
}

/// `ieee80211_add_wmm_info_ie(.., 0)`: no U-APSD.
fn add_wmm_info(out: &mut Vec<u8>) {
    out.extend_from_slice(&[221, 7, 0x00, 0x50, 0xf2, 2, 0, 1, 0]);
}

fn ilog2(value: u16) -> u8 {
    (15 - value.max(1).leading_zeros() as u8).min(15)
}

/// `ieee80211_tdls_add_wmm_param_ie`: the BSS EDCA, no U-APSD.
fn add_wmm_param(out: &mut Vec<u8>, edca: &[Edca; 4]) {
    out.extend_from_slice(&[221, 24, 0x00, 0x50, 0xf2, 2, 1, 1, 0, 0]);
    for (aci, ac) in edca.iter().enumerate() {
        let acm = if ac.acm { 0x10 } else { 0 };
        out.push((ac.aifsn & 0x0f) | acm | (((aci as u8) << 5) & 0x60));
        out.push(
            (ilog2(ac.cw_min.saturating_add(1)) & 0x0f) | (ilog2(ac.cw_max.saturating_add(1)) << 4),
        );
        out.extend_from_slice(&ac.txop.to_le_bytes());
    }
}

/// `ieee80211_tdls_add_link_ie`.
fn add_link_ie(out: &mut Vec<u8>, local: &Local, peer: [u8; 6], initiator: bool) {
    let (init, resp) = if initiator {
        (local.own, peer)
    } else {
        (peer, local.own)
    };
    out.extend_from_slice(&[101, 18]);
    out.extend_from_slice(&local.bssid);
    out.extend_from_slice(&init);
    out.extend_from_slice(&resp);
}

/// `ieee80211_tdls_add_setup_start_ies` without PHY capability elements:
/// no HT/VHT/HE/EHT capabilities, hence no 20/40 coexistence or AID.
fn add_setup_start_ies(out: &mut Vec<u8>, local: &Local, request: &Mgmt, initiator: bool) {
    let mut extra = Extra {
        ies: &request.ies,
        offset: 0,
    };
    add_srates(out, &local.rates, 1);
    add_srates(out, &local.rates, 50);
    add_supported_channels(out, &local.channels);
    extra.before(out, &[1, 7, 50, 36, 48]);
    add_ext_capab(out);
    if local.wmm && request.action != PUB_ACTION_DISCOVER_RES {
        add_wmm_info(out);
    }
    extra.before(out, &[1, 7, 50, 36, 48, 127, 46, 55, 56, 59]);
    if let Some(class) = local.oper_class {
        out.extend_from_slice(&[59, 2, class, class]);
    }
    add_link_ie(out, local, request.peer, initiator);
    extra.before(out, &[1, 7, 50, 36, 48, 127, 46, 55, 56, 59, 158]);
    extra.before(out, &[255, 2, 239]);
    extra.before(out, &[255, 2, 239]);
    extra.rest(out);
}

/// `ieee80211_tdls_add_setup_cfm_ies` without HT/VHT operation.
fn add_setup_confirm_ies(
    out: &mut Vec<u8>,
    local: &Local,
    request: &Mgmt,
    initiator: bool,
    peer_wme: bool,
) {
    let mut extra = Extra {
        ies: &request.ies,
        offset: 0,
    };
    extra.before(out, &[48]);
    if local.wmm && peer_wme {
        add_wmm_param(out, &local.edca);
    }
    extra.before(out, &[48, 46, 55, 56]);
    add_link_ie(out, local, request.peer, initiator);
    extra.rest(out);
}

/// `ieee80211_tdls_build_mgmt_packet_data` for the externally set up
/// actions (channel switch frames are driver-internal in mac80211 and are
/// refused, like an unknown action).
fn build(local: &Local, request: &Mgmt, initiator: bool, peer_wme: bool) -> Result<Built, i32> {
    let status = request.status;
    if request.action == PUB_ACTION_DISCOVER_RES {
        // ieee80211_prep_tdls_direct.
        let mut frame = alloc::vec![0xd0, 0, 0, 0];
        frame.extend_from_slice(&request.peer);
        frame.extend_from_slice(&local.own);
        frame.extend_from_slice(&local.bssid);
        frame.extend_from_slice(&[0, 0]);
        frame.extend_from_slice(&[CATEGORY_PUBLIC, PUB_ACTION_DISCOVER_RES]);
        frame.push(request.dialog_token);
        frame.extend_from_slice(&capability(local, status).to_le_bytes());
        if status == 0 {
            add_setup_start_ies(&mut frame, local, request, initiator);
        }
        return Ok(Built::Management(frame));
    }
    // ieee80211_prep_tdls_encap_data.
    let mut frame = Vec::with_capacity(64 + request.ies.len());
    frame.extend_from_slice(&request.peer);
    frame.extend_from_slice(&local.own);
    frame.extend_from_slice(&ETH_P_TDLS.to_be_bytes());
    frame.extend_from_slice(&[SNAP_RFTYPE, CATEGORY_TDLS, request.action]);
    match request.action {
        SETUP_REQUEST => {
            frame.push(request.dialog_token);
            frame.extend_from_slice(&capability(local, status).to_le_bytes());
        }
        SETUP_RESPONSE => {
            frame.extend_from_slice(&status.to_le_bytes());
            frame.push(request.dialog_token);
            frame.extend_from_slice(&capability(local, status).to_le_bytes());
        }
        SETUP_CONFIRM => {
            frame.extend_from_slice(&status.to_le_bytes());
            frame.push(request.dialog_token);
        }
        TEARDOWN => frame.extend_from_slice(&status.to_le_bytes()),
        DISCOVERY_REQUEST => frame.push(request.dialog_token),
        _ => return Err(EINVAL),
    }
    // ieee80211_tdls_add_ies.
    match request.action {
        SETUP_REQUEST | SETUP_RESPONSE if status == 0 => {
            add_setup_start_ies(&mut frame, local, request, initiator)
        }
        SETUP_CONFIRM if status == 0 => {
            add_setup_confirm_ies(&mut frame, local, request, initiator, peer_wme)
        }
        TEARDOWN | DISCOVERY_REQUEST => {
            frame.extend_from_slice(&request.ies);
            if status == 0 || request.action == TEARDOWN {
                add_link_ie(&mut frame, local, request.peer, initiator);
            }
        }
        _ => {}
    }
    Ok(Built::Data(frame))
}

#[cfg(feature = "kernel-test")]
#[path = "tdls_tests.rs"]
mod tests;
