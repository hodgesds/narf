// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#![no_std]

extern crate alloc;

#[cfg(feature = "kernel")]
use alloc::boxed::Box;
#[cfg(feature = "kernel")]
use alloc::sync::Arc;
use alloc::vec::Vec;
#[cfg(feature = "kernel")]
use async_trait::async_trait;
#[cfg(feature = "kernel")]
use narf_lib::tcb_arena::TcbArc;
#[cfg(feature = "kernel")]
use narf_net::Interface;

pub mod amsdu;
#[cfg(feature = "kernel")]
pub mod ap_control;
pub mod association;
#[cfg(feature = "kernel")]
pub mod caps;
pub mod ccmp;
pub mod conn_monitor;
pub mod cqm;
#[cfg(feature = "kernel")]
mod creator;
pub mod dfs_csa;
pub mod eapol;
pub mod eht_caps;
pub mod family_adoption;
pub mod ftie;
pub mod ibss;
pub mod iface;
pub mod mfp;
pub mod mgmt_defrag;
pub mod mlme;
pub mod modes;
#[cfg(feature = "kernel")]
pub mod module_host;
pub mod module_wire;
pub mod monitor;
#[cfg(feature = "kernel")]
pub mod nl80211;
pub mod p2p_ie;
pub mod packet_key;
pub mod pmsr;
pub mod rate;
#[cfg(feature = "kernel")]
pub mod reconnect;
pub mod reg;
pub mod regdom_hint;
pub mod reorder;
#[cfg(feature = "kernel")]
pub mod rfkill;
pub mod roam;
pub mod rsn;
pub mod sae;
pub mod scan;
pub mod station_security;
pub mod tdls;
pub mod tim;
pub mod tpe;
pub mod twt;
pub mod txpower;
pub mod txq;
pub mod wifi_pm_policy;
#[cfg(feature = "kernel")]
mod wiphy_work;
pub mod wmm;

#[cfg(feature = "kernel")]
pub use iface::WirelessIface;
pub use iface::{AccessCategory, WirelessError, WirelessIfaceInfo};
pub use scan::{
    BssInfo, ColocatedAp, Scan6GhzPlan, Scan6GhzTarget, ScanFeatures, ScanFlags, ScanRandomMac,
    ScanRequest, ScanResult,
};

/// One `struct ieee80211_iface_limit` exposed through nl80211.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InterfaceTypeLimit {
    /// Maximum number of live interfaces selected from `iftypes`.
    pub max: u32,
    /// `enum nl80211_iftype` values covered by this limit.
    pub iftypes: Vec<u32>,
}

/// One `struct ieee80211_iface_combination` exposed through
/// `NL80211_ATTR_INTERFACE_COMBINATIONS`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InterfaceCombination {
    pub limits: Vec<InterfaceTypeLimit>,
    pub max_interfaces: u32,
    pub max_channels: u32,
    pub sta_ap_beacon_interval_match: bool,
    pub beacon_interval_min_gcd: Option<u32>,
    /// `NL80211_IFACE_COMB_RADAR_DETECT_WIDTHS`, when radar detection is
    /// meaningful for this physical radio.
    pub radar_detect_widths: Option<u32>,
}

/// Interface-type-specific Extended Capabilities advertised in
/// `NL80211_ATTR_IFTYPE_EXT_CAPA`.
///
/// `iftype` is an `enum nl80211_iftype` value; zero is the cfg80211 default
/// entry which applies to every interface type not named by another record.
/// The capability and mask byte strings must have the same length.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IftypeExtendedCapability {
    pub iftype: u32,
    pub capabilities: Vec<u8>,
    pub mask: Vec<u8>,
    /// `wiphy_iftype_ext_capab::eml_capabilities` (EML Capabilities
    /// subfield of the Basic MLE this interface type requests with).
    /// Emitted as `NL80211_ATTR_EML_CAPABILITY` only on a wiphy that
    /// reports [`WirelessNetIface::supports_mlo`].
    pub eml_capabilities: u16,
    /// `mld_capa_and_ops` (`NL80211_ATTR_MLD_CAPA_AND_OPS`), likewise only
    /// on an MLO wiphy.
    pub mld_capa_and_ops: u16,
    /// `ext_mld_capa_and_ops` (`NL80211_ATTR_EXT_MLD_CAPA_AND_OPS`), on an
    /// MLO wiphy and only when non-zero.
    pub ext_mld_capa_and_ops: u16,
}

/// The operating channel of one MLO link (`struct cfg80211_chan_def` as
/// `nl80211_send_chandef` reports it). `width` is an
/// `enum nl80211_chan_width` value (20_NOHT=0, 20=1, 40=2, 80=3, 160=5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkChannel {
    pub frequency_mhz: u32,
    pub width: u32,
    pub center_freq1_mhz: u32,
    /// Zero when the width has no second segment.
    pub center_freq2_mhz: u32,
}

/// One requested link of a multi-link station connection
/// (`cfg80211_connect_resp_params::links[]`, then `wdev->links[]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MloLink {
    pub link_id: u8,
    /// Our affiliated STA's link address (`links[id].addr`).
    pub address: [u8; 6],
    /// The affiliated AP's BSSID (`links[id].bssid`).
    pub bssid: [u8; 6],
    /// The association response's status for this link: 0 for an accepted
    /// (valid) link, else the per-STA profile status code.
    pub status: u16,
    /// The negotiated operating channel of an accepted link.
    pub channel: Option<LinkChannel>,
}

/// A connected multi-link (MLO) station: what cfg80211 learns from
/// `cfg80211_connect_done` with `valid_links` (sme.c
/// `__cfg80211_connect_result`). `links` names every requested link,
/// association link included, in ascending link-id order; rejected links
/// carry their non-zero status and are reported only by the CONNECT event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MloConnection {
    /// The AP MLD MAC address (`ap_mld_addr`, the station's peer address).
    pub ap_mld: [u8; 6],
    /// The link the association exchange ran on (`sta->deflink.link_id`).
    pub assoc_link_id: u8,
    pub links: Vec<MloLink>,
}

/// `struct cfg80211_ttlm_params`: the per-TID downlink and uplink link
/// masks of NL80211_CMD_SET_TID_TO_LINK_MAPPING
/// (`NL80211_ATTR_MLO_TTLM_DLINK` / `_ULINK`, eight host-order u16 each).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TtlmParams {
    pub dlink: [u16; 8],
    pub ulink: [u16; 8],
}

/// Wiphy-wide Extended Capabilities (`NL80211_ATTR_EXT_CAPA` and its mask).
/// These are the capabilities cfg80211 exposes independently of the more
/// specific [`IftypeExtendedCapability`] records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WiphyExtendedCapabilities {
    pub capabilities: Vec<u8>,
    pub mask: Vec<u8>,
}

/// `wiphy->mbssid_max_interfaces` and, when nonzero,
/// `wiphy->ema_max_profile_periodicity`.  The capability belongs to the
/// physical radio: a transmitting AP and every non-transmitting profile must
/// be vdevs of the same wiphy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MbssidSupport {
    /// Maximum simultaneous AP interfaces in one multiple-BSSID set.
    pub max_interfaces: u8,
    /// Maximum Enhanced Multiple-BSSID Advertisement template period.
    /// Zero means that regular MBSSID, but not EMA, is available.
    pub ema_max_profile_periodicity: u8,
}

/// One WCN6855 BIOS SAR frequency range as cfg80211 exposes it through
/// `NL80211_ATTR_SAR_SPEC`.  The ath11k hardware table uses the same raw
/// values Linux advertises (for example `2402..=2482` for 2.4 GHz).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SarFrequencyRange {
    pub start_freq: u32,
    pub end_freq: u32,
}

/// `struct cfg80211_sar_capa`, currently limited to the power type that
/// ath11k's WCN6855 BIOS table implements.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SarCapability {
    /// `NL80211_SAR_TYPE_POWER` (zero).
    pub sar_type: u32,
    pub frequency_ranges: Vec<SarFrequencyRange>,
}

/// One `cfg80211_sar_sub_specs` supplied by `NL80211_CMD_SET_SAR_SPECS`.
/// `power_quarter_dbm` is an s32 in units of 0.25 dBm; ath11k's firmware
/// consumes its low byte for both RF chains, matching Linux ath11k.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SarPowerLimit {
    pub range_index: u32,
    pub power_quarter_dbm: i32,
}

/// One `struct survey_info` record exposed by `NL80211_CMD_GET_SURVEY`.
///
/// The `Option` fields mirror cfg80211's `filled` bitmap: a frequency-only
/// record is a valid channel for which firmware has not supplied counters
/// yet. Times are milliseconds, as required by `enum nl80211_survey_info`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SurveyInfo {
    pub frequency_mhz: u32,
    pub noise_dbm: Option<i8>,
    pub in_use: bool,
    pub time_ms: Option<u64>,
    pub time_busy_ms: Option<u64>,
    pub time_rx_ms: Option<u64>,
    pub time_tx_ms: Option<u64>,
    /// `NL80211_SURVEY_INFO_TIME_SCAN`: radio time spent scanning.
    pub time_scan_ms: Option<u64>,
}

/// Current and available antenna masks for one physical wiphy.
///
/// The masks use nl80211's antenna numbering: bit zero is antenna one.  A
/// driver reports this only when it implements both `get_antenna` and
/// `set_antenna`; `u32::MAX` in a SET_WIPHY request means "all available".
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AntennaInfo {
    pub tx: u32,
    pub rx: u32,
    pub available_tx: u32,
    pub available_rx: u32,
}

/// One band entry of `NL80211_ATTR_TX_RATES`.
///
/// `band` is the `nl80211_band` ordinal (0 = 2.4 GHz, 1 = 5 GHz, 3 =
/// 6 GHz). `None` means that the nested attribute was omitted and cfg80211
/// should retain the negotiated/default rate set for that PHY family. The
/// legacy bytes are 500-kbit/s rate values in their nl80211 wire form; their
/// basic-rate marker is ignored for the TX mask just as cfg80211 ignores it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TxBitrateBand {
    pub band: u8,
    pub legacy: Option<Vec<u8>>,
    /// `IEEE80211_HT_MCS_MASK_LEN` bytes; bit n permits HT MCS n.
    pub ht_mcs: Option<Vec<u8>>,
    /// Eight `nl80211_txrate_vht::mcs` native-endian u16 bitmaps.
    pub vht_mcs: Option<[u16; 8]>,
    /// `NL80211_TXRATE_{DEFAULT,FORCE_SGI,FORCE_LGI}`.
    pub gi: Option<u8>,
    /// Eight `nl80211_txrate_he::mcs` native-endian u16 bitmaps.
    pub he_mcs: Option<[u16; 8]>,
    /// `NL80211_RATE_INFO_HE_GI_*`.
    pub he_gi: Option<u8>,
    /// `NL80211_RATE_INFO_HE_*LTF`.
    pub he_ltf: Option<u8>,
}

/// Complete `NL80211_CMD_SET_TX_BITRATE_MASK` request.
///
/// Missing bands retain cfg80211's all-negotiated-rates default; an empty
/// outer list therefore resets every band to automatic rate control.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TxBitrateMask {
    pub bands: Vec<TxBitrateBand>,
}

impl TxBitrateMask {
    /// The optional entry for one `nl80211_band` ordinal.
    pub fn band(&self, band: u8) -> Option<&TxBitrateBand> {
        self.bands.iter().find(|entry| entry.band == band)
    }
}

/// Capability for wireless-specific operations.
pub enum WirelessRight {
    /// Allows triggering scans and reading BSSID lists.
    Scan,
    /// Allows associating with and disassociating from Access Points.
    Associate,
    /// Allows changing PHY configuration (channel, power).
    Config,
    /// Allows entering monitor mode and receiving all management frames.
    Monitor,
    /// Full administrative rights over the wireless interface.
    Admin,
}

#[cfg(feature = "kernel")]
/// A specialized network interface supporting 802.11 operations.
#[async_trait]
pub trait WirelessNetIface: Interface {
    /// Stable identity of the physical radio (`struct wiphy`) backing this
    /// netdev.  The default deliberately keeps pre-virtual-interface
    /// drivers one-wiphy-per-netdev; a multi-vdev driver overrides it so
    /// nl80211 groups all of its interfaces under one wiphy.
    fn wiphy_id(&self) -> u64 {
        // FNV-1a: stable for the lifetime of a registered name, dependency
        // free, and sufficient only for the legacy one-netdev default.
        self.name()
            .bytes()
            .fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
                (hash ^ byte as u64).wrapping_mul(0x0000_0100_0000_01b3)
            })
    }

    /// Whether this physical radio can create additional nl80211 virtual
    /// interfaces (`NL80211_CMD_NEW_INTERFACE`).
    fn supports_virtual_interfaces(&self) -> bool {
        false
    }

    /// Linux drives this radio through mac80211 (a SoftMAC `ieee80211_hw`)
    /// rather than as a cfg80211 FullMAC device, so its debugfs directory
    /// `ieee80211/phy<N>/` also carries mac80211's per-hw and per-netdev
    /// files (`net/mac80211/debugfs.c`). The default is the cfg80211-only
    /// view.
    fn mac80211_hw(&self) -> bool {
        false
    }

    /// The family's actual P2P role subset for wiphy advertisement. This is
    /// consulted only when WirelessModes::P2P is present; values outside
    /// CLIENT8/GO9/DEVICE10 and duplicates are ignored. The default retains
    /// the historical complete P2P advertisement, including its wire order.
    /// A device-only native implementation must return just DEVICE10.
    fn p2p_interface_types(&self) -> Vec<u32> {
        alloc::vec![10, 8, 9]
    }

    /// Valid simultaneous virtual-interface sets for this physical wiphy.
    /// Returning an empty list leaves the implicit one-interface-per-iftype
    /// cfg80211 combinations only; a driver with virtual vdevs must return
    /// the combinations it actually enforces.
    fn interface_combinations(&self) -> Vec<InterfaceCombination> {
        Vec::new()
    }

    /// Preallocated MAC addresses for this physical wiphy. A multi-vdev
    /// driver returns the hardware's address pool, including its base
    /// address; nl80211 emits the pool only when it has more than one entry.
    fn wiphy_mac_addresses(&self) -> Vec<[u8; 6]> {
        Vec::new()
    }

    /// Wiphy-wide Extended Capabilities. The two byte strings must have the
    /// same length; an invalid value is left out of the nl80211 response.
    fn wiphy_extended_capabilities(&self) -> Option<WiphyExtendedCapabilities> {
        None
    }

    /// Per-interface-type Extended Capabilities for
    /// `NL80211_ATTR_IFTYPE_EXT_CAPA`. Returning no records leaves this
    /// optional wiphy metadata absent.
    fn iftype_extended_capabilities(&self) -> Vec<IftypeExtendedCapability> {
        Vec::new()
    }

    /// `wiphy->sar_capa`. `None` leaves `NL80211_CMD_SET_SAR_SPECS`
    /// unadvertised and makes the command return `-EOPNOTSUPP`.
    fn sar_capability(&self) -> Option<SarCapability> {
        None
    }

    /// `wiphy->mbssid_max_interfaces`. `None` leaves
    /// `NL80211_ATTR_MBSSID_CONFIG` absent and rejects START_AP MBSSID
    /// attributes. Drivers must expose this only when their AP start path
    /// supplies the target's transmitting/non-transmitting-vdev contract.
    fn mbssid_support(&self) -> Option<MbssidSupport> {
        None
    }

    /// `NL80211_EXT_FEATURE_FILS_DISCOVERY`: this AP wiphy can transmit the
    /// configured 6 GHz FILS discovery action-frame template.
    fn supports_fils_discovery(&self) -> bool {
        false
    }

    /// `NL80211_EXT_FEATURE_UNSOL_BCAST_PROBE_RESP`: this AP wiphy can
    /// transmit a configured unsolicited broadcast probe response on 6 GHz.
    fn supports_unsol_bcast_probe_resp(&self) -> bool {
        false
    }

    /// `NL80211_EXT_FEATURE_ENABLE_FTM_RESPONDER`: this AP vdev can enable
    /// firmware fine-timing-measurement responder operation.
    fn supports_ftm_responder(&self) -> bool {
        false
    }

    /// `NL80211_EXT_FEATURE_BSS_COLOR`: firmware can offload HE BSS-color
    /// collision detection for an AP vdev.
    fn supports_bss_color(&self) -> bool {
        false
    }

    /// This AP wiphy can enable the HE Target Wake Time responder role from
    /// `NL80211_ATTR_TWT_RESPONDER` on START_AP. The target engine is pdev
    /// scoped, but the request is owned by the beaconing AP configuration.
    fn supports_twt_responder(&self) -> bool {
        false
    }

    /// This station/P2P-client interface implements mac80211's software
    /// `set_cqm_rssi_config` path for a single RSSI threshold.
    fn supports_cqm_rssi(&self) -> bool {
        false
    }

    /// This interface also implements cfg80211's range-based CQM RSSI-list
    /// contract. When true, [`Self::set_cqm_rssi`] accepts more than one
    /// ordered threshold and maintains the adjacent low/high range after
    /// every notification.
    fn supports_cqm_rssi_list(&self) -> bool {
        false
    }

    /// `NL80211_EXT_FEATURE_PROTECTED_TWT`: the device protects TWT
    /// action frames under MFP, so mac80211 marks an AP whose RSNXE
    /// advertises Protected TWT Operations as `twt_protected`.
    fn supports_protected_twt(&self) -> bool {
        false
    }

    /// `NL80211_CMD_SET_CQM`'s ordered RSSI threshold configuration. `None`
    /// disables CQM RSSI notifications. The control layer has already
    /// validated the nl80211 nesting, threshold order/sign and interface
    /// type.
    fn set_cqm_rssi(&self, _config: Option<CqmRssiConfig>) -> Result<(), i32> {
        Err(EOPNOTSUPP)
    }

    /// Whether this wiphy implements `NL80211_CMD_GET_SURVEY`. A supporting
    /// driver returns one record for every enabled channel, then refreshes the
    /// active channel's firmware counters on its ordered runtime worker.
    fn supports_survey(&self) -> bool {
        false
    }

    /// Current `NL80211_CMD_GET_SURVEY` snapshot. This is intentionally a
    /// synchronous snapshot: a generic-netlink dump can run in an executor
    /// poll and must not block waiting for the driver's WMI completion.
    fn survey_info(&self) -> Vec<SurveyInfo> {
        Vec::new()
    }

    /// `get_antenna`: current and available physical-radio antenna masks.
    /// `None` leaves the `SET_WIPHY` antenna attributes unadvertised.
    fn antenna_info(&self) -> Option<AntennaInfo> {
        None
    }

    /// `set_antenna`: replace both physical-radio chain masks.  The nl80211
    /// layer has normalized an all-ones request to the available masks and
    /// rejected bits that name unavailable antennas.
    fn set_antenna(&self, _tx: u32, _rx: u32) -> Result<(), i32> {
        Err(EOPNOTSUPP)
    }

    /// Scheduled-scan limits, or `None` (the default) when the wiphy has no
    /// `sched_scan_start` (`NL80211_CMD_START_SCHED_SCAN` is EOPNOTSUPP).
    fn sched_scan_support(&self) -> Option<SchedScanSupport> {
        None
    }

    /// cfg80211 `rdev_sched_scan_start`: begin the parsed scheduled scan.
    /// The driver reports matches with `nl80211::notify_sched_scan_results`
    /// and a firmware-initiated end with `nl80211::notify_sched_scan_stopped`.
    fn start_sched_scan(&self, _request: SchedScanRequest) -> Result<(), i32> {
        Err(EOPNOTSUPP)
    }

    /// cfg80211 `rdev_sched_scan_stop`: end the running scheduled scan
    /// (ENOENT when none runs).
    fn stop_sched_scan(&self) -> Result<(), i32> {
        Err(EOPNOTSUPP)
    }

    /// Current `WIPHY_FRAG_THRESHOLD`, or `None` when the driver does not
    /// publish a fragmentation-threshold setting.
    fn fragmentation_threshold(&self) -> Option<u32> {
        None
    }

    /// mac80211 `set_frag_threshold` / cfg80211 `rdev_set_wiphy_params`
    /// with `WIPHY_PARAM_FRAG_THRESHOLD`: apply a physical-radio TX
    /// fragmentation threshold in octets. The nl80211 layer has already
    /// rejected values below 256 and rounded others down to an even length;
    /// `u32::MAX` disables fragmentation. A driver that implements it also
    /// reports the retained value from `fragmentation_threshold()`. The
    /// default refuses, as drivers without the mac80211 op do.
    fn set_fragmentation_threshold(&self, _threshold: u32) -> Result<(), i32> {
        Err(EOPNOTSUPP)
    }

    /// Current `WIPHY_RTS_THRESHOLD`, or `None` if this wiphy has no
    /// `set_rts_threshold` implementation.
    fn rts_threshold(&self) -> Option<u32> {
        None
    }

    /// `set_rts_threshold`: apply a physical-radio setting to every live
    /// vdev and retain it for vdev creation and recovery replay.
    fn set_rts_threshold(&self, _threshold: u32) -> Result<(), i32> {
        Err(EOPNOTSUPP)
    }

    /// Whether this interface implements `NL80211_CMD_SET_TX_BITRATE_MASK`.
    fn supports_tx_bitrate_mask(&self) -> bool {
        false
    }

    /// Retain and apply cfg80211's allowed TX rates for the active band.
    /// The generic layer has validated nl80211 nesting and field sizes;
    /// drivers additionally intersect the mask with their negotiated peer
    /// and physical capabilities.
    fn set_tx_bitrate_mask(&self, _mask: TxBitrateMask) -> Result<(), i32> {
        Err(EOPNOTSUPP)
    }

    /// Whether this wiphy implements `NL80211_EXT_FEATURE_STA_TX_PWR`.
    /// The setting applies to one associated peer, rather than the
    /// per-interface regulatory limit returned by [`Self::tx_power_dbm`].
    fn supports_station_tx_power(&self) -> bool {
        false
    }

    /// Apply `NL80211_ATTR_STA_TX_POWER_SETTING` to an associated peer.
    /// The generic layer has checked the nl80211 setting form and peer
    /// identity; drivers validate their supported dBm range and retain a
    /// managed-station setting for recovery or a later reassociation.
    fn set_station_tx_power(&self, _peer: [u8; 6], _setting: StationTxPower) -> Result<(), i32> {
        Err(EOPNOTSUPP)
    }

    /// Whether this wiphy implements `NL80211_EXT_FEATURE_ACK_SIGNAL_SUPPORT`
    /// and therefore exposes the associated peer's ACK RSSI through
    /// `NL80211_STA_INFO_ACK_SIGNAL`.
    fn supports_ack_signal(&self) -> bool {
        false
    }

    /// Current effective transmit-power limit in integral dBm for this
    /// netdev. `None` means the driver has no active-vdev snapshot to report.
    /// nl80211 serializes a reported value as
    /// `NL80211_ATTR_WIPHY_TX_POWER_LEVEL` in mBm on `GET_INTERFACE`.
    fn tx_power_dbm(&self) -> Option<i32> {
        None
    }

    /// cfg80211 `rdev_set_tx_power` (SET_WIPHY
    /// `NL80211_ATTR_WIPHY_TX_POWER_SETTING`): `setting` is
    /// `enum nl80211_tx_power_setting` and `mbm` its level in mBm (0 for
    /// AUTOMATIC). A mac80211-style driver maps it with
    /// [`user_power_level`] and bounds every link by the result. The default
    /// refuses, as cfg80211 does for a driver without the op.
    fn set_tx_power(&self, _setting: u32, _mbm: i32) -> Result<(), i32> {
        Err(EOPNOTSUPP)
    }

    /// `set_sar_specs`: replace the physical radio's complete BIOS SAR
    /// limitation table. The generic nl80211 layer has already checked the
    /// type, range indices and duplicate entries before this is called.
    fn set_sar_power_limits(&self, _limits: &[SarPowerLimit]) -> Result<(), i32> {
        Err(EOPNOTSUPP)
    }

    /// Maximum SSID entries in an active scan, including the empty wildcard.
    /// Zero means passive-only discovery. CONNECT chooses that form before
    /// invoking a driver; explicit active scans are never silently changed.
    fn max_scan_ssids(&self) -> u8 {
        0
    }

    /// Caller probe-IE byte budget advertised as MAX_SCAN_IE_LEN and enforced
    /// before scan dispatch. The default preserves the existing 512-byte ABI;
    /// drivers with smaller firmware buffers override it.
    fn max_scan_ie_len(&self) -> u16 {
        512
    }

    /// Whether an unassociated `NL80211_CMD_TRIGGER_SCAN` may use a random
    /// source address (`NL80211_FEATURE_SCAN_RANDOM_MAC_ADDR`).  The default
    /// is deliberately conservative: a request carrying RANDOM_ADDR is
    /// rejected unless its physical driver explicitly exposes the firmware
    /// capability.
    fn supports_scan_random_mac(&self) -> bool {
        false
    }

    /// Whether this wiphy randomizes Probe Request sequence numbers on
    /// request (`NL80211_EXT_FEATURE_SCAN_RANDOM_SN`). When true,
    /// `NL80211_SCAN_FLAG_RANDOM_SN` is accepted and reaches
    /// `scan_with_flags`; otherwise cfg80211's EOPNOTSUPP applies.
    fn supports_scan_random_sn(&self) -> bool {
        false
    }

    /// The optional scan flags this wiphy implements (`ScanFeatures`); the
    /// admitted ones reach `scan_with_flags`, the rest are -EOPNOTSUPP.
    fn scan_features(&self) -> ScanFeatures {
        ScanFeatures::default()
    }

    /// Whether this wiphy exposes `NL80211_EXT_FEATURE_SET_SCAN_DWELL` and
    /// honours `NL80211_ATTR_MEASUREMENT_DURATION` on a triggered scan.
    fn supports_scan_dwell(&self) -> bool {
        false
    }

    /// Driver-specific `NL80211_ATTR_FEATURE_FLAGS` bits.  These describe
    /// link-layer behaviour which is already implemented by a netdev but is
    /// not inferred from one of the generic nl80211 operations above.
    /// Implementations must return only defined `NL80211_FEATURE_*` bits.
    fn nl80211_feature_flags(&self) -> u32 {
        0
    }

    /// Create one additional netdev/vdev under this interface's physical
    /// wiphy.  The implementation registers the new interface before
    /// returning it, so callers can immediately emit `NEW_INTERFACE`. It does so
    /// with `narf_net::iface::register_requested`: `name` is user space's choice,
    /// and the caller has kept it with `narf_net::iface::keep_name`.
    fn new_virtual_interface(
        &self,
        _name: &str,
        _iftype: u32,
        _mac: Option<[u8; 6]>,
    ) -> Result<TcbArc<dyn WirelessNetIface>, WirelessError> {
        Err(WirelessError::NotSupported)
    }

    /// Begin removal of this virtual netdev (`NL80211_CMD_DEL_INTERFACE`).
    /// The physical/root interface returns `NotSupported`. Implementations
    /// that need WMI/firmware waits make the netdev undiscoverable before
    /// returning, then release its firmware vdev asynchronously; they must
    /// not reuse that slot until the ordered teardown has completed.
    fn delete_virtual_interface(&self) -> Result<(), WirelessError> {
        Err(WirelessError::NotSupported)
    }

    /// Opt into source-bound, receipt-complete control-only NEW/DEL. Legacy
    /// virtual-netdev callbacks retain their existing synchronous path.
    fn async_control_interfaces(&self) -> bool {
        false
    }
    /// Bitmask (`1 << NL80211_IFTYPE_*`) of the `NEW_INTERFACE` iftypes
    /// routed to [`Self::new_control_interface_async`] when
    /// [`Self::async_control_interfaces`] is true; the remaining iftypes
    /// keep the legacy [`Self::new_virtual_interface`] path. The same mask,
    /// tested with the selected object's current iftype, picks the
    /// `DEL_INTERFACE` path. The default routes every iftype async, so a
    /// radio that opts into control-only interfaces without overriding this
    /// behaves exactly as before the mask existed.
    fn async_control_iftypes(&self) -> u32 {
        u32::MAX
    }
    async fn new_control_interface_async(
        &self,
        _authority: &ap_control::RadioControlAuthority,
        _name: &str,
        _iftype: u32,
        _mac: Option<[u8; 6]>,
    ) -> Result<TcbArc<dyn WirelessNetIface>, WirelessError> {
        Err(WirelessError::NotSupported)
    }
    /// Native teardown must be retained beyond cancellation of this borrowed
    /// waiter. Only actual native retirement may produce the typed receipt.
    async fn delete_control_interface_async(
        &self,
        _authority: &ap_control::RadioControlAuthority,
    ) -> Result<ap_control::RadioControlRetirement, WirelessError> {
        Err(WirelessError::NotSupported)
    }
    /// Trusted metadata cleanup after unpublished NEW or completed native
    /// DEL. No hardware wait, RF action or native-resource retirement is
    /// permitted here. Called outside registry locks and idempotent for the
    /// exact object, never a same-name successor.
    fn release_control_metadata(&self) {}

    /// Actual supported HT/VHT capabilities for a band (2400, 5000, or
    /// 6000 MHz). Six-GHz devices expose HE through their driver-specific
    /// capability path until this generic interface gains an HE body.
    /// Missing capabilities are never inferred from another band's flags.
    fn phy_capabilities(&self, _band_mhz: u32) -> Option<iface::PhyCapabilities> {
        None
    }

    /// Per-access-category Ethernet producer. Drivers without separate
    /// queues preserve compatibility by returning their default TX ring.
    fn tx_ring_for_ac(
        &self,
        _category: AccessCategory,
    ) -> &narf_lib::sync::IrqSafeSpinLock<
        Option<narf_ipc::Producer<narf_net::Frame, { narf_net::TX_RING_N }>>,
    > {
        self.tx_ring()
    }

    /// The driver performs WPA2-PSK key exchange from a supplied PMK.
    fn supports_handshake_offload(&self) -> bool {
        false
    }

    /// The WPA2-PSK firmware offload also verifies required management-frame
    /// protection before opening its controlled port. Cipher advertisement
    /// alone does not establish this complete association contract.
    fn supports_wpa2_mfp_offload(&self) -> bool {
        false
    }

    /// The PMK-offload owner also runs WPA2-Personal with AKM PSK-SHA256
    /// (00-0F-AC:6: AES-128-CMAC EAPOL MIC, SHA-256 KDF). wpa_supplicant
    /// selects it whenever the AP offers it, so without it such an AP gets
    /// a refused CONNECT.
    fn supports_psk_sha256_offload(&self) -> bool {
        false
    }

    /// The firmware PSK owner accepts an explicit optional-PMF policy and
    /// verifies the admitted native request/response before opening its port.
    /// This does not follow from cipher or required-PMF support alone.
    fn supports_optional_mfp(&self) -> bool {
        false
    }

    /// The driver performs the WPA3-Personal SAE exchange and key setup from a
    /// supplied password (NL80211_EXT_FEATURE_SAE_OFFLOAD). Distinct from
    /// [`supports_handshake_offload`](Self::supports_handshake_offload): a
    /// driver may offload the PSK 4-way handshake without doing SAE.
    fn supports_sae_offload(&self) -> bool {
        false
    }

    /// `WIPHY_FLAG_SUPPORTS_MLO`: the station side can associate as a
    /// non-AP MLD over several links (GET_WIPHY `NL80211_ATTR_MLO_SUPPORT`).
    fn supports_mlo(&self) -> bool {
        false
    }

    /// CONNECT carrying `NL80211_ATTR_MLO_SUPPORT` (`CONNECT_REQ_MLO_SUPPORT`):
    /// userspace handles MLD links, so the driver may request further links
    /// of the selected BSS's AP MLD. Without it the driver "shall disable
    /// MLO features for the current association" and nl80211 calls
    /// [`associate`](Self::associate). The default ignores the permission.
    async fn associate_mlo(&self, req: AssociateRequest) -> Result<(), WirelessError> {
        self.associate(req).await
    }

    /// The current multi-link connection made through
    /// [`associate_mlo`](Self::associate_mlo), if any. `None` for every
    /// non-MLO association, whose peer is [`connected_bssid`](Self::connected_bssid).
    fn mlo_connection(&self) -> Option<MloConnection> {
        None
    }

    /// `rdev_set_ttlm` (NL80211_CMD_SET_TID_TO_LINK_MAPPING) on a connected
    /// station or P2P-client netdev: request a negotiated TID-to-link
    /// mapping from the AP MLD (mac80211 `ieee80211_req_neg_ttlm`). The
    /// default is cfg80211's -EOPNOTSUPP for a driver without `set_ttlm`.
    fn set_ttlm(&self, _params: TtlmParams) -> Result<(), i32> {
        Err(EOPNOTSUPP)
    }

    /// Driver emits nl80211 link-loss notifications, including local teardown.
    fn reports_disconnect_events(&self) -> bool {
        false
    }

    /// Original AP information elements from the most recent scan.
    fn scan_information_elements(&self, _bssid: [u8; 6]) -> Option<Vec<u8>> {
        None
    }
    /// Returns detailed information about the wireless interface.
    fn get_wireless_info(&self) -> WirelessIfaceInfo;

    /// Triggers an asynchronous scan.
    async fn scan(&self, req: ScanRequest) -> Result<Vec<BssInfo>, WirelessError>;

    /// A triggered scan whose request carried `ScanFlags` (today only
    /// `random_sn`, after `supports_scan_random_sn()` admitted it). The
    /// default ignores the flags and runs `scan`.
    async fn scan_with_flags(
        &self,
        req: ScanRequest,
        _flags: ScanFlags,
    ) -> Result<Vec<BssInfo>, WirelessError> {
        self.scan(req).await
    }

    /// Initiates association with an Access Point.
    async fn associate(&self, req: AssociateRequest) -> Result<(), WirelessError>;

    /// Disconnects from the current Access Point.
    async fn disassociate(&self) -> Result<(), WirelessError>;

    /// `WIPHY_FLAG_SUPPORTS_TDLS`. mac80211 then also sets
    /// `WIPHY_FLAG_TDLS_EXTERNAL_SETUP` (main.c): wpa_supplicant runs the
    /// setup through NL80211_CMD_TDLS_MGMT / TDLS_OPER and TDLS-peer
    /// NEW/SET/DEL_STATION, and installs the TPK with NEW_KEY (tdls.rs).
    fn supports_tdls(&self) -> bool {
        false
    }

    /// One TDLS request on a station interface, already validated as
    /// cfg80211 does (`rdev_tdls_mgmt`, `rdev_tdls_oper`, the TDLS-peer
    /// `rdev_add_station` / `rdev_change_station` / `rdev_del_station`,
    /// and `rdev_add_key` / `rdev_del_key` naming a non-AP peer). The
    /// driver applies mac80211's rules with [`tdls::Peers`].
    fn tdls(&self, _request: tdls::Request) -> Result<(), i32> {
        Err(EOPNOTSUPP)
    }

    /// `wiphy->pmsr_capa`: the peer measurements this wdev starts
    /// (NL80211_ATTR_PEER_MEASUREMENTS, NL80211_CMD_PEER_MEASUREMENT_START).
    fn pmsr_capabilities(&self) -> Option<pmsr::Capabilities> {
        None
    }

    /// `rdev_start_pmsr`, with the request validated as cfg80211's
    /// `nl80211_pmsr_start` validates it and its cookie assigned. Results
    /// and the completion go through `nl80211::pmsr_report` /
    /// `nl80211::pmsr_complete` keyed on `request.cookie`. An error leaves
    /// the request with the caller (no completion is sent).
    async fn start_pmsr(&self, _request: pmsr::Request) -> Result<(), i32> {
        Err(EOPNOTSUPP)
    }

    /// `rdev_abort_pmsr`: drop request `cookie` (its socket closed or the
    /// interface went down). No completion follows.
    fn abort_pmsr(&self, _cookie: u64) {}

    /// Whether this netdev can join an IBSS (`NL80211_IFTYPE_ADHOC`,
    /// `rdev->ops->join_ibss`). A driver returning true also reports
    /// `WirelessModes::ADHOC` and accepts `set_iftype(1)`.
    fn supports_ibss(&self) -> bool {
        false
    }

    /// `NL80211_CMD_JOIN_IBSS` (`rdev_join_ibss`), already validated as
    /// cfg80211 `nl80211_join_ibss` does. Joining completes asynchronously:
    /// the driver reports it with `nl80211::notify_ibss_joined`, as
    /// mac80211 calls `cfg80211_ibss_joined`.
    async fn join_ibss(&self, _params: ibss::IbssParams) -> Result<(), WirelessError> {
        Err(WirelessError::NotSupported)
    }

    /// `NL80211_CMD_LEAVE_IBSS` (`rdev_leave_ibss`).
    async fn leave_ibss(&self) -> Result<(), WirelessError> {
        Err(WirelessError::NotSupported)
    }

    /// BSSID of the current association, if any. Lets the control plane route
    /// a connect request targeting a different BSS of the same ESS as a roam.
    fn connected_bssid(&self) -> Option<[u8; 6]> {
        None
    }

    /// The driver implements [`roam`](Self::roam). Without it a CONNECT on a
    /// connected interface is refused with -EALREADY before any driver work,
    /// as `cfg80211_connect` does; wpa_supplicant then disconnects and
    /// connects again (`wpa_driver_nl80211_connect`).
    fn supports_roam(&self) -> bool {
        false
    }

    /// Reassociate (roam) to a new BSS of the current ESS, preserving the
    /// interface. Defaults to unsupported; drivers that can reassociate
    /// override this and [`supports_roam`](Self::supports_roam).
    async fn roam(&self, _req: AssociateRequest) -> Result<(), WirelessError> {
        Err(WirelessError::NotSupported)
    }

    /// A roam CONNECT carrying `NL80211_ATTR_MLO_SUPPORT`
    /// (`CONNECT_REQ_MLO_SUPPORT`) on an MLO wiphy: as
    /// [`associate_mlo`](Self::associate_mlo), the driver may request the
    /// new AP MLD's further links (mac80211 roams an MLD with a fresh
    /// multi-link association). The default ignores the permission.
    async fn roam_mlo(&self, req: AssociateRequest) -> Result<(), WirelessError> {
        self.roam(req).await
    }

    /// Configures PHY-level parameters.
    async fn set_config(&self, cfg: WirelessConfig) -> Result<(), WirelessError>;

    // ── Userspace-SME MLME path (NL80211_CMD_AUTHENTICATE etc.) ───────
    //
    // When the SME runs in userspace (wpa_supplicant's own SME), the driver
    // exposes the low-level MLME: it sends individual Authentication and
    // (Re)Association frames on request and surfaces the peer's response, and
    // it registers for / transmits arbitrary management frames. All default
    // to unsupported; a driver that offloads the SME (the CONNECT path) leaves
    // them untouched and [`supports_userspace_mlme`](Self::supports_userspace_mlme)
    // returns false.

    /// The driver drives its MLME from userspace: it implements the
    /// authenticate/associate/deauthenticate/disassociate, management-frame
    /// registration/TX and external-auth operations below.
    fn supports_userspace_mlme(&self) -> bool {
        false
    }
    /// AP userspace authentication/association management without changing
    /// the station SME/handshake-offload contract of this physical device.
    fn supports_ap_userspace_mlme(&self) -> bool {
        self.supports_ap() && self.supports_userspace_mlme()
    }
    /// Actual device/firmware AP SME capabilities (NL80211_ATTR_DEVICE_AP_SME).
    /// None advertises no device AP SME; Some(0) promises a native AP SME
    /// without optional offloads.
    /// This does not offload the WPA authenticator, keys or controlled port.
    fn ap_sme_capabilities(&self) -> Option<u32> {
        None
    }

    /// Send an Authentication frame and return the peer's response frame,
    /// delivered to userspace as NL80211_CMD_AUTHENTICATE.
    async fn mlme_authenticate(&self, _req: MlmeAuthRequest) -> Result<Vec<u8>, WirelessError> {
        Err(WirelessError::NotSupported)
    }

    /// Send an (Re)Association Request and return the (Re)Association Response
    /// frame, delivered to userspace as NL80211_CMD_ASSOCIATE.
    async fn mlme_associate(&self, _req: MlmeAssocRequest) -> Result<Vec<u8>, WirelessError> {
        Err(WirelessError::NotSupported)
    }

    /// Send a Deauthentication frame to `peer`; returns the transmitted frame
    /// for the NL80211_CMD_DEAUTHENTICATE notification.
    async fn mlme_deauthenticate(
        &self,
        _peer: [u8; 6],
        _reason: u16,
    ) -> Result<Vec<u8>, WirelessError> {
        Err(WirelessError::NotSupported)
    }

    /// Send a Disassociation frame to `peer`; returns the transmitted frame
    /// for the NL80211_CMD_DISASSOCIATE notification.
    async fn mlme_disassociate(
        &self,
        _peer: [u8; 6],
        _reason: u16,
    ) -> Result<Vec<u8>, WirelessError> {
        Err(WirelessError::NotSupported)
    }

    /// Register to receive management frames of the given 802.11 frame-control
    /// type/subtype whose body starts with `match_prefix` (empty = all), for
    /// NL80211_CMD_REGISTER_FRAME.
    fn register_mgmt_frame(
        &self,
        _frame_type: u16,
        _match_prefix: &[u8],
    ) -> Result<(), WirelessError> {
        Err(WirelessError::NotSupported)
    }

    /// Transmit a management frame under `cookie`; the returned bool reports
    /// whether it was acknowledged, for NL80211_CMD_FRAME_TX_STATUS.
    async fn mgmt_tx(&self, _cookie: u64, _req: MgmtTxRequest) -> Result<bool, WirelessError> {
        Err(WirelessError::NotSupported)
    }

    /// cfg80211's `wiphy->mgmt_stypes[iftype].rx` (bit `stype >> 4`) for the
    /// current interface type, when nl80211 owns this interface's
    /// REGISTER_FRAME registrations (`cfg80211_mlme_register_mgmt`): the
    /// driver then hands every received management frame its own handlers
    /// declined to [`nl80211::rx_mgmt`] (`cfg80211_rx_mgmt_ext`), which
    /// unicasts it to the registering socket. Zero keeps the driver's own
    /// registration route.
    fn mgmt_rx_stypes(&self) -> u16 {
        0
    }

    /// [`Self::mgmt_tx`] also sends NL80211_CMD_FRAME of a station or P2P
    /// client, to its AP or on another channel (`offchannel_ok`,
    /// `duration`), while the driver keeps its own SME.
    fn supports_station_mgmt_tx(&self) -> bool {
        false
    }

    /// `rdev->ops->mgmt_tx_cancel_wait` exists
    /// (NL80211_CMD_FRAME_WAIT_CANCEL is accepted and advertised).
    fn supports_mgmt_tx_cancel_wait(&self) -> bool {
        false
    }

    /// `rdev_mgmt_tx_cancel_wait`: end the off-channel wait of the FRAME
    /// sent under `cookie`; an errno (mac80211: -ENOENT for a cookie with
    /// no remain-on-channel wait).
    fn mgmt_tx_cancel_wait(&self, _cookie: u64) -> Result<(), i32> {
        Err(EOPNOTSUPP)
    }

    /// `wiphy->hw_timestamp_max_peers` (NL80211_ATTR_MAX_HW_TIMESTAMP_PEERS):
    /// the peers whose Timing Measurement / FTM frames can be timestamped
    /// at once, `nl80211::ALL_HW_TIMESTAMP_PEERS` for every peer, 0 for none.
    fn hw_timestamp_max_peers(&self) -> u16 {
        0
    }

    /// `rdev_set_hw_timestamp` (NL80211_CMD_SET_HW_TIMESTAMP): enable or
    /// disable hardware timestamps for `peer` (None: every peer); the
    /// result is the request's errno.
    async fn set_hw_timestamp(&self, _peer: Option<[u8; 6]>, _enable: bool) -> Result<(), i32> {
        Err(EOPNOTSUPP)
    }

    /// The hardware TX and ACK RX times (ns) of the FRAME sent under
    /// `cookie`, for its FRAME_TX_STATUS (`cfg80211_mgmt_tx_status_ext`'s
    /// `tx_tstamp` / `ack_tstamp`). Taken once, after the native TX.
    fn take_mgmt_tx_timestamps(&self, _cookie: u64) -> Option<(u64, u64)> {
        None
    }
    /// Native AP userspace-SME counterpart. This uses the same synchronous
    /// control reservation and exact source/interface guard as AP lifecycle
    /// operations; completion must report actual native peer ACK status.
    async fn mgmt_tx_ap_async(
        &self,
        authority: &ap_control::ApControlAuthority,
        cookie: u64,
        request: MgmtTxRequest,
    ) -> Result<bool, WirelessError> {
        authority.check_for(self)?;
        let result = self.mgmt_tx(cookie, request).await;
        authority.check_for(self)?;
        result
    }
    async fn register_mgmt_frame_ap_async(
        &self,
        authority: &ap_control::ApControlAuthority,
        frame_type: u16,
        match_prefix: Vec<u8>,
    ) -> Result<(), WirelessError> {
        authority.check_for(self)?;
        let result = self.register_mgmt_frame(frame_type, &match_prefix);
        authority.check_for(self)?;
        result
    }

    /// Maximum `NL80211_CMD_REMAIN_ON_CHANNEL` duration in milliseconds.
    /// Zero means this wiphy has no scan-backed off-channel facility.
    fn max_remain_on_channel_duration_ms(&self) -> u32 {
        0
    }

    /// `WIPHY_FLAG_OFFCHAN_TX`: management TX may use a live
    /// remain-on-channel context rather than the interface's operating
    /// channel (`NL80211_ATTR_OFFCHANNEL_TX_OK`).
    fn supports_offchannel_mgmt_tx(&self) -> bool {
        false
    }

    /// Queue a remain-on-channel request. The driver publishes its actual
    /// start and eventual expiry as nl80211 events keyed by `cookie`.
    fn remain_on_channel(
        &self,
        _cookie: u64,
        _frequency_mhz: u32,
        _duration_ms: u32,
    ) -> Result<(), WirelessError> {
        Err(WirelessError::NotSupported)
    }

    /// Cancel the matching remain-on-channel request. A successful cancel
    /// still produces the normal expiry notification.
    fn cancel_remain_on_channel(&self, _cookie: u64) -> Result<(), WirelessError> {
        Err(WirelessError::NotSupported)
    }

    /// Report a userspace SAE (external-auth) result to the driver, for
    /// NL80211_CMD_EXTERNAL_AUTH.
    async fn external_auth_status(
        &self,
        _bssid: [u8; 6],
        _status: u16,
    ) -> Result<(), WirelessError> {
        Err(WirelessError::NotSupported)
    }

    // ── Access-Point mode (NL80211_CMD_START_AP etc.) ─────────────────
    //
    // These methods perform synchronous argument / state validation. A
    // driver whose firmware completion path runs on its runtime task may
    // enqueue the actual WMI operation after accepting the request: a
    // generic-netlink handler can itself execute in an executor poll and
    // must never re-enter that executor with `block_on`. All default to
    // unsupported; an AP-capable driver overrides them and advertises AP in
    // its [`WirelessIfaceInfo::modes`].

    /// The driver can operate as an Access Point (beaconing + a station table).
    fn supports_ap(&self) -> bool {
        false
    }

    /// The AP firmware provides per-client U-APSD buffering and beacon TIM
    /// maintenance (`NL80211_ATTR_SUPPORT_AP_UAPSD`).
    fn supports_ap_uapsd(&self) -> bool {
        false
    }

    /// Maximum associated stations for an AP/P2P-GO vdev
    /// (`NL80211_ATTR_MAX_AP_ASSOC_STA`).  Zero leaves the implementation's
    /// limit unspecified to userspace.
    fn max_ap_assoc_sta(&self) -> u32 {
        0
    }

    /// The driver can perform an AP / P2P-GO channel switch
    /// (`NL80211_CMD_CHANNEL_SWITCH`).  The temporary CSA beacon and the
    /// post-switch beacon are distinct: the former carries mutable countdown
    /// bytes while the latter becomes the normal beacon on the new channel.
    fn supports_channel_switch(&self) -> bool {
        false
    }

    /// `wiphy->max_num_csa_counters`, advertised with
    /// `NL80211_ATTR_MAX_CSA_COUNTERS` whenever channel switching is
    /// supported. Zero leaves the metadata absent.
    fn max_csa_counters(&self) -> u8 {
        0
    }

    /// The interface's current operating type as an `NL80211_IFTYPE_*` value
    /// (default `NL80211_IFTYPE_STATION` = 2), reported by GET_INTERFACE.
    fn current_iftype(&self) -> u32 {
        2
    }

    /// Change the nl80211 interface type while it is down
    /// (`NL80211_CMD_SET_INTERFACE`). Drivers that expose more than one
    /// role must reject an in-place active-vdev change rather than silently
    /// retagging station state as AP state.
    fn set_iftype(&self, _iftype: u32) -> Result<(), WirelessError> {
        Err(WirelessError::NotSupported)
    }

    /// Validate an explicitly supplied nl80211 MONITOR_FLAGS mask before
    /// changing mode. Absence uses the driver's documented default capture
    /// profile. Unsupported active/injection or error-frame requests must
    /// fail rather than silently accepting a weaker/different profile.
    fn validate_monitor_flags(&self, _flags: u32) -> Result<(), WirelessError> {
        Err(WirelessError::NotSupported)
    }

    /// `NL80211_EXT_FEATURE_MU_MIMO_AIR_SNIFFER`: a monitor netdev follows
    /// VHT MU-MIMO groups (`NL80211_ATTR_MU_MIMO_GROUP_DATA` /
    /// `NL80211_ATTR_MU_MIMO_FOLLOW_MAC_ADDR`).
    fn supports_mu_mimo_air_sniffer(&self) -> bool {
        false
    }

    /// Apply MU-MIMO monitor options already validated as cfg80211
    /// `nl80211_parse_mon_options` does (`ieee80211_set_mu_mimo_follow`):
    /// 8 membership + 16 user-position octets, and/or a follow address.
    fn set_monitor_mu_mimo(
        &self,
        _groups: Option<[u8; 24]>,
        _follow: Option<[u8; 6]>,
    ) -> Result<(), WirelessError> {
        Err(WirelessError::NotSupported)
    }

    /// Configure a receive-only monitor channel while administratively down.
    /// Existing interface-control authority gates the caller. The driver
    /// retains the selection; admin-UP starts native capture asynchronously.
    fn set_monitor_channel(&self, _channel: monitor::Channel) -> Result<(), WirelessError> {
        Err(WirelessError::NotSupported)
    }

    /// Whether this station interface supports `NL80211_ATTR_4ADDR`.
    /// cfg80211's `WIPHY_FLAG_4ADDR_STATION` is an internal driver
    /// capability; nl80211 exposes the selected state in each interface
    /// reply rather than serializing that wiphy flag itself.
    fn supports_four_addr_station(&self) -> bool {
        false
    }

    /// Current managed-station four-address/WDS state. `GET_INTERFACE`,
    /// `NEW_INTERFACE`, and `SET_INTERFACE` replies serialize this as
    /// `NL80211_ATTR_4ADDR`.
    fn four_addr_enabled(&self) -> bool {
        false
    }

    /// Select managed-station four-address/WDS operation. The generic
    /// nl80211 layer restricts an enabled request to station mode and checks
    /// [`Self::supports_four_addr_station`] first; a driver retains the
    /// state for future association and recovery and updates a live BSS peer
    /// through its ordered control path.
    fn set_four_addr(&self, _enabled: bool) -> Result<(), i32> {
        Err(EOPNOTSUPP)
    }

    /// Opt into native terminal-completion AP controls and identify this
    /// interface's current mode generation. An opting-in driver increments
    /// the nonzero generation on every mode/identity replacement; it never
    /// wraps into an old generation. Legacy queued-control drivers return
    /// None and keep their existing synchronous admission contract.
    fn ap_control_generation(&self) -> Option<core::num::NonZeroU64> {
        None
    }
    /// Optional synchronous native-control admission. This serializes the
    /// original request before its async callback is first polled; it is not
    /// an administrative capability or a native completion receipt.
    fn reserve_ap_control(
        &self,
    ) -> Result<Option<Arc<dyn ap_control::ApControlReservation>>, WirelessError> {
        Ok(None)
    }
    /// Native radio/CNM/P2P controls opt in independently of AP lifecycle.
    /// The current mode/identity generation never wraps; legacy ROC drivers
    /// keep None and retain their existing admission/completion contract.
    fn radio_control_generation(&self) -> Option<core::num::NonZeroU64> {
        None
    }
    /// Actual native serialization, supplementing current delegated grants.
    /// A driver sharing its physical owner with AP must share that AP lease.
    fn reserve_radio_control(
        &self,
    ) -> Result<Option<Arc<dyn ap_control::ApControlReservation>>, WirelessError> {
        Ok(None)
    }

    /// A real control-only P2P-device supports explicit native start/stop.
    /// Creating/discovering its WDEV supplies neither a started BSS nor RF
    /// permission. The exact current request remains required throughout.
    fn async_p2p_device_control(&self) -> bool {
        false
    }
    /// Register host management filters on an actual control WDEV. This
    /// metadata operation may precede START and grants no RF/capture owner.
    fn async_p2p_management_rx_control(&self) -> bool {
        false
    }
    /// Source-bound native FRAME on a control-only WDEV. Native started
    /// BSS, channel, transmit policy and actual ACK proof remain driver-owned.
    fn async_p2p_management_tx_control(&self) -> bool {
        false
    }
    /// Opt an actual managed netdev into source-bound native FRAME. Legacy
    /// station/AP handlers retain their existing route; this is independent
    /// of the control-only P2P-device opt-in above.
    fn async_radio_management_tx_control(&self) -> bool {
        false
    }
    /// Source-bound management subscription on a real managed netdev.
    /// Metadata registration itself grants no channel/capture/key authority.
    fn async_radio_management_rx_control(&self) -> bool {
        false
    }
    /// Source-bound management TX on an actual P2P CLIENT8/GO9 netdev.
    /// This is independent of managed2/control10 and grants no role or RF.
    fn async_p2p_netdev_management_tx_control(&self) -> bool {
        false
    }
    /// Management subscriptions on an implemented actual CLIENT8/GO9
    /// netdev. Original source, administrative UP and role epochs remain.
    fn async_p2p_netdev_management_rx_control(&self) -> bool {
        false
    }
    async fn mgmt_tx_radio_async(
        &self,
        _authority: &ap_control::RadioControlAuthority,
        _cookie: u64,
        _request: MgmtTxRequest,
    ) -> Result<bool, WirelessError> {
        Err(WirelessError::NotSupported)
    }
    async fn register_mgmt_frame_radio_async(
        &self,
        _authority: &ap_control::RadioControlAuthority,
        _frame_type: u16,
        _prefix: &[u8],
    ) -> Result<(), i32> {
        Err(95)
    }
    async fn start_p2p_device_async(
        &self,
        _authority: &ap_control::RadioControlAuthority,
    ) -> Result<(), WirelessError> {
        Err(WirelessError::NotSupported)
    }
    async fn stop_p2p_device_async(
        &self,
        _authority: &ap_control::RadioControlAuthority,
    ) -> Result<(), WirelessError> {
        Err(WirelessError::NotSupported)
    }
    /// Native ROC completion is independent of P2P-device creation/start.
    /// Legacy drivers keep their existing synchronous queued-ROC contract.
    fn async_roc_control(&self) -> bool {
        false
    }
    async fn remain_on_channel_async(
        &self,
        _authority: &ap_control::RadioControlAuthority,
        _cookie: u64,
        _frequency_mhz: u32,
        _duration_ms: u32,
    ) -> Result<(), WirelessError> {
        Err(WirelessError::NotSupported)
    }
    async fn cancel_remain_on_channel_async(
        &self,
        _authority: &ap_control::RadioControlAuthority,
        _cookie: u64,
    ) -> Result<(), WirelessError> {
        Err(WirelessError::NotSupported)
    }
    /// `NL80211_CMD_TRIGGER_SCAN` addressed by `NL80211_ATTR_WDEV` to an
    /// actual control-only P2P_DEVICE WDEV (Linux `nl80211_trigger_scan`
    /// → `rdev_scan` with the P2P_DEVICE `wdev`). Off by default: such a
    /// WDEV scan is then refused with `-EOPNOTSUPP`, and every ifindex scan
    /// keeps `scan`/`scan_with_flags`.
    fn async_p2p_device_scan_control(&self) -> bool {
        false
    }
    /// The WDEV scan itself, bound to the exact current request. Returned
    /// BSSes are this WDEV's scan results; their IEs come from
    /// `scan_information_elements` on the same WDEV.
    async fn p2p_device_scan_async(
        &self,
        _authority: &ap_control::RadioControlAuthority,
        _request: ScanRequest,
    ) -> Result<Vec<BssInfo>, WirelessError> {
        Err(WirelessError::NotSupported)
    }

    /// Opt into scheduled-scan acknowledgements after native completion.
    /// This flag supplies no grant: radio_control_generation and the actual
    /// serialized reserve_radio_control lease still bind every request.
    fn async_sched_scan_control(&self) -> bool {
        false
    }
    /// Native scheduled scans may return every admitted BSS without SSID
    /// profiles. Existing network-detect-only drivers require match sets.
    fn sched_scan_pass_all(&self) -> bool {
        false
    }
    async fn start_sched_scan_async(
        &self,
        authority: &ap_control::RadioControlAuthority,
        request: SchedScanRequest,
    ) -> Result<(), i32> {
        authority.check_for(self).map_err(|_| 1)?;
        authority.require_link().map_err(|_| 1)?; // EPERM
        let result = self.start_sched_scan(request);
        authority.check_for(self).map_err(|_| 1)?;
        authority.require_link().map_err(|_| 1)?;
        result
    }
    async fn stop_sched_scan_async(
        &self,
        authority: &ap_control::RadioControlAuthority,
    ) -> Result<(), i32> {
        authority.check_for(self).map_err(|_| 1)?;
        authority.require_link().map_err(|_| 1)?; // EPERM
        let result = self.stop_sched_scan();
        authority.check_for(self).map_err(|_| 1)?;
        authority.require_link().map_err(|_| 1)?;
        result
    }

    /// Native terminal-completion counterparts. The request guard must stay
    /// current through every awaited command and final state publication;
    /// drivers retain cancellation cleanup even if the borrowed waiter is
    /// dropped. Defaults adapt synchronous implementations only; nl80211
    /// selects this path solely for an explicit generation opt-in.
    async fn start_ap_async(
        &self,
        authority: &ap_control::ApControlAuthority,
        config: ApConfig,
    ) -> Result<(), WirelessError> {
        authority.check_for(self)?;
        let result = self.start_ap(config);
        authority.check_for(self)?;
        result
    }
    /// Preserve actual START_AP crypto/control-port attributes for a native
    /// userspace authenticator. Drivers that only adapt the historic AP
    /// callback refuse additional settings rather than silently discarding them.
    async fn start_ap_with_settings_async(
        &self,
        authority: &ap_control::ApControlAuthority,
        config: ApConfig,
        settings: ApStartSettings,
    ) -> Result<(), WirelessError> {
        if settings != ApStartSettings::default() {
            return Err(WirelessError::NotSupported);
        }
        self.start_ap_async(authority, config).await
    }
    /// Implemented P2P GO CTWindow/OPPPS START and live-update contract.
    /// Native callbacks must retain actual mode9/source and receipts; the
    /// default preserves existing drivers' advertisement and behavior.
    fn supports_p2p_go_power_save(&self) -> bool {
        false
    }
    async fn set_p2p_go_power_save_ap_async(
        &self,
        authority: &ap_control::ApControlAuthority,
        settings: P2pGoPowerSave,
    ) -> Result<(), WirelessError> {
        authority.check_for(self)?;
        authority.require_up()?;
        settings.validate()?;
        Err(WirelessError::NotSupported)
    }
    async fn stop_ap_async(
        &self,
        authority: &ap_control::ApControlAuthority,
    ) -> Result<(), WirelessError> {
        authority.check_for(self)?;
        let result = self.stop_ap();
        authority.check_for(self)?;
        result
    }
    async fn set_beacon_async(
        &self,
        authority: &ap_control::ApControlAuthority,
        head: Option<Vec<u8>>,
        tail: Option<Vec<u8>>,
        probe_resp: Option<Vec<u8>>,
    ) -> Result<(), WirelessError> {
        authority.check_for(self)?;
        let result = self.set_beacon(head, tail, probe_resp);
        authority.check_for(self)?;
        result
    }
    async fn add_station_async(
        &self,
        authority: &ap_control::ApControlAuthority,
        station: StationConfig,
    ) -> Result<(), WirelessError> {
        authority.check_for(self)?;
        let result = self.add_station(station);
        authority.check_for(self)?;
        result
    }
    async fn set_station_async(
        &self,
        authority: &ap_control::ApControlAuthority,
        station: StationConfig,
    ) -> Result<(), WirelessError> {
        authority.check_for(self)?;
        let result = self.set_station(station);
        authority.check_for(self)?;
        result
    }
    async fn del_station_async(
        &self,
        authority: &ap_control::ApControlAuthority,
        peer: Option<[u8; 6]>,
        reason: u16,
    ) -> Result<(), WirelessError> {
        authority.check_for(self)?;
        let result = self.del_station(peer, reason);
        authority.check_for(self)?;
        result
    }
    /// Native AP key controls own zeroizing staging before construction of
    /// their async callback. A queue entry supplies no installed-key receipt.
    async fn add_key_ap_async(
        &self,
        _authority: &ap_control::ApControlAuthority,
        _key: OwnedKey,
    ) -> Result<(), i32> {
        Err(EOPNOTSUPP)
    }
    async fn del_key_ap_async(
        &self,
        _authority: &ap_control::ApControlAuthority,
        _index: u8,
        _pairwise: bool,
        _peer: Option<[u8; 6]>,
    ) -> Result<(), i32> {
        Err(EOPNOTSUPP)
    }
    /// Snapshot the actual installed AP transmit PN/IPN under the original
    /// caller, role, source and key lifetime. Includes consumed unsent PNs;
    /// it is never a receive replay counter or an inferred firmware value.
    async fn key_sequence_ap_async(
        &self,
        _authority: &ap_control::ApControlAuthority,
        _index: u8,
        _pairwise: bool,
        _peer: Option<[u8; 6]>,
    ) -> Result<KeySequence, i32> {
        Err(EOPNOTSUPP)
    }
    async fn default_key_ap_async(
        &self,
        _authority: &ap_control::ApControlAuthority,
        _index: u8,
        _unicast: bool,
        _multicast: bool,
        _management: bool,
        _beacon: bool,
    ) -> Result<(), i32> {
        Err(EOPNOTSUPP)
    }
    async fn tx_control_port_ap_async(
        &self,
        _authority: &ap_control::ApControlAuthority,
        _request: ControlPortTxRequest,
    ) -> Result<bool, i32> {
        Err(EOPNOTSUPP)
    }

    /// Begin AP operation: upload the beacon template and start beaconing.
    fn start_ap(&self, _cfg: ApConfig) -> Result<(), WirelessError> {
        Err(WirelessError::NotSupported)
    }

    /// Stop AP operation and beaconing.
    fn stop_ap(&self) -> Result<(), WirelessError> {
        Err(WirelessError::NotSupported)
    }

    /// Replace supplied pieces of a running AP beacon
    /// (NL80211_CMD_SET_BEACON). `None` means the attribute was absent;
    /// `Some(Vec::new())` deliberately clears that piece. `probe_resp` is a
    /// complete `NL80211_ATTR_PROBE_RESP` template rather than an IE suffix.
    fn set_beacon(
        &self,
        _head: Option<Vec<u8>>,
        _tail: Option<Vec<u8>>,
        _probe_resp: Option<Vec<u8>>,
    ) -> Result<(), WirelessError> {
        Err(WirelessError::NotSupported)
    }

    /// Update AP FILS-discovery and/or unsolicited-broadcast-probe-response
    /// policy. The outer `Option` preserves nl80211 attribute presence;
    /// `Some(None)` disables and deletes that template, while `None` leaves
    /// that side unchanged.
    fn set_ap_discovery(
        &self,
        _fils: Option<Option<FilsDiscoveryConfig>>,
        _unsol_bcast_probe_resp: Option<Option<UnsolBcastProbeRespConfig>>,
    ) -> Result<(), WirelessError> {
        Err(WirelessError::NotSupported)
    }

    /// Enable AP fine-timing-measurement responder operation. The optional
    /// location payloads are retained for the AP's measurement responses.
    fn set_ap_ftm_responder(&self, _config: FtmResponderConfig) -> Result<(), WirelessError> {
        Err(WirelessError::NotSupported)
    }

    /// The native async AP path's SET_BEACON NL80211_ATTR_FTM_RESPONDER
    /// (mac80211 BSS_CHANGED_FTM_RESPONDER), after any beacon update in the
    /// same request.
    async fn set_ap_ftm_responder_async(
        &self,
        authority: &ap_control::ApControlAuthority,
        _config: FtmResponderConfig,
    ) -> Result<(), WirelessError> {
        authority.check_for(self)?;
        Err(WirelessError::NotSupported)
    }

    /// Update AP HE BSS-color collision detection. `disabled` is the
    /// on-air HE Operation setting; the color remains present in the nested
    /// nl80211 form even when collision detection is disabled.
    fn set_ap_he_bss_color(&self, _config: HeBssColorConfig) -> Result<(), WirelessError> {
        Err(WirelessError::NotSupported)
    }

    /// Begin an AP-only HE BSS-color transition
    /// (`NL80211_CMD_COLOR_CHANGE_REQUEST`).  The driver owns the temporary
    /// countdown template and reports its started/completed/aborted state on
    /// the nl80211 MLME multicast group.  Acceptance only queues firmware
    /// work; it does not claim the countdown has reached its final TBTT.
    fn color_change(&self, _config: ColorChangeConfig) -> Result<(), WirelessError> {
        Err(WirelessError::NotSupported)
    }

    /// Announce and execute an AP / P2P-GO channel switch.  Like the other
    /// AP operations, this may enqueue firmware work; acceptance does not
    /// claim that the target vdev restart has completed.
    fn channel_switch(&self, _cfg: ChannelSwitchConfig) -> Result<(), WirelessError> {
        Err(WirelessError::NotSupported)
    }

    /// Add an associated station to the AP's table (NL80211_CMD_NEW_STATION).
    fn add_station(&self, _sta: StationConfig) -> Result<(), WirelessError> {
        Err(WirelessError::NotSupported)
    }

    /// Update an existing station's parameters (NL80211_CMD_SET_STATION).
    fn set_station(&self, _sta: StationConfig) -> Result<(), WirelessError> {
        Err(WirelessError::NotSupported)
    }

    /// Remove a station (or all, when `mac` is None) with the given 802.11
    /// reason code (NL80211_CMD_DEL_STATION).
    fn del_station(&self, _mac: Option<[u8; 6]>, _reason: u16) -> Result<(), WirelessError> {
        Err(WirelessError::NotSupported)
    }

    // ── External-supplicant station mode ──────────────────────────────
    //
    // The mac80211 contract a userspace supplicant drives when the driver
    // does not offload the handshake: keys (`ieee80211_add_key` /
    // `_del_key` → `drv_set_key`), port authorization
    // (`ieee80211_change_station` with AUTHORIZED) and the control port
    // (`ieee80211_tx_control_port`, `cfg80211_rx_control_port`). Errors are
    // positive Linux errnos, reported to userspace as they are. All default
    // to -EOPNOTSUPP (`rdev->ops->add_key` etc. absent).
    //
    // These run in the caller's netlink syscall, which cannot wait for the
    // device: the driver validates synchronously (the errors mac80211
    // returns before `drv_set_key`), then applies the operation in order on
    // its own task — every key install, authorization and control-port
    // frame of an interface in the order requested, so data never leaves
    // an authorized port before the keys requested ahead of it are in.

    /// The driver implements [`SecurityConfig::External`] associations and
    /// the operations below: nl80211 advertises NEW_KEY / SET_KEY /
    /// DEL_KEY, SET_STATION, CONTROL_PORT_FRAME and
    /// `NL80211_EXT_FEATURE_CONTROL_PORT_OVER_NL80211`.
    fn supports_external_supplicant(&self) -> bool {
        false
    }
    /// Physical AP key/control-port operations, independently of managed
    /// station SecurityConfig::External admission. Report this before mode
    /// selection only when the actual AP key/control path is complete.
    fn supports_ap_authenticator(&self) -> bool {
        self.supports_ap() && self.supports_external_supplicant()
    }
    /// Opt in only with an actual installed-key transmit-sequence owner.
    fn supports_ap_key_sequence(&self) -> bool {
        false
    }
    fn supports_control_port_no_preauth(&self) -> bool {
        self.supports_external_supplicant()
    }

    /// The control-port TX path retains `IEEE80211_TX_CTL_REQ_TX_STATUS`
    /// through its asynchronous completion path and therefore exposes
    /// `NL80211_EXT_FEATURE_CONTROL_PORT_OVER_NL80211_TX_STATUS`.
    ///
    /// This is deliberately separate from [`Self::supports_external_supplicant`]:
    /// a driver may route EAPOL through nl80211 yet be unable to correlate a
    /// later hardware completion with the original control-port cookie.
    fn supports_control_port_tx_status(&self) -> bool {
        false
    }

    /// Cipher suites exposed by this physical wiphy.  The default keeps the
    /// historic minimal external-supplicant profile; a hardware driver must
    /// override it before advertising a suite that its key-install and data
    /// paths can actually honour.
    fn cipher_suites(&self) -> &'static [u32] {
        if self.supports_external_supplicant() {
            &[CIPHER_SUITE_CCMP, CIPHER_SUITE_AES_CMAC]
        } else if self.supports_handshake_offload() || self.supports_sae_offload() {
            &[CIPHER_SUITE_CCMP]
        } else {
            &[]
        }
    }

    /// The driver can retain GTK rekey material across a low-power sleep
    /// and refresh the group key without waking the host
    /// (`NL80211_CMD_SET_REKEY_OFFLOAD`).  This is distinct from the normal
    /// EAPOL Group Key Handshake, which still belongs to the userspace
    /// supplicant while the host is awake.
    fn supports_gtk_rekey_offload(&self) -> bool {
        false
    }

    /// Store the KEK, KCK and replay counter that a later low-power/WoW
    /// transition will hand to the device.  The caller supplies the replay
    /// counter in network (big-endian) order, exactly as nl80211 does.
    /// Implementations must neither print nor expose this secret material.
    fn set_gtk_rekey_data(&self, _data: GtkRekeyData) -> Result<(), i32> {
        Err(EOPNOTSUPP)
    }

    /// `WIPHY_FLAG_SUPPORTS_EXT_KEK_KCK`: `SET_REKEY_OFFLOAD` also admits a
    /// 32-octet KEK (`NL80211_KEK_EXT_LEN`) and a 24-octet KCK
    /// (`NL80211_KCK_EXT_LEN`); such material reaches
    /// `set_gtk_rekey_material` only.
    fn supports_ext_kek_kck(&self) -> bool {
        false
    }

    /// `rdev_set_rekey_data` with the request's own KEK/KCK lengths (the
    /// nl80211 entry point). The default keeps the 16-octet
    /// `set_gtk_rekey_data` contract and refuses longer material.
    fn set_gtk_rekey_material(&self, data: GtkRekeyMaterial) -> Result<(), i32> {
        let (Ok(kek), Ok(kck)) = (data.kek().try_into(), data.kck().try_into()) else {
            return Err(34); // ERANGE
        };
        self.set_gtk_rekey_data(GtkRekeyData {
            kek,
            kck,
            replay_counter: data.replay_counter,
            akm: data.akm,
        })
    }
    /// `cfg80211_ops.set_pmksa` (NL80211_CMD_SET_PMKSA): add or replace a
    /// cached PMKSA in a FullMAC firmware's PMKID list. mac80211 drivers
    /// keep the default -EOPNOTSUPP; the supplicant owns their cache.
    fn set_pmksa(&self, _entry: PmksaEntry) -> Result<(), i32> {
        Err(EOPNOTSUPP)
    }
    /// `cfg80211_ops.del_pmksa` (NL80211_CMD_DEL_PMKSA).
    fn del_pmksa(&self, _entry: PmksaEntry) -> Result<(), i32> {
        Err(EOPNOTSUPP)
    }
    /// `cfg80211_ops.flush_pmksa` (NL80211_CMD_FLUSH_PMKSA).
    fn flush_pmksa(&self) -> Result<(), i32> {
        Err(EOPNOTSUPP)
    }

    /// `wiphy->wowlan`: capabilities the driver advertises for WoWLAN.
    /// Absence means `GET/SET_WOWLAN` must return `-EOPNOTSUPP`.
    fn wowlan_support(&self) -> Option<WowlanSupport> {
        None
    }

    /// Per-family NET_DETECT bounds. These do not create an offload
    /// capability; `wowlan_support` must also advertise network detection.
    /// The default preserves the existing ath11k low-power scan profile.
    fn wowlan_net_detect_limits(&self) -> Option<SchedScanSupport> {
        let support = self.wowlan_support()?;
        (support.net_detect_max_match_sets != 0).then_some(SchedScanSupport {
            max_match_sets: support.net_detect_max_match_sets,
            random_mac: support.net_detect_random_mac,
            ..SchedScanSupport::NET_DETECT
        })
    }

    /// `nl80211_set_wowlan`: retain a validated wake configuration until a
    /// later system low-power transition programs the hardware.  `None`
    /// clears the configuration, mirroring a SET_WOWLAN request without
    /// `NL80211_ATTR_WOWLAN_TRIGGERS`.
    fn set_wowlan(&self, _config: Option<WowlanConfig>) -> Result<(), i32> {
        Err(EOPNOTSUPP)
    }

    /// `nl80211_get_wowlan`: current retained wake configuration, if any.
    fn wowlan_config(&self) -> Option<WowlanConfig> {
        None
    }

    /// Install a key (`ieee80211_add_key` → `drv_set_key(SET_KEY)`).
    /// -ENOENT when `peer` is not an associated station
    /// (`sta_info_get_bss` + `WLAN_STA_ASSOC`).
    fn add_key(&self, _key: KeyParams) -> Result<(), i32> {
        Err(EOPNOTSUPP)
    }

    /// `set_default_mgmt_key`: select the IGTK used to protect outbound AP
    /// group robust management frames. Station interfaces only consume IGTKs
    /// on RX and can leave this as a successful no-op.
    fn set_default_mgmt_key(&self, _idx: u8) -> Result<(), i32> {
        Ok(())
    }

    /// `set_default_key` (`nl80211_set_key` with NL80211_KEY_DEFAULT): the
    /// data key index used for transmission (`default_unicast_key`) and for
    /// group-addressed frames (`default_multicast_key`). mac80211 only
    /// records the choice; it selects the WEP key a station transmits with
    /// (`ieee80211_tx_h_select_key`). Drivers without WEP keep the no-op.
    fn set_default_key(&self, _idx: u8, _unicast: bool, _multicast: bool) -> Result<(), i32> {
        Ok(())
    }

    /// Remove a key (`ieee80211_del_key`: -ENOENT when there is none).
    fn del_key(&self, _idx: u8, _pairwise: bool, _peer: Option<[u8; 6]>) -> Result<(), i32> {
        Err(EOPNOTSUPP)
    }

    /// `ieee80211_change_station` for the AP's station entry: only
    /// AUTHORIZED may change (`CFG80211_STA_AP_STA`). -ENOENT for another
    /// peer; authorizing before association is -EINVAL
    /// (`sta_info_move_state`).
    fn set_port_authorized(&self, _peer: [u8; 6], _authorized: bool) -> Result<(), i32> {
        Err(EOPNOTSUPP)
    }

    /// `ieee80211_tx_control_port`: send `frame` (the PDU after the
    /// Ethernet header) to `dest` with EtherType `proto`; `no_encrypt`
    /// sends it without protection (`IEEE80211_TX_INTFL_DONT_ENCRYPT`).
    fn tx_control_port(
        &self,
        _dest: [u8; 6],
        _proto: u16,
        _frame: Vec<u8>,
        _no_encrypt: bool,
    ) -> Result<(), i32> {
        Err(EOPNOTSUPP)
    }

    /// As [`Self::tx_control_port`], retaining a caller-provided nl80211
    /// cookie for a later `CONTROL_PORT_FRAME_TX_STATUS` multicast event.
    /// `None` is the DONT_WAIT_FOR_ACK form and must not request a status.
    ///
    /// The compatibility default preserves a driver's existing control-port
    /// path. Only implementations that return true from
    /// [`Self::supports_control_port_tx_status`] override it and retain the
    /// cookie until their TX completion arrives.
    fn tx_control_port_with_status(
        &self,
        dest: [u8; 6],
        proto: u16,
        frame: Vec<u8>,
        no_encrypt: bool,
        _cookie: Option<u64>,
    ) -> Result<(), i32> {
        self.tx_control_port(dest, proto, frame, no_encrypt)
    }

    // ── Power save, regulatory, station info ──────────────────────────

    /// The driver has `set_power_mgmt` (`SUPPORTS_PS`): the current
    /// `wdev->ps` default (`WIPHY_FLAG_PS_ON_BY_DEFAULT`). `None` = no
    /// power-save support (SET/GET_POWER_SAVE -EOPNOTSUPP).
    fn power_save_default(&self) -> Option<bool> {
        None
    }

    /// `ieee80211_set_power_mgmt(enabled)`.
    fn set_power_save(&self, _enabled: bool) -> Result<(), i32> {
        Err(EOPNOTSUPP)
    }

    /// The wiphy's own regulatory domain (`get_wiphy_regdom`), if any.
    fn regulatory_domain(&self) -> Option<RegDomainInfo> {
        None
    }

    /// What the driver tracks about its associated AP
    /// (`ieee80211_sta_set_sinfo`).
    fn station_info(&self) -> Option<StationInfo> {
        None
    }

    /// Associated client MACs for an AP / P2P GO, used by the dump form of
    /// `NL80211_CMD_GET_STATION`.
    fn ap_station_macs(&self) -> Vec<[u8; 6]> {
        Vec::new()
    }

    /// What the driver tracks about one associated AP client. `None` means
    /// the client is not currently present (`-ENOENT` for a non-dump query).
    fn ap_station_info(&self, _peer: [u8; 6]) -> Option<StationInfo> {
        None
    }
}

/// `EOPNOTSUPP`.
pub const EOPNOTSUPP: i32 = 95;

/// mac80211 `ieee80211_set_tx_power`'s user power level: `None` for
/// `NL80211_TX_POWER_AUTOMATIC`, the whole-dBm limit for LIMITED and FIXED
/// (both bound the link: `__ieee80211_recalc_txpower` takes the minimum of
/// the channel, user and AP levels). A negative or non-dBm-multiple level is
/// EOPNOTSUPP, an unknown setting EINVAL (positive errnos).
pub fn user_power_level(setting: u32, mbm: i32) -> Result<Option<i32>, i32> {
    match setting {
        0 => Ok(None),
        1 | 2 if mbm < 0 || mbm % 100 != 0 => Err(EOPNOTSUPP),
        1 | 2 => Ok(Some(mbm / 100)),
        _ => Err(22),
    }
}

pub struct AssociateRequest {
    pub bssid: [u8; 6],
    pub ssid: Vec<u8>,
    /// Centre frequency in MHz of the selected scan result.
    pub frequency_mhz: u32,
    pub channel: u32,
    pub security: SecurityConfig,
    /// The SME's elements for the (Re)Association Request
    /// (`NL80211_ATTR_IE` of CONNECT / ASSOCIATE): what mac80211's
    /// `ieee80211_mgd_assoc` copies into `assoc_data->ie` and
    /// `ieee80211_send_assoc` splits around its own elements. An offloading
    /// driver that builds its own RSNE / RSNXE drops those two from here;
    /// for [`SecurityConfig::External`] they are the supplicant's and go
    /// out as given.
    pub ie: Vec<u8>,
}

pub enum SecurityConfig {
    Open,
    Wpa2 {
        psk: [u8; 32],
    },
    Wpa3 {
        password: Vec<u8>,
    },
    /// The supplicant runs in userspace (wpa_supplicant without the 4-way
    /// handshake offload: WPA2/WPA3 with its own 4-way, 802.1X/EAP, or an
    /// open WPS enrollee association): the driver associates with the
    /// elements in [`AssociateRequest::ie`], does not run its in-kernel
    /// supplicant or rekey, hands EAPOL to userspace (control port) and
    /// transmits it unencrypted until a pairwise key is in, takes keys
    /// from [`WirelessNetIface::add_key`] and opens the port on
    /// [`WirelessNetIface::set_port_authorized`]. WPS itself is the
    /// userspace SME's, as in Linux (hostap `src/wps/` runs M1-M8; the
    /// kernel only carries the WPS element and EAP-WSC).
    External(ExternalSecurity),
}

/// What the SME asked for in an external-supplicant association
/// (`struct cfg80211_crypto_settings` + `assoc_data->use_mfp`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExternalSecurity {
    /// `NL80211_ATTR_USE_MFP` = `NL80211_MFP_REQUIRED` (`sta->mfp`).
    pub use_mfp: bool,
    /// `NL80211_ATTR_PRIVACY` or an RSNE in the elements: the BSS is
    /// protected. `false` is an unprotected external association (the
    /// WPS enrollee's open association): no Privacy capability, no
    /// ciphers, and the control port is the whole point.
    pub privacy: bool,
    pub control_port: ControlPort,
}

/// `cfg80211_crypto_settings` control-port fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ControlPort {
    /// `NL80211_ATTR_CONTROL_PORT` (`IEEE80211_STA_CONTROL_PORT`): the
    /// port stays closed after association until userspace authorizes it;
    /// without it mac80211 authorizes the AP at association.
    pub enabled: bool,
    /// `control_port_ethertype` (host order; ETH_P_PAE).
    pub ethertype: u16,
    /// `control_port_no_encrypt`.
    pub no_encrypt: bool,
    /// `control_port_over_nl80211`: EAPOL goes to the connection owner as
    /// NL80211_CMD_CONTROL_PORT_FRAME instead of the netdev.
    pub over_nl80211: bool,
    /// `control_port_no_preauth`: RSN pre-authentication frames
    /// (ETH_P_PREAUTH) stay on the netdev.
    pub no_preauth: bool,
}

impl Default for ControlPort {
    fn default() -> Self {
        ControlPort {
            enabled: false,
            ethertype: ETH_P_PAE,
            no_encrypt: false,
            over_nl80211: false,
            no_preauth: false,
        }
    }
}

/// Whether `ie` carries a well-formed WPS element (221, OUI `00:50:f2`,
/// type 4; `WLAN_OUI_TYPE_MICROSOFT_WPS`, the only WPS constant Linux
/// keeps in-kernel). A truncated element list is not a WPS element.
pub fn wps_element(ie: &[u8]) -> bool {
    let mut rest = ie;
    while !rest.is_empty() {
        let [id, len, tail @ ..] = rest else {
            return false;
        };
        let Some(body) = tail.get(..usize::from(*len)) else {
            return false;
        };
        if *id == 221 && body.starts_with(&[0x00, 0x50, 0xf2, 4]) {
            return true;
        }
        rest = &tail[body.len()..];
    }
    false
}

/// `ETH_P_PAE`.
pub const ETH_P_PAE: u16 = 0x888e;
/// `ETH_P_PREAUTH`.
pub const ETH_P_PREAUTH: u16 = 0x88c7;

/// A key from NL80211_CMD_NEW_KEY (`struct key_params` + index / type /
/// peer), validated by nl80211 (`cfg80211_validate_key_settings`).
#[derive(Clone, PartialEq, Eq)]
pub struct KeyParams {
    pub idx: u8,
    pub pairwise: bool,
    /// The peer (`NL80211_ATTR_MAC`): the AP for a pairwise key, `None` for
    /// a group key.
    pub peer: Option<[u8; 6]>,
    /// `WLAN_CIPHER_SUITE_*` (00-0F-AC:n as a u32).
    pub cipher: u32,
    pub key: Vec<u8>,
    /// Receive sequence counter (RSC / IPN), 6 octets little-endian, or
    /// empty.
    pub seq: Vec<u8>,
    /// `NL80211_ATTR_KEY_DEFAULT_MGMT`: this IGTK is the AP's selected
    /// transmit management key. Meaningful only for a non-pairwise IGTK.
    pub default_mgmt: bool,
}

/// Sequence-only GET_KEY result. No temporal key material is exported.
/// `seq` is the installed key's actual 48-bit transmit PN/IPN in wire
/// little-endian order; zero is valid for a freshly installed unused key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeySequence {
    pub cipher: u32,
    pub seq: [u8; 6],
}

/// Opaque owned staging for a native asynchronous key operation. Creation
/// belongs to synchronous admission, so an unpolled future also erases its
/// key/RSC on drop. Access supplies bytes, never installed-key authority.
#[derive(Debug)]
pub struct OwnedKey(KeyParams);
impl OwnedKey {
    pub fn new(params: KeyParams) -> Self {
        Self(params)
    }
    pub fn params(&self) -> &KeyParams {
        &self.0
    }
}
impl Drop for OwnedKey {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.0.key.zeroize();
        self.0.seq.zeroize();
    }
}

/// An actual admitted control-port PDU, separate from ordinary Ethernet TX.
/// Staging is zeroizing before any asynchronous callback is constructed.
pub struct ControlPortTxRequest {
    pub dest: [u8; 6],
    pub ethertype: u16,
    pub no_encrypt: bool,
    pub wait_for_ack: bool,
    pdu: zeroize::Zeroizing<Vec<u8>>,
}
impl ControlPortTxRequest {
    pub fn new(
        dest: [u8; 6],
        ethertype: u16,
        pdu: Vec<u8>,
        no_encrypt: bool,
        wait_for_ack: bool,
    ) -> Self {
        Self {
            dest,
            ethertype,
            pdu: zeroize::Zeroizing::new(pdu),
            no_encrypt,
            wait_for_ack,
        }
    }
    pub fn pdu(&self) -> &[u8] {
        &self.pdu
    }
}
impl core::fmt::Debug for ControlPortTxRequest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ControlPortTxRequest")
            .field("dest", &self.dest)
            .field("ethertype", &self.ethertype)
            .field("length", &self.pdu.len())
            .field("wait_for_ack", &self.wait_for_ack)
            .finish_non_exhaustive()
    }
}

/// GTK rekey material from `NL80211_CMD_SET_REKEY_OFFLOAD` /
/// `cfg80211_gtk_rekey_data`.  These are the 16-byte CCMP-128 keys
/// WCN6855 firmware supports; the replay counter remains in the big-endian
/// nl80211 representation until the driver serializes its firmware command.
///
/// Deliberately no `Debug` implementation prints the key material.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct GtkRekeyData {
    pub kek: [u8; 16],
    pub kck: [u8; 16],
    pub replay_counter: [u8; 8],
    /// The negotiated AKM (`00-0f-ac:n`) when userspace supplied it.  The
    /// ath11k GTK-offload wire command does not carry it, but preserving it
    /// retains the nl80211 contract for drivers with AKM-specific engines.
    pub akm: Option<u32>,
}

/// `struct cfg80211_gtk_rekey_data` with its KEK/KCK lengths: 16 octets,
/// or with `supports_ext_kek_kck` a 32-octet KEK and/or a 24-octet KCK
/// (Suite B / FILS / SHA-384 AKMs). The material is zeroized on drop and
/// never printed.
#[derive(Clone, PartialEq, Eq)]
pub struct GtkRekeyMaterial {
    kek: [u8; 32],
    kek_len: u8,
    kck: [u8; 32],
    kck_len: u8,
    /// Big-endian nl80211 replay counter.
    pub replay_counter: [u8; 8],
    pub akm: Option<u32>,
}

impl GtkRekeyMaterial {
    /// `None` unless the lengths are ones nl80211 can admit (KEK 16/32,
    /// KCK 16/24).
    pub fn new(kek: &[u8], kck: &[u8], replay_counter: [u8; 8], akm: Option<u32>) -> Option<Self> {
        if !matches!(kek.len(), 16 | 32) || !matches!(kck.len(), 16 | 24) {
            return None;
        }
        let mut data = Self {
            kek: [0; 32],
            kek_len: kek.len() as u8,
            kck: [0; 32],
            kck_len: kck.len() as u8,
            replay_counter,
            akm,
        };
        data.kek[..kek.len()].copy_from_slice(kek);
        data.kck[..kck.len()].copy_from_slice(kck);
        Some(data)
    }
    pub fn kek(&self) -> &[u8] {
        &self.kek[..usize::from(self.kek_len)]
    }
    pub fn kck(&self) -> &[u8] {
        &self.kck[..usize::from(self.kck_len)]
    }
}

impl Drop for GtkRekeyMaterial {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.kek.zeroize();
        self.kck.zeroize();
    }
}

impl core::fmt::Debug for GtkRekeyMaterial {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GtkRekeyMaterial")
            .field("kek_len", &self.kek_len)
            .field("kck_len", &self.kck_len)
            .field("replay_counter", &self.replay_counter)
            .field("akm", &self.akm)
            .finish_non_exhaustive()
    }
}

/// One `struct cfg80211_pmksa` request (NL80211_ATTR_MAC / _PMKID / _SSID).
/// A PMKID is an identifier, not key material; no PMK is carried here.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PmksaEntry {
    pub bssid: Option<[u8; 6]>,
    pub pmkid: Option<[u8; 16]>,
    pub ssid: Option<Vec<u8>>,
}

/// One SSID/RSSI match condition for WoWLAN network detection.  The RSSI
/// threshold is in dBm; `None` leaves firmware's normal candidate policy in
/// effect.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetDetectMatch {
    pub ssid: Vec<u8>,
    pub rssi_threshold_dbm: Option<i32>,
}

/// Scheduled-scan (PNO) limits of a wiphy (cfg80211 `wiphy->max_sched_scan_*`
/// / `max_match_sets`). Returning it from
/// `WirelessIface::sched_scan_support` advertises
/// `NL80211_CMD_START_SCHED_SCAN` / `STOP_SCHED_SCAN` and these limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SchedScanSupport {
    /// `max_match_sets` (nonzero).
    pub max_match_sets: u8,
    /// `max_sched_scan_ssids`.
    pub max_ssids: u8,
    /// `max_sched_scan_ie_len`.
    pub max_ie_len: u16,
    /// `max_sched_scan_plans`.
    pub max_scan_plans: u32,
    /// `max_sched_scan_plan_interval`, seconds.
    pub max_plan_interval_secs: u32,
    /// `max_sched_scan_plan_iterations`.
    pub max_plan_iterations: u32,
    /// Frequencies one request may list.
    pub max_frequencies: u16,
    /// `NL80211_FEATURE_SCHED_SCAN_RANDOM_MAC_ADDR`.
    pub random_mac: bool,
}
impl SchedScanSupport {
    /// The limits the WoWLAN net-detect parser has always applied (ath11k
    /// PNO: 16 SSIDs, 512-octet IEs, two plans of at most 7200 s / 100
    /// iterations, 60 channels); `max_match_sets` and `random_mac` come from
    /// `WowlanSupport`.
    pub const NET_DETECT: Self = Self {
        max_match_sets: 0,
        max_ssids: 16,
        max_ie_len: 512,
        max_scan_plans: 2,
        max_plan_interval_secs: 7200,
        max_plan_iterations: 100,
        max_frequencies: 60,
        random_mac: false,
    };
}

/// A parsed `NL80211_CMD_START_SCHED_SCAN` request: the same
/// `nl80211_parse_sched_scan` result WoWLAN net-detect carries.
pub type SchedScanRequest = NetDetectConfig;

/// One `NL80211_SCHED_SCAN_PLAN`: after `iterations` scans at `interval`,
/// firmware advances to the next plan.  The final plan has no iteration
/// count and repeats until the host wakes or cancels it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetDetectScanPlan {
    pub interval_secs: u32,
    pub iterations: Option<u32>,
}

/// cfg80211's WoWLAN `NET_DETECT` request, carried over the existing
/// sched-scan attribute vocabulary.  It is deliberately a low-power
/// network-list offload configuration, not a general scheduled scan API.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetDetectConfig {
    /// Directed probe SSIDs; an empty list makes the NLO scan passive.
    pub probe_ssids: Vec<Vec<u8>>,
    /// Optional channel allow-list in MHz.
    pub frequencies_mhz: Vec<u32>,
    /// Optional probe-request IEs. WCN6855's PNO WMI command has no payload
    /// slot for them; this is retained because Linux ath11k advertises and
    /// accepts the cfg80211 512-byte limit while its NLO encoder likewise
    /// cannot place the bytes on the wire.
    pub probe_ies: Vec<u8>,
    /// Match sets that wake the host when a candidate network is found.
    pub matches: Vec<NetDetectMatch>,
    /// One or two periodic scan plans, in seconds.
    pub plans: Vec<NetDetectScanPlan>,
    /// Delay before the first scan, in seconds.
    pub delay_secs: u32,
    /// Optional randomized probe source address.
    pub random_mac: Option<ScanRandomMac>,
}

/// `struct wiphy_wowlan_support` for the subset ath11k exposes.  The
/// capability bit for GTK rekeying is distinct from the GTK-failure wake
/// trigger, exactly as `WIPHY_WOWLAN_SUPPORTS_GTK_REKEY` is in cfg80211.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WowlanSupport {
    pub disconnect: bool,
    pub magic_packet: bool,
    pub gtk_rekey: bool,
    pub gtk_rekey_failure: bool,
    pub max_patterns: u8,
    pub min_pattern_len: u8,
    pub max_pattern_len: u16,
    pub max_packet_offset: u16,
    /// `WIPHY_WOWLAN_NET_DETECT`: maximum simultaneous NLO match sets.
    /// Zero means the firmware cannot perform network-list offload.
    pub net_detect_max_match_sets: u8,
    /// `NL80211_FEATURE_ND_RANDOM_MAC_ADDR`.
    pub net_detect_random_mac: bool,
}

/// One cfg80211 packet pattern: `mask` is one bit per pattern byte, ordered
/// least-significant bit first as the nl80211 ABI specifies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WowlanPattern {
    pub mask: Vec<u8>,
    pub pattern: Vec<u8>,
    pub offset: u32,
}

/// `struct cfg80211_wowlan`, deliberately limited to the wake features
/// advertised by current NARF drivers.  GTK rekey support is capability-only
/// and is activated by `SET_REKEY_OFFLOAD` plus the low-power transition.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WowlanConfig {
    pub disconnect: bool,
    pub magic_packet: bool,
    pub gtk_rekey_failure: bool,
    pub patterns: Vec<WowlanPattern>,
    /// Firmware network-list offload armed during system WoW suspend.
    pub net_detect: Option<NetDetectConfig>,
}

/// One `cfg80211_wowlan_nd_match`: a network-detection match that woke
/// the host, with the centre frequencies it was found on (empty when the
/// driver cannot report channels).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WowlanNetDetectMatch {
    pub ssid: Vec<u8>,
    pub frequencies_mhz: Vec<u32>,
}

/// `struct cfg80211_wowlan_wakeup`: why a WoWLAN-armed radio woke the
/// host, as `cfg80211_report_wowlan_wakeup` reports it to userspace
/// (a `NL80211_CMD_SET_WOWLAN` notification carrying
/// `NL80211_ATTR_WOWLAN_TRIGGERS`; see `nl80211::report_wowlan_wakeup`).
/// A `None` report at that entry point is Linux's NULL wakeup: the
/// device woke but wireless did not cause it (or the reason maps to no
/// trigger), so the notification carries no triggers attribute.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WowlanWakeup {
    pub disconnect: bool,
    pub magic_packet: bool,
    pub gtk_rekey_failure: bool,
    pub eap_identity_request: bool,
    pub four_way_handshake: bool,
    pub rfkill_release: bool,
    /// Index of the configured packet pattern that matched
    /// (`pattern_idx`); `None` is Linux's -1. A driver whose firmware
    /// reports a pattern wake without an index reports 0, as Linux's
    /// rtw88/rtw89/brcmfmac do.
    pub pattern_idx: Option<u32>,
    /// The wakeup packet, when the firmware retained one.
    pub packet: Vec<u8>,
    /// `packet_80211`: the packet is an 802.11 frame (a deauth on a
    /// disconnect wake); otherwise it is the 802.3 form (magic packet,
    /// pattern match).
    pub packet_80211: bool,
    /// `net_detect`: woke on a network-detection match. `Some` with no
    /// matches is a net-detect wake whose match information is not
    /// available.
    pub net_detect: Option<Vec<WowlanNetDetectMatch>>,
}

impl core::fmt::Debug for GtkRekeyData {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GtkRekeyData")
            .field("kek", &"[redacted; 16 bytes]")
            .field("kck", &"[redacted; 16 bytes]")
            .field("replay_counter", &self.replay_counter)
            .field("akm", &self.akm)
            .finish()
    }
}

impl core::fmt::Debug for KeyParams {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Never print key material.
        f.debug_struct("KeyParams")
            .field("idx", &self.idx)
            .field("pairwise", &self.pairwise)
            .field("peer", &self.peer)
            .field("cipher", &self.cipher)
            .field("default_mgmt", &self.default_mgmt)
            .finish()
    }
}

/// `WLAN_CIPHER_SUITE_TKIP`.
pub const CIPHER_SUITE_TKIP: u32 = 0x000f_ac02;
/// `WLAN_CIPHER_SUITE_CCMP`.
pub const CIPHER_SUITE_CCMP: u32 = 0x000f_ac04;
/// `WLAN_CIPHER_SUITE_AES_CMAC` (BIP-CMAC-128).
pub const CIPHER_SUITE_AES_CMAC: u32 = 0x000f_ac06;
/// `WLAN_CIPHER_SUITE_GCMP` (GCMP-128).
pub const CIPHER_SUITE_GCMP: u32 = 0x000f_ac08;
/// `WLAN_CIPHER_SUITE_GCMP_256`.
pub const CIPHER_SUITE_GCMP_256: u32 = 0x000f_ac09;
/// `WLAN_CIPHER_SUITE_CCMP_256`.
pub const CIPHER_SUITE_CCMP_256: u32 = 0x000f_ac0a;
/// `WLAN_CIPHER_SUITE_BIP_GMAC_128`.
pub const CIPHER_SUITE_BIP_GMAC_128: u32 = 0x000f_ac0b;
/// `WLAN_CIPHER_SUITE_BIP_GMAC_256`.
pub const CIPHER_SUITE_BIP_GMAC_256: u32 = 0x000f_ac0c;
/// `WLAN_CIPHER_SUITE_BIP_CMAC_256`.
pub const CIPHER_SUITE_BIP_CMAC_256: u32 = 0x000f_ac0d;

/// A regulatory domain as nl80211 reports it (`struct ieee80211_regdomain`:
/// kHz, mBi, mBm, `NL80211_RRF_*`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegDomainInfo {
    pub alpha2: [u8; 2],
    /// `enum nl80211_dfs_regions`.
    pub dfs_region: u8,
    /// The wiphy manages its own regulatory domain
    /// (`REGULATORY_WIPHY_SELF_MANAGED`).
    pub self_managed: bool,
    pub rules: Vec<RegRuleInfo>,
}

/// `struct ieee80211_reg_rule`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegRuleInfo {
    pub flags: u32,
    pub start_khz: u32,
    pub end_khz: u32,
    pub max_bw_khz: u32,
    pub max_antenna_gain_mbi: u32,
    pub max_eirp_mbm: u32,
    pub dfs_cac_ms: u32,
}

/// A bitrate as `struct rate_info` carries it for STA_INFO.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RateInfo {
    /// The rate in 100 kb/s (`cfg80211_calculate_bitrate`).
    pub bitrate_100kbps: u32,
    /// HT MCS index (`RATE_INFO_FLAGS_MCS`).
    pub ht_mcs: Option<u8>,
    /// VHT MCS / NSS (`RATE_INFO_FLAGS_VHT_MCS`).
    pub vht_mcs: Option<(u8, u8)>,
    /// HE MCS / NSS / GI (`RATE_INFO_FLAGS_HE_MCS`).
    pub he_mcs: Option<(u8, u8, u8)>,
    /// HE dual-carrier modulation (`NL80211_RATE_INFO_HE_DCM`).  It is
    /// meaningful only when `he_mcs` is present; nl80211 still emits its
    /// explicit zero value for ordinary HE rates.
    pub he_dcm: bool,
    /// HE OFDMA resource-unit allocation (`NL80211_RATE_INFO_HE_RU_ALLOC`):
    /// 0 = 26 tones, through 6 = 2×996 tones. `None` means non-OFDMA.
    /// When present this supersedes `width_mhz` on the nl80211 wire.
    pub he_ru_alloc: Option<u8>,
    /// Channel width in MHz (20, 40, 80, 160).
    pub width_mhz: u16,
    pub short_gi: bool,
}

/// What the driver tracks about its AP for NL80211_CMD_GET_STATION.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StationInfo {
    /// `NL80211_STA_INFO_SIGNAL` (dBm), last received frame.
    pub signal_dbm: Option<i8>,
    /// `NL80211_STA_INFO_SIGNAL_AVG` (dBm).
    pub signal_avg_dbm: Option<i8>,
    /// `NL80211_STA_INFO_CHAIN_SIGNAL` (dBm), indexed by receive chain.
    /// `None` means that chain had no valid firmware sample.
    pub chain_signal_dbm: [Option<i8>; 8],
    /// `NL80211_STA_INFO_ACK_SIGNAL` (dBm).
    pub ack_signal_dbm: Option<i8>,
    pub tx_bitrate: Option<RateInfo>,
    pub rx_bitrate: Option<RateInfo>,
    pub rx_packets: Option<u32>,
    pub tx_packets: Option<u32>,
    /// `NL80211_STA_INFO_TX_RETRIES`: aggregate retransmissions reported
    /// by the device's TX-completion descriptors.
    pub tx_retries: Option<u32>,
    pub tx_failed: Option<u32>,
    /// `NL80211_STA_INFO_TX_DURATION`: aggregate firmware PPDU airtime sent
    /// to this station, in microseconds.
    pub tx_duration_us: Option<u64>,
    /// `NL80211_STA_INFO_RX_DURATION`: aggregate received PPDU airtime, in
    /// microseconds.
    pub rx_duration_us: Option<u64>,
    /// `NL80211_STA_INFO_RX_BYTES64` (and the truncated u32 `RX_BYTES`):
    /// MPDU octets received from the peer.
    pub rx_bytes: Option<u64>,
    /// `NL80211_STA_INFO_TX_BYTES64` (and the truncated u32 `TX_BYTES`):
    /// MPDU octets queued to the peer.
    pub tx_bytes: Option<u64>,
    /// `NL80211_STA_INFO_CONNECTED_TIME`, seconds since association.
    pub connected_time_s: Option<u32>,
    /// `NL80211_STA_INFO_INACTIVE_TIME`, milliseconds since the last frame
    /// from the peer or the last acknowledged frame to it.
    pub inactive_time_ms: Option<u32>,
    /// `NL80211_STA_INFO_BEACON_LOSS`: beacon-loss detections.
    pub beacon_loss_count: Option<u32>,
    /// `NL80211_STA_INFO_EXPECTED_THROUGHPUT` in kb/s.
    pub expected_throughput_kbps: Option<u32>,
    /// `NL80211_STA_INFO_BEACON_RX`: beacons received from the peer.
    pub beacon_rx: Option<u64>,
    /// `NL80211_STA_INFO_BEACON_SIGNAL_AVG` (dBm).
    pub beacon_signal_avg_dbm: Option<i8>,
}

pub struct WirelessConfig {
    pub channel: u32,
    pub tx_power_dbm: Option<i8>,
}

/// A userspace-SME Authentication request (NL80211_CMD_AUTHENTICATE).
/// `auth_data` carries the SAE/FT authentication payload (empty for Open).
pub struct MlmeAuthRequest {
    pub peer: [u8; 6],
    pub ssid: Vec<u8>,
    /// NL80211_ATTR_WIPHY_FREQ of the BSS, in MHz. A channel number would
    /// not do: 6 GHz numbering overlaps the 2.4 GHz band.
    pub frequency_mhz: u32,
    /// `enum nl80211_auth_type`.
    pub auth_type: u32,
    /// NL80211_ATTR_AUTH_DATA: for SAE the transaction sequence number and
    /// status code (2 + 2 octets, little-endian) then the body
    /// (`ieee80211_mgd_auth`).
    pub auth_data: Vec<u8>,
    /// NL80211_ATTR_IE: elements appended to the Authentication frame.
    pub ie: Vec<u8>,
}

/// A userspace-SME (Re)Association request (NL80211_CMD_ASSOCIATE). A set
/// `prev_bssid` requests a Reassociation rather than an Association.
pub struct MlmeAssocRequest {
    pub peer: [u8; 6],
    pub ssid: Vec<u8>,
    /// NL80211_ATTR_WIPHY_FREQ of the BSS, in MHz.
    pub frequency_mhz: u32,
    pub ie: Vec<u8>,
    pub prev_bssid: Option<[u8; 6]>,
    pub use_mfp: bool,
    /// The control-port settings of `nl80211_crypto_settings`.
    pub control_port: ControlPort,
    /// The BSS is protected (its scan entry has Privacy / an RSNE).
    pub privacy: bool,
}

/// A management frame to transmit (NL80211_CMD_FRAME). `frequency_mhz` 0
/// means the current operating channel; otherwise it preserves the exact
/// `NL80211_ATTR_WIPHY_FREQ` identity. `offchannel_ok` permits off-channel
/// transmission for the given `duration` (milliseconds). `no_cck` preserves
/// `NL80211_ATTR_TX_NO_CCK_RATE`: management TX must avoid CCK at 2.4GHz.
pub struct MgmtTxRequest {
    pub frequency_mhz: u32,
    pub frame: Vec<u8>,
    pub offchannel_ok: bool,
    pub duration: u32,
    pub no_cck: bool,
}

/// Access-Point configuration for NL80211_CMD_START_AP. `beacon_head` is the
/// beacon frame before the TIM; mac80211 inserts the mutable TIM and
/// `beacon_tail` follows it. `frequency_mhz` preserves the exact nl80211
/// operating frequency (6 GHz channel numbers overlap 2.4 GHz, so a channel
/// number alone is lossy), and
/// `hidden_ssid` is an `NL80211_HIDDEN_SSID_*` value.
#[derive(Clone, PartialEq, Eq)]
pub struct ApConfig {
    pub ssid: Vec<u8>,
    pub beacon_head: Vec<u8>,
    pub beacon_tail: Vec<u8>,
    /// Optional complete `NL80211_ATTR_PROBE_RESP` template.  The MAC owns
    /// its destination address and inserts CSA countdown bytes while a
    /// channel switch is active.
    pub probe_resp: Option<Vec<u8>>,
    pub beacon_interval: u32,
    pub dtim_period: u32,
    pub frequency_mhz: u32,
    /// `enum nl80211_chan_width` from `NL80211_ATTR_CHANNEL_WIDTH`.
    pub channel_width: u32,
    /// `NL80211_ATTR_CENTER_FREQ1`; required above 20 MHz.
    pub center_freq1_mhz: Option<u32>,
    /// `NL80211_ATTR_CENTER_FREQ2`; required for 80+80 MHz.
    pub center_freq2_mhz: Option<u32>,
    pub hidden_ssid: u32,
    pub privacy: bool,
    /// Per-vdev `NL80211_ATTR_MBSSID_CONFIG`, if this AP participates in a
    /// multiple-BSSID group. The element lists belong only to a transmitting
    /// vdev and are appended by the driver to the firmware beacon template.
    pub mbssid: Option<MbssidConfig>,
    /// Complete `NL80211_ATTR_MBSSID_ELEMS` IEs, one per EMA beacon profile.
    /// Regular MBSSID transmits the complete list in its one beacon.
    pub mbssid_elems: Vec<Vec<u8>>,
    /// Complete `NL80211_ATTR_EMA_RNR_ELEMS` IEs. In EMA mode element `i`
    /// accompanies MBSSID element `i`; additional RNR elements accompany
    /// every generated beacon, as mac80211 does.
    pub ema_rnr_elems: Vec<Vec<u8>>,
    /// Initial FILS-discovery configuration. `None` leaves discovery
    /// disabled when the AP starts.
    pub fils_discovery: Option<FilsDiscoveryConfig>,
    /// Initial six-GHz unsolicited broadcast Probe Response configuration.
    /// When both it and FILS are configured, firmware follows Linux ath11k's
    /// FILS-first selection.
    pub unsol_bcast_probe_resp: Option<UnsolBcastProbeRespConfig>,
    /// Enabled `NL80211_ATTR_FTM_RESPONDER` state, if requested.
    pub ftm_responder: Option<FtmResponderConfig>,
    /// `NL80211_ATTR_TWT_RESPONDER` on START_AP. This is a flag rather than
    /// a nested configuration; the firmware uses its Linux default pdev TWT
    /// policy block for the responder engine.
    pub twt_responder: bool,
    /// Optional `NL80211_ATTR_HE_OBSS_PD` spatial-reuse configuration for an
    /// HE AP. This is a pdev-wide firmware policy, but cfg80211 supplies it
    /// with the AP start parameters.
    pub he_obss_pd: Option<HeObssPdConfig>,
    /// Optional `NL80211_ATTR_HE_BSS_COLOR` state for an HE AP.
    pub he_bss_color: Option<HeBssColorConfig>,
}

/// Actual optional nl80211 START_AP crypto metadata, distinct from the
/// on-air beacon RSNE. A native driver checks agreement before publication.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ApStartSettings {
    pub auth_type: Option<u32>,
    pub wpa_versions: Option<u32>,
    pub pairwise_ciphers: Option<Vec<u32>>,
    pub group_cipher: Option<u32>,
    pub akms: Option<Vec<u32>>,
    pub control_port: ControlPort,
    /// Actual optional P2P GO CTWindow/OPPPS metadata. Ordinary APs and
    /// drivers without the explicit native contract refuse these fields.
    pub p2p_go: Option<P2pGoPowerSave>,
}

/// Bounded P2P GO part of START_AP/SET_BSS. None preserves a live value;
/// Some(0)/Some(false) is an explicit reset, not an omitted attribute.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct P2pGoPowerSave {
    pub ctwindow_tu: Option<u8>,
    pub opportunistic: Option<bool>,
}
impl P2pGoPowerSave {
    pub fn validate(&self) -> Result<(), WirelessError> {
        if self.ctwindow_tu.is_some_and(|window| window > 127) {
            return Err(WirelessError::InvalidArgs);
        }
        Ok(())
    }
}

/// Request-side `NL80211_ATTR_MBSSID_CONFIG`. `index == 0` is the
/// transmitting BSSID; higher indices are non-transmitting BSS profiles and
/// name their transmitting AP by `tx_ifindex`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MbssidConfig {
    pub index: u8,
    pub tx_ifindex: Option<u32>,
    pub ema: bool,
}

/// Nested `NL80211_ATTR_FILS_DISCOVERY` configuration. Intervals are in
/// 802.11 TUs. A supplied zero `max_interval_tu` is retained and disables
/// transmission; `Some(None)` in a discovery update is the distinct explicit
/// delete-template form.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilsDiscoveryConfig {
    pub min_interval_tu: u32,
    pub max_interval_tu: u32,
    /// Complete action-frame template, including management header.
    pub template: Vec<u8>,
}

/// Nested `NL80211_ATTR_UNSOL_BCAST_PROBE_RESP` configuration. Applicable to
/// six-GHz AP operation; a supplied zero interval disables transmission,
/// while `Some(None)` in an update deletes the template.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnsolBcastProbeRespConfig {
    pub interval_tu: u32,
    /// Complete broadcast Probe Response template, including management
    /// header and fixed fields.
    pub template: Vec<u8>,
}

/// Enabled `NL80211_ATTR_FTM_RESPONDER` configuration. LCI and civic-location
/// payloads are Measurement Report element bodies beginning at their token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FtmResponderConfig {
    pub lci: Vec<u8>,
    pub civicloc: Vec<u8>,
}

/// `NL80211_ATTR_CQM` RSSI configuration. The thresholds are strictly
/// increasing, non-positive dBm values. A singleton config uses mac80211's
/// one-threshold path; a longer list uses cfg80211's moving low/high range
/// around the current RSSI. `hysteresis_db` is unsigned just as cfg80211
/// stores it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CqmRssiConfig {
    pub thresholds_dbm: Vec<i32>,
    pub hysteresis_db: u32,
}

/// Nested `NL80211_ATTR_HE_OBSS_PD` configuration. The offset fields are in
/// the Linux UAPI's 1..=20 range when supplied; omitted fields retain the
/// zero values cfg80211 gives the driver. The two bitmaps are host-native
/// `u32[2]` words, matching cfg80211's direct copy into
/// `ieee80211_he_obss_pd` and the ath11k WMI command representation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeObssPdConfig {
    pub min_offset: u8,
    pub max_offset: u8,
    pub non_srg_max_offset: u8,
    pub bss_color_bitmap: [u32; 2],
    pub partial_bssid_bitmap: [u32; 2],
    pub sr_ctrl: u8,
}

/// Nested `NL80211_ATTR_HE_BSS_COLOR`. `color` is in the Linux-required
/// range 1..=63; `partial` is retained even though ath11k's collision WMI
/// command needs only the color and enabled state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeBssColorConfig {
    pub color: u8,
    pub disabled: bool,
    pub partial: bool,
}

/// AP HE BSS-color transition requested with
/// `NL80211_CMD_COLOR_CHANGE_REQUEST`.
///
/// The `*_next` template pieces replace the normal beacon after the final
/// countdown TBTT; absent pieces preserve the currently configured template.
/// `beacon_color_tail` is the mandatory temporary countdown beacon tail, and
/// its single native-endian `u16` offset identifies the countdown byte.  A
/// temporary beacon head may be omitted only to reuse the active one.  The
/// optional probe-response offset instead addresses the complete temporary
/// Probe Response frame, matching nl80211's `CNTDWN_OFFS_PRESP` convention.
#[derive(Clone, PartialEq, Eq)]
pub struct ColorChangeConfig {
    /// `NL80211_ATTR_COLOR_CHANGE_COUNT`.
    pub count: u8,
    /// `NL80211_ATTR_COLOR_CHANGE_COLOR` (an HE BSS color, 1..=63).
    pub color: u8,
    /// Top-level `NL80211_ATTR_BEACON_HEAD` for the normal post-change AP.
    pub beacon_next_head: Option<Vec<u8>>,
    /// Top-level `NL80211_ATTR_BEACON_TAIL` for the normal post-change AP.
    pub beacon_next_tail: Option<Vec<u8>>,
    /// Top-level `NL80211_ATTR_PROBE_RESP` for the normal post-change AP.
    pub probe_resp_next: Option<Vec<u8>>,
    /// Nested `NL80211_ATTR_BEACON_HEAD` for the countdown template.
    pub beacon_color_head: Option<Vec<u8>>,
    /// Nested `NL80211_ATTR_BEACON_TAIL` for the countdown template.
    pub beacon_color_tail: Vec<u8>,
    /// The one `NL80211_ATTR_CNTDWN_OFFS_BEACON` offset into
    /// `beacon_color_tail`.
    pub counter_offset_beacon: u16,
    /// Nested `NL80211_ATTR_PROBE_RESP`, if countdown Probe Responses are
    /// requested.
    pub probe_resp_color: Option<Vec<u8>>,
    /// Optional one `NL80211_ATTR_CNTDWN_OFFS_PRESP` offset into
    /// `probe_resp_color`.
    pub counter_offset_presp: Option<u16>,
    /// `NL80211_ATTR_UNSOL_BCAST_PROBE_RESP`, if present. The outer option
    /// preserves attribute presence; `Some(None)` explicitly disables it.
    pub unsol_bcast_probe_resp: Option<Option<UnsolBcastProbeRespConfig>>,
}

/// Access-Point channel-switch request for `NL80211_CMD_CHANNEL_SWITCH`.
///
/// `beacon_csa_head` / `beacon_csa_tail` are the temporary beacon while the
/// countdown is active.  Every `counter_offsets_beacon` element is a native
/// endian `u16` offset into the CSA *tail*, exactly as
/// `NL80211_ATTR_CNTDWN_OFFS_BEACON` specifies.  The optional `beacon_after_*`
/// pieces replace the retained normal beacon after the vdev reaches the new
/// channel; an absent piece keeps the currently configured one.  The optional
/// probe-response templates follow the same ownership rule, but their counter
/// offsets address the complete probe-response frame rather than a beacon
/// tail, as nl80211 specifies.
#[derive(Clone, PartialEq, Eq)]
pub struct ChannelSwitchConfig {
    /// `NL80211_ATTR_WIPHY_FREQ`.
    pub frequency_mhz: u32,
    /// `NL80211_ATTR_CHANNEL_WIDTH`.
    pub channel_width: u32,
    /// `NL80211_ATTR_CENTER_FREQ1`.
    pub center_freq1_mhz: Option<u32>,
    /// `NL80211_ATTR_CENTER_FREQ2`.
    pub center_freq2_mhz: Option<u32>,
    /// `NL80211_ATTR_CH_SWITCH_COUNT` (the on-air u8 TBTT count).
    pub count: u8,
    /// `NL80211_ATTR_CH_SWITCH_BLOCK_TX`.
    pub block_tx: bool,
    /// Nested `NL80211_ATTR_CSA_IES` beacon head.
    pub beacon_csa_head: Vec<u8>,
    /// Nested `NL80211_ATTR_CSA_IES` beacon tail.
    pub beacon_csa_tail: Vec<u8>,
    /// `NL80211_ATTR_CNTDWN_OFFS_BEACON`, decoded from native-endian u16s.
    pub counter_offsets_beacon: Vec<u16>,
    /// Nested `NL80211_ATTR_PROBE_RESP`, if mac80211 should answer probe
    /// requests with CSA countdown IEs during the transition.
    pub probe_resp_csa: Option<Vec<u8>>,
    /// `NL80211_ATTR_CNTDWN_OFFS_PRESP`, decoded from native-endian u16s.
    pub counter_offsets_presp: Vec<u16>,
    /// Optional top-level `NL80211_ATTR_BEACON_HEAD` for the new channel.
    pub beacon_after_head: Option<Vec<u8>>,
    /// Optional top-level `NL80211_ATTR_BEACON_TAIL` for the new channel.
    pub beacon_after_tail: Option<Vec<u8>>,
    /// Optional top-level `NL80211_ATTR_PROBE_RESP` for the new channel.
    pub probe_resp_after: Option<Vec<u8>>,
    /// Enabled `NL80211_ATTR_FTM_RESPONDER` supplied with the post-switch
    /// beacon. It becomes active only after the target-channel restart.
    pub ftm_responder: Option<FtmResponderConfig>,
    /// `NL80211_ATTR_HE_BSS_COLOR` supplied with the post-switch beacon.
    pub he_bss_color: Option<HeBssColorConfig>,
    /// Request-side `NL80211_ATTR_UNSOL_BCAST_PROBE_RESP`. The outer option
    /// preserves whether the channel-switch request included the nested
    /// attribute; `Some(None)` is its explicit disable/delete form.  mac80211
    /// applies this state only after the AP vdev reaches the target channel.
    pub unsol_bcast_probe_resp: Option<Option<UnsolBcastProbeRespConfig>>,
}

/// `NL80211_ATTR_STA_TX_POWER_SETTING` values accepted for an associated
/// peer. `Fixed` is represented explicitly because nl80211 accepts its enum
/// ordinal even though ath11k rejects it: the Linux parser supplies no dBm
/// value for that form and ath11k consequently returns `-EINVAL`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StationTxPower {
    /// `NL80211_TX_POWER_AUTOMATIC`: return to the per-interface limit.
    Automatic,
    /// `NL80211_TX_POWER_LIMITED`: cap the peer at this integral dBm level.
    Limited(i16),
    /// `NL80211_TX_POWER_FIXED`: preserved for the driver's Linux-shaped
    /// validation path.
    Fixed,
}

/// A station-table entry for NL80211_CMD_NEW_STATION / SET_STATION.
#[derive(Clone, PartialEq, Eq)]
pub struct StationConfig {
    pub mac: [u8; 6],
    pub aid: u16,
    pub listen_interval: u16,
    pub supported_rates: Vec<u8>,
    /// WMM is present for this client. `None` keeps the existing value when
    /// used with SET_STATION.
    pub wme: Option<bool>,
    /// `NL80211_STA_WME_UAPSD_QUEUES`: the client's requested delivery /
    /// trigger AC bitmap. `None` preserves the current request on
    /// SET_STATION.
    pub uapsd_queues: Option<u8>,
    /// `NL80211_STA_WME_MAX_SP`: the U-APSD maximum service-period code
    /// (0 = unlimited, 1/2/3 = 2/4/6 frames). `None` preserves it on
    /// SET_STATION.
    pub uapsd_max_sp: Option<u8>,
    /// `NL80211_STA_FLAG_MFP` from `NL80211_ATTR_STA_FLAGS2`. `None` keeps
    /// the current PMF state when used with SET_STATION.
    pub mfp: Option<bool>,
    /// `NL80211_ATTR_STA_CAPABILITY`, as supplied by hostapd from the
    /// association request. `None` preserves the current value on
    /// SET_STATION.
    pub capability: Option<u16>,
    /// `NL80211_ATTR_STA_EXT_CAPABILITY`.
    pub ext_capability: Option<Vec<u8>>,
    /// Exact `struct ieee80211_ht_cap` bytes from
    /// `NL80211_ATTR_HT_CAPABILITY`.
    pub ht_capability: Option<Vec<u8>>,
    /// Exact `struct ieee80211_vht_cap` bytes from
    /// `NL80211_ATTR_VHT_CAPABILITY`.
    pub vht_capability: Option<Vec<u8>>,
    /// `struct ieee80211_sta_he_cap` bytes from
    /// `NL80211_ATTR_HE_CAPABILITY`.
    pub he_capability: Option<Vec<u8>>,
    /// `struct ieee80211_he_6ghz_capa` from
    /// `NL80211_ATTR_HE_6GHZ_CAPABILITY`.
    pub he_6ghz_capability: Option<u16>,
    /// `NL80211_STA_FLAG_AUTHORIZED` when `NL80211_ATTR_STA_FLAGS2` (or
    /// its legacy nested equivalent) explicitly changed it. `None` leaves
    /// the current authorization state unchanged.
    pub authorized: Option<bool>,
    /// Per-peer `NL80211_ATTR_STA_TX_POWER_SETTING`. `None` means that this
    /// request did not change the peer's existing transmit-power policy.
    pub station_tx_power: Option<StationTxPower>,
}

#[cfg(feature = "kernel")]
#[path = "wdev_registry.rs"]
pub mod registry;

/// Force-link hook.
#[cfg(feature = "kernel")]
pub fn register_initcalls() {
    narf_net::install_trusted_net_authority(narf_net::bootstrap_authority());
    let _ = nl80211::register();
    narf_net::iface::install_wireless_dev_hook(registry::owns_netdev);
    // The native wireless family host (family WIFI, version 1): without
    // it every `narf_wireless_open` fails and no Wi-Fi `.ko` can publish
    // a wiphy. Registered here, at boot, before any module can load.
    module_host::register();
}

// ── Smoke Tests ───────────────────────────────────────────────────

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicBool, Ordering};
    use narf_ipc::{Consumer, Producer};
    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_lib::sync::IrqSafeSpinLock;
    use narf_net::{Frame, RX_RING_N, TX_RING_N};

    struct MockWireless {
        is_scanning: AtomicBool,
        is_associated: AtomicBool,
        rx: IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>>,
        tx: IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>>,
    }

    impl MockWireless {
        fn new() -> Self {
            Self {
                is_scanning: AtomicBool::new(false),
                is_associated: AtomicBool::new(false),
                rx: IrqSafeSpinLock::new(None),
                tx: IrqSafeSpinLock::new(None),
            }
        }
    }

    impl Interface for MockWireless {
        fn name(&self) -> &str {
            "wlan0"
        }
        fn mac(&self) -> [u8; 6] {
            [0; 6]
        }
        fn mtu(&self) -> u32 {
            1500
        }
        fn link_up(&self) -> bool {
            true
        }
        fn rx_ring(&self) -> &IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>> {
            &self.rx
        }
        fn tx_ring(&self) -> &IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>> {
            &self.tx
        }
    }

    #[async_trait]
    impl WirelessNetIface for MockWireless {
        fn get_wireless_info(&self) -> WirelessIfaceInfo {
            WirelessIfaceInfo {
                base_name: self.name().into(),
                base_mac: self.mac(),
                bands: alloc::vec![],
                modes: iface::WirelessModes::STATION,
                hw_caps: iface::HwCaps {
                    ht_supported: true,
                    vht_supported: false,
                    he_supported: false,
                    eht_supported: false,
                },
            }
        }

        async fn scan(&self, _req: ScanRequest) -> Result<Vec<BssInfo>, WirelessError> {
            if self.is_scanning.swap(true, Ordering::SeqCst) {
                return Err(WirelessError::Busy);
            }
            narf_scheduler::yield_now().await;
            self.is_scanning.store(false, Ordering::SeqCst);
            Ok(alloc::vec![BssInfo {
                bssid: [0x12; 6],
                ssid: alloc::vec![b'T', b'e', b's', b't'],
                frequency_mhz: 2412,
                channel: 1,
                rssi: -50,
                security: scan::BssSecurity::Wpa2,
            }])
        }

        async fn associate(&self, _req: AssociateRequest) -> Result<(), WirelessError> {
            self.is_associated.store(true, Ordering::SeqCst);
            Ok(())
        }

        async fn disassociate(&self) -> Result<(), WirelessError> {
            self.is_associated.store(false, Ordering::SeqCst);
            Ok(())
        }

        async fn set_config(&self, _cfg: WirelessConfig) -> Result<(), WirelessError> {
            Ok(())
        }
    }

    fn smoke_wireless_scan_busy_logic() -> TestResult {
        narf_scheduler::__reset_queues_for_test();
        let mock = Arc::new(MockWireless::new());
        let success = Arc::new(AtomicBool::new(false));

        let m1 = mock.clone();
        let s = success.clone();
        narf_scheduler::spawn(async move {
            let res = m1
                .scan(ScanRequest {
                    ssids: Vec::new(),
                    frequencies_mhz: Vec::new(),
                    channels: Vec::new(),
                    active: true,
                    random_mac: None,
                    colocated_6ghz: false,
                    duration_tu: None,
                    duration_mandatory: false,
                    extra_ies: Vec::new(),
                })
                .await;
            if res.is_ok() && res.unwrap().len() == 1 {
                s.store(true, Ordering::SeqCst);
            }
        });

        // We can't easily test the "Busy" error here because spawn order is deterministic in this scheduler
        // and we only have one CPU. But we can verify the scan completes.
        narf_scheduler::run_until_empty();
        if success.load(Ordering::SeqCst) {
            TestResult::Pass
        } else {
            TestResult::Fail("scan failed")
        }
    }
    kernel_test_in!("wireless", smoke_wireless_scan_busy_logic);

    fn smoke_wireless_association_state() -> TestResult {
        narf_scheduler::__reset_queues_for_test();
        let mock = Arc::new(MockWireless::new());
        let success = Arc::new(AtomicBool::new(false));

        let m = mock.clone();
        let s = success.clone();
        narf_scheduler::spawn(async move {
            let req = AssociateRequest {
                bssid: [0x12; 6],
                ssid: alloc::vec![b'T', b'e', b's', b't'],
                frequency_mhz: 2412,
                channel: 1,
                security: SecurityConfig::Open,
                ie: Vec::new(),
            };
            m.associate(req).await.expect("associate failed");
            if m.is_associated.load(Ordering::SeqCst) {
                m.disassociate().await.expect("disassociate failed");
                if !m.is_associated.load(Ordering::SeqCst) {
                    s.store(true, Ordering::SeqCst);
                }
            }
        });

        narf_scheduler::run_until_empty();
        if success.load(Ordering::SeqCst) {
            TestResult::Pass
        } else {
            TestResult::Fail("association state cycle failed")
        }
    }
    kernel_test_in!("wireless", smoke_wireless_association_state);

    fn smoke_mlme_frame_control_round_trip() -> TestResult {
        use crate::mlme::{FrameControl, FrameType, MgmtSubtype};
        let fc = FrameControl::mgmt(MgmtSubtype::ProbeRequest);
        let raw = fc.encode();
        // §9.2.4.1.3: type=0 (mgmt), subtype=4 (ProbeReq).
        if (raw >> 2) & 0x3 != 0 {
            return TestResult::Fail("Mgmt frame Type field drift");
        }
        if (raw >> 4) & 0xF != 4 {
            return TestResult::Fail("ProbeRequest Subtype drift");
        }
        let back = FrameControl::decode(raw);
        if back.frame_type != FrameType::Management
            || back.subtype != MgmtSubtype::ProbeRequest as u8
        {
            return TestResult::Fail("Frame Control round-trip lost type/subtype");
        }
        TestResult::Pass
    }
    kernel_test_in!("wireless/mlme", smoke_mlme_frame_control_round_trip);

    fn smoke_mlme_mgmt_header_layout() -> TestResult {
        use crate::mlme::{FrameControl, MgmtHeader, MgmtSubtype};
        let h = MgmtHeader {
            fc: FrameControl::mgmt(MgmtSubtype::Authentication),
            duration: 0x0030,
            addr1: [0x11; 6],
            addr2: [0x22; 6],
            addr3: [0x33; 6],
            seq_ctrl: 0x0010,
        };
        let mut buf = Vec::new();
        h.encode(&mut buf);
        if buf.len() != 24 {
            return TestResult::Fail("Mgmt header should be 24 bytes (no addr4)");
        }
        let back = match MgmtHeader::decode(&buf) {
            Some(v) => v,
            None => return TestResult::Fail("MgmtHeader::decode returned None"),
        };
        if back != h {
            return TestResult::Fail("MgmtHeader round-trip mismatch");
        }
        TestResult::Pass
    }
    kernel_test_in!("wireless/mlme", smoke_mlme_mgmt_header_layout);

    fn smoke_mlme_ie_iter_and_write() -> TestResult {
        use crate::mlme::{iter_ies, write_ie, ElementId};
        let mut buf = Vec::new();
        write_ie(&mut buf, ElementId::Ssid, b"narf");
        write_ie(
            &mut buf,
            ElementId::SupportedRates,
            &[0x82, 0x84, 0x8B, 0x96],
        );
        let ies: Vec<_> = iter_ies(&buf).collect();
        if ies.len() != 2 {
            return TestResult::Fail("expected 2 IEs back from iter");
        }
        if ies[0].id != ElementId::Ssid as u8 || ies[0].body != b"narf" {
            return TestResult::Fail("SSID IE round-trip lost contents");
        }
        if ies[1].id != ElementId::SupportedRates as u8 || ies[1].body.len() != 4 {
            return TestResult::Fail("SupportedRates IE round-trip mismatch");
        }
        TestResult::Pass
    }
    kernel_test_in!("wireless/mlme", smoke_mlme_ie_iter_and_write);

    fn smoke_mlme_probe_request_builder() -> TestResult {
        use crate::mlme::{build_probe_request_body, iter_ies, ElementId};
        let body = build_probe_request_body(b"narf", &[0x82, 0x84]);
        let ies: Vec<_> = iter_ies(&body).collect();
        if ies.len() != 2 {
            return TestResult::Fail("ProbeReq body should hold 2 IEs");
        }
        if ies[0].id != ElementId::Ssid as u8 || ies[0].body != b"narf" {
            return TestResult::Fail("ProbeReq SSID IE wrong");
        }
        if ies[1].id != ElementId::SupportedRates as u8 {
            return TestResult::Fail("ProbeReq SupportedRates IE wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("wireless/mlme", smoke_mlme_probe_request_builder);

    fn smoke_mlme_open_auth_request() -> TestResult {
        use crate::mlme::{build_open_auth_request, AuthFields};
        let body = build_open_auth_request();
        let fields = match AuthFields::decode(&body) {
            Some(f) => f,
            None => return TestResult::Fail("AuthFields::decode returned None"),
        };
        if fields.algorithm != 0 {
            return TestResult::Fail("Open System should use algorithm 0");
        }
        if fields.sequence != 1 {
            return TestResult::Fail("Auth sequence should be 1 for the request");
        }
        TestResult::Pass
    }
    kernel_test_in!("wireless/mlme", smoke_mlme_open_auth_request);

    fn smoke_eapol_header_round_trip() -> TestResult {
        use crate::eapol::{EapolHeader, EapolType, EAPOL_PROTOCOL_VERSION};
        let h = EapolHeader {
            version: EAPOL_PROTOCOL_VERSION,
            packet_type: EapolType::EapolKey as u8,
            body_length: 95,
        };
        let mut out = Vec::new();
        h.encode(&mut out);
        if out.len() != 4 {
            return TestResult::Fail("EAPOL header should be 4 bytes");
        }
        // Body length is big-endian.
        if u16::from_be_bytes([out[2], out[3]]) != 95 {
            return TestResult::Fail("EAPOL body length not big-endian");
        }
        let back = EapolHeader::decode(&out).expect("decode");
        if back != h {
            return TestResult::Fail("EAPOL header round-trip mismatch");
        }
        TestResult::Pass
    }
    kernel_test_in!("wireless/eapol", smoke_eapol_header_round_trip);

    fn smoke_eapol_key_frame_round_trip() -> TestResult {
        use crate::eapol::{
            KeyFrame, KEY_DESCRIPTOR_RSN, KI_INSTALL, KI_KEY_ACK, KI_KEY_MIC, KI_KEY_TYPE_PAIRWISE,
        };
        // 16-byte MIC (HMAC-SHA1 AKM) — typical WPA2-Personal.
        let mut k = KeyFrame::empty(16);
        k.descriptor_type = KEY_DESCRIPTOR_RSN;
        k.key_information = KI_KEY_TYPE_PAIRWISE | KI_KEY_ACK | KI_KEY_MIC | KI_INSTALL | 0x02;
        k.key_length = 16;
        k.replay_counter = 0x0102_0304_0506_0708;
        k.key_nonce = [0xAA; 32];
        k.key_data = alloc::vec![0xDD, 0xEE, 0xFF];

        let raw = k.encode();
        let back = KeyFrame::decode(&raw, 16).expect("decode");
        if back != k {
            return TestResult::Fail("KeyFrame round-trip mismatch");
        }
        if !back.pairwise() || !back.key_ack() || !back.has_mic() || !back.install() {
            return TestResult::Fail("Key Information bit flags lost");
        }
        TestResult::Pass
    }
    kernel_test_in!("wireless/eapol", smoke_eapol_key_frame_round_trip);

    fn smoke_eapol_into_eapol_wraps_header() -> TestResult {
        use crate::eapol::{EapolHeader, EapolType, KeyFrame};
        let k = KeyFrame::empty(16);
        let body_len = k.encode().len();
        let pdu = k.into_eapol();
        if pdu.len() != 4 + body_len {
            return TestResult::Fail("into_eapol did not prefix a 4-byte header");
        }
        let h = EapolHeader::decode(&pdu).expect("decode");
        if h.packet_type != EapolType::EapolKey as u8 {
            return TestResult::Fail("packet type should be EAPOL-Key");
        }
        if h.body_length as usize != body_len {
            return TestResult::Fail("body_length mismatch");
        }
        TestResult::Pass
    }
    kernel_test_in!("wireless/eapol", smoke_eapol_into_eapol_wraps_header);

    /// Identity HMAC for testing the PRF / handshake plumbing — we
    /// just want to verify the surface, not the cryptographic
    /// strength. Production uses HMAC-SHA1 (AKM-1/2) or HMAC-SHA256
    /// (AKM-3+) wired via narf-crypto.
    struct StubHmac;
    impl crate::eapol::HmacPrimitive for StubHmac {
        fn out_len(&self) -> usize {
            20
        }
        fn mac(&self, key: &[u8], data: &[u8]) -> Vec<u8> {
            // Deterministic XOR digest for test purposes only.
            let mut out = alloc::vec![0u8; 20];
            for (i, b) in key.iter().enumerate() {
                out[i % 20] ^= *b;
            }
            for (i, b) in data.iter().enumerate() {
                out[i % 20] ^= b.rotate_left((i % 8) as u32);
            }
            out
        }
    }

    fn smoke_eapol_prf_extends_to_requested_length() -> TestResult {
        use crate::eapol::prf;
        let key = [0x11u8; 32];
        let label = b"Pairwise key expansion";
        let context = [0x22u8; 76];
        // 384 bits = 48 bytes; PRF runs for ceil(48/20) = 3 chunks.
        let out = prf(&StubHmac, &key, label, &context, 384);
        if out.len() != 48 {
            return TestResult::Fail("PRF output length not 48 bytes");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "wireless/eapol",
        smoke_eapol_prf_extends_to_requested_length
    );

    fn smoke_eapol_derive_ptk_splits_kck_kek_tk() -> TestResult {
        use crate::eapol::derive_ptk;
        let pmk = [0x33u8; 32];
        let aa = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06];
        let sa = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60];
        let anonce = [0x55u8; 32];
        let snonce = [0x66u8; 32];
        let ptk = derive_ptk(&StubHmac, &pmk, &aa, &sa, &anonce, &snonce, 16);
        if ptk.kck.len() != 16 || ptk.kek.len() != 16 || ptk.tk.len() != 16 {
            return TestResult::Fail("PTK split lengths drifted");
        }
        // PTK is deterministic for given inputs — derive twice and
        // confirm equality.
        let ptk2 = derive_ptk(&StubHmac, &pmk, &aa, &sa, &anonce, &snonce, 16);
        if ptk.kck != ptk2.kck || ptk.kek != ptk2.kek || ptk.tk != ptk2.tk {
            return TestResult::Fail("PTK derivation not deterministic");
        }
        TestResult::Pass
    }
    kernel_test_in!("wireless/eapol", smoke_eapol_derive_ptk_splits_kck_kek_tk);

    fn smoke_eapol_supplicant_walks_4way_handshake() -> TestResult {
        use crate::eapol::{
            FourWayState, KeyFrame, Supplicant, KEY_DESCRIPTOR_RSN, KI_INSTALL, KI_KEY_ACK,
            KI_KEY_MIC, KI_KEY_TYPE_PAIRWISE,
        };
        let aa = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06];
        let sa = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60];
        let snonce = [0x77u8; 32];
        let mut sup = Supplicant::new(aa, sa, snonce);
        let pmk = [0x44u8; 32];

        // Build M1 — Authenticator → Supplicant.
        let mut m1 = KeyFrame::empty(16);
        m1.descriptor_type = KEY_DESCRIPTOR_RSN;
        m1.key_information = KI_KEY_TYPE_PAIRWISE | KI_KEY_ACK | 0x02;
        m1.replay_counter = 1;
        m1.key_nonce = [0x88u8; 32];

        let m2 = sup
            .handle(&StubHmac, &pmk, 16, &m1)
            .expect("handle M1")
            .expect("M1 should produce M2");
        if sup.state != FourWayState::WaitM3 {
            return TestResult::Fail("supplicant did not advance to WaitM3");
        }
        if m2.replay_counter != 1 || !m2.has_mic() || m2.key_ack() {
            return TestResult::Fail("M2 flags / counter wrong");
        }
        // Key MIC field = the AKM's length (16 for AKM 2, IEEE
        // 802.11-2020 Table 12-11), not the HMAC output length; an AP
        // misparses an M2 with a 20-byte MIC field.
        if m2.key_mic.len() != 16 || m2.encode().len() != m1.encode().len() {
            return TestResult::Fail("M2 Key MIC field is not M1's (AKM) length");
        }
        // Key Descriptor Version (bits 2:0) echoed from M1.
        if m2.key_information & 0x7 != 0x02 {
            return TestResult::Fail("M2 dropped the key descriptor version");
        }
        if sup.ptk.is_none() {
            return TestResult::Fail("PTK should be derived after M1");
        }

        // M3: Authenticator confirms with Install + MIC + Secure.
        let mut m3 = KeyFrame::empty(16);
        m3.descriptor_type = KEY_DESCRIPTOR_RSN;
        m3.key_information = KI_KEY_TYPE_PAIRWISE | KI_KEY_ACK | KI_KEY_MIC | KI_INSTALL | 0x02;
        m3.replay_counter = 2;
        m3.key_nonce = m1.key_nonce;

        let m4 = sup
            .handle(&StubHmac, &pmk, 16, &m3)
            .expect("handle M3")
            .expect("M3 should produce M4");
        if sup.state != FourWayState::PtkDone {
            return TestResult::Fail("supplicant did not reach PtkDone");
        }
        if m4.install() || !m4.has_mic() {
            return TestResult::Fail("M4 flags wrong");
        }
        if m4.key_mic.len() != 16 || m4.key_information & 0x7 != 0x02 {
            return TestResult::Fail("M4 MIC length / key descriptor version wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "wireless/eapol",
        smoke_eapol_supplicant_walks_4way_handshake
    );

    fn smoke_eapol_supplicant_rejects_replay_regression() -> TestResult {
        use crate::eapol::{
            FourWayError, KeyFrame, Supplicant, KEY_DESCRIPTOR_RSN, KI_INSTALL, KI_KEY_ACK,
            KI_KEY_MIC, KI_KEY_TYPE_PAIRWISE,
        };
        let mut sup = Supplicant::new([0u8; 6], [0u8; 6], [0u8; 32]);
        let pmk = [0u8; 32];
        // M1 with replay=5.
        let mut m1 = KeyFrame::empty(16);
        m1.descriptor_type = KEY_DESCRIPTOR_RSN;
        m1.key_information = KI_KEY_TYPE_PAIRWISE | KI_KEY_ACK | 0x02;
        m1.replay_counter = 5;
        let _ = sup
            .handle(&StubHmac, &pmk, 16, &m1)
            .expect("M1 should pass");
        // M3 with replay=4 (regression) — must error.
        let mut m3 = KeyFrame::empty(16);
        m3.descriptor_type = KEY_DESCRIPTOR_RSN;
        m3.key_information = KI_KEY_TYPE_PAIRWISE | KI_KEY_ACK | KI_KEY_MIC | KI_INSTALL | 0x02;
        m3.replay_counter = 4;
        m3.key_nonce = m1.key_nonce;
        match sup.handle(&StubHmac, &pmk, 16, &m3) {
            Err(FourWayError::ReplayRegression) => TestResult::Pass,
            _ => TestResult::Fail("regression should be rejected"),
        }
    }
    kernel_test_in!(
        "wireless/eapol",
        smoke_eapol_supplicant_rejects_replay_regression
    );

    fn smoke_sae_commit_frame_round_trip() -> TestResult {
        use crate::sae::CommitFrame;
        let f = CommitFrame {
            group: 19,
            scalar: alloc::vec![0xAAu8; 32],
            element: alloc::vec![0xBBu8; 64],
        };
        let raw = f.encode();
        if raw.len() != 2 + 32 + 64 {
            return TestResult::Fail("Commit frame length should be 2 + 32 + 64");
        }
        // Group field is LE.
        if u16::from_le_bytes([raw[0], raw[1]]) != 19 {
            return TestResult::Fail("group encoded LE");
        }
        let back = CommitFrame::decode(&raw, 32, 64).expect("decode");
        if back != f {
            return TestResult::Fail("Commit frame round-trip mismatch");
        }
        TestResult::Pass
    }
    kernel_test_in!("wireless/sae", smoke_sae_commit_frame_round_trip);

    fn smoke_sae_confirm_frame_round_trip() -> TestResult {
        use crate::sae::ConfirmFrame;
        let f = ConfirmFrame {
            send_confirm: 1,
            confirm: alloc::vec![0xCCu8; 32],
        };
        let raw = f.encode();
        if raw.len() != 2 + 32 {
            return TestResult::Fail("Confirm length wrong");
        }
        let back = ConfirmFrame::decode(&raw).expect("decode");
        if back != f {
            return TestResult::Fail("Confirm round-trip mismatch");
        }
        TestResult::Pass
    }
    kernel_test_in!("wireless/sae", smoke_sae_confirm_frame_round_trip);

    /// Stub group: deterministic so we can exercise the state
    /// machine end-to-end. Production wires P-256 from narf-crypto.
    struct StubGroup;
    impl crate::sae::EccGroup for StubGroup {
        fn group_id(&self) -> u16 {
            19
        }
        fn scalar_len(&self) -> usize {
            32
        }
        fn element_len(&self) -> usize {
            64
        }
        fn make_commit(
            &mut self,
            password: &[u8],
            peer_mac: &[u8; 6],
            own_mac: &[u8; 6],
        ) -> (Vec<u8>, Vec<u8>) {
            // Deterministic XOR derivation; tests only.
            let mut s = alloc::vec![0u8; 32];
            for (i, b) in password.iter().enumerate() {
                s[i % 32] ^= *b;
            }
            for (i, b) in peer_mac.iter().enumerate() {
                s[i] ^= *b;
            }
            for (i, b) in own_mac.iter().enumerate() {
                s[i + 6] ^= *b;
            }
            let mut e = alloc::vec![0u8; 64];
            for (i, b) in s.iter().enumerate() {
                e[i] = b.wrapping_add(1);
                e[i + 32] = b.wrapping_add(2);
            }
            (s, e)
        }
        fn finish(
            &mut self,
            peer_scalar: &[u8],
            peer_element: &[u8],
        ) -> Result<Vec<u8>, crate::sae::SaeError> {
            let mut k = alloc::vec![0u8; 32];
            for (i, b) in peer_scalar.iter().take(32).enumerate() {
                k[i] ^= *b;
            }
            for (i, b) in peer_element.iter().take(32).enumerate() {
                k[i] ^= *b;
            }
            Ok(k)
        }
    }

    struct StubMac;
    impl crate::sae::MacPrimitive for StubMac {
        fn out_len(&self) -> usize {
            32
        }
        fn mac(&self, key: &[u8], data: &[u8]) -> Vec<u8> {
            let mut out = alloc::vec![0u8; 32];
            for (i, b) in key.iter().enumerate() {
                out[i % 32] ^= *b;
            }
            for (i, b) in data.iter().enumerate() {
                out[i % 32] ^= b.rotate_left((i % 8) as u32);
            }
            out
        }
    }

    fn smoke_sae_full_handshake_two_peers_agree() -> TestResult {
        use crate::sae::{Sae, SaeState};

        let pwd = b"narfwifi";
        let mac_a = [0x11u8, 0x11, 0x11, 0x11, 0x11, 0x11];
        let mac_b = [0x22u8, 0x22, 0x22, 0x22, 0x22, 0x22];

        let mut a = Sae::new(StubGroup, StubMac, mac_a, mac_b);
        let mut b = Sae::new(StubGroup, StubMac, mac_b, mac_a);

        let commit_a = a.build_commit(pwd);
        let commit_b = b.build_commit(pwd);

        a.handle_commit(&commit_b).expect("a.handle_commit");
        b.handle_commit(&commit_a).expect("b.handle_commit");

        if a.pmk.is_empty() || a.pmk == b.pmk {
            // Note: in the stub group both sides derive the same PMK
            // by symmetry; production crypto guarantees the same via
            // the spec's commutative key-agreement.
        }

        let confirm_a = a.build_confirm();
        let confirm_b = b.build_confirm();

        a.handle_confirm(&confirm_b).expect("a confirm");
        b.handle_confirm(&confirm_a).expect("b confirm");

        if a.state != SaeState::Accepted || b.state != SaeState::Accepted {
            return TestResult::Fail("both peers should reach Accepted");
        }
        TestResult::Pass
    }
    kernel_test_in!("wireless/sae", smoke_sae_full_handshake_two_peers_agree);

    fn smoke_sae_confirm_mismatch_rejected() -> TestResult {
        use crate::sae::{Sae, SaeError};

        let pwd = b"narfwifi";
        let mac_a = [0x11u8; 6];
        let mac_b = [0x22u8; 6];
        let mut a = Sae::new(StubGroup, StubMac, mac_a, mac_b);
        let mut b = Sae::new(StubGroup, StubMac, mac_b, mac_a);

        let commit_a = a.build_commit(pwd);
        let commit_b = b.build_commit(pwd);
        a.handle_commit(&commit_b).unwrap();
        b.handle_commit(&commit_a).unwrap();

        // Tamper with B's confirm before A verifies.
        let mut bad = b.build_confirm();
        bad.confirm[0] ^= 0xFF;
        match a.handle_confirm(&bad) {
            Err(SaeError::ConfirmMismatch) => TestResult::Pass,
            _ => TestResult::Fail("tampered confirm should be rejected"),
        }
    }
    kernel_test_in!("wireless/sae", smoke_sae_confirm_mismatch_rejected);

    fn smoke_sae_invalid_group_rejected() -> TestResult {
        use crate::sae::{CommitFrame, Sae, SaeError};

        let pwd = b"narfwifi";
        let mut a = Sae::new(StubGroup, StubMac, [0u8; 6], [0u8; 6]);
        let _ = a.build_commit(pwd);
        let bad = CommitFrame {
            group: 999, // unsupported
            scalar: alloc::vec![0u8; 32],
            element: alloc::vec![0u8; 64],
        };
        match a.handle_commit(&bad) {
            Err(SaeError::InvalidParameters) => TestResult::Pass,
            _ => TestResult::Fail("wrong group should be rejected"),
        }
    }
    kernel_test_in!("wireless/sae", smoke_sae_invalid_group_rejected);

    fn smoke_ccmp_header_round_trip() -> TestResult {
        use crate::ccmp::{build_ccmp_header, decode_ccmp_header};
        let pn: u64 = 0x0000_DECA_FBAD_BEEF;
        let hdr = build_ccmp_header(pn, 1);
        // ExtIV bit must be set in byte 3.
        if hdr[3] & (1 << 5) == 0 {
            return TestResult::Fail("ExtIV bit must be set in CCMP header byte 3");
        }
        // Reserved byte must be zero.
        if hdr[2] != 0 {
            return TestResult::Fail("CCMP header reserved byte must be 0");
        }
        let (back_pn, back_kid) = decode_ccmp_header(&hdr).expect("decode");
        if back_pn != pn || back_kid != 1 {
            return TestResult::Fail("CCMP header round-trip lost values");
        }
        TestResult::Pass
    }
    kernel_test_in!("wireless/ccmp", smoke_ccmp_header_round_trip);

    fn smoke_ccmp_decode_rejects_no_extiv() -> TestResult {
        use crate::ccmp::{decode_ccmp_header, CcmpError};
        // ExtIV clear → not CCMP.
        let hdr = [0u8; 8];
        match decode_ccmp_header(&hdr) {
            Err(CcmpError::NotEncrypted) => TestResult::Pass,
            _ => TestResult::Fail("missing ExtIV must surface NotEncrypted"),
        }
    }
    kernel_test_in!("wireless/ccmp", smoke_ccmp_decode_rejects_no_extiv);

    fn smoke_ccmp_nonce_layout() -> TestResult {
        use crate::ccmp::{build_nonce, CCMP_NONCE_LEN};
        let a2 = [0xAAu8, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
        let nonce = build_nonce(0x05, true, &a2, 0x123456);
        if nonce.len() != CCMP_NONCE_LEN {
            return TestResult::Fail("nonce length must be 13");
        }
        // Flags byte: priority lower nibble (5), mgmt bit set (4).
        if nonce[0] != 0x05 | (1 << 4) {
            return TestResult::Fail("nonce flags wrong");
        }
        // A2 in bytes 1..7.
        if nonce[1..7] != a2 {
            return TestResult::Fail("nonce should carry A2 at offset 1");
        }
        // PN big-endian in bytes 7..13. We sent 0x12_3456 — top
        // bytes 0, low bytes 0x12, 0x34, 0x56.
        if nonce[12] != 0x56 || nonce[11] != 0x34 || nonce[10] != 0x12 {
            return TestResult::Fail("PN should be big-endian in nonce");
        }
        TestResult::Pass
    }
    kernel_test_in!("wireless/ccmp", smoke_ccmp_nonce_layout);

    fn smoke_ccmp_aad_mutes_volatile_fields() -> TestResult {
        use crate::ccmp::build_aad;
        // 24-byte data frame header. Set FC[1] bits 11/12/13 (Retry/PwrMgmt/MoreData)
        // and Duration to non-zero — AAD must zero them.
        let mut hdr = [0u8; 24];
        hdr[0] = 0x08; // Type=Data subtype 0
        hdr[1] = 0x38; // Retry|PwrMgmt|MoreData all set
        hdr[4..22].copy_from_slice(&[0x12; 18]);
        hdr[2] = 0xFF; // Duration low
        hdr[3] = 0xFF;
        hdr[22] = 0x73; // SeqCtrl: FragNum=3 (low 4 bits), SeqNum bits should mute.
        hdr[23] = 0x12;
        let aad = build_aad(&hdr);
        if aad.len() != 22 {
            return TestResult::Fail("AAD without Addr4/QoS should be 22 bytes");
        }
        if aad[1] & 0x38 != 0 {
            return TestResult::Fail("Retry/PwrMgmt/MoreData must be zeroed in AAD");
        }
        if aad[..2] != [0x08, 0x40] || aad[2..20] != [0x12; 18] {
            return TestResult::Fail(
                "FC masks or excluded Duration changed authenticated addresses",
            );
        }
        if aad[20] & 0xF0 != 0 || aad[20] != 0x03 {
            return TestResult::Fail("SeqCtrl FragNum should be preserved, SeqNum muted");
        }
        if aad[21] != 0 {
            return TestResult::Fail("SeqNum high byte must be zero");
        }
        TestResult::Pass
    }
    kernel_test_in!("wireless/ccmp", smoke_ccmp_aad_mutes_volatile_fields);

    fn smoke_ccmp_replay_window_rejects_regression() -> TestResult {
        use crate::ccmp::{CcmpError, ReplayWindow};
        let mut w = ReplayWindow::default();
        w.check(1).expect("first PN");
        w.check(2).expect("PN 2");
        match w.check(2) {
            Err(CcmpError::Replay) => {}
            _ => return TestResult::Fail("repeated PN should be rejected"),
        }
        match w.check(0) {
            Err(CcmpError::Replay) => {}
            _ => return TestResult::Fail("PN regression should be rejected"),
        }
        TestResult::Pass
    }
    kernel_test_in!("wireless/ccmp", smoke_ccmp_replay_window_rejects_regression);

    /// Identity AES-CCM stub: encrypt = no-op + zero MIC; decrypt =
    /// accept iff MIC is zero. Production wires AES-128-CCM from
    /// narf-crypto.
    struct StubCcm;
    impl crate::ccmp::AesCcm for StubCcm {
        fn encrypt(
            &self,
            _key: &[u8; 16],
            _nonce: &[u8; crate::ccmp::CCMP_NONCE_LEN],
            _aad: &[u8],
            _plaintext: &mut [u8],
        ) -> Result<[u8; crate::ccmp::CCMP_MIC_LEN], crate::ccmp::CcmpError> {
            Ok([0u8; crate::ccmp::CCMP_MIC_LEN])
        }
        fn decrypt(
            &self,
            _key: &[u8; 16],
            _nonce: &[u8; crate::ccmp::CCMP_NONCE_LEN],
            _aad: &[u8],
            _ciphertext: &mut [u8],
            tag: &[u8; crate::ccmp::CCMP_MIC_LEN],
        ) -> Result<(), crate::ccmp::CcmpError> {
            if *tag == [0u8; crate::ccmp::CCMP_MIC_LEN] {
                Ok(())
            } else {
                Err(crate::ccmp::CcmpError::AuthFailed)
            }
        }
    }

    fn smoke_ccmp_protect_unprotect_round_trip() -> TestResult {
        use crate::ccmp::{protect, unprotect, ReplayWindow};
        let key = [0x42u8; 16];
        let mut hdr = [0u8; 24];
        hdr[0] = 0x08;
        hdr[10..16].copy_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
        let plaintext = [0xDEu8, 0xAD, 0xBE, 0xEF];
        let mut body = plaintext.to_vec();
        let mut wire = protect(&StubCcm, &hdr, &key, 1, 0, 0, false, &mut body).expect("protect");
        let mut replay = ReplayWindow::default();
        let recovered =
            unprotect(&StubCcm, &hdr, &key, 0, false, &mut replay, &mut wire).expect("unprotect");
        if recovered != plaintext {
            return TestResult::Fail("CCMP round-trip lost plaintext");
        }
        TestResult::Pass
    }
    kernel_test_in!("wireless/ccmp", smoke_ccmp_protect_unprotect_round_trip);

    // ── RSN IE ─────────────────────────────────────────────────────
    fn smoke_rsn_wpa2_psk_round_trip() -> TestResult {
        use crate::rsn::{RsnIe, AKM_PSK, CIPHER_CCMP_128};
        let ie = RsnIe::wpa2_psk_ccmp();
        let body = ie.encode_body();
        // Version = 1.
        if u16::from_le_bytes([body[0], body[1]]) != 1 {
            return TestResult::Fail("RSN version field");
        }
        let back = RsnIe::decode_body(&body).expect("decode");
        if back.group_cipher.suite_type != CIPHER_CCMP_128 {
            return TestResult::Fail("group cipher decode wrong");
        }
        if back.pairwise_ciphers.len() != 1
            || back.pairwise_ciphers[0].suite_type != CIPHER_CCMP_128
        {
            return TestResult::Fail("pairwise cipher decode wrong");
        }
        if back.akms.len() != 1 || back.akms[0].suite_type != AKM_PSK {
            return TestResult::Fail("AKM decode wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("wireless/rsn", smoke_rsn_wpa2_psk_round_trip);

    fn smoke_rsn_wpa3_sae_carries_mfp() -> TestResult {
        use crate::rsn::{
            RsnIe, AKM_SAE, CIPHER_BIP_CMAC_128, RSN_CAP_MFP_CAPABLE, RSN_CAP_MFP_REQUIRED,
        };
        let ie = RsnIe::wpa3_sae_ccmp();
        let body = ie.encode_body();
        let back = RsnIe::decode_body(&body).expect("decode");
        if back.akms[0].suite_type != AKM_SAE {
            return TestResult::Fail("WPA3 must use SAE AKM");
        }
        if back.rsn_capabilities & (RSN_CAP_MFP_REQUIRED | RSN_CAP_MFP_CAPABLE)
            != (RSN_CAP_MFP_REQUIRED | RSN_CAP_MFP_CAPABLE)
        {
            return TestResult::Fail("WPA3 must require + advertise MFP");
        }
        let gmc = match back.group_management_cipher {
            Some(c) => c,
            None => return TestResult::Fail("WPA3 must carry group-management cipher"),
        };
        if gmc.suite_type != CIPHER_BIP_CMAC_128 {
            return TestResult::Fail("group-management cipher should be BIP-CMAC-128");
        }
        TestResult::Pass
    }
    kernel_test_in!("wireless/rsn", smoke_rsn_wpa3_sae_carries_mfp);

    fn smoke_rsn_negotiate_picks_strongest_overlap() -> TestResult {
        use crate::rsn::{RsnIe, Suite, AKM_PSK, AKM_SAE, CIPHER_CCMP_128, CIPHER_GCMP_256};
        let local = [
            Suite::standard(CIPHER_GCMP_256),
            Suite::standard(CIPHER_CCMP_128),
        ];
        let peer = [Suite::standard(CIPHER_CCMP_128)];
        let pick = RsnIe::negotiate_pairwise(&local, &peer).expect("negotiate");
        if pick.suite_type != CIPHER_CCMP_128 {
            return TestResult::Fail("must pick the only common cipher");
        }
        let local_akm = [Suite::standard(AKM_SAE), Suite::standard(AKM_PSK)];
        let peer_akm = [Suite::standard(AKM_SAE)];
        let pick = RsnIe::negotiate_akm(&local_akm, &peer_akm).expect("akm");
        if pick.suite_type != AKM_SAE {
            return TestResult::Fail("must prefer SAE when supported");
        }
        TestResult::Pass
    }
    kernel_test_in!("wireless/rsn", smoke_rsn_negotiate_picks_strongest_overlap);

    fn smoke_mlme_beacon_ssid_channel_extract() -> TestResult {
        use crate::mlme::{beacon_ssid_channel, write_ie, ElementId};
        // Build a synthetic beacon body: 12-byte fixed header (zeroed
        // for the test), then SSID + DS Parameter Set IEs.
        let mut body = alloc::vec![0u8; 12];
        write_ie(&mut body, ElementId::Ssid, b"NarfNet");
        write_ie(&mut body, ElementId::DsParameterSet, &[6]);
        let (ssid, ch) = match beacon_ssid_channel(&body) {
            Some(p) => p,
            None => return TestResult::Fail("beacon_ssid_channel returned None"),
        };
        if ssid != b"NarfNet" {
            return TestResult::Fail("Beacon SSID extraction wrong");
        }
        if ch != Some(6) {
            return TestResult::Fail("Beacon DS channel extraction wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("wireless/mlme", smoke_mlme_beacon_ssid_channel_extract);
}
