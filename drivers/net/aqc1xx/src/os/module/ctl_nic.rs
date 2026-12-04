// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

//! `narf_net::nic` for the module build: the kernel's ethtool types and
//! constants (`net/src/nic.rs`, generated text, kept identical), and the
//! `NicControl` methods a module carries across the KABI.
//!
//! `NicControl` here declares exactly the ops of the control channel
//! (`modules/src/kabi_ctl_abi.rs`, `ETH_OP_*`), each required: they are
//! the methods Atlantic's `aq_ethtool_ops` overrides. The kernel adapter
//! (`modules/src/kabi_ctl.rs`) runs the kernel trait's own default for
//! every other method on top of them, as for a built-in driver. A new
//! override in `ethtool.rs` that is not an op is a compile error here.

#![allow(dead_code, clippy::all)]

use alloc::{string::String, vec::Vec};

use super::net_rss as rss;

pub type Result<T> = core::result::Result<T, i32>;

// ── Native link-mode bitmap ───────────────────────────────────────────────
//
// `LinkSettings::advertised`, `NicControl::supported_link_modes`,
// `NicControl::eee_supported` and `EeeStatus::{advertised, partner}` share
// this encoding. Bits 0..=5 are the historical igc set; 6..=8 extend it for
// multi-gig BASE-T (Atlantic `AQ_NIC_RATE_5G` / `_10G`) and the 1000BASE-T
// half-duplex mode Atlantic A2 reports (`AQ_NIC_RATE_1G_HALF`; the 100/10
// half modes are bits 2 and 0). The codec maps them onto Linux
// `ETHTOOL_LINK_MODE_*_BIT` numbers with [`link_modes_to_ethtool`].

/// 10BASE-T half duplex (`ETHTOOL_LINK_MODE_10baseT_Half_BIT`, 0).
pub const LINK_10_HALF: u32 = 1 << 0;
/// 10BASE-T full duplex (`ETHTOOL_LINK_MODE_10baseT_Full_BIT`, 1).
pub const LINK_10_FULL: u32 = 1 << 1;
/// 100BASE-TX half duplex (`ETHTOOL_LINK_MODE_100baseT_Half_BIT`, 2).
pub const LINK_100_HALF: u32 = 1 << 2;
/// 100BASE-TX full duplex (`ETHTOOL_LINK_MODE_100baseT_Full_BIT`, 3).
pub const LINK_100_FULL: u32 = 1 << 3;
/// 1000BASE-T full duplex (`ETHTOOL_LINK_MODE_1000baseT_Full_BIT`, 5).
pub const LINK_1000_FULL: u32 = 1 << 4;
/// 2.5GBASE-T full duplex (`ETHTOOL_LINK_MODE_2500baseT_Full_BIT`, 47).
pub const LINK_2500_FULL: u32 = 1 << 5;
/// 5GBASE-T full duplex (`ETHTOOL_LINK_MODE_5000baseT_Full_BIT`, 48).
pub const LINK_5000_FULL: u32 = 1 << 6;
/// 10GBASE-T full duplex (`ETHTOOL_LINK_MODE_10000baseT_Full_BIT`, 12).
pub const LINK_10000_FULL: u32 = 1 << 7;
/// 1000BASE-T half duplex (`ETHTOOL_LINK_MODE_1000baseT_Half_BIT`, 4).
pub const LINK_1000_HALF: u32 = 1 << 8;
/// Every native link-mode bit.
pub const LINK_MODES_ALL: u32 = 0x1ff;
/// The modes EEE (802.3az / 802.3bz) is defined for.
pub const LINK_EEE_MODES: u32 =
    LINK_100_FULL | LINK_1000_FULL | LINK_2500_FULL | LINK_5000_FULL | LINK_10000_FULL;

/// `ETHTOOL_LINK_MODE_Autoneg_BIT`.
pub const ETHTOOL_LINK_MODE_AUTONEG: u32 = 6;
/// `ETHTOOL_LINK_MODE_TP_BIT`.
pub const ETHTOOL_LINK_MODE_TP: u32 = 7;
/// `ETHTOOL_LINK_MODE_FIBRE_BIT`.
pub const ETHTOOL_LINK_MODE_FIBRE: u32 = 10;
/// `ETHTOOL_LINK_MODE_Pause_BIT`.
pub const ETHTOOL_LINK_MODE_PAUSE: u32 = 13;
/// `ETHTOOL_LINK_MODE_Asym_Pause_BIT`.
pub const ETHTOOL_LINK_MODE_ASYM_PAUSE: u32 = 14;

/// Native bit → `ETHTOOL_LINK_MODE_*_BIT` number.
const LINK_MODE_MAP: [(u32, u32); 9] = [
    (LINK_10_HALF, 0),
    (LINK_10_FULL, 1),
    (LINK_100_HALF, 2),
    (LINK_100_FULL, 3),
    (LINK_1000_HALF, 4),
    (LINK_1000_FULL, 5),
    (LINK_10000_FULL, 12),
    (LINK_2500_FULL, 47),
    (LINK_5000_FULL, 48),
];

/// Linux `__ETHTOOL_LINK_MODE_MASK_NBITS` (7.4: up to
/// `ETHTOOL_LINK_MODE_1600000baseDR8_2_Full_BIT` = 124).
pub const ETHTOOL_LINK_MODE_MASK_NBITS: u32 = 125;
/// Linux `__ETHTOOL_LINK_MODE_MASK_NU32`
/// (`DIV_ROUND_UP(__ETHTOOL_LINK_MODE_MASK_NBITS, 32)`): the u32 words of
/// each GLINKSETTINGS / SLINKSETTINGS mask, the `link_mode_masks_nwords`
/// the handshake asks for. A link-mode mask is a `u128` (4 words).
pub const ETHTOOL_LINK_MODE_MASK_NU32: u32 = ETHTOOL_LINK_MODE_MASK_NBITS.div_ceil(32);
/// Every valid `ETHTOOL_LINK_MODE_*` bit.
pub const ETHTOOL_LINK_MODE_MASK_ALL: u128 = (1u128 << ETHTOOL_LINK_MODE_MASK_NBITS) - 1;

/// Native link modes → Linux `ETHTOOL_LINK_MODE_*` bits. The low 32 bits
/// are the legacy `ethtool_cmd` / `ethtool_eee` mask.
pub const fn link_modes_to_ethtool(native: u32) -> u128 {
    let mut out = 0u128;
    let mut i = 0;
    while i < LINK_MODE_MAP.len() {
        if native & LINK_MODE_MAP[i].0 != 0 {
            out |= 1u128 << LINK_MODE_MAP[i].1;
        }
        i += 1;
    }
    out
}

/// Linux link-mode bits → native modes; bits with no native mode drop.
pub const fn link_modes_from_ethtool(bits: u128) -> u32 {
    let mut out = 0u32;
    let mut i = 0;
    while i < LINK_MODE_MAP.len() {
        if bits & (1u128 << LINK_MODE_MAP[i].1) != 0 {
            out |= LINK_MODE_MAP[i].0;
        }
        i += 1;
    }
    out
}

/// The native mode for a forced `(speed, duplex)`, 0 for none.
pub const fn link_mode_for_speed(speed_mbps: u32, full_duplex: bool) -> u32 {
    match (speed_mbps, full_duplex) {
        (10, false) => LINK_10_HALF,
        (10, true) => LINK_10_FULL,
        (100, false) => LINK_100_HALF,
        (100, true) => LINK_100_FULL,
        (1000, false) => LINK_1000_HALF,
        (1000, true) => LINK_1000_FULL,
        (2500, true) => LINK_2500_FULL,
        (5000, true) => LINK_5000_FULL,
        (10000, true) => LINK_10000_FULL,
        _ => 0,
    }
}

/// Driver-reported Linux `ethtool_link_ksettings` (`get_link_ksettings`).
/// Masks are `ETHTOOL_LINK_MODE_*` bitmaps of
/// [`ETHTOOL_LINK_MODE_MASK_NBITS`] bits, carried verbatim to
/// GLINKSETTINGS (all [`ETHTOOL_LINK_MODE_MASK_NU32`] words), GSET (the
/// low 32 bits) and netlink LINKMODES. A driver that reports
/// its own ksettings (Atlantic `aq_nic_get_link_ksettings`: FIBRE vs TP
/// port, Pause / Asym_Pause from the current flow control, a real
/// partner mask) overrides [`NicControl::link_ksettings`]; otherwise the
/// codec builds the igc-shaped answer from `Settings::link`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LinkKsettings {
    pub supported: u128,
    pub advertising: u128,
    pub lp_advertising: u128,
    /// `PORT_TP` (0), `PORT_FIBRE` (3), ...
    pub port: u8,
    pub autoneg: bool,
    /// `None` reports `SPEED_UNKNOWN`.
    pub speed_mbps: Option<u32>,
    /// `None` reports `DUPLEX_UNKNOWN`; `Some(true)` is full duplex.
    pub full_duplex: Option<bool>,
    /// `ksettings->lanes` (0: not reported). Netlink LINKMODES_GET reports
    /// it only for a driver with [`NicControl::cap_link_lanes_supported`]
    /// (`linkmodes_prepare_data`); LINKMODES_SET starts from it.
    pub lanes: u32,
}

/// Linux `PORT_TP`.
pub const PORT_TP: u8 = 0;
/// Linux `PORT_FIBRE`.
pub const PORT_FIBRE: u8 = 3;

/// Linux `DUPLEX_HALF` / `DUPLEX_FULL` / `DUPLEX_UNKNOWN`.
pub const DUPLEX_HALF: u8 = 0;
pub const DUPLEX_FULL: u8 = 1;
pub const DUPLEX_UNKNOWN: u8 = 0xff;
/// Linux `AUTONEG_DISABLE` / `AUTONEG_ENABLE`.
pub const AUTONEG_DISABLE: u8 = 0;
pub const AUTONEG_ENABLE: u8 = 1;

/// Linux `struct ethtool_link_ksettings` as an ethtool set hands it to
/// [`NicControl::set_link_ksettings`]: ETHTOOL_SLINKSETTINGS and netlink
/// LINKMODES_SET carry it as sent, ETHTOOL_SSET through
/// `convert_legacy_settings_to_link_ksettings` (the legacy `u32` masks
/// as the low link-mode bits, `ethtool_cmd_speed`). Byte fields keep the
/// caller's value: the driver decides what an `autoneg` of 2 means.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LinkKsettingsSet {
    /// `base.speed` in Mb/s (`SPEED_UNKNOWN` is `u32::MAX`).
    pub speed: u32,
    /// `base.duplex` (`DUPLEX_*`).
    pub duplex: u8,
    /// `base.port` (`PORT_*`).
    pub port: u8,
    pub phy_address: u8,
    /// `base.autoneg` (`AUTONEG_*`).
    pub autoneg: u8,
    pub mdio_support: u8,
    pub eth_tp_mdix: u8,
    pub eth_tp_mdix_ctrl: u8,
    /// `link_modes.*` as `ETHTOOL_LINK_MODE_*` bits.
    pub supported: u128,
    pub advertising: u128,
    pub lp_advertising: u128,
    /// The request came from legacy ETHTOOL_SSET.
    pub legacy: bool,
    /// `ksettings->lanes`: 0 from the ioctls (their `struct
    /// ethtool_link_settings` has no lanes); netlink LINKMODES_SET sends
    /// the driver's reported lanes with `ETHTOOL_A_LINKMODES_LANES` applied
    /// (`ethnl_update_linkmodes`: 0 again when autoneg is off and no LANES
    /// came).
    pub lanes: u32,
}

/// Linux `struct ethtool_wolinfo` as `set_wol` gets it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WolInfo {
    /// `get_wol`'s `supported` (`SettingsBounds::wake_modes`).
    pub supported: u32,
    /// Requested `WAKE_*` bits.
    pub wolopts: u32,
    /// `SecureOn` password (`WAKE_MAGICSECURE`).
    pub sopass: [u8; 6],
}

/// The `struct ethtool_ringparam` pending counts `set_ringparam` gets
/// (the core has already checked them against the reported maxima).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RingParam {
    pub rx_pending: u32,
    pub rx_mini_pending: u32,
    pub rx_jumbo_pending: u32,
    pub tx_pending: u32,
}

/// Linux `struct ethtool_ringparam` as `get_ringparam` fills it
/// (GRINGPARAM; SRINGPARAM's maxima).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RingParamInfo {
    pub rx_max_pending: u32,
    pub rx_mini_max_pending: u32,
    pub rx_jumbo_max_pending: u32,
    pub tx_max_pending: u32,
    pub rx_pending: u32,
    pub rx_mini_pending: u32,
    pub rx_jumbo_pending: u32,
    pub tx_pending: u32,
}

/// Linux `struct ethtool_channels` (GCHANNELS `get_channels`, SCHANNELS
/// `set_channels`; the maxima are ignored on a set).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Channels {
    pub max_rx: u32,
    pub max_tx: u32,
    pub max_other: u32,
    pub max_combined: u32,
    pub rx_count: u32,
    pub tx_count: u32,
    pub other_count: u32,
    pub combined_count: u32,
}

/// Linux `struct ethtool_keee` as `set_eee` gets it (ETHTOOL_SEEE
/// through `eee_to_keee`: the legacy `advertised` word as the low
/// link-mode bits).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KeeeSet {
    /// `ETHTOOL_LINK_MODE_*` bits.
    pub advertised: u128,
    pub eee_enabled: bool,
    pub tx_lpi_enabled: bool,
    pub tx_lpi_timer: u32,
}

/// Linux `ETH_RSS_HASH_NO_CHANGE` / `ETH_RSS_HASH_TOP` (Toeplitz).
pub const ETH_RSS_HASH_NO_CHANGE: u8 = 0;
pub const ETH_RSS_HASH_TOP: u8 = 1;
/// Linux `RXH_XFRM_SYM_XOR` / `RXH_XFRM_SYM_OR_XOR` / `RXH_XFRM_NO_CHANGE`.
pub const RXH_XFRM_SYM_XOR: u8 = 1;
pub const RXH_XFRM_SYM_OR_XOR: u8 = 2;
pub const RXH_XFRM_NO_CHANGE: u8 = 0xff;

/// Linux `struct ethtool_rxfh_param` (RSS context 0) as `set_rxfh` gets
/// it: `indir` is a whole table of the reported size (already checked
/// against the RX ring count, or the `ethtool_rxfh_indir_default`
/// table), `key` a whole key of the reported size; `None` leaves that
/// part unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RxfhSet<'a> {
    pub indir: Option<&'a [u32]>,
    pub key: Option<&'a [u8]>,
    /// `ETH_RSS_HASH_NO_CHANGE` or an `ETH_RSS_HASH_*` bit.
    pub hfunc: u8,
    /// `RXH_XFRM_*` or `RXH_XFRM_NO_CHANGE`.
    pub input_xfrm: u8,
}

/// One descriptor-ring bound (Linux `aq_hw_caps_s.{rx,tx}ds_{min,max}` +
/// `AQ_HW_{R,T}XD_MULTIPLE`; igc `IGC_{MIN,MAX}_{R,T}XD` +
/// `REQ_{R,T}X_DESCRIPTOR_MULTIPLE`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RingBounds {
    pub min: u32,
    pub max: u32,
    pub multiple: u32,
}
impl RingBounds {
    /// A committed ring size: inside `min..=max` and a whole multiple.
    pub const fn contains(&self, n: u32) -> bool {
        n >= self.min && n <= self.max && (self.multiple == 0 || n % self.multiple == 0)
    }
    /// Linux `aq_set_ringparam` / `igc_set_ringparam` normalisation:
    /// `ALIGN(min(max(n, min), max), multiple)`. The ethtool core has
    /// already refused `n > max` with -EINVAL before a driver sees it.
    pub const fn clamp(&self, n: u32) -> u32 {
        let n = if n < self.min { self.min } else { n };
        let n = if n > self.max { self.max } else { n };
        if self.multiple == 0 {
            n
        } else {
            n.div_ceil(self.multiple) * self.multiple
        }
    }
}

/// Per-driver limits for [`Settings::validate_with`] and the ethtool codec
/// (GRINGPARAM maxima, GCHANNELS, RSS sizes, GWOL `supported`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SettingsBounds {
    /// Combined channels / RSS queues (`max_combined`).
    pub max_queues: u16,
    pub rx_ring: RingBounds,
    pub tx_ring: RingBounds,
    /// Largest rx/tx usecs (Atlantic `AQ_CFG_INTERRUPT_MODERATION_USEC_MAX`).
    pub coalesce_max: u32,
    pub rss_key_len: u16,
    pub rss_indirection_len: u16,
    /// Native link modes that may be advertised.
    pub link_modes: u32,
    /// Native modes a forced (autoneg off) link may select.
    pub forced_link_modes: u32,
    /// igc refuses EEE on a forced link.
    pub forced_rejects_eee: bool,
    /// Linux `WAKE_*` bits GWOL reports as `supported` and SWOL accepts.
    pub wake_modes: u32,
    /// GCHANNELS `max_other` / required SCHANNELS `other_count`
    /// (igc `NON_Q_VECTORS` = 1). `None`: the driver has no
    /// `get_channels` / `set_channels` (Atlantic) and both are -EOPNOTSUPP.
    pub other_channels: Option<u32>,
}
impl SettingsBounds {
    /// The igc numbers `Settings::validate` always used.
    pub const fn igc(maximum_queues: u16, gigabit_only: bool) -> Self {
        let ring = RingBounds {
            min: 64,
            max: 4096,
            multiple: 8,
        };
        Self {
            max_queues: maximum_queues,
            rx_ring: ring,
            tx_ring: ring,
            coalesce_max: 8388,
            rss_key_len: 40,
            rss_indirection_len: 128,
            link_modes: if gigabit_only { 0x1f } else { 0x3f },
            forced_link_modes: LINK_10_HALF | LINK_10_FULL | LINK_100_HALF | LINK_100_FULL,
            forced_rejects_eee: true,
            wake_modes: 0x2f,
            other_channels: Some(1),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkSettings {
    /// Native link-mode bits (`LINK_*`).
    pub advertised: u32,
    pub autoneg: bool,
    pub speed_mbps: u32,
    pub full_duplex: bool,
}
impl Default for LinkSettings {
    fn default() -> Self {
        Self {
            advertised: 0x3f,
            autoneg: true,
            speed_mbps: 0,
            full_duplex: true,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Pause {
    pub autoneg: bool,
    pub rx: bool,
    pub tx: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    pub rx_entries: u32,
    pub tx_entries: u32,
    pub channels: u16,
    pub coalesce_us: u32,
    pub rss: rss::RssConfig,
    pub link: LinkSettings,
    pub pause: Pause,
    pub eee: bool,
    /// Linux WAKE_PHY/UCAST/MCAST/BCAST/MAGIC bits; zero disables wake.
    pub wake: u32,
}
impl Settings {
    /// The igc bounds: `validate_with(&SettingsBounds::igc(..))`.
    pub fn validate(&self, maximum_queues: u16, gigabit_only: bool) -> Result<()> {
        self.validate_with(&SettingsBounds::igc(maximum_queues, gigabit_only))
    }
    /// Validate against a driver's own limits; -EINVAL on any violation.
    pub fn validate_with(&self, b: &SettingsBounds) -> Result<()> {
        let forced = link_mode_for_speed(self.link.speed_mbps, self.link.full_duplex);
        if self.channels == 0
            || self.channels > b.max_queues
            || !b.rx_ring.contains(self.rx_entries)
            || !b.tx_ring.contains(self.tx_entries)
            || self.coalesce_us > b.coalesce_max
            || self.rss.key.len() != usize::from(b.rss_key_len)
            || self.rss.indirection.len() != usize::from(b.rss_indirection_len)
            || self
                .rss
                .indirection
                .iter()
                .any(|q| u16::from(*q) >= self.channels)
            || self.link.advertised & !b.link_modes != 0
            || (self.link.autoneg && self.link.advertised == 0)
            || (!self.link.autoneg
                && (forced & b.forced_link_modes == 0 || (b.forced_rejects_eee && self.eee)))
            || self.wake & !b.wake_modes != 0
        {
            return Err(22);
        }
        Ok(())
    }
}

/// Interrupt coalescing (the `struct ethtool_coalesce` fields NARF models:
/// Atlantic `aq_ethtool_get/set_coalesce` uses usecs + max_frames per
/// direction). `GCOALESCE` / netlink `COALESCE_GET` report these; every
/// other `ethtool_coalesce` field reads 0.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Coalesce {
    pub rx_usecs: u32,
    pub rx_max_frames: u32,
    pub tx_usecs: u32,
    pub tx_max_frames: u32,
}

// Linux `supported_coalesce_params` bits (include/linux/ethtool.h). Bit
// `n` is `struct ethtool_coalesce` field `n` (byte offset `4 + 4n`) and
// netlink attribute `ETHTOOL_A_COALESCE_*` number `n + 2`.
pub const ETHTOOL_COALESCE_RX_USECS: u32 = 1 << 0;
pub const ETHTOOL_COALESCE_RX_MAX_FRAMES: u32 = 1 << 1;
pub const ETHTOOL_COALESCE_RX_USECS_IRQ: u32 = 1 << 2;
pub const ETHTOOL_COALESCE_RX_MAX_FRAMES_IRQ: u32 = 1 << 3;
pub const ETHTOOL_COALESCE_TX_USECS: u32 = 1 << 4;
pub const ETHTOOL_COALESCE_TX_MAX_FRAMES: u32 = 1 << 5;
pub const ETHTOOL_COALESCE_TX_USECS_IRQ: u32 = 1 << 6;
pub const ETHTOOL_COALESCE_TX_MAX_FRAMES_IRQ: u32 = 1 << 7;
pub const ETHTOOL_COALESCE_STATS_BLOCK_USECS: u32 = 1 << 8;
pub const ETHTOOL_COALESCE_USE_ADAPTIVE_RX: u32 = 1 << 9;
pub const ETHTOOL_COALESCE_USE_ADAPTIVE_TX: u32 = 1 << 10;
/// `ETHTOOL_COALESCE_USECS`: rx + tx usecs.
pub const ETHTOOL_COALESCE_USECS: u32 = ETHTOOL_COALESCE_RX_USECS | ETHTOOL_COALESCE_TX_USECS;
/// `ETHTOOL_COALESCE_MAX_FRAMES`: rx + tx max frames.
pub const ETHTOOL_COALESCE_MAX_FRAMES: u32 =
    ETHTOOL_COALESCE_RX_MAX_FRAMES | ETHTOOL_COALESCE_TX_MAX_FRAMES;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EeeStatus {
    pub advertised: u32,
    pub partner: u32,
    pub active: bool,
    pub tx_lpi: bool,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Statistic {
    pub name: String,
    pub value: u64,
}

/// Linux `struct kernel_hwtstamp_config` (uapi `hwtstamp_config`): the
/// SIOCSHWTSTAMP / SIOCGHWTSTAMP payload with the full `tx_type`
/// (`HWTSTAMP_TX_*`) and `rx_filter` (`HWTSTAMP_FILTER_*`), so a driver can
/// coerce a filter and report the one it applied (Atlantic
/// `aq_ndev_hwtstamp_set`: every PTPv2 L2/L4 SYNC / DELAY_REQ / EVENT
/// filter becomes `HWTSTAMP_FILTER_PTP_V2_EVENT`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HwTstampConfig {
    pub flags: u32,
    pub tx_type: u32,
    pub rx_filter: u32,
}
pub const HWTSTAMP_FLAG_BONDED_PHC_INDEX: u32 = 1 << 0;
pub const HWTSTAMP_FLAG_MASK: u32 = HWTSTAMP_FLAG_BONDED_PHC_INDEX;
pub const HWTSTAMP_TX_OFF: u32 = 0;
pub const HWTSTAMP_TX_ON: u32 = 1;
pub const HWTSTAMP_TX_ONESTEP_SYNC: u32 = 2;
pub const HWTSTAMP_TX_ONESTEP_P2P: u32 = 3;
pub const HWTSTAMP_FILTER_NONE: u32 = 0;
pub const HWTSTAMP_FILTER_ALL: u32 = 1;
pub const HWTSTAMP_FILTER_SOME: u32 = 2;
pub const HWTSTAMP_FILTER_PTP_V1_L4_EVENT: u32 = 3;
pub const HWTSTAMP_FILTER_PTP_V1_L4_SYNC: u32 = 4;
pub const HWTSTAMP_FILTER_PTP_V1_L4_DELAY_REQ: u32 = 5;
pub const HWTSTAMP_FILTER_PTP_V2_L4_EVENT: u32 = 6;
pub const HWTSTAMP_FILTER_PTP_V2_L4_SYNC: u32 = 7;
pub const HWTSTAMP_FILTER_PTP_V2_L4_DELAY_REQ: u32 = 8;
pub const HWTSTAMP_FILTER_PTP_V2_L2_EVENT: u32 = 9;
pub const HWTSTAMP_FILTER_PTP_V2_L2_SYNC: u32 = 10;
pub const HWTSTAMP_FILTER_PTP_V2_L2_DELAY_REQ: u32 = 11;
pub const HWTSTAMP_FILTER_PTP_V2_EVENT: u32 = 12;
pub const HWTSTAMP_FILTER_PTP_V2_SYNC: u32 = 13;
pub const HWTSTAMP_FILTER_PTP_V2_DELAY_REQ: u32 = 14;
pub const HWTSTAMP_FILTER_NTP_ALL: u32 = 15;

/// `Timestamp`: the datapath's (`data.rs`, `raw_sock`), which
/// `aq_ptp_tx_hwtstamp`'s deliveries go through.
pub use super::data::raw_sock::Timestamp;

/// Linux `IGC_MAX_RXNFC_RULES` (igc.h): 16 MAC + 8 ethertype + 32 flex
/// + 8 VLAN-priority + 1 default-queue rule. The location space is 65
///   even though each hardware table behind it is smaller.
pub const MAX_RXNFC_RULES: u16 = 65;

// Linux uapi flow types (`enum ethtool_flow_type`) and flags.
pub const TCP_V4_FLOW: u32 = 0x01;
pub const UDP_V4_FLOW: u32 = 0x02;
pub const SCTP_V4_FLOW: u32 = 0x03;
pub const TCP_V6_FLOW: u32 = 0x05;
pub const UDP_V6_FLOW: u32 = 0x06;
pub const SCTP_V6_FLOW: u32 = 0x07;
/// `IPV4_USER_FLOW` (= `IP_USER_FLOW`).
pub const IPV4_USER_FLOW: u32 = 0x0d;
pub const IPV6_USER_FLOW: u32 = 0x0e;
pub const IPV4_FLOW: u32 = 0x10;
pub const IPV6_FLOW: u32 = 0x11;
pub const ETHER_FLOW: u32 = 0x12;
pub const FLOW_EXT: u32 = 0x8000_0000;
pub const FLOW_MAC_EXT: u32 = 0x4000_0000;
pub const FLOW_RSS: u32 = 0x2000_0000;
/// `ring_cookie` drop action.
pub const RX_CLS_FLOW_DISC: u64 = u64::MAX;
/// `ETH_RX_NFC_IP4` (`usr_ip4_spec.ip_ver`).
pub const ETH_RX_NFC_IP4: u8 = 1;
/// `VLAN_VID_MASK` / `VLAN_PRIO_MASK` for `m_ext.vlan_tci`.
pub const VLAN_VID_MASK: u16 = 0x0fff;
pub const VLAN_PRIO_MASK: u16 = 0xe000;

/// `ethtool_tcpip4_spec` (TCP/UDP/SCTP_V4_FLOW: ports + tos),
/// `ethtool_usrip4_spec` (IPV4_USER_FLOW: l4_4_bytes, tos, ip_ver, proto)
/// and the IPV4_FLOW address-only form. Addresses are network-order
/// bytes; ports are host order. Fields a layout does not have are 0.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ip4Header {
    pub src: [u8; 4],
    pub dst: [u8; 4],
    pub src_port: u16,
    pub dst_port: u16,
    pub l4_4_bytes: [u8; 4],
    pub tos: u8,
    pub ip_ver: u8,
    pub proto: u8,
}
/// `ethtool_tcpip6_spec` (TCP/UDP/SCTP_V6_FLOW) / `ethtool_usrip6_spec`
/// (IPV6_USER_FLOW) / IPV6_FLOW, as `Ip4Header`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ip6Header {
    pub src: [u8; 16],
    pub dst: [u8; 16],
    pub src_port: u16,
    pub dst_port: u16,
    pub l4_4_bytes: [u8; 4],
    pub tclass: u8,
    pub l4_proto: u8,
}
/// `union ethtool_flow_union` (`h_u` / `m_u`), by the base flow type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlowHeader {
    /// ETHER_FLOW `ethhdr`; `proto` is host order.
    Ether {
        dst: [u8; 6],
        src: [u8; 6],
        proto: u16,
    },
    Ip4(Ip4Header),
    Ip6(Ip6Header),
}
/// `struct ethtool_flow_ext` (`h_ext` / `m_ext`); `h_dest` is the
/// FLOW_MAC_EXT destination MAC. Multi-byte values are host order.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FlowExtFields {
    pub h_dest: [u8; 6],
    pub vlan_etype: u16,
    pub vlan_tci: u16,
    pub data: [u8; 8],
}
/// A lossless `struct ethtool_rx_flow_spec` match (action and location
/// live in `FlowRule`). `flow_type` keeps FLOW_EXT / FLOW_MAC_EXT /
/// FLOW_RSS exactly as the request carried them, so GRXCLSRULE returns
/// what was inserted (Atlantic `aq_get_rxnfc_rule` memcpy semantics) and
/// equality is Atlantic `aq_match_filter`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FlowSpec {
    pub flow_type: u32,
    pub value: FlowHeader,
    pub mask: FlowHeader,
    pub ext: FlowExtFields,
    pub ext_mask: FlowExtFields,
}
impl FlowSpec {
    /// `flow_type & ~(FLOW_EXT | FLOW_MAC_EXT | FLOW_RSS)`.
    pub const fn base_type(&self) -> u32 {
        self.flow_type & !(FLOW_EXT | FLOW_MAC_EXT | FLOW_RSS)
    }
    /// Atlantic `aq_is_ipv6_flow_type`.
    pub const fn is_ipv6(&self) -> bool {
        matches!(self.value, FlowHeader::Ip6(_))
    }
}

/// How the codec treats a driver's RX classification rules
/// (`ETHTOOL_GRXCLSRLCNT` .. `ETHTOOL_SRXCLSRLDEL`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RxnfcCaps {
    /// Valid locations are `0..max_rules`.
    pub max_rules: u16,
    /// `true`: decode every modelled flow type losslessly into
    /// `FlowRule::spec` (plus `drop` for `RX_CLS_FLOW_DISC`) and let the
    /// driver validate the shape (Atlantic `aq_check_rule`). `false`: the
    /// igc decoder (ETHER_FLOW shapes only, full masks, no drop).
    pub extended: bool,
    /// `true` (igc): `ethtool_rxnfc.data` reports `max_rules` on
    /// GRXCLSRLCNT / GRXCLSRULE / GRXCLSRLALL, and `RX_CLS_LOC_ANY`
    /// inserts at the first free location. `false` (Atlantic): CNT and
    /// RULE leave `data` alone, ALL reports the active-rule count
    /// (`aq_get_rxnfc_all_rules`), and a special location is passed on.
    pub table_size_in_data: bool,
}
impl RxnfcCaps {
    pub const IGC: Self = Self {
        max_rules: MAX_RXNFC_RULES,
        extended: false,
        table_size_in_data: true,
    };
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FlowRule {
    pub location: u16,
    pub queue: u16,
    pub ethertype: Option<u16>,
    pub destination_mac: Option<[u8; 6]>,
    /// Linux `IGC_FILTER_FLAG_SRC_MAC_ADDR`: full-mask source-MAC match
    /// (`h_u.ether_spec.h_source`, programmed via the RAL ASEL bit).
    pub source_mac: Option<[u8; 6]>,
    pub vlan_priority: Option<u8>,
    /// Linux `IGC_FILTER_FLAG_VLAN_ETYPE`: full-mask VLAN EtherType match
    /// (`h_ext.vlan_etype`, FLOW_EXT). Flex-filter only.
    pub vlan_etype: Option<u16>,
    /// Linux `IGC_FILTER_FLAG_VLAN_TCI` with the full mask: whole-TCI
    /// match (`h_ext.vlan_tci`, FLOW_EXT). Flex-filter only; the
    /// priority-only form stays in `vlan_priority`.
    pub vlan_tci: Option<u16>,
    /// Linux `IGC_FILTER_FLAG_USER_DATA`: user-defined bytes
    /// (`h_ext.data`, FLOW_EXT). Flex-filter only; matched only where
    /// the corresponding `user_mask` byte is nonzero.
    pub user_data: Option<[u8; 8]>,
    /// Mask bytes for `user_data` (`m_ext.data`); `None` matches all
    /// eight bytes.
    pub user_mask: Option<[u8; 8]>,
    /// Linux `IGC_FILTER_FLAG_DEFAULT_QUEUE`: the wildcard rule — no
    /// match field at all, plain `ETHER_FLOW`, zero masks. Everything
    /// unmatched goes to `queue` (MRQC default queue).
    pub default_queue: bool,
    /// Extended-mode match (`RxnfcCaps::extended`): every field and mask
    /// of the request. `None` for igc-decoded rules, whose match lives in
    /// the option fields above.
    pub spec: Option<FlowSpec>,
    /// `ring_cookie == RX_CLS_FLOW_DISC` (extended mode only): drop the
    /// frame; `queue` is 0.
    pub drop: bool,
}

// Linux `enum phy_tunable_id` (uapi ethtool.h).
pub const ETHTOOL_PHY_DOWNSHIFT: u32 = 1;
pub const ETHTOOL_PHY_FAST_LINK_DOWN: u32 = 2;
pub const ETHTOOL_PHY_EDPD: u32 = 3;
pub const ETHTOOL_PHY_SHORT_CABLE_PRESET: u32 = 4;
pub const ETHTOOL_PHY_LPF_BW: u32 = 5;
pub const ETHTOOL_PHY_DSP_EQ_INIT_VALUE: u32 = 6;
/// EDPD values: disabled / no-TX / driver default TX interval.
pub const ETHTOOL_PHY_EDPD_DISABLE: u16 = 0;
pub const ETHTOOL_PHY_EDPD_NO_TX: u16 = 0xfffe;
pub const ETHTOOL_PHY_EDPD_DFLT_TX_MSECS: u16 = 0xffff;

/// Linux `struct ethtool_modinfo` (`get_module_info`): `kind` is
/// `ETH_MODULE_SFF_8079` (1, 256 bytes) / `ETH_MODULE_SFF_8472` (2, 512
/// bytes) / ...; `eeprom_len` bounds `module_eeprom`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ModuleInfo {
    pub kind: u32,
    pub eeprom_len: u32,
}
pub const ETH_MODULE_SFF_8079: u32 = 1;
pub const ETH_MODULE_SFF_8079_LEN: u32 = 256;
pub const ETH_MODULE_SFF_8472: u32 = 2;
pub const ETH_MODULE_SFF_8472_LEN: u32 = 512;

/// Linux `enum ethtool_phys_id_state`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PhysIdState {
    Inactive,
    Active,
    On,
    Off,
}

// `tc_mqprio_qopt_offload` constants (include/uapi/linux/pkt_sched.h).
pub const TC_MQPRIO_HW_OFFLOAD_TCS: u8 = 1;
pub const TC_MQPRIO_MODE_DCB: u16 = 0;
pub const TC_MQPRIO_MODE_CHANNEL: u16 = 1;
pub const TC_MQPRIO_SHAPER_DCB: u16 = 0;
pub const TC_MQPRIO_SHAPER_BW_RATE: u16 = 1;
pub const TC_MQPRIO_F_MODE: u32 = 0x1;
pub const TC_MQPRIO_F_SHAPER: u32 = 0x2;
pub const TC_MQPRIO_F_MIN_RATE: u32 = 0x4;
pub const TC_MQPRIO_F_MAX_RATE: u32 = 0x8;

/// Linux `struct tc_mqprio_qopt_offload` (include/net/pkt_sched.h), the
/// `ndo_setup_tc(TC_SETUP_QDISC_MQPRIO)` argument: `struct tc_mqprio_qopt`
/// (num_tc, 16-entry prio→tc map, hw, per-TC queue count/offset) plus the
/// channel-mode mode / shaper / flags and per-TC rates in **bytes per
/// second** (Atlantic `aq_ndo_setup_tc` divides by `AQ_MBPS_DIVISOR`).
/// `min_rate` / `max_rate` are meaningful only when `flags` carries
/// `TC_MQPRIO_F_MIN_RATE` / `_MAX_RATE`; in DCB mode the qdisc passes
/// flags 0 and zero rates, as `mqprio_enable_offload` does. A disable
/// (qdisc delete) is the all-zero value (`num_tc == 0`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Mqprio {
    pub num_tc: u8,
    pub prio_tc_map: [u8; 16],
    pub hw: u8,
    pub count: [u16; 16],
    pub offset: [u16; 16],
    pub mode: u16,
    pub shaper: u16,
    pub flags: u32,
    pub min_rate: [u64; 16],
    pub max_rate: [u64; 16],
    /// TCs marked `TC_FP_PREEMPTIBLE` (`mqprio_fp_to_offload`).
    pub preemptible_tcs: u16,
}

/// The ethtool ops a module carries (`ETH_OP_*`, in op order).
pub trait NicControl: core::fmt::Debug + Send + Sync {
    fn settings(&self) -> Result<Settings>;
    fn set_settings(&self, s: Settings) -> Result<()>;
    fn eee_status(&self) -> Result<EeeStatus>;
    fn statistics(&self) -> Result<Vec<Statistic>>;
    fn registers(&self) -> Result<Vec<u32>>;
    fn registers_len(&self) -> Result<u32>;
    fn registers_version(&self) -> u32;
    fn msglevel(&self) -> Result<u32>;
    fn set_msglevel(&self, level: u32) -> Result<()>;
    fn priv_flags(&self) -> Result<u32>;
    fn set_priv_flags(&self, flags: u32) -> Result<()>;
    fn priv_flag_names(&self) -> &'static [&'static str];
    fn coalesce_supported(&self) -> Option<u32>;
    fn coalesce(&self) -> Result<Coalesce>;
    fn set_coalesce(&self, c: Coalesce) -> Result<()>;
    fn permanent_mac(&self) -> Result<[u8; 6]>;
    fn phy_tunable(&self, id: u32) -> Result<u32>;
    fn set_phy_tunable(&self, id: u32, value: u32) -> Result<()>;
    fn module_info(&self) -> Result<ModuleInfo>;
    fn module_eeprom(&self, offset: u32, len: u32) -> Result<Vec<u8>>;
    fn set_phys_id(&self, state: PhysIdState) -> Result<u32>;
    fn supported_link_modes(&self) -> u32;
    fn bounds(&self) -> SettingsBounds;
    fn link_ksettings(&self) -> Result<LinkKsettings>;
    fn set_link_ksettings(&self, ks: &LinkKsettingsSet) -> Result<()>;
    fn wol(&self) -> Result<WolInfo>;
    fn set_wol(&self, wol: WolInfo) -> Result<()>;
    fn ringparam(&self) -> Result<RingParamInfo>;
    fn set_ringparam(&self, ring: RingParam) -> Result<()>;
    fn pauseparam(&self) -> Result<Pause>;
    fn set_pauseparam(&self, pause: Pause) -> Result<()>;
    fn set_eee(&self, eee: KeeeSet) -> Result<()>;
    fn set_rxfh(&self, rxfh: &RxfhSet<'_>) -> Result<()>;
    fn eee_supported(&self) -> u32;
    fn check_eee(&self, current: bool, enabled: bool, tx_lpi: bool, timer: u32) -> Result<()>;
    fn restart_link(&self) -> Result<()>;
    fn clock_index(&self) -> i32;
    fn timestamp_info(&self) -> (u32, u32, u32);
    fn hwtstamp_get(&self) -> Result<HwTstampConfig>;
    fn hwtstamp_set(&self, c: HwTstampConfig) -> Result<HwTstampConfig>;
    fn setup_tc_mqprio(&self, m: &mut Mqprio) -> Result<()>;
    fn flow_rules(&self) -> Result<Vec<FlowRule>>;
    fn rxnfc_caps(&self) -> RxnfcCaps;
    fn flow_rule(&self, location: u16) -> Result<FlowRule>;
    fn insert_flow_rule(&self, rule: FlowRule) -> Result<()>;
    fn delete_flow_rule(&self, location: u16) -> Result<()>;
    fn fix_features(&self, features: u64) -> u64;
    fn set_features(&self, features: u64, changed: u64) -> Result<()>;
    fn vlan_rx_add_vid(&self, proto: u16, vid: u16) -> Result<()>;
    fn vlan_rx_kill_vid(&self, proto: u16, vid: u16) -> Result<()>;
    fn device_present(&self) -> bool;
}
