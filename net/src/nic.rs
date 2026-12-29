// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Device control shared by native drivers and the Linux ethtool bridge.
//! Mutation authority is checked by the caller (AdminHandle/CAP_NET_ADMIN).
//! Drivers serialize hardware changes and keep DMA alive until quiescence.

use alloc::{string::String, vec::Vec};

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

/// The transmit push mode of `struct kernel_ethtool_ringparam`: frames are
/// written into the device, the first `len` bytes of each with its
/// descriptors.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TxPush {
    pub on: bool,
    pub len: u32,
    /// The largest `len` the device takes.
    pub max: u32,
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
/// Linux `ETH_RSS_HASH_CRC32`.
pub const ETH_RSS_HASH_CRC32: u8 = 1 << 2;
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
    pub rss: crate::rss::RssConfig,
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

/// MAC Merge statistics (Linux `ethtool_mm_stats`): the five counters
/// `igc_ethtool_get_mm_stats` reports. HOLD_COUNT is not reported by igc.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MmStats {
    pub reassembly_errors: u64,
    pub smd_errors: u64,
    pub reassembly_ok: u64,
    pub rx_frag_count: u64,
    pub tx_frag_count: u64,
}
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Diagnostic {
    pub name: &'static str,
    pub passed: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TimestampConfig {
    pub tx: bool,
    pub rx: bool,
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timestamp {
    pub cookie: u64,
    pub nanoseconds: u64,
    pub transmit: bool,
    /// Positive errno on cancellation or timestamp timeout.
    pub error: Option<i32>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Shaper {
    pub queue: u8,
    pub idle_slope_kbps: u32,
    pub send_slope_kbps: i32,
    pub high_credit: i32,
    pub low_credit: i32,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gate {
    pub mask: u8,
    pub interval_ns: u32,
}
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrafficSchedule {
    pub base_time_ns: u64,
    pub cycle_ns: u32,
    pub gates: Vec<Gate>,
    pub shapers: Vec<Shaper>,
    pub launch_time_queues: u8,
    pub preemptible_queues: u8,
}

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Preemption {
    pub enabled: bool,
    pub tx_enabled: bool,
    pub verify: bool,
    pub verify_ms: u8,
    pub minimum_fragment: u16,
}
impl Default for Preemption {
    fn default() -> Self {
        Self {
            enabled: false,
            tx_enabled: false,
            verify: true,
            verify_ms: 10,
            minimum_fragment: 64,
        }
    }
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PreemptionStatus {
    pub active: bool,
    pub verified: bool,
    pub failed: bool,
    pub attempts: u8,
}
/// Hardware features. Defaults explicitly reject operations absent on a NIC.
pub trait NicControl: core::fmt::Debug + Send + Sync {
    fn channels_supported(&self) -> bool {
        true
    }
    fn fixed_rings(&self) -> Option<(u32, u32)> {
        None
    }
    fn rss_supported(&self) -> bool {
        true
    }
    fn eee_supported_modes(&self) -> u32 {
        self.supported_link_modes() & 0x18
    }
    fn eee_tx_lpi_timer(&self) -> Result<u32> {
        Ok(0)
    }
    fn settings(&self) -> Result<Settings> {
        Err(95)
    }
    /// Negotiated pause for GET; settings retain the configured advertisement.
    fn pause_status(&self) -> Result<Pause> {
        Ok(self.settings()?.pause)
    }
    fn set_settings(&self, _: Settings) -> Result<()> {
        Err(95)
    }
    fn eee_status(&self) -> Result<EeeStatus> {
        Err(95)
    }
    fn statistics(&self) -> Result<Vec<Statistic>> {
        Err(95)
    }
    fn registers(&self) -> Result<Vec<u32>> {
        Err(95)
    }
    /// Linux `ETHTOOL_GMSGLVL`: the driver's `msg_enable` bitmap.
    fn msglevel(&self) -> Result<u32> {
        Err(95)
    }
    /// Linux `ETHTOOL_SMSGLVL`.
    fn set_msglevel(&self, _: u32) -> Result<()> {
        Err(95)
    }
    /// Linux `ETHTOOL_GPFLAGS`: the driver's private-flags bitmap.
    fn priv_flags(&self) -> Result<u32> {
        Err(95)
    }
    /// Linux `ETHTOOL_SPFLAGS`.
    fn set_priv_flags(&self, _: u32) -> Result<()> {
        Err(95)
    }
    /// Private-flag names in `ETHTOOL_GSTRINGS` (sset 2) order; the count is
    /// `ETHTOOL_GDRVINFO`'s `n_priv_flags`. Empty when the driver has none.
    fn priv_flag_names(&self) -> &'static [&'static str] {
        &[]
    }
    /// Linux `ETHTOOL_GRXFH` (`ethtool_rxfh_fields.data`): the RSS hash
    /// fields for `flow_type` (uapi `TCP_V4_FLOW` etc.), as RXH bits.
    fn rxfh_fields(&self, _: u8) -> Result<u32> {
        Err(95)
    }
    /// Linux `ETHTOOL_SRXFH`.
    fn set_rxfh_fields(&self, _: u8, _: u32) -> Result<()> {
        Err(95)
    }
    /// Linux `ETHTOOL_MSG_MM_GET` with `ETHTOOL_FLAG_STATS`: the MAC Merge
    /// statistics. `Err(95)` omits the stats nest from the reply.
    fn mm_stats(&self) -> Result<MmStats> {
        Err(95)
    }
    /// `ETHTOOL_GREGS` version word. Linux igc reports
    /// `(2 << 24) | (revision << 16) | device_id`; the default 1 matches the
    /// previous codec behaviour for drivers that do not override it.
    fn registers_version(&self) -> u32 {
        1
    }
    /// Linux `supported_coalesce_params`. With `Some(mask)` the codec
    /// enforces it like Linux: an ioctl SCOALESCE with a nonzero field
    /// outside the mask is -EOPNOTSUPP (`ethtool_set_coalesce_supported`),
    /// a netlink COALESCE_SET carrying such an attribute is -EINVAL
    /// (`ethnl_set_coalesce_validate`), and COALESCE_GET reports only the
    /// masked attributes. `None` (default) keeps the historical NARF
    /// behaviour: only rx/tx usecs are reported and other fields are
    /// ignored. Atlantic: `ETHTOOL_COALESCE_USECS | ETHTOOL_COALESCE_MAX_FRAMES`.
    fn coalesce_supported(&self) -> Option<u32> {
        None
    }
    /// Linux `get_coalesce`. The default reports `Settings::coalesce_us`
    /// for both directions.
    fn coalesce(&self) -> Result<Coalesce> {
        let s = self.settings()?;
        Ok(Coalesce {
            rx_usecs: s.coalesce_us,
            tx_usecs: s.coalesce_us,
            ..Coalesce::default()
        })
    }
    /// Linux `set_coalesce`, after the supported-mask check. The default
    /// is the single-value igc path: rx and tx usecs must match
    /// (-EOPNOTSUPP otherwise), `check_coalesce` validates them, and the
    /// value commits as `Settings::coalesce_us` through `set_settings`.
    fn set_coalesce(&self, c: Coalesce) -> Result<()> {
        if c.rx_usecs != c.tx_usecs {
            return Err(95);
        }
        self.check_coalesce(c.rx_usecs, c.tx_usecs)?;
        let mut s = self.settings()?;
        s.coalesce_us = c.rx_usecs;
        self.set_settings(s)
    }
    /// `ethtool_coalesce.use_adaptive_rx_coalesce`: whether the receive
    /// delay follows the traffic. Read and written only for a driver with
    /// `ETHTOOL_COALESCE_USE_ADAPTIVE_RX` in [`Self::coalesce_supported`].
    fn adaptive_rx(&self) -> bool {
        false
    }
    /// The other half of Linux's `set_coalesce`, called after
    /// [`Self::set_coalesce`] took the delays.
    fn set_adaptive_rx(&self, _: bool) -> Result<()> {
        Err(95)
    }
    /// The hash of `get_rxfh`: an `ETH_RSS_HASH_*` bit.
    fn rss_hash_function(&self) -> u8 {
        ETH_RSS_HASH_TOP
    }
    /// Linux `igc_ethtool_set_coalesce` validation for one rx/tx usecs pair.
    /// The default accepts everything; the shared `Settings` cap still
    /// bounds the committed value.
    fn check_coalesce(&self, _: u32, _: u32) -> Result<()> {
        Ok(())
    }
    /// Linux `ETHTOOL_GPERMADDR`: the permanent hardware address
    /// (`dev->perm_addr`), unaffected by a later `set_mac`. Defaults to
    /// -EOPNOTSUPP; igc returns the probe-time RAL0 address.
    fn permanent_mac(&self) -> Result<[u8; 6]> {
        Err(95)
    }
    fn nvm_info(&self) -> Result<(u32, u32)> {
        Err(95)
    }
    /// Linux `get_regs_len` in bytes (GDRVINFO `regdump_len`, the GREGS
    /// clamp). Default: four bytes per `registers()` word (Atlantic
    /// `aq_ethtool_get_regs_len` = `aq_nic_get_regs_count() * 4`).
    fn registers_len(&self) -> Result<u32> {
        Ok((self.registers()?.len() * 4) as u32)
    }
    /// Linux `get_phy_tunable` (ETHTOOL_PHY_GTUNABLE): the value of PHY
    /// tunable `id` (`ETHTOOL_PHY_DOWNSHIFT` u8, `ETHTOOL_PHY_EDPD` u16, ...;
    /// the codec has already checked the id's length and type like
    /// `ethtool_phy_tunable_valid`). Atlantic `aq_ethtool_get_phy_tunable`.
    fn phy_tunable(&self, _id: u32) -> Result<u32> {
        Err(95)
    }
    /// Linux `set_phy_tunable` (ETHTOOL_PHY_STUNABLE); `value` fits the
    /// id's width. Atlantic `aq_ethtool_set_phy_tunable`.
    fn set_phy_tunable(&self, _id: u32, _value: u32) -> Result<()> {
        Err(95)
    }
    /// Linux `get_module_info` (ETHTOOL_GMODULEINFO and the netlink
    /// MODULE_EEPROM_GET fallback). Atlantic `aq_ethtool_get_module_info`.
    fn module_info(&self) -> Result<ModuleInfo> {
        Err(95)
    }
    /// Linux `get_module_eeprom`: up to `len` bytes at `offset` of the
    /// module's linear address space (SFF-8472: 0..256 at A0h, 256..512 at
    /// A2h). A shorter result is a partial read the codec continues from,
    /// an empty one is -EIO (`ethtool_get_any_eeprom`). Atlantic
    /// `aq_ethtool_get_module_eeprom`.
    fn module_eeprom(&self, _offset: u32, _len: u32) -> Result<Vec<u8>> {
        Err(95)
    }
    /// Linux `get_module_eeprom_by_page`. -EOPNOTSUPP (default) makes
    /// netlink MODULE_EEPROM_GET fall back to `module_info` +
    /// `module_eeprom` (`eeprom_fallback`).
    fn module_eeprom_by_page(
        &self,
        _i2c_address: u8,
        _page: u8,
        _bank: u8,
        _offset: u32,
        _len: u32,
    ) -> Result<Vec<u8>> {
        Err(95)
    }
    /// Linux `set_phys_id` (ETHTOOL_PHYS_ID). `Active` returns `Ok(0)` when
    /// the device blinks by itself (Atlantic `aq_ethtool_set_phys_id`:
    /// firmware `led_control` blink) or `Ok(hz)` to have the core toggle
    /// `On` / `Off` at `2 * hz`; `Inactive` restores the LEDs.
    fn set_phys_id(&self, _state: PhysIdState) -> Result<u32> {
        Err(95)
    }
    /// Native link modes (`LINK_*`) the PHY can run. Atlantic reports
    /// `aq_hw_caps.link_speed_msk` translated to `LINK_*`.
    fn supported_link_modes(&self) -> u32 {
        0x3f
    }
    /// Limits the ethtool codec enforces for this device (ring maxima,
    /// channel counts, RSS key / indirection sizes, WoL `supported`).
    /// The default is the igc set with this device's link modes; drivers
    /// with other hardware limits override it and call
    /// `Settings::validate_with(&self.bounds())` in `set_settings`.
    fn bounds(&self) -> SettingsBounds {
        SettingsBounds {
            link_modes: self.supported_link_modes(),
            ..SettingsBounds::igc(4, false)
        }
    }
    /// Linux `get_link_ksettings` with driver-built masks. `Err(95)` (the
    /// default) makes the codec derive the reply from `settings()` and
    /// `supported_link_modes()` the way `igc_ethtool_get_link_ksettings`
    /// does.
    fn link_ksettings(&self) -> Result<LinkKsettings> {
        Err(95)
    }
    /// Linux `ethtool_ops.cap_link_lanes_supported`: the driver reports
    /// and accepts `ksettings->lanes`. Without it netlink LINKMODES_GET
    /// reports no lanes and LINKMODES_SET refuses LANES while autoneg is
    /// off (-EOPNOTSUPP). Default: not supported (as for Atlantic, igc).
    fn cap_link_lanes_supported(&self) -> bool {
        false
    }
    /// Linux `ethtool_ops.set_link_ksettings`: ETHTOOL_SSET /
    /// SLINKSETTINGS / netlink LINKMODES_SET, called on every request
    /// after the core's checks (`ethtool_set_settings`: deprecated
    /// maxtxpkt / maxrxpkt -EINVAL; `ethtool_set_link_ksettings`: the mask
    /// word count and zero master-slave fields; netlink skips a request
    /// that changes nothing). The default is the historical
    /// `Settings::link` commit through `set_settings`: SSET drops the
    /// modes the device cannot run (`supported_link_modes()`);
    /// SLINKSETTINGS requires the advertised modes inside the reported
    /// supported mask (+ Autoneg / TP / Pause / Asym_Pause) and an autoneg
    /// of 0 or 1 (`igc_ethtool_set_link_ksettings`), else -EINVAL.
    fn set_link_ksettings(&self, ks: &LinkKsettingsSet) -> Result<()> {
        let mut s = self.settings()?;
        if ks.legacy {
            s.link = LinkSettings {
                advertised: link_modes_from_ethtool(ks.advertising) & self.supported_link_modes(),
                autoneg: ks.autoneg != 0,
                speed_mbps: ks.speed,
                full_duplex: ks.duplex != 0,
            };
        } else {
            let fixed = (1u128 << ETHTOOL_LINK_MODE_AUTONEG)
                | (1u128 << ETHTOOL_LINK_MODE_PAUSE)
                | (1u128 << ETHTOOL_LINK_MODE_ASYM_PAUSE);
            // Linux advertises Asym_Pause although it is not in the
            // supported mask, so it is allowed here.
            let allowed = match self.link_ksettings() {
                Ok(reported) => reported.supported | fixed,
                Err(_) => {
                    link_modes_to_ethtool(self.supported_link_modes())
                        | fixed
                        | (1u128 << ETHTOOL_LINK_MODE_TP)
                }
            };
            if ks.advertising & !allowed != 0 || ks.autoneg > AUTONEG_ENABLE {
                return Err(22);
            }
            s.link = LinkSettings {
                advertised: link_modes_from_ethtool(ks.advertising),
                autoneg: ks.autoneg != 0,
                speed_mbps: ks.speed,
                full_duplex: ks.duplex != 0,
            };
        }
        self.set_settings(s)
    }
    /// Linux `ethtool_ops.get_wol` (GWOL, netlink WOL_GET, and the
    /// current value SWOL compares against). Default: `supported` from
    /// `bounds().wake_modes`, `wolopts` = `Settings::wake`, no `sopass`.
    fn wol(&self) -> Result<WolInfo> {
        Ok(WolInfo {
            supported: self.bounds().wake_modes,
            wolopts: self.settings()?.wake,
            sopass: [0; 6],
        })
    }
    /// Linux `ethtool_ops.get_ringparam` (GRINGPARAM, netlink RINGS_GET,
    /// SRINGPARAM's maxima). Default: the `bounds()` ring maxima and
    /// `Settings::{rx,tx}_entries`, no mini / jumbo rings.
    fn ringparam(&self) -> Result<RingParamInfo> {
        if let Some((rx, tx)) = self.fixed_rings() {
            return Ok(RingParamInfo {
                rx_max_pending: rx,
                tx_max_pending: tx,
                rx_pending: rx,
                tx_pending: tx,
                ..RingParamInfo::default()
            });
        }
        let s = self.settings()?;
        let b = self.bounds();
        Ok(RingParamInfo {
            rx_max_pending: b.rx_ring.max,
            tx_max_pending: b.tx_ring.max,
            rx_pending: s.rx_entries,
            tx_pending: s.tx_entries,
            ..RingParamInfo::default()
        })
    }
    /// Linux `ethtool_ops.get_pauseparam` (GPAUSEPARAM, netlink
    /// PAUSE_GET). Default: `Settings::pause`.
    fn pauseparam(&self) -> Result<Pause> {
        self.pause_status()
    }
    /// Linux `ethtool_ops.get_channels` (GCHANNELS, netlink CHANNELS_GET,
    /// SCHANNELS' current value). Default (igc
    /// `igc_ethtool_get_channels`): -EOPNOTSUPP without an
    /// `other_channels` bound, else `max_combined` = `max_queues`,
    /// `max_other` = `other_count` = the bound (`NON_Q_VECTORS`),
    /// `combined_count` = `Settings::channels`.
    fn channels(&self) -> Result<Channels> {
        let b = self.bounds();
        let other = b.other_channels.ok_or(95)?;
        Ok(Channels {
            max_other: other,
            max_combined: u32::from(b.max_queues),
            other_count: other,
            combined_count: u32::from(self.settings()?.channels),
            ..Channels::default()
        })
    }
    /// Linux `ethtool_ops.set_channels`, after `ethtool_set_channels`'s
    /// checks (unchanged counts return 0 without a call; counts above the
    /// maxima, no RX or no TX channel, a count below the user RSS table
    /// or an ntuple rule's ring are -EINVAL). Default
    /// (`igc_ethtool_set_channels`): separate rx / tx vectors, an
    /// `other_count` other than the bound, or a combined count of 0 /
    /// above `max_queues` are -EINVAL; then `Settings::channels` with the
    /// standard RSS table through `set_settings`.
    fn set_channels(&self, ch: Channels) -> Result<()> {
        let b = self.bounds();
        let other = b.other_channels.ok_or(95)?;
        if ch.combined_count == 0 || ch.rx_count != 0 || ch.tx_count != 0 {
            return Err(22);
        }
        if ch.other_count != other || ch.combined_count > u32::from(b.max_queues) {
            return Err(22);
        }
        let mut s = self.settings()?;
        s.channels = ch.combined_count as u16;
        s.rss = crate::rss::RssConfig::standard(
            ch.combined_count as usize,
            usize::from(b.rss_indirection_len),
        );
        self.set_settings(s)
    }
    /// Linux `ethtool_ops.set_wol`, after `ethtool_set_wol`: -EINVAL for a
    /// mode outside `supported`, and no call at all when `wolopts` and
    /// `sopass` equal `wol()`'s. Default: `Settings::wake` through
    /// `set_settings` (`sopass` is not modelled there).
    fn set_wol(&self, wol: WolInfo) -> Result<()> {
        let mut s = self.settings()?;
        s.wake = wol.wolopts;
        self.set_settings(s)
    }
    /// Linux `ethtool_ops.set_ringparam`, after `ethtool_set_ringparam`
    /// refused counts above the reported maxima (mini / jumbo maxima are
    /// 0). Default: `Settings::{rx,tx}_entries` through `set_settings`.
    fn set_ringparam(&self, ring: RingParam) -> Result<()> {
        let mut s = self.settings()?;
        s.rx_entries = ring.rx_pending;
        s.tx_entries = ring.tx_pending;
        self.set_settings(s)
    }
    /// The push mode of `get_ringparam`, for a driver that has one
    /// (`ETHTOOL_RING_USE_TX_PUSH`, `ETHTOOL_RING_USE_TX_PUSH_BUF_LEN`).
    fn tx_push(&self) -> Option<TxPush> {
        None
    }
    /// `set_ringparam` for a driver with [`Self::tx_push`], when that is to
    /// change too. `len` is at most `max`.
    fn set_ringparam_push(&self, _: RingParam, _: TxPush) -> Result<()> {
        Err(95)
    }
    /// Linux `ethtool_ops.set_pauseparam` (`ethtool_set_pauseparam` has
    /// no core check). Default: `Settings::pause` through `set_settings`.
    fn set_pauseparam(&self, pause: Pause) -> Result<()> {
        let mut s = self.settings()?;
        s.pause = pause;
        self.set_settings(s)
    }
    /// Linux `ethtool_ops.set_eee` (`ethtool_set_eee` has no core check).
    /// Default: [`check_eee`](Self::check_eee), then `Settings::eee`
    /// through `set_settings`.
    fn set_eee(&self, eee: KeeeSet) -> Result<()> {
        let mut s = self.settings()?;
        self.check_eee(s.eee, eee.eee_enabled, eee.tx_lpi_enabled, eee.tx_lpi_timer)?;
        s.eee = eee.eee_enabled;
        self.set_settings(s)
    }
    /// Linux `ethtool_ops.set_rxfh` for RSS context 0 (ETHTOOL_SRXFHINDIR,
    /// ETHTOOL_SRSSH), after `ethtool_set_rxfh{,_indir}`'s size, ring
    /// index and `input_xfrm` checks. Default: the igc rule (an `hfunc`
    /// other than NO_CHANGE / TOP is -EOPNOTSUPP), then `Settings::rss`
    /// through `set_settings`.
    fn set_rxfh(&self, rxfh: &RxfhSet<'_>) -> Result<()> {
        if rxfh.hfunc != ETH_RSS_HASH_NO_CHANGE && rxfh.hfunc != ETH_RSS_HASH_TOP {
            return Err(95);
        }
        let mut s = self.settings()?;
        if let Some(indir) = rxfh.indir {
            for (slot, q) in s.rss.indirection.iter_mut().zip(indir) {
                *slot = *q as u8;
            }
        }
        if let Some(key) = rxfh.key {
            let n = s.rss.key.len().min(key.len());
            s.rss.key[..n].copy_from_slice(&key[..n]);
        }
        self.set_settings(s)
    }
    /// EEE-capable native modes (Linux `ethtool_keee.supported`). Atlantic
    /// reports the firmware's `get_eee_rate` supported mask
    /// (`eee_mask_to_ethtool_mask`). The default keeps the igc answer:
    /// the 100/1000 full-duplex subset of `supported_link_modes()`.
    fn eee_supported(&self) -> u32 {
        self.eee_supported_modes()
    }
    /// SEEE admission (`enabled` = requested `eee_enabled`, `current` =
    /// `Settings::eee`). The default is `igc_ethtool_set_eee`: while EEE
    /// is on, tx-lpi cannot change and the LPI timer is unsupported;
    /// while it is off, a set that does not enable it is -EINVAL.
    /// Atlantic `aq_ethtool_set_eee` accepts every request (override with
    /// `Ok(())`).
    fn check_eee(&self, current: bool, enabled: bool, tx_lpi: bool, timer: u32) -> Result<()> {
        if current {
            let current_lpi = self.eee_status().map(|st| st.tx_lpi).unwrap_or(false);
            if tx_lpi != current_lpi || timer != 0 {
                return Err(22);
            }
        } else if !enabled {
            return Err(22);
        }
        Ok(())
    }
    fn nvm(&self, _: u32, _: u32) -> Result<Vec<u8>> {
        Err(95)
    }
    /// Write EEPROM/NVM bytes (ETHTOOL_SETEEPROM, 0x0c). `magic` is the
    /// driver-reported value from `nvm_info`; `offset` is a byte offset.
    /// Defaults to -EOPNOTSUPP; igc implements Linux igc_ethtool_set_eeprom.
    fn set_nvm(&self, _: u32, _: u32, _: &[u8]) -> Result<()> {
        Err(95)
    }
    fn diagnostics(&self, _: bool) -> Result<Vec<Diagnostic>> {
        Err(95)
    }
    fn restart_link(&self) -> Result<()> {
        Err(95)
    }
    fn clock_index(&self) -> i32 {
        -1
    }
    /// Timestamp modes actually implemented by this device's frame path.
    fn timestamp_info(&self) -> (u32, u32, u32) {
        ((1 << 1) | (1 << 3) | (1 << 4), 1, 1)
    }
    fn timestamp_config(&self) -> Result<TimestampConfig> {
        Err(95)
    }
    fn clock_get(&self) -> Result<u64> {
        Err(95)
    }
    fn clock_set(&self, _: u64) -> Result<()> {
        Err(95)
    }
    fn clock_adjust(&self, _: i64, _: i32) -> Result<()> {
        Err(95)
    }
    fn timestamps(&self, _: TimestampConfig) -> Result<()> {
        Err(95)
    }
    /// Linux `ndo_hwtstamp_get`. Default: the `timestamp_config()` booleans
    /// as `HWTSTAMP_TX_OFF/ON` and `HWTSTAMP_FILTER_NONE/ALL`.
    fn hwtstamp_get(&self) -> Result<HwTstampConfig> {
        let c = self.timestamp_config()?;
        Ok(HwTstampConfig {
            flags: 0,
            tx_type: u32::from(c.tx),
            rx_filter: if c.rx {
                HWTSTAMP_FILTER_ALL
            } else {
                HWTSTAMP_FILTER_NONE
            },
        })
    }
    /// Linux `ndo_hwtstamp_set` after `net_hwtstamp_validate`: apply the
    /// request and return the configuration actually in force (the driver
    /// may coerce `rx_filter`; an unsupported type/filter is -ERANGE).
    /// Default: the boolean `timestamps()` path — `tx_type` OFF/ON only
    /// (else -ERANGE), any filter other than NONE timestamps every frame
    /// and reports `HWTSTAMP_FILTER_ALL` (igc_ptp_set_timestamp_mode).
    fn hwtstamp_set(&self, c: HwTstampConfig) -> Result<HwTstampConfig> {
        if c.tx_type > HWTSTAMP_TX_ON {
            return Err(34);
        }
        let rx = c.rx_filter != HWTSTAMP_FILTER_NONE;
        self.timestamps(TimestampConfig {
            tx: c.tx_type == HWTSTAMP_TX_ON,
            rx,
        })?;
        Ok(HwTstampConfig {
            rx_filter: if rx {
                HWTSTAMP_FILTER_ALL
            } else {
                HWTSTAMP_FILTER_NONE
            },
            ..c
        })
    }
    fn take_timestamp(&self) -> Result<Option<Timestamp>> {
        Err(95)
    }
    fn schedule(&self, _: TrafficSchedule) -> Result<()> {
        Err(95)
    }
    fn preemption(&self) -> Result<(Preemption, PreemptionStatus)> {
        Err(95)
    }
    fn set_preemption(&self, _: Preemption) -> Result<()> {
        Err(95)
    }
    fn traffic_schedule(&self) -> Result<TrafficSchedule> {
        Err(95)
    }
    /// Linux `ndo_setup_tc(TC_SETUP_QDISC_MQPRIO, mqprio)` from an
    /// rtnetlink `mqprio` qdisc (`hw` mode). The driver validates and
    /// programs the TCs (Atlantic `aq_validate_mqprio_opt` +
    /// `aq_nic_setup_tc_max_rate` / `_min_rate` + `aq_nic_setup_tc_mqprio`)
    /// and may rewrite `count` / `offset` / `hw` as Linux drivers do; the
    /// qdisc stores the result (`iface::mqprio`). A delete passes the
    /// all-zero value and its error is ignored.
    fn setup_tc_mqprio(&self, _: &mut Mqprio) -> Result<()> {
        Err(95)
    }
    fn flow_rules(&self) -> Result<Vec<FlowRule>> {
        Err(95)
    }
    fn set_flow_rules(&self, _: Vec<FlowRule>) -> Result<()> {
        Err(95)
    }
    /// Location space, decoder and `data` semantics for this driver's
    /// RXNFC rules. Default: igc (65 locations, igc decoder).
    fn rxnfc_caps(&self) -> RxnfcCaps {
        RxnfcCaps::IGC
    }
    /// ETHTOOL_GRXCLSRULE. Default: the rule at `location` in
    /// `flow_rules()`, -ENOENT when absent (Atlantic `aq_get_rxnfc_rule`
    /// returns -EINVAL: override).
    fn flow_rule(&self, location: u16) -> Result<FlowRule> {
        self.flow_rules()?
            .into_iter()
            .find(|r| r.location == location)
            .ok_or(2)
    }
    /// ETHTOOL_SRXCLSRLINS after decoding. Default: replace any rule at
    /// the same location, keep location order, `set_flow_rules`.
    /// Atlantic `aq_add_rxnfc_rule` overrides with its own
    /// `aq_check_rule` (-EINVAL / -EOPNOTSUPP / -EEXIST) ordering.
    fn insert_flow_rule(&self, rule: FlowRule) -> Result<()> {
        let mut rules = self.flow_rules()?;
        rules.retain(|old| old.location != rule.location);
        rules.push(rule);
        rules.sort_by_key(|r| r.location);
        self.set_flow_rules(rules)
    }
    /// ETHTOOL_SRXCLSRLDEL. Default: -ENOENT when absent, else
    /// `set_flow_rules` without it (Atlantic `aq_del_rxnfc_rule`: -EINVAL).
    fn delete_flow_rule(&self, location: u16) -> Result<()> {
        let mut rules = self.flow_rules()?;
        if !rules.iter().any(|r| r.location == location) {
            return Err(2);
        }
        rules.retain(|r| r.location != location);
        self.set_flow_rules(rules)
    }
    /// Linux `ndo_fix_features`: adjust a requested feature set
    /// (`NETIF_F_*_BIT` numbering, first 64 bits) before it is applied —
    /// Atlantic `aq_ndev_fix_features` drops LRO without RXCSUM. The
    /// result is masked to the device's hardware features. Default: as is.
    fn fix_features(&self, features: u64) -> u64 {
        features
    }
    /// Linux `ndo_set_features(dev, features)`: `features` is the new
    /// active set, `changed` the bits that differ from the old one. The
    /// driver programs (or restarts for, e.g. Atlantic LRO / VLAN strip /
    /// VLAN insert) the hardware; an error keeps the old active set. Only
    /// called when the set changes. Default: accept (Linux runs without an
    /// `ndo_set_features`).
    fn set_features(&self, _features: u64, _changed: u64) -> Result<()> {
        Ok(())
    }
    /// Linux `ndo_vlan_rx_add_vid(proto, vid)`, called by
    /// `iface::vlan_vid_add` (and on a HW_VLAN_{C,S}TAG_FILTER enable) only
    /// while the matching filter feature is active.
    fn vlan_rx_add_vid(&self, _proto: u16, _vid: u16) -> Result<()> {
        Err(95)
    }
    /// Linux `ndo_vlan_rx_kill_vid(proto, vid)`.
    fn vlan_rx_kill_vid(&self, _proto: u16, _vid: u16) -> Result<()> {
        Err(95)
    }
    /// Linux `netif_device_present(dev)`: false while the device is
    /// detached (`netif_device_detach`: suspend, surprise removal). The
    /// VLAN filter core (`vlan_add_rx_filter_info` /
    /// `vlan_kill_rx_filter_info`) then answers -ENODEV instead of calling
    /// `vlan_rx_add_vid` / `vlan_rx_kill_vid`. Default: present.
    fn device_present(&self) -> bool {
        true
    }
    /// Attach a queue to registered UMEM. Caller holds network administration
    /// authority; driver holds each lease through DMA completion or quiescence.
    /// Bind a native queue while preserving DMA ownership on failure. If a
    /// restart fails after attachment, close the socket and retain its queue
    /// claim until a successful drain/reset detaches it.
    fn bind_xsk(
        &self,
        _: u16,
        _: Option<alloc::sync::Arc<crate::bypass::xdp::XdpSocket>>,
    ) -> Result<()> {
        Err(95)
    }
    fn kick_xsk(&self, _: u16) -> Result<()> {
        Ok(())
    }
    /// Linux `sriov_numvfs` read: VFs currently enabled on this PF
    /// (0 = SR-IOV off). Drivers without SR-IOV refuse with
    /// EOPNOTSUPP (95); the count is the admin path's own state,
    /// not a config-space re-read.
    fn sriov_num_vfs(&self) -> Result<u16> {
        Err(95)
    }
    /// Linux `sriov_numvfs` write / `.sriov_configure`: enable
    /// `num_vfs` VFs, or disable SR-IOV with 0. The driver enables
    /// the PCI SR-IOV capability first and allocates its
    /// device-side VF state second, rolling the bus half back when
    /// the device half fails; disable tears the device half down
    /// before the bus half. EINVAL (22) for an out-of-range count,
    /// EBUSY (16) for a resize while enabled (disable first).
    fn set_sriov_num_vfs(&self, _: u16) -> Result<()> {
        Err(95)
    }
    fn runtime_suspend(&self) -> Result<()> {
        Err(95)
    }
    fn runtime_resume(&self) -> Result<()> {
        Err(95)
    }
}

/// SIOCSHWTSTAMP: Linux `dev_set_hwtstamp` — `net_hwtstamp_validate`
/// (unknown flags -EINVAL, a `tx_type` / `rx_filter` outside the uapi
/// enums -ERANGE), then the driver's `hwtstamp_set`; returns the applied
/// configuration to copy back to the caller.
pub fn hwtstamp_set(name: &str, c: HwTstampConfig) -> Result<HwTstampConfig> {
    if c.flags & !HWTSTAMP_FLAG_MASK != 0 {
        return Err(22);
    }
    if c.tx_type > HWTSTAMP_TX_ONESTEP_P2P || c.rx_filter > HWTSTAMP_FILTER_NTP_ALL {
        return Err(34);
    }
    with_control(name, |d| d.hwtstamp_set(c))
}
/// Linux `sriov_numvfs` read for netdev `name`: VFs currently
/// enabled on its PF (the sysfs attr's show, via the filesystem
/// hook — filesystem must not depend on this crate).
pub fn sriov_num_vfs(name: &str) -> Result<u16> {
    with_control(name, |d| d.sriov_num_vfs())
}

/// Linux `sriov_numvfs` write for netdev `name`: enable `num_vfs`
/// VFs, or disable SR-IOV with 0 (`.sriov_configure`).
pub fn set_sriov_num_vfs(name: &str, num_vfs: u16) -> Result<()> {
    with_control(name, |d| d.set_sriov_num_vfs(num_vfs))
}

/// SIOCGHWTSTAMP: the driver's `hwtstamp_get`.
pub fn hwtstamp_get(name: &str) -> Result<HwTstampConfig> {
    with_control(name, |d| d.hwtstamp_get())
}

pub fn with_control<T>(name: &str, f: impl FnOnce(&dyn NicControl) -> Result<T>) -> Result<T> {
    let control = crate::iface::device_control(name).ok_or_else(|| {
        if crate::iface::lookup(name).is_some() {
            95
        } else {
            19
        }
    })?;
    f(control.nic().ok_or(95)?)
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_lib::sync::IrqSafeSpinLock;
    #[derive(Debug)]
    struct Model(
        IrqSafeSpinLock<Settings>,
        IrqSafeSpinLock<alloc::vec::Vec<FlowRule>>,
    );
    impl crate::iface::DeviceControl for Model {
        fn configure(&self, _: &crate::iface::DeviceConfig) -> Result<()> {
            Ok(())
        }
        fn nic(&self) -> Option<&dyn NicControl> {
            Some(self)
        }
    }
    impl NicControl for Model {
        fn settings(&self) -> Result<Settings> {
            Ok(self.0.lock().clone())
        }
        fn set_settings(&self, s: Settings) -> Result<()> {
            s.validate(4, false)?;
            *self.0.lock() = s;
            Ok(())
        }
        fn statistics(&self) -> Result<Vec<Statistic>> {
            Ok(alloc::vec![Statistic {
                name: String::from("rx_packets"),
                value: 123
            }])
        }
        fn flow_rules(&self) -> Result<Vec<FlowRule>> {
            Ok(self.1.lock().clone())
        }
        fn set_flow_rules(&self, rules: Vec<FlowRule>) -> Result<()> {
            *self.1.lock() = rules;
            Ok(())
        }
        fn permanent_mac(&self) -> Result<[u8; 6]> {
            Ok([2, 1, 2, 3, 4, 5])
        }
    }
    fn defaults() -> Settings {
        Settings {
            rx_entries: 256,
            tx_entries: 256,
            channels: 2,
            coalesce_us: 166,
            rss: crate::rss::RssConfig::standard(2, 128),
            link: LinkSettings::default(),
            pause: Pause::default(),
            eee: false,
            wake: 0,
        }
    }
    fn send(_: &[u8], _: crate::TxMeta) -> core::result::Result<(), ()> {
        Ok(())
    }
    struct Interface(String);
    impl Drop for Interface {
        fn drop(&mut self) {
            crate::iface::unregister(&self.0);
        }
    }
    fn setup() -> (Interface, narf_lib::tcb_arena::TcbArc<Model>) {
        let name = crate::iface::register("nic-control%d", [2, 1, 2, 3, 4, 5], send);
        let m = narf_lib::tcb_arena::TcbArc::new(Model(
            IrqSafeSpinLock::new(defaults()),
            IrqSafeSpinLock::new(alloc::vec::Vec::new()),
        ));
        crate::iface::set_device_control(&name, m.clone());
        (Interface(name), m)
    }
    fn put(b: &mut [u8], at: usize, v: u32) {
        b[at..at + 4].copy_from_slice(&v.to_ne_bytes());
    }
    fn get(b: &[u8], at: usize) -> u32 {
        u32::from_ne_bytes(b[at..at + 4].try_into().unwrap())
    }
    fn smoke_nic_settings_validation() -> TestResult {
        let s = defaults();
        if s.validate(4, false).is_err() {
            return TestResult::Fail("valid settings rejected");
        }
        for n in [0, 63, 65, 4097] {
            let mut bad = s.clone();
            bad.rx_entries = n;
            if bad.validate(4, false).is_ok() {
                return TestResult::Fail("invalid ring accepted");
            }
        }
        let mut bad = s.clone();
        bad.rss.indirection[127] = 2;
        if bad.validate(4, false).is_ok() {
            return TestResult::Fail("RSS targets missing queue");
        }
        if s.validate(4, true).is_ok() {
            return TestResult::Fail("gigabit NIC accepted 2500 advertisement");
        }
        bad = s;
        bad.wake = 0x10;
        if bad.validate(4, false).is_ok() {
            return TestResult::Fail("unsupported ARP wake accepted");
        }
        TestResult::Pass
    }
    kernel_test_in!("net", smoke_nic_settings_validation);
    fn smoke_ethtool_control_roundtrip_and_rejection() -> TestResult {
        let (name, m) = setup();
        let mut ring = alloc::vec![0;36];
        put(&mut ring, 0, 0x10);
        if crate::ethtool::execute(&name.0, &mut ring).is_err()
            || get(&ring, 20) != 256
            || get(&ring, 32) != 256
        {
            return TestResult::Fail("GET rings failed");
        }
        put(&mut ring, 0, 0x11);
        put(&mut ring, 20, 128);
        put(&mut ring, 32, 512);
        if crate::ethtool::execute(&name.0, &mut ring).is_err() || m.0.lock().rx_entries != 128 {
            return TestResult::Fail("SET rings failed");
        }
        put(&mut ring, 20, 63);
        if crate::ethtool::execute(&name.0, &mut ring) != Err(22) || m.0.lock().rx_entries != 128 {
            return TestResult::Fail("rejected settings committed");
        }
        let mut rss = alloc::vec![0;24];
        put(&mut rss, 0, 0x46);
        if crate::ethtool::execute(&name.0, &mut rss).is_err()
            || get(&rss, 8) != 128
            || get(&rss, 12) != 40
        {
            return TestResult::Fail("RSS size query failed");
        }
        let mut stats = alloc::vec![0;16];
        put(&mut stats, 0, 0x1d);
        put(&mut stats, 4, 1);
        if crate::ethtool::execute(&name.0, &mut stats).is_err()
            || u64::from_ne_bytes(stats[8..].try_into().unwrap()) != 123
        {
            return TestResult::Fail("stats codec failed");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/ethtool", smoke_ethtool_control_roundtrip_and_rejection);
    fn smoke_ethtool_set_eeprom_routes_to_driver() -> TestResult {
        // SETEEPROM (0x0c) must size like GETEEPROM (0x0b) and reach the
        // driver's set_nvm op; the test Model leaves the default, so the
        // op itself refuses with -EOPNOTSUPP.
        if crate::ethtool::header_size(0x0c) != Some(16) {
            return TestResult::Fail("SETEEPROM header size wrong");
        }
        let mut b = alloc::vec![0; 20];
        put(&mut b, 0, 0x0c);
        put(&mut b, 12, 4);
        if crate::ethtool::request_size(&b) != Ok(20) {
            return TestResult::Fail("SETEEPROM request size wrong");
        }
        let (name, _) = setup();
        if crate::ethtool::execute(&name.0, &mut b) != Err(95) {
            return TestResult::Fail("SETEEPROM not routed to driver op");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/ethtool", smoke_ethtool_set_eeprom_routes_to_driver);
    fn smoke_ethtool_rxnfc_gap14_and_gpermaddr() -> TestResult {
        // GPERMADDR (0x20): 8-byte header, the size word, then the
        // address. A buffer smaller than the address is -ETOOSMALL.
        if crate::ethtool::header_size(0x20) != Some(8) {
            return TestResult::Fail("GPERMADDR header size wrong");
        }
        let (name, _) = setup();
        let mut perm = alloc::vec![0; 14];
        put(&mut perm, 0, 0x20);
        put(&mut perm, 4, 6);
        if crate::ethtool::execute(&name.0, &mut perm).is_err()
            || get(&perm, 4) != 6
            || perm[8..14] != [2, 1, 2, 3, 4, 5]
        {
            return TestResult::Fail("GPERMADDR failed");
        }
        // IFLA_PERM_ADDRESS of a link message.
        let heard = crate::ipv6_conf_tests::told(0, 1, || {
            crate::netlink_route::rtmsg_ifinfo(0, &name.0, crate::netlink_route::RTM_NEWLINK);
        });
        let mut wanted = [10u16.to_ne_bytes(), 54u16.to_ne_bytes()].concat();
        wanted.extend_from_slice(&[2, 1, 2, 3, 4, 5]);
        if !heard.iter().any(|m| m.windows(10).any(|at| at == wanted)) {
            return TestResult::Fail("a link message lacks the permanent address");
        }
        let mut small = alloc::vec![0; 13];
        put(&mut small, 0, 0x20);
        put(&mut small, 4, 5);
        if crate::ethtool::execute(&name.0, &mut small) != Err(133) {
            return TestResult::Fail("GPERMADDR small buffer accepted");
        }
        // RXNFC buffers are built from the uapi layout, not from the
        // codec: flow_type @16, h_u @20 (h_dest @20, h_source @26,
        // h_proto @32), h_ext @72 (vlan_etype @80, vlan_tci @82,
        // data @84), m_u @92, m_ext @144 (vlan_etype @152,
        // vlan_tci @154, data @156), ring_cookie @168, location @176,
        // rule_cnt @184, rule_locs @188.
        let put64 = |b: &mut [u8], at: usize, v: u64| {
            b[at..at + 8].copy_from_slice(&v.to_ne_bytes());
        };
        let get64 = |b: &[u8], at: usize| u64::from_ne_bytes(b[at..at + 8].try_into().unwrap());
        let mut rule = alloc::vec![0; 192];
        let insert = |name: &str, b: &mut [u8]| crate::ethtool::execute(name, b);
        // Source MAC, full mask.
        put(&mut rule, 0, 0x32);
        put(&mut rule, 16, 0x12);
        rule[26..32].copy_from_slice(&[6, 5, 4, 3, 2, 1]);
        rule[98..104].copy_from_slice(&[255; 6]);
        put64(&mut rule, 168, 1);
        put(&mut rule, 176, 5);
        if insert(&name.0, &mut rule).is_err() {
            return TestResult::Fail("RXNFC source-MAC insert failed");
        }
        // VLAN EtherType, full mask, FLOW_EXT.
        rule.fill(0);
        put(&mut rule, 0, 0x32);
        put(&mut rule, 16, 0x12 | 0x80000000);
        rule[80..82].copy_from_slice(&[0x81, 0x00]);
        rule[152..154].copy_from_slice(&[255; 2]);
        put(&mut rule, 176, 6);
        if insert(&name.0, &mut rule).is_err() {
            return TestResult::Fail("RXNFC VLAN-EtherType insert failed");
        }
        // User data with a partial mask.
        rule.fill(0);
        put(&mut rule, 0, 0x32);
        put(&mut rule, 16, 0x12 | 0x80000000);
        rule[84..92].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        rule[156..164].copy_from_slice(&[0xff, 0xff, 0, 0, 0, 0, 0, 0]);
        put64(&mut rule, 168, 2);
        put(&mut rule, 176, 7);
        if insert(&name.0, &mut rule).is_err() {
            return TestResult::Fail("RXNFC user-data insert failed");
        }
        // Full-TCI match.
        rule.fill(0);
        put(&mut rule, 0, 0x32);
        put(&mut rule, 16, 0x12 | 0x80000000);
        rule[82..84].copy_from_slice(&[0x12, 0x34]);
        rule[154..156].copy_from_slice(&[255; 2]);
        put(&mut rule, 176, 8);
        if insert(&name.0, &mut rule).is_err() {
            return TestResult::Fail("RXNFC full-TCI insert failed");
        }
        // Wildcard: plain ETHER_FLOW, no match field at all.
        rule.fill(0);
        put(&mut rule, 0, 0x32);
        put(&mut rule, 16, 0x12);
        put64(&mut rule, 168, 3);
        put(&mut rule, 176, 9);
        if insert(&name.0, &mut rule).is_err() {
            return TestResult::Fail("RXNFC wildcard insert failed");
        }
        // RX_CLS_LOC_ANY takes the first free location (0).
        rule.fill(0);
        put(&mut rule, 0, 0x32);
        put(&mut rule, 16, 0x12);
        rule[32..34].copy_from_slice(&[0x88, 0xf7]);
        rule[104..106].copy_from_slice(&[255; 2]);
        put(&mut rule, 176, u32::MAX);
        if insert(&name.0, &mut rule).is_err() || get(&rule, 176) != 0 {
            return TestResult::Fail("RXNFC ANY location failed");
        }
        // Count and table size: 6 rules, 65 locations.
        rule.fill(0);
        put(&mut rule, 0, 0x2e);
        if crate::ethtool::execute(&name.0, &mut rule).is_err()
            || get(&rule, 184) != 6
            || get64(&rule, 8) != 65
        {
            return TestResult::Fail("RXNFC count / 65 table size wrong");
        }
        // All locations, in location order.
        let mut all = alloc::vec![0; 448];
        put(&mut all, 0, 0x30);
        put(&mut all, 184, 64);
        if crate::ethtool::execute(&name.0, &mut all).is_err()
            || get64(&all, 8) != 65
            || get(&all, 184) != 6
            || (0..6)
                .map(|i| get(&all, 188 + i * 4))
                .collect::<alloc::vec::Vec<u32>>()
                != alloc::vec![0, 5, 6, 7, 8, 9]
        {
            return TestResult::Fail("RXNFC location list wrong");
        }
        // Get the user-data rule back: same bytes, FLOW_EXT, queue 2,
        // and the table size in data, as Linux reports it.
        rule.fill(0);
        put(&mut rule, 0, 0x2f);
        put(&mut rule, 176, 7);
        if crate::ethtool::execute(&name.0, &mut rule).is_err()
            || get(&rule, 16) != 0x12 | 0x80000000
            || get64(&rule, 168) != 2
            || get64(&rule, 8) != 65
            || rule[84..92] != [1, 2, 3, 4, 5, 6, 7, 8]
            || rule[156..164] != [0xff, 0xff, 0, 0, 0, 0, 0, 0]
        {
            return TestResult::Fail("RXNFC user-data round-trip wrong");
        }
        // Get the wildcard back: plain ETHER_FLOW, queue 3, zero masks.
        rule.fill(0);
        put(&mut rule, 0, 0x2f);
        put(&mut rule, 176, 9);
        if crate::ethtool::execute(&name.0, &mut rule).is_err()
            || get(&rule, 16) != 0x12
            || get64(&rule, 168) != 3
            || rule[92..164].iter().any(|v| *v != 0)
        {
            return TestResult::Fail("RXNFC wildcard round-trip wrong");
        }
        // Rejections: a partial source-MAC mask, a bad VLAN TCI mask,
        // and an empty FLOW_EXT rule (no match at all).
        rule.fill(0);
        put(&mut rule, 0, 0x32);
        put(&mut rule, 16, 0x12);
        rule[26..32].copy_from_slice(&[6, 5, 4, 3, 2, 1]);
        rule[98..104].copy_from_slice(&[255, 255, 0, 0, 0, 0]);
        put(&mut rule, 176, 10);
        if insert(&name.0, &mut rule) != Err(95) {
            return TestResult::Fail("partial source-MAC mask accepted");
        }
        rule.fill(0);
        put(&mut rule, 0, 0x32);
        put(&mut rule, 16, 0x12 | 0x80000000);
        rule[82..84].copy_from_slice(&[0xe0, 0x00]);
        rule[154..156].copy_from_slice(&[0xf0, 0]);
        put(&mut rule, 176, 10);
        if insert(&name.0, &mut rule) != Err(95) {
            return TestResult::Fail("bad VLAN TCI mask accepted");
        }
        rule.fill(0);
        put(&mut rule, 0, 0x32);
        put(&mut rule, 16, 0x12 | 0x80000000);
        put(&mut rule, 176, 10);
        if insert(&name.0, &mut rule) != Err(22) {
            return TestResult::Fail("empty FLOW_EXT rule accepted");
        }
        // Delete one rule; the count drops.
        rule.fill(0);
        put(&mut rule, 0, 0x31);
        put(&mut rule, 176, 5);
        if crate::ethtool::execute(&name.0, &mut rule).is_err() {
            return TestResult::Fail("RXNFC delete failed");
        }
        rule.fill(0);
        put(&mut rule, 0, 0x2e);
        if crate::ethtool::execute(&name.0, &mut rule).is_err() || get(&rule, 184) != 5 {
            return TestResult::Fail("RXNFC count after delete wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/ethtool", smoke_ethtool_rxnfc_gap14_and_gpermaddr);
    fn smoke_ethtool_variable_requests_are_bounded() -> TestResult {
        for (cmd, size, offset) in [
            (4, 12, 8),
            (11, 16, 12),
            (27, 12, 8),
            (29, 8, 4),
            (26, 16, 12),
            (48, 192, 184),
            (0x38, 8, 4),
        ] {
            let mut b = alloc::vec![0;size];
            put(&mut b, 0, cmd);
            put(&mut b, offset, u32::MAX);
            if crate::ethtool::request_size(&b).is_ok() {
                return TestResult::Fail("oversized ethtool request accepted");
            }
            for n in 0..size {
                if crate::ethtool::request_size(&b[..n]).is_ok() {
                    return TestResult::Fail("short ethtool header accepted");
                }
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("net/ethtool", smoke_ethtool_variable_requests_are_bounded);
    fn smoke_ethtool_igc_surface_roundtrip() -> TestResult {
        let (name, m) = setup();
        // The test Model keeps the NicControl defaults: msglevel, priv
        // flags and RXFH fields are unimplemented, so the new commands
        // surface as -EOPNOTSUPP rather than silently succeeding.
        for cmd in [0x07u32, 0x08, 0x27, 0x28] {
            let mut b = alloc::vec![0; 8];
            put(&mut b, 0, cmd);
            if crate::ethtool::execute(&name.0, &mut b) != Err(95) {
                return TestResult::Fail("unimplemented ethtool value command accepted");
            }
        }
        let mut rxfh = alloc::vec![0; 192];
        put(&mut rxfh, 0, 0x29);
        put(&mut rxfh, 4, 1);
        if crate::ethtool::execute(&name.0, &mut rxfh) != Err(95) {
            return TestResult::Fail("unimplemented GRXFH accepted");
        }
        put(&mut rxfh, 0, 0x2a);
        put(&mut rxfh, 8, 0xf0);
        if crate::ethtool::execute(&name.0, &mut rxfh) != Err(95) {
            return TestResult::Fail("unimplemented SRXFH accepted");
        }
        // Legacy RXFH indirection: GET with size 0 reports the table size;
        // SET requires exactly 128 entries and in-range queues.
        let mut indir = alloc::vec![0; 8];
        put(&mut indir, 0, 0x38);
        if crate::ethtool::execute(&name.0, &mut indir).is_err() || get(&indir, 4) != 128 {
            return TestResult::Fail("GRXFHINDIR size query failed");
        }
        // Linux `ethtool_get_rxfh_indir`: a user size below the table's
        // is -EINVAL; the table's size gets every entry.
        let mut indir = alloc::vec![0; 16];
        put(&mut indir, 0, 0x38);
        put(&mut indir, 4, 2);
        if crate::ethtool::execute(&name.0, &mut indir) != Err(22) {
            return TestResult::Fail("GRXFHINDIR accepted a short user table");
        }
        let mut indir = alloc::vec![0; 8 + 128 * 4];
        put(&mut indir, 0, 0x38);
        put(&mut indir, 4, 128);
        if crate::ethtool::execute(&name.0, &mut indir).is_err()
            || get(&indir, 8) != 0
            || get(&indir, 12) != 1
            || get(&indir, 8 + 127 * 4) != 1
        {
            return TestResult::Fail("GRXFHINDIR entries wrong");
        }
        let mut set = alloc::vec![0; 520];
        put(&mut set, 0, 0x39);
        put(&mut set, 4, 128);
        put(&mut set, 8, 99);
        if crate::ethtool::execute(&name.0, &mut set) != Err(22) {
            return TestResult::Fail("SRXFHINDIR accepted an out-of-range queue");
        }
        let mut set = alloc::vec![0; 264];
        put(&mut set, 0, 0x39);
        put(&mut set, 4, 64);
        if crate::ethtool::execute(&name.0, &mut set) != Err(22) {
            return TestResult::Fail("SRXFHINDIR accepted a short table");
        }
        // Channels: Linux NON_Q_VECTORS is 1.
        let mut ch = alloc::vec![0; 36];
        put(&mut ch, 0, 0x3c);
        if crate::ethtool::execute(&name.0, &mut ch).is_err()
            || get(&ch, 12) != 1
            || get(&ch, 28) != 1
            || get(&ch, 32) != 2
        {
            return TestResult::Fail("GCHANNELS other_count wrong");
        }
        put(&mut ch, 0, 0x3d);
        put(&mut ch, 28, 0);
        if crate::ethtool::execute(&name.0, &mut ch) != Err(22) {
            return TestResult::Fail("SCHANNELS accepted other_count 0");
        }
        put(&mut ch, 28, 1);
        put(&mut ch, 32, 2);
        if crate::ethtool::execute(&name.0, &mut ch).is_err() || m.0.lock().channels != 2 {
            return TestResult::Fail("SCHANNELS with other_count 1 rejected");
        }
        // A generic device must not inherit I225 hardware timestamp claims.
        let mut ts = alloc::vec![0; 44];
        put(&mut ts, 0, 0x41);
        if crate::ethtool::execute(&name.0, &mut ts).is_err() || get(&ts, 4) != 0x1a {
            return TestResult::Fail("GET_TS_INFO invented hardware timestamp support");
        }
        // Coalesce: non-usecs fields are ignored (Linux), not -EOPNOTSUPP.
        let mut coal = alloc::vec![0; 92];
        put(&mut coal, 0, 0x0f);
        put(&mut coal, 4, 166);
        put(&mut coal, 8, 5);
        put(&mut coal, 20, 166);
        put(&mut coal, 24, 7);
        if crate::ethtool::execute(&name.0, &mut coal).is_err() || m.0.lock().coalesce_us != 166 {
            return TestResult::Fail("SET_COALESCE rejected non-usecs fields");
        }
        // GSSET_INFO mask bit 2 reports the priv-flag count (0 here).
        let mut info = alloc::vec![0; 24];
        put(&mut info, 0, 0x37);
        put(&mut info, 8, 6);
        if crate::ethtool::execute(&name.0, &mut info).is_err()
            || get(&info, 8) != 6
            || get(&info, 16) != 1
            || get(&info, 20) != 0
        {
            return TestResult::Fail("GSSET_INFO priv-flag count wrong");
        }
        // GSTRINGS sset 2 (priv flags) with no flags reports count 0.
        let mut strings = alloc::vec![0; 12];
        put(&mut strings, 0, 0x1b);
        put(&mut strings, 4, 2);
        if crate::ethtool::execute(&name.0, &mut strings).is_err() || get(&strings, 8) != 0 {
            return TestResult::Fail("GSTRINGS priv-flag count wrong");
        }
        // Link ksettings (Linux `ethtool_get_link_ksettings` handshake):
        // a wrong nwords gets a cleared base with
        // -__ETHTOOL_LINK_MODE_MASK_NU32 (-4) in the signed nwords byte
        // and success; nwords 4 gets the 48-byte base + three 4-word
        // masks (supported at 48, advertising at 64); a set with another
        // count is -EINVAL (`ethtool_set_link_ksettings`).
        for nwords in [0u8, 2, 3, 5, 0xfc] {
            let mut link = alloc::vec![0; 48];
            put(&mut link, 0, 0x4c);
            put(&mut link, 4, 0x1234);
            link[15] = nwords;
            if crate::ethtool::request_size(&link) != Ok(48)
                || crate::ethtool::execute(&name.0, &mut link).is_err()
                || link[15] as i8 != -4
                || get(&link, 0) != 0x4c
                || get(&link, 4) != 0
            {
                return TestResult::Fail("GLINKSETTINGS did not report 4 mask words");
            }
        }
        let mut link = alloc::vec![0; 48];
        put(&mut link, 0, 0x4c);
        link[15] = 4;
        if crate::ethtool::request_size(&link) != Ok(96) {
            return TestResult::Fail("GLINKSETTINGS request not base + 3 x 4 words");
        }
        link.resize(96, 0);
        // Caller junk in the reserved words is cleared like Linux's memset.
        put(&mut link, 20, 0xdead);
        if crate::ethtool::execute(&name.0, &mut link).is_err()
            || link[15] != 4
            || get(&link, 20) != 0
            || get(&link, 48) & (1 << 7) == 0
            || get(&link, 64) & 0xc0 != 0xc0
        {
            return TestResult::Fail("GLINKSETTINGS masks wrong");
        }
        put(&mut link, 0, 0x4d);
        link[15] = 2;
        link.truncate(48);
        if crate::ethtool::execute(&name.0, &mut link) != Err(22) {
            return TestResult::Fail("SLINKSETTINGS accepted a short mask");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/ethtool", smoke_ethtool_igc_surface_roundtrip);

    /// The RSS gets and `rss_indir_user_size`, as `net/ethtool/ioctl.c`:
    /// `ethtool_get_rxfh_indir` (size query, short user table -EINVAL, a
    /// larger one gets the table), `ethtool_get_rxfh` (reserved -EINVAL,
    /// RSS context -EOPNOTSUPP, sizes written back, a size neither 0 nor
    /// the device's — ETH_RXFH_INDIR_NO_CHANGE included — -EINVAL, hfunc
    /// Toeplitz and input_xfrm 0 whatever the caller sent), and the
    /// user-size bookkeeping of `ethtool_set_rxfh_indir` /
    /// `ethtool_set_rxfh` behind `netif_is_rxfh_configured`.
    fn smoke_ethtool_rxfh_gets_and_user_size() -> TestResult {
        let (name, _m) = setup();
        let run = |b: &mut [u8]| crate::ethtool::execute(&name.0, b);
        let mut big = alloc::vec![0u8; 8 + 200 * 4];
        put(&mut big, 0, 0x38);
        put(&mut big, 4, 200);
        if run(&mut big).is_err()
            || get(&big, 4) != 128
            || get(&big, 12) != 1
            || get(&big, 8 + 128 * 4) != 0
        {
            return TestResult::Fail("GRXFHINDIR larger user table wrong");
        }
        let rssh = |n: u32, k: u32| {
            let entries = if n == u32::MAX { 0 } else { n as usize };
            let mut b = alloc::vec![0u8; 24 + entries * 4 + k as usize];
            put(&mut b, 0, 0x46);
            put(&mut b, 8, n);
            put(&mut b, 12, k);
            b
        };
        let mut nochange = rssh(u32::MAX, 0);
        if crate::ethtool::request_size(&nochange) != Ok(24) || run(&mut nochange) != Err(22) {
            return TestResult::Fail("GRSSH indir_size NO_CHANGE not -EINVAL");
        }
        let mut rsvd = rssh(0, 0);
        rsvd[19] = 1;
        let mut ctx = rssh(0, 0);
        put(&mut ctx, 4, 3);
        let mut short = rssh(64, 0);
        if run(&mut rsvd) != Err(22) || run(&mut ctx) != Err(95) || run(&mut short) != Err(22) {
            return TestResult::Fail("GRSSH core checks wrong");
        }
        let mut query = rssh(0, 0);
        query[16] = 7;
        query[17] = 5;
        if run(&mut query).is_err()
            || get(&query, 8) != 128
            || get(&query, 12) != 40
            || query[16] != ETH_RSS_HASH_TOP
            || query[17] != 0
        {
            return TestResult::Fail("GRSSH size query wrong");
        }
        let mut full = rssh(128, 40);
        if run(&mut full).is_err() || get(&full, 24 + 4) != 1 || full[24 + 128 * 4] != 0x6d {
            return TestResult::Fail("GRSSH table / key wrong");
        }
        // rss_indir_user_size: a user table sets it, NO_CHANGE keeps it,
        // size 0 (the default table) clears it; a failed set changes
        // nothing.
        let sindir = |size: u32, q: u32| {
            let mut b = alloc::vec![0u8; 8 + size as usize * 4];
            put(&mut b, 0, 0x39);
            put(&mut b, 4, size);
            for i in 0..size as usize {
                put(&mut b, 8 + i * 4, q);
            }
            b
        };
        let ssh = |n: u32, k: u32| {
            let entries = if n == u32::MAX { 0 } else { n as usize };
            let mut b = alloc::vec![0u8; 24 + entries * 4 + k as usize];
            put(&mut b, 0, 0x47);
            put(&mut b, 8, n);
            put(&mut b, 12, k);
            b[17] = RXH_XFRM_NO_CHANGE;
            b
        };
        let size = || crate::ethtool::rss_indir_user_size(&name.0);
        let configured = || crate::ethtool::netif_is_rxfh_configured(&name.0);
        if configured() || size() != 0 {
            return TestResult::Fail("a fresh device reports a user RSS table");
        }
        let steps: [(Vec<u8>, Result<()>, u32); 6] = [
            (sindir(128, 1), Ok(()), 128),
            (ssh(u32::MAX, 40), Ok(()), 128),
            (sindir(0, 0), Ok(()), 0),
            (ssh(128, 0), Ok(()), 128),
            (sindir(128, 9), Err(22), 128),
            (ssh(0, 0), Ok(()), 0),
        ];
        for (mut b, want, after) in steps {
            if run(&mut b) != want || size() != after || configured() != (after != 0) {
                return TestResult::Fail("rss_indir_user_size does not follow Linux");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("net/ethtool", smoke_ethtool_rxfh_gets_and_user_size);

    /// What a failed RSS get has already copied out on the ioctl path
    /// (`ethtool::execute_ioctl`): `ethtool_get_rxfh` writes `struct
    /// ethtool_rxfh` with the device's sizes (128 entries, a 40-byte key)
    /// before its size -EINVAL — also for a size no device has, whose
    /// request is just the header — but nothing for the reserved-field
    /// -EINVAL or the RSS-context -EOPNOTSUPP before it;
    /// `ethtool_get_rxfh_indir` writes the size word before its
    /// short-table -EINVAL.
    fn smoke_ethtool_rxfh_error_write_back() -> TestResult {
        let (name, _m) = setup();
        let ioctl = |b: &mut [u8]| crate::ethtool::execute_ioctl(&name.0, b);
        let rssh = |n: u32, k: u32, entries: usize| {
            let mut b = alloc::vec![0u8; 24 + entries * 4 + k as usize];
            put(&mut b, 0, 0x46);
            put(&mut b, 8, n);
            put(&mut b, 12, k);
            b
        };
        let mut short = rssh(64, 0, 64);
        if ioctl(&mut short) != Err((22, 24)) || get(&short, 8) != 128 || get(&short, 12) != 40 {
            return TestResult::Fail("GRSSH size -EINVAL did not report the device sizes");
        }
        let mut nochange = rssh(u32::MAX, 0, 0);
        if ioctl(&mut nochange) != Err((22, 24)) || get(&nochange, 8) != 128 {
            return TestResult::Fail("GRSSH NO_CHANGE did not report the device sizes");
        }
        let mut huge = rssh(1 << 20, 0, 0);
        if crate::ethtool::request_size(&huge) != Ok(24)
            || ioctl(&mut huge) != Err((22, 24))
            || get(&huge, 8) != 128
            || get(&huge, 12) != 40
        {
            return TestResult::Fail("GRSSH oversized request not a header-only -EINVAL");
        }
        let mut rsvd = rssh(64, 0, 64);
        put(&mut rsvd, 20, 1);
        let mut ctx = rssh(64, 0, 64);
        put(&mut ctx, 4, 1);
        if ioctl(&mut rsvd) != Err((22, 0)) || ioctl(&mut ctx) != Err((95, 0)) {
            return TestResult::Fail("GRSSH copied out before its early checks");
        }
        let mut full = rssh(128, 40, 128);
        if ioctl(&mut full) != Ok(0) {
            return TestResult::Fail("GRSSH with the device sizes failed");
        }
        let mut indir = alloc::vec![0u8; 8 + 16 * 4];
        put(&mut indir, 0, 0x38);
        put(&mut indir, 4, 16);
        if ioctl(&mut indir) != Err((22, 8)) || get(&indir, 4) != 128 {
            return TestResult::Fail("GRXFHINDIR short table did not report the size");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/ethtool", smoke_ethtool_rxfh_error_write_back);
    fn smoke_umem_dma_lease_revocation_and_duplicates() -> TestResult {
        let umem = crate::bypass::umem::Umem::register(4096, 2048).unwrap();
        let read = umem.frame_bytes(0).unwrap();
        if umem.lease(0).is_ok() {
            return TestResult::Fail("CPU borrow aliased DMA ownership");
        }
        drop(read);
        let lease = umem.lease(0).unwrap();
        if umem.frame_bytes(0).is_some() {
            return TestResult::Fail("DMA ownership allowed CPU borrow");
        }
        if umem.lease(0).is_ok() || umem.lease(2).is_ok() {
            return TestResult::Fail("duplicate or out-of-bounds DMA ownership");
        }
        umem.revoke_soft();
        if umem.lease(1).is_ok() || lease.address() != umem.desc().base_phys {
            return TestResult::Fail("revocation invalidated in-flight DMA or granted new DMA");
        }
        drop(lease);
        TestResult::Pass
    }
    kernel_test_in!("net", smoke_umem_dma_lease_revocation_and_duplicates);
    fn smoke_ethtool_features_track_packet_policy() -> TestResult {
        let name = Interface(crate::iface::register(
            "feature-test%d",
            [2, 3, 4, 5, 6, 7],
            send,
        ));
        let caps = crate::OffloadCapabilities {
            tx_checksum: true,
            rx_checksum: true,
            max_tso_bytes: 65536,
            vlan_insert: true,
            ..crate::OffloadCapabilities::NONE
        };
        crate::iface::set_offloads(&name.0, caps);
        let mut b = alloc::vec![0;40];
        put(&mut b, 0, 0x3a);
        put(&mut b, 4, 2);
        if crate::ethtool::execute(&name.0, &mut b).is_err()
            || get(&b, 8) & 8 == 0
            || get(&b, 24) & (1 << 8) == 0
        {
            return TestResult::Fail("features unavailable without a native control hook");
        }
        let mut set = alloc::vec![0;24];
        put(&mut set, 0, 0x3b);
        put(&mut set, 4, 2);
        put(&mut set, 8, 8);
        // TX checksum off also drops TSO (checked below), but Linux's
        // ethtool_set_features reports WISH only for the requested bits:
        // `(wanted_features ^ features) & valid` is 0 here, so the result
        // is 0, not ETHTOOL_F_WISH.
        if crate::ethtool::execute_with_result(&name.0, &mut set) != Ok(0) {
            return TestResult::Fail("checksum-off request reported a WISH for unrequested TSO");
        }
        crate::iface::set_offloads(&name.0, caps); // reset must preserve policy
        let e = crate::iface::lookup(&name.0).unwrap();
        if e.offloads.tx_checksum || e.offloads.max_tso_bytes != 0 || !e.offloads.rx_checksum {
            return TestResult::Fail("feature request did not change stack packet policy");
        }
        put(&mut set, 12, 8);
        if crate::ethtool::execute_with_result(&name.0, &mut set) != Ok(0)
            || crate::iface::lookup(&name.0).unwrap().offloads != caps
        {
            return TestResult::Fail("offload reenable lost hardware capabilities");
        }
        put(&mut set, 8, 1);
        put(&mut set, 12, 1);
        if crate::ethtool::execute_with_result(&name.0, &mut set) != Ok(1) {
            return TestResult::Fail("unsupported feature was silently accepted");
        }
        let mut flags = [0; 8];
        put(&mut flags, 0, 0x26);
        if crate::ethtool::execute(&name.0, &mut flags).is_err()
            || crate::iface::lookup(&name.0).unwrap().offloads.vlan_insert
        {
            return TestResult::Fail("SFLAGS did not disable VLAN insertion policy");
        }
        let mut link = [0; 44];
        put(&mut link, 0, 1);
        if crate::ethtool::execute(&name.0, &mut link) != Err(95)
            || crate::ethtool::execute("missing-ethtool-device", &mut link) != Err(19)
        {
            return TestResult::Fail("unsupported and absent device errors conflated");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/ethtool", smoke_ethtool_features_track_packet_policy);

    fn smoke_ethtool_independent_string_counts() -> TestResult {
        #[derive(Debug)]
        struct Counts;
        impl NicControl for Counts {}
        impl crate::iface::DeviceControl for Counts {
            fn configure(&self, _: &crate::iface::DeviceConfig) -> Result<()> {
                Err(95)
            }
            fn nic(&self) -> Option<&dyn NicControl> {
                Some(self)
            }
        }
        let name = Interface(crate::iface::register(
            "count-test%d",
            [2, 3, 4, 5, 6, 8],
            send,
        ));
        crate::iface::set_device_control(&name.0, narf_lib::tcb_arena::TcbArc::new(Counts));
        let mut b = [0; 24];
        put(&mut b, 0, 0x37);
        b[8] = 0x14;
        if crate::ethtool::execute(&name.0, &mut b).is_err()
            || b[8] != 0x14
            || get(&b, 16) != 0
            || get(&b, 20) != 64
        {
            return TestResult::Fail("priv/feature counts unnecessarily require statistics");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/ethtool", smoke_ethtool_independent_string_counts);

    fn nla(out: &mut Vec<u8>, kind: u16, payload: &[u8]) {
        out.extend_from_slice(&((4 + payload.len()) as u16).to_ne_bytes());
        out.extend_from_slice(&kind.to_ne_bytes());
        out.extend_from_slice(payload);
        out.resize((out.len() + 3) & !3, 0);
    }
    fn eth_request(name: &str) -> Vec<u8> {
        let mut h = Vec::new();
        let mut text = name.as_bytes().to_vec();
        text.push(0);
        nla(&mut h, 2, &text);
        let mut req = Vec::new();
        nla(&mut req, 0x8001, &h);
        req
    }
    fn eth_context(admin: bool, ns: u64) -> crate::netlink_generic::RequestContext<'static> {
        crate::netlink_generic::RequestContext {
            net_ns_id: ns,
            admin: None,
            init_net_admin: admin,
            net_admin: admin,
            init_sys_admin: false,
            capable: admin,
            portid: 0,
            ack_cookie: None,
        }
    }
    fn smoke_ethtool_netlink_native_roundtrip() -> TestResult {
        let (name, m) = setup();
        let req = eth_request(&name.0);
        for (cmd, reply) in [
            (2, 2),
            (4, 4),
            (6, 6),
            (11, 11),
            (15, 16),
            (17, 18),
            (19, 20),
            (21, 22),
            (25, 26),
        ] {
            let Ok(r) = crate::ethtool::handle_genl(cmd, &req, false, eth_context(false, 0)) else {
                return TestResult::Fail("native GET unavailable over netlink");
            };
            if r.len() != 1 || r[0].command != reply {
                return TestResult::Fail("wrong netlink reply command");
            }
        }
        let mut set = req.clone();
        nla(&mut set, 2, &200u32.to_ne_bytes());
        nla(&mut set, 6, &200u32.to_ne_bytes());
        if crate::ethtool::handle_genl(20, &set, false, eth_context(false, 0)).err() != Some(1)
            || m.0.lock().coalesce_us != 166
        {
            return TestResult::Fail("netlink SET bypassed admin authority");
        }
        if crate::ethtool::handle_genl(20, &set, false, eth_context(true, 0)).is_err()
            || m.0.lock().coalesce_us != 200
        {
            return TestResult::Fail("netlink coalesce SET did not reach native control");
        }
        nla(&mut set, 31, &[1]);
        if crate::ethtool::handle_genl(20, &set, false, eth_context(true, 0)).err() != Some(22)
            || m.0.lock().coalesce_us != 200
        {
            return TestResult::Fail("unknown attribute accepted or mutated native state");
        }
        if crate::ethtool::handle_genl(6, &req, false, eth_context(false, 91234)).err() != Some(19)
        {
            return TestResult::Fail("netlink GET escaped its network namespace");
        }
        if crate::ethtool::ETHTOOL_MSG_MM_GET != 42
            || crate::ethtool::ETHTOOL_MSG_MM_SET != 43
            || crate::ethtool::ETHTOOL_MSG_MM_GET_REPLY != 42
        {
            return TestResult::Fail("MAC Merge command IDs disagree with Linux UAPI");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/ethtool", smoke_ethtool_netlink_native_roundtrip);
    fn smoke_ethtool_netlink_features_bitsets() -> TestResult {
        let (name, _) = setup();
        crate::iface::set_offloads(
            &name.0,
            crate::OffloadCapabilities {
                tx_checksum: true,
                ..Default::default()
            },
        );
        for compact in [false, true] {
            let mut req = eth_request(&name.0);
            let mut bits = Vec::new();
            nla(&mut bits, 2, &64u32.to_ne_bytes());
            if compact {
                nla(&mut bits, 4, &0u64.to_ne_bytes());
                nla(&mut bits, 5, &8u64.to_ne_bytes());
            } else {
                let mut bit = Vec::new();
                nla(&mut bit, 2, b"tx-checksum-ip-generic\0");
                let mut entries = Vec::new();
                nla(&mut entries, 0x8001, &bit);
                nla(&mut bits, 0x8003, &entries);
            }
            nla(&mut req, 0x8003, &bits);
            let Ok(result) = crate::ethtool::handle_genl(12, &req, false, eth_context(true, 0))
            else {
                return TestResult::Fail("feature bitset SET rejected");
            };
            if result.len() != 1
                || result[0].command != 12
                || crate::iface::lookup(&name.0).unwrap().offloads.tx_checksum
            {
                return TestResult::Fail("feature netlink SET did not update active policy");
            }
            crate::iface::with_features(&name.0, |e| {
                e.feature_wanted = None;
                crate::ethtool::features::apply(e);
            })
            .unwrap();
            req.pop();
            req.pop();
            req.pop();
            req.pop();
            if crate::ethtool::handle_genl(12, &req, false, eth_context(true, 0)).err() != Some(22)
                || !crate::iface::lookup(&name.0).unwrap().offloads.tx_checksum
            {
                return TestResult::Fail("truncated feature SET changed policy");
            }
        }
        let mut global = Vec::new();
        let mut set = Vec::new();
        nla(&mut set, 1, &4u32.to_ne_bytes());
        let mut sets = Vec::new();
        nla(&mut sets, 0x8001, &set);
        nla(&mut global, 0x8002, &sets);
        if crate::ethtool::handle_genl(1, &global, false, eth_context(false, 0)).is_err() {
            return TestResult::Fail("global feature string set requires a NIC");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/ethtool", smoke_ethtool_netlink_features_bitsets);

    /// A multi-gig device with Atlantic-shaped limits (`aq_hw_caps_s`:
    /// 8 queues, 32..=8184 descriptors in multiples of 8, 64-entry RSS
    /// table, WAKE_MAGIC | WAKE_PHY, no `get_channels`).
    #[derive(Debug)]
    struct Multigig(IrqSafeSpinLock<Settings>, IrqSafeSpinLock<Coalesce>);
    fn multigig_bounds() -> SettingsBounds {
        let ring = RingBounds {
            min: 32,
            max: 8184,
            multiple: 8,
        };
        SettingsBounds {
            max_queues: 8,
            rx_ring: ring,
            tx_ring: ring,
            coalesce_max: 0x1ff * 2,
            rss_key_len: 40,
            rss_indirection_len: 64,
            link_modes: LINK_MODES_ALL,
            forced_link_modes: LINK_MODES_ALL,
            forced_rejects_eee: false,
            wake_modes: 0x21,
            other_channels: None,
        }
    }
    impl crate::iface::DeviceControl for Multigig {
        fn configure(&self, _: &crate::iface::DeviceConfig) -> Result<()> {
            Ok(())
        }
        fn nic(&self) -> Option<&dyn NicControl> {
            Some(self)
        }
    }
    impl NicControl for Multigig {
        fn settings(&self) -> Result<Settings> {
            Ok(self.0.lock().clone())
        }
        fn set_settings(&self, s: Settings) -> Result<()> {
            s.validate_with(&self.bounds())?;
            *self.0.lock() = s;
            Ok(())
        }
        fn supported_link_modes(&self) -> u32 {
            LINK_MODES_ALL
        }
        fn bounds(&self) -> SettingsBounds {
            multigig_bounds()
        }
        fn link_ksettings(&self) -> Result<LinkKsettings> {
            Ok(LinkKsettings {
                supported: link_modes_to_ethtool(LINK_MODES_ALL)
                    | (1 << ETHTOOL_LINK_MODE_AUTONEG)
                    | (1 << ETHTOOL_LINK_MODE_FIBRE),
                advertising: link_modes_to_ethtool(LINK_10000_FULL | LINK_5000_FULL),
                lp_advertising: link_modes_to_ethtool(LINK_10000_FULL),
                port: PORT_FIBRE,
                autoneg: true,
                speed_mbps: Some(10000),
                full_duplex: Some(true),
                lanes: 0,
            })
        }
        fn eee_status(&self) -> Result<EeeStatus> {
            Ok(EeeStatus {
                advertised: LINK_10000_FULL | LINK_1000_FULL,
                partner: LINK_10000_FULL,
                active: true,
                tx_lpi: true,
            })
        }
        fn eee_supported(&self) -> u32 {
            LINK_10000_FULL | LINK_1000_FULL | LINK_100_FULL
        }
        fn check_eee(&self, _: bool, _: bool, _: bool, _: u32) -> Result<()> {
            Ok(())
        }
        fn coalesce_supported(&self) -> Option<u32> {
            Some(ETHTOOL_COALESCE_USECS | ETHTOOL_COALESCE_MAX_FRAMES)
        }
        fn coalesce(&self) -> Result<Coalesce> {
            Ok(*self.1.lock())
        }
        /// `aq_ethtool_set_coalesce`.
        fn set_coalesce(&self, c: Coalesce) -> Result<()> {
            if c.rx_max_frames > 1 || c.tx_max_frames > 1 {
                return Err(95);
            }
            if c.rx_max_frames != u32::from(c.rx_usecs == 0)
                || c.tx_max_frames != u32::from(c.tx_usecs == 0)
            {
                return Err(95);
            }
            if c.rx_usecs > 0x1ff * 2 || c.tx_usecs > 0x1ff * 2 {
                return Err(22);
            }
            *self.1.lock() = c;
            Ok(())
        }
    }
    fn smoke_ethtool_multigig_link_modes_and_bounds() -> TestResult {
        // Native ↔ ETHTOOL_LINK_MODE_* mapping.
        if link_modes_to_ethtool(LINK_MODES_ALL) != 0x3f | (1 << 12) | (1 << 47) | (1 << 48)
            || link_modes_from_ethtool(link_modes_to_ethtool(LINK_MODES_ALL)) != LINK_MODES_ALL
            || link_modes_to_ethtool(0x3f) as u32 != 0x2f
            || link_mode_for_speed(5000, true) != LINK_5000_FULL
            || link_mode_for_speed(2500, false) != 0
        {
            return TestResult::Fail("link-mode mapping wrong");
        }
        let b = multigig_bounds();
        if b.rx_ring.clamp(5) != 32 || b.rx_ring.clamp(33) != 40 || b.rx_ring.clamp(9000) != 8184 {
            return TestResult::Fail("ring clamp is not ALIGN(min(max(n,min),max))");
        }
        let mut s = Settings {
            rx_entries: 2048,
            tx_entries: 4096,
            channels: 8,
            coalesce_us: 1022,
            rss: crate::rss::RssConfig::standard(8, 64),
            link: LinkSettings {
                advertised: LINK_10000_FULL | LINK_5000_FULL,
                ..LinkSettings::default()
            },
            pause: Pause::default(),
            eee: false,
            wake: 0x21,
        };
        if s.validate_with(&b).is_err() || s.validate(4, false).is_ok() {
            return TestResult::Fail("bounds not parameterised");
        }
        s.link = LinkSettings {
            advertised: LINK_10000_FULL,
            autoneg: false,
            speed_mbps: 10000,
            full_duplex: true,
        };
        s.eee = true;
        if s.validate_with(&b).is_err() {
            return TestResult::Fail("forced 10G rejected under multigig bounds");
        }
        s.link.full_duplex = false;
        if s.validate_with(&b).is_ok() {
            return TestResult::Fail("forced 10G half duplex accepted");
        }
        let name = Interface(crate::iface::register(
            "multigig%d",
            [2, 9, 9, 9, 9, 1],
            send,
        ));
        s.link = LinkSettings::default();
        s.eee = false;
        crate::iface::set_device_control(
            &name.0,
            narf_lib::tcb_arena::TcbArc::new(Multigig(
                IrqSafeSpinLock::new(s),
                IrqSafeSpinLock::new(Coalesce::default()),
            )),
        );
        // GLINKSETTINGS: driver masks verbatim in 4-word masks
        // (supported 48, advertising 64, lp_advertising 80), FIBRE port,
        // 10G speed.
        let mut link = alloc::vec![0; 96];
        put(&mut link, 0, 0x4c);
        link[15] = 4;
        if crate::ethtool::execute(&name.0, &mut link).is_err()
            || get(&link, 4) != 10000
            || link[8] != 1
            || link[9] != PORT_FIBRE
            || get(&link, 48) & (1 << 12) == 0
            || get(&link, 52) & ((1 << 15) | (1 << 16)) != (1 << 15) | (1 << 16)
            || get(&link, 56) != 0
            || get(&link, 60) != 0
            || get(&link, 64) != 1 << 12
            || get(&link, 68) != 1 << 16
            || get(&link, 80) != 1 << 12
            || get(&link, 84) != 0
        {
            return TestResult::Fail("GLINKSETTINGS did not carry driver ksettings");
        }
        // SLINKSETTINGS with 5G advertised reaches Settings::link.
        put(&mut link, 0, 0x4d);
        put(&mut link, 64, 0);
        put(&mut link, 68, 1 << 16);
        link[11] = 1;
        if crate::ethtool::execute(&name.0, &mut link).is_err() {
            return TestResult::Fail("SLINKSETTINGS 5G rejected");
        }
        // GSET (legacy): low 32 bits, lp_advertising, port.
        let mut cmd = alloc::vec![0; 44];
        put(&mut cmd, 0, 0x01);
        if crate::ethtool::execute(&name.0, &mut cmd).is_err()
            || get(&cmd, 4) & (1 << 12) == 0
            || get(&cmd, 32) != 1 << 12
            || cmd[15] != PORT_FIBRE
        {
            return TestResult::Fail("GSET did not carry driver ksettings");
        }
        // Rings report the driver maxima; above-max is -EINVAL.
        let mut ring = alloc::vec![0; 36];
        put(&mut ring, 0, 0x10);
        if crate::ethtool::execute(&name.0, &mut ring).is_err()
            || get(&ring, 4) != 8184
            || get(&ring, 16) != 8184
        {
            return TestResult::Fail("GRINGPARAM maxima not per driver");
        }
        put(&mut ring, 0, 0x11);
        put(&mut ring, 20, 8192);
        if crate::ethtool::execute(&name.0, &mut ring) != Err(22) {
            return TestResult::Fail("SRINGPARAM above maximum accepted");
        }
        // No get_channels: -EOPNOTSUPP.
        let mut ch = alloc::vec![0; 36];
        put(&mut ch, 0, 0x3c);
        if crate::ethtool::execute(&name.0, &mut ch) != Err(95) {
            return TestResult::Fail("GCHANNELS answered without a channels bound");
        }
        // WoL supported mask and RSS sizes come from the bounds.
        let mut wol = alloc::vec![0; 20];
        put(&mut wol, 0, 0x05);
        if crate::ethtool::execute(&name.0, &mut wol).is_err() || get(&wol, 4) != 0x21 {
            return TestResult::Fail("GWOL supported not per driver");
        }
        let mut indir = alloc::vec![0; 8];
        put(&mut indir, 0, 0x38);
        if crate::ethtool::execute(&name.0, &mut indir).is_err() || get(&indir, 4) != 64 {
            return TestResult::Fail("GRXFHINDIR size not per driver");
        }
        let mut rss = alloc::vec![0; 24];
        put(&mut rss, 0, 0x46);
        if crate::ethtool::execute(&name.0, &mut rss).is_err()
            || get(&rss, 8) != 64
            || get(&rss, 12) != 40
        {
            return TestResult::Fail("GRSSH sizes not per driver");
        }
        // EEE: 10G is legacy bit 12.
        let mut eee = alloc::vec![0; 40];
        put(&mut eee, 0, 0x44);
        if crate::ethtool::execute(&name.0, &mut eee).is_err()
            || get(&eee, 4) != (1 << 12) | (1 << 5) | (1 << 3)
            || get(&eee, 8) != (1 << 12) | (1 << 5)
            || get(&eee, 12) != 1 << 12
        {
            return TestResult::Fail("GEEE multigig masks wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/ethtool", smoke_ethtool_multigig_link_modes_and_bounds);

    /// Find netlink attribute `kind` in a flat attribute stream.
    fn find_nla(raw: &[u8], kind: u16) -> Option<&[u8]> {
        let mut at = 0;
        while at + 4 <= raw.len() {
            let len = u16::from_ne_bytes([raw[at], raw[at + 1]]) as usize;
            let k = u16::from_ne_bytes([raw[at + 2], raw[at + 3]]) & 0x3fff;
            if len < 4 || at + len > raw.len() {
                return None;
            }
            if k == kind {
                return Some(&raw[at + 4..at + len]);
            }
            at += (len + 3) & !3;
        }
        None
    }
    fn smoke_ethtool_coalesce_rx_tx_and_supported_mask() -> TestResult {
        let name = Interface(crate::iface::register(
            "coalesce%d",
            [2, 9, 9, 9, 9, 2],
            send,
        ));
        let m = narf_lib::tcb_arena::TcbArc::new(Multigig(
            IrqSafeSpinLock::new(defaults()),
            IrqSafeSpinLock::new(Coalesce {
                rx_usecs: 256,
                tx_usecs: 512,
                ..Coalesce::default()
            }),
        ));
        crate::iface::set_device_control(&name.0, m.clone());
        let mut coal = alloc::vec![0; 92];
        put(&mut coal, 0, 0x0e);
        if crate::ethtool::execute(&name.0, &mut coal).is_err()
            || get(&coal, 4) != 256
            || get(&coal, 20) != 512
            || get(&coal, 8) != 0
        {
            return TestResult::Fail("GCOALESCE lost separate rx/tx usecs");
        }
        // A nonzero field outside USECS|MAX_FRAMES is -EOPNOTSUPP
        // (ethtool_set_coalesce_supported) before the driver runs.
        put(&mut coal, 0, 0x0f);
        put(&mut coal, 12, 3);
        if crate::ethtool::execute(&name.0, &mut coal) != Err(95) {
            return TestResult::Fail("unsupported rx_coalesce_usecs_irq accepted");
        }
        put(&mut coal, 12, 0);
        put(&mut coal, 4, 100);
        put(&mut coal, 20, 0);
        put(&mut coal, 24, 1);
        if crate::ethtool::execute(&name.0, &mut coal).is_err()
            || *m.1.lock()
                != (Coalesce {
                    rx_usecs: 100,
                    rx_max_frames: 0,
                    tx_usecs: 0,
                    tx_max_frames: 1,
                })
        {
            return TestResult::Fail("SCOALESCE rx/tx + max_frames not committed");
        }
        // The driver's own rule (frame counting unsupported).
        put(&mut coal, 8, 1);
        if crate::ethtool::execute(&name.0, &mut coal) != Err(95) {
            return TestResult::Fail("driver set_coalesce rule bypassed");
        }
        // Netlink: GET reports the four supported attributes only.
        let req = eth_request(&name.0);
        let Ok(r) = crate::ethtool::handle_genl(19, &req, false, eth_context(false, 0)) else {
            return TestResult::Fail("COALESCE_GET failed");
        };
        let attrs = &r[0].attrs;
        if find_nla(attrs, 2) != Some(&100u32.to_ne_bytes()[..])
            || find_nla(attrs, 7) != Some(&1u32.to_ne_bytes()[..])
            || find_nla(attrs, 3).is_none()
            || find_nla(attrs, 6).is_none()
            || find_nla(attrs, 4).is_some()
        {
            return TestResult::Fail("COALESCE_GET attributes not per supported mask");
        }
        // SET: an unsupported attribute is -EINVAL; supported ones apply.
        let mut set = req.clone();
        nla(&mut set, 4, &5u32.to_ne_bytes());
        if crate::ethtool::handle_genl(20, &set, false, eth_context(true, 0)).err() != Some(22) {
            return TestResult::Fail("COALESCE_SET accepted an unsupported attribute");
        }
        let mut set = req.clone();
        nla(&mut set, 6, &300u32.to_ne_bytes());
        nla(&mut set, 7, &0u32.to_ne_bytes());
        if crate::ethtool::handle_genl(20, &set, false, eth_context(true, 0)).is_err()
            || m.1.lock().tx_usecs != 300
            || m.1.lock().rx_usecs != 100
        {
            return TestResult::Fail("COALESCE_SET tx usecs did not reach the driver");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "net/ethtool",
        smoke_ethtool_coalesce_rx_tx_and_supported_mask
    );

    /// Extended-mode RXNFC with Atlantic-shaped rules: 40 locations
    /// (`AQ_RX_MAX_RXNFC_LOC` = 39), no table size in `data`, -EINVAL for
    /// an absent rule, -EEXIST for a duplicate match (`aq_match_filter`).
    #[derive(Debug)]
    struct Classifier(IrqSafeSpinLock<Vec<FlowRule>>);
    impl crate::iface::DeviceControl for Classifier {
        fn configure(&self, _: &crate::iface::DeviceConfig) -> Result<()> {
            Ok(())
        }
        fn nic(&self) -> Option<&dyn NicControl> {
            Some(self)
        }
    }
    impl NicControl for Classifier {
        fn flow_rules(&self) -> Result<Vec<FlowRule>> {
            Ok(self.0.lock().clone())
        }
        fn rxnfc_caps(&self) -> RxnfcCaps {
            RxnfcCaps {
                max_rules: 40,
                extended: true,
                table_size_in_data: false,
            }
        }
        fn flow_rule(&self, location: u16) -> Result<FlowRule> {
            self.0
                .lock()
                .iter()
                .find(|r| r.location == location)
                .cloned()
                .ok_or(22)
        }
        fn insert_flow_rule(&self, rule: FlowRule) -> Result<()> {
            let spec = rule.spec.ok_or(22)?;
            if rule.location > 39 || spec.flow_type & FLOW_MAC_EXT != 0 {
                return Err(22);
            }
            let mut rules = self.0.lock();
            if rules
                .iter()
                .any(|r| r.location != rule.location && r.spec == rule.spec)
            {
                return Err(17);
            }
            rules.retain(|r| r.location != rule.location);
            rules.push(rule);
            rules.sort_by_key(|r| r.location);
            Ok(())
        }
        fn delete_flow_rule(&self, location: u16) -> Result<()> {
            let mut rules = self.0.lock();
            let before = rules.len();
            rules.retain(|r| r.location != location);
            if rules.len() == before {
                return Err(22);
            }
            Ok(())
        }
    }
    fn smoke_ethtool_rxnfc_extended_l3l4_vlan_drop() -> TestResult {
        let name = Interface(crate::iface::register(
            "classify%d",
            [2, 9, 9, 9, 9, 3],
            send,
        ));
        let m = narf_lib::tcb_arena::TcbArc::new(Classifier(IrqSafeSpinLock::new(Vec::new())));
        crate::iface::set_device_control(&name.0, m.clone());
        let put64 = |b: &mut [u8], at: usize, v: u64| {
            b[at..at + 8].copy_from_slice(&v.to_ne_bytes());
        };
        let get64 = |b: &[u8], at: usize| u64::from_ne_bytes(b[at..at + 8].try_into().unwrap());
        let run = |b: &mut [u8]| crate::ethtool::execute(&name.0, b);
        // TCP_V4_FLOW: 10.0.0.1/32 -> port 80, queue 2, location 32.
        let mut tcp = alloc::vec![0; 192];
        put(&mut tcp, 0, 0x32);
        put(&mut tcp, 16, TCP_V4_FLOW);
        tcp[20..24].copy_from_slice(&[10, 0, 0, 1]);
        tcp[30..32].copy_from_slice(&80u16.to_be_bytes());
        tcp[92..96].fill(0xff);
        tcp[102..104].fill(0xff);
        put64(&mut tcp, 168, 2);
        put(&mut tcp, 176, 32);
        // IPV6_USER_FLOW, l4_proto UDP, dst ::1, drop, location 36.
        let mut v6 = alloc::vec![0; 192];
        put(&mut v6, 0, 0x32);
        put(&mut v6, 16, IPV6_USER_FLOW);
        v6[51] = 1;
        v6[57] = 17;
        v6[108..124].fill(0xff);
        put64(&mut v6, 168, RX_CLS_FLOW_DISC);
        put(&mut v6, 176, 36);
        // ETHER_FLOW | FLOW_EXT VLAN-id 100 (m_ext.vlan_tci VLAN_VID_MASK).
        let mut vid = alloc::vec![0; 192];
        put(&mut vid, 0, 0x32);
        put(&mut vid, 16, ETHER_FLOW | FLOW_EXT);
        vid[82..84].copy_from_slice(&100u16.to_be_bytes());
        vid[154..156].copy_from_slice(&VLAN_VID_MASK.to_be_bytes());
        put64(&mut vid, 168, 1);
        put(&mut vid, 176, 0);
        for b in [&mut tcp, &mut v6, &mut vid] {
            if run(b).is_err() {
                return TestResult::Fail("extended RXNFC insert failed");
            }
        }
        {
            let rules = m.0.lock();
            let Some(FlowSpec {
                value: FlowHeader::Ip4(h),
                ..
            }) = rules.iter().find(|r| r.location == 32).and_then(|r| r.spec)
            else {
                return TestResult::Fail("TCP_V4 rule not decoded as Ip4");
            };
            if h.src != [10, 0, 0, 1] || h.dst_port != 80 {
                return TestResult::Fail("TCP_V4 fields decoded wrong");
            }
            let v6r = rules.iter().find(|r| r.location == 36).unwrap();
            if !v6r.drop || !v6r.spec.is_some_and(|s| s.is_ipv6()) {
                return TestResult::Fail("IPv6 drop rule decoded wrong");
            }
        }
        // GRXCLSRULE returns exactly the inserted spec.
        for want in [&tcp, &v6, &vid] {
            let mut got = alloc::vec![0; 192];
            put(&mut got, 0, 0x2f);
            put(&mut got, 176, get(want, 176));
            if run(&mut got).is_err() || got[16..184] != want[16..184] {
                return TestResult::Fail("GRXCLSRULE not lossless");
            }
        }
        // CNT leaves data alone; ALL reports the active count in data.
        let mut cnt = alloc::vec![0; 192];
        put(&mut cnt, 0, 0x2e);
        put64(&mut cnt, 8, 0x1234);
        if run(&mut cnt).is_err() || get(&cnt, 184) != 3 || get64(&cnt, 8) != 0x1234 {
            return TestResult::Fail("GRXCLSRLCNT data semantics wrong");
        }
        let mut all = alloc::vec![0; 204];
        put(&mut all, 0, 0x30);
        put(&mut all, 184, 3);
        if run(&mut all).is_err()
            || get64(&all, 8) != 3
            || [get(&all, 188), get(&all, 192), get(&all, 196)] != [0, 32, 36]
        {
            return TestResult::Fail("GRXCLSRLALL wrong");
        }
        // Driver-owned errors: absent rule, duplicate, location range.
        let mut missing = alloc::vec![0; 192];
        put(&mut missing, 0, 0x2f);
        put(&mut missing, 176, 5);
        if run(&mut missing) != Err(22) {
            return TestResult::Fail("absent rule not the driver's -EINVAL");
        }
        let mut dup = tcp.clone();
        put(&mut dup, 176, 33);
        if run(&mut dup) != Err(17) {
            return TestResult::Fail("duplicate match accepted");
        }
        put(&mut dup, 176, u32::MAX);
        if run(&mut dup) != Err(22) {
            return TestResult::Fail("RX_CLS_LOC_ANY allocated without a table size");
        }
        // A flow type with no modelled layout (AH_ESP_V4_FLOW) is -EINVAL.
        let mut ah = tcp.clone();
        put(&mut ah, 16, 0x04);
        put(&mut ah, 176, 34);
        if run(&mut ah) != Err(22) {
            return TestResult::Fail("unmodelled flow type accepted");
        }
        let mut del = alloc::vec![0; 192];
        put(&mut del, 0, 0x31);
        put(&mut del, 176, 36);
        if run(&mut del).is_err() || m.0.lock().len() != 2 || run(&mut del) != Err(22) {
            return TestResult::Fail("SRXCLSRLDEL wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/ethtool", smoke_ethtool_rxnfc_extended_l3l4_vlan_drop);

    /// `aq_ndev_set_features` / `aq_ndev_fix_features` / `aq_ndo_vlan_rx_*`
    /// shaped hooks recording every call.
    #[derive(Debug)]
    struct FeatureNic {
        sets: IrqSafeSpinLock<Vec<(u64, u64)>>,
        vlans: IrqSafeSpinLock<Vec<(bool, u16)>>,
        fail: core::sync::atomic::AtomicBool,
    }
    impl crate::iface::DeviceControl for FeatureNic {
        fn configure(&self, _: &crate::iface::DeviceConfig) -> Result<()> {
            Ok(())
        }
        fn nic(&self) -> Option<&dyn NicControl> {
            Some(self)
        }
    }
    const F_VLAN_FILTER: u64 = 1 << 9;
    const F_LRO: u64 = 1 << 15;
    const F_NTUPLE: u64 = 1 << 38;
    const F_RXHASH: u64 = 1 << 39;
    const F_RXCSUM: u64 = 1 << 40;
    impl NicControl for FeatureNic {
        fn fix_features(&self, features: u64) -> u64 {
            if features & F_RXCSUM == 0 {
                features & !F_LRO
            } else {
                features
            }
        }
        fn set_features(&self, features: u64, changed: u64) -> Result<()> {
            if self.fail.load(core::sync::atomic::Ordering::Relaxed) {
                return Err(5);
            }
            self.sets.lock().push((features, changed));
            Ok(())
        }
        fn vlan_rx_add_vid(&self, proto: u16, vid: u16) -> Result<()> {
            if proto != crate::iface::ETH_P_8021Q {
                return Err(22);
            }
            self.vlans.lock().push((true, vid));
            Ok(())
        }
        fn vlan_rx_kill_vid(&self, _: u16, vid: u16) -> Result<()> {
            self.vlans.lock().push((false, vid));
            Ok(())
        }
    }
    fn smoke_ethtool_driver_features_and_vlan_filter() -> TestResult {
        let name = Interface(crate::iface::register(
            "features%d",
            [2, 9, 9, 9, 9, 4],
            send,
        ));
        let m = narf_lib::tcb_arena::TcbArc::new(FeatureNic {
            sets: IrqSafeSpinLock::new(Vec::new()),
            vlans: IrqSafeSpinLock::new(Vec::new()),
            fail: core::sync::atomic::AtomicBool::new(false),
        });
        crate::iface::set_device_control(&name.0, m.clone());
        crate::iface::set_offloads(
            &name.0,
            crate::OffloadCapabilities {
                rx_checksum: true,
                ..Default::default()
            },
        );
        crate::iface::set_hw_features(
            &name.0,
            F_LRO | F_NTUPLE | F_RXHASH | F_VLAN_FILTER | F_RXCSUM,
            F_RXHASH | F_VLAN_FILTER | F_RXCSUM,
        );
        let sfeatures = |valid: u64, wanted: u64| {
            let mut b = alloc::vec![0; 24];
            put(&mut b, 0, 0x3b);
            put(&mut b, 4, 2);
            put(&mut b, 8, valid as u32);
            put(&mut b, 12, wanted as u32);
            put(&mut b, 16, (valid >> 32) as u32);
            put(&mut b, 20, (wanted >> 32) as u32);
            crate::ethtool::execute_with_result(&name.0, &mut b)
        };
        let active = || crate::iface::active_features(&name.0).unwrap_or(0);
        // GFEATURES advertises the driver bits as hardware features.
        let mut g = alloc::vec![0; 40];
        put(&mut g, 0, 0x3a);
        put(&mut g, 4, 2);
        if crate::ethtool::execute(&name.0, &mut g).is_err()
            || get(&g, 8) & (F_LRO as u32) == 0
            || get(&g, 24) & ((F_NTUPLE >> 32) as u32) == 0
            || active() & (F_RXHASH | F_VLAN_FILTER) != F_RXHASH | F_VLAN_FILTER
        {
            return TestResult::Fail("driver hw_features not reported");
        }
        // LRO on: one ndo_set_features with exactly that change.
        if sfeatures(F_LRO, F_LRO) != Ok(0)
            || m.sets.lock().last() != Some(&(active(), F_LRO))
            || active() & F_LRO == 0
        {
            return TestResult::Fail("LRO enable did not reach set_features");
        }
        // RXCSUM off: fix_features drops LRO too; LRO stays wanted. The
        // request named only RXCSUM, which was applied, so Linux's
        // `(wanted_features ^ features) & valid` reports no WISH.
        let mut g = alloc::vec![0; 40];
        put(&mut g, 0, 0x3a);
        put(&mut g, 4, 2);
        if sfeatures(F_RXCSUM, 0) != Ok(0)
            || m.sets.lock().last().map(|s| s.1) != Some(F_RXCSUM | F_LRO)
            || active() & (F_LRO | F_RXCSUM) != 0
            || crate::ethtool::execute(&name.0, &mut g).is_err()
            || get(&g, 12) & (F_LRO as u32) == 0
        {
            return TestResult::Fail("fix_features / changed mask wrong");
        }
        // A driver error keeps the old active set.
        m.fail.store(true, core::sync::atomic::Ordering::Relaxed);
        let before = active();
        if sfeatures(F_NTUPLE, F_NTUPLE) != Ok(2) || active() != before {
            return TestResult::Fail("failed set_features changed the active set");
        }
        m.fail.store(false, core::sync::atomic::Ordering::Relaxed);
        // VLAN filter: first reference programs the VID, repeats count.
        let q = crate::iface::ETH_P_8021Q;
        if crate::iface::vlan_vid_add(&name.0, q, 100).is_err()
            || crate::iface::vlan_vid_add(&name.0, q, 100).is_err()
            || *m.vlans.lock() != [(true, 100)]
            || crate::iface::vlan_vids(&name.0) != [(q, 100)]
            || crate::iface::vlan_vid_add(&name.0, q, 4096) != Err(22)
        {
            return TestResult::Fail("vlan_vid_add refcount/driver call wrong");
        }
        // Filter off: the registered VIDs are dropped from the driver.
        m.vlans.lock().clear();
        if sfeatures(F_VLAN_FILTER, 0) != Ok(0) || *m.vlans.lock() != [(false, 100)] {
            return TestResult::Fail("CTAG filter disable did not drop VIDs");
        }
        // While off, membership changes do not reach the driver; enabling
        // pushes every VID, newest first: `vlan_vid_add` `list_add`s each
        // VID at the head of `vid_list`, which `vlan_filter_push_vids`
        // walks from the head.
        m.vlans.lock().clear();
        if crate::iface::vlan_vid_add(&name.0, q, 200).is_err()
            || !m.vlans.lock().is_empty()
            || sfeatures(F_VLAN_FILTER, F_VLAN_FILTER).is_err()
            || *m.vlans.lock() != [(true, 200), (true, 100)]
        {
            return TestResult::Fail("CTAG filter enable did not push VIDs");
        }
        // The last reference kills the VID.
        m.vlans.lock().clear();
        if crate::iface::vlan_vid_del(&name.0, q, 100).is_err()
            || !m.vlans.lock().is_empty()
            || crate::iface::vlan_vid_del(&name.0, q, 100).is_err()
            || *m.vlans.lock() != [(false, 100)]
            || crate::iface::vlan_vid_del(&name.0, q, 100) != Err(2)
        {
            return TestResult::Fail("vlan_vid_del refcount/driver call wrong");
        }
        // 8021q NETDEV_UP: VID 0 joins a filtering device's table.
        m.vlans.lock().clear();
        crate::iface::set_link_state(&name.0, true);
        if !crate::iface::vlan_vids(&name.0).contains(&(q, 0)) || *m.vlans.lock() != [(true, 0)] {
            return TestResult::Fail("admin up did not add VID 0");
        }
        crate::iface::set_link_state(&name.0, false);
        if crate::iface::vlan_vids(&name.0).contains(&(q, 0)) {
            return TestResult::Fail("admin down did not remove VID 0");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/ethtool", smoke_ethtool_driver_features_and_vlan_filter);

    /// `ndo_vlan_rx_{add,kill}_vid` recorder with a failing VID and a
    /// `netif_device_present` switch.
    #[derive(Debug)]
    struct VlanNic {
        /// `(add?, vid)` for every driver call, failed adds included.
        calls: IrqSafeSpinLock<Vec<(bool, u16)>>,
        /// `vlan_rx_add_vid` of this VID fails with -EIO (0: none).
        fail_vid: core::sync::atomic::AtomicU16,
        present: core::sync::atomic::AtomicBool,
    }
    impl crate::iface::DeviceControl for VlanNic {
        fn configure(&self, _: &crate::iface::DeviceConfig) -> Result<()> {
            Ok(())
        }
        fn nic(&self) -> Option<&dyn NicControl> {
            Some(self)
        }
    }
    impl NicControl for VlanNic {
        fn device_present(&self) -> bool {
            self.present.load(core::sync::atomic::Ordering::Relaxed)
        }
        fn vlan_rx_add_vid(&self, _: u16, vid: u16) -> Result<()> {
            self.calls.lock().push((true, vid));
            if self.fail_vid.load(core::sync::atomic::Ordering::Relaxed) == vid {
                return Err(5);
            }
            Ok(())
        }
        fn vlan_rx_kill_vid(&self, _: u16, vid: u16) -> Result<()> {
            self.calls.lock().push((false, vid));
            Ok(())
        }
    }
    /// Linux `net/8021q/vlan_core.c`: `vlan_vid_add` puts each new VID at
    /// the head of `vid_list` (`list_add`), so `vlan_filter_push_vids` /
    /// `vlan_filter_drop_vids` walk newest first; a push error kills the
    /// VIDs already pushed (`list_for_each_entry_continue_reverse`) and
    /// `__netdev_update_features` still commits the features; with the
    /// device not present `vlan_{add,kill}_rx_filter_info` return -ENODEV
    /// without calling the driver. `ethtool_set_features` refuses a block
    /// count other than ETHTOOL_DEV_FEATURE_WORDS (2) and the
    /// never-change VLAN_CHALLENGED bit; `ethtool_get_features` reports 2
    /// blocks and NETIF_F_NEVER_CHANGE.
    fn smoke_vlan_filter_sync_newest_first_unwind_enodev() -> TestResult {
        use core::sync::atomic::Ordering::Relaxed;
        let name = Interface(crate::iface::register(
            "vlan-sync%d",
            [2, 9, 9, 9, 9, 6],
            send,
        ));
        let m = narf_lib::tcb_arena::TcbArc::new(VlanNic {
            calls: IrqSafeSpinLock::new(Vec::new()),
            fail_vid: core::sync::atomic::AtomicU16::new(0),
            present: core::sync::atomic::AtomicBool::new(true),
        });
        crate::iface::set_device_control(&name.0, m.clone());
        crate::iface::set_hw_features(&name.0, F_VLAN_FILTER, 0);
        let q = crate::iface::ETH_P_8021Q;
        let take = || core::mem::take(&mut *m.calls.lock());
        let sfeatures = |blocks: u32, valid: u64, wanted: u64| {
            let mut b = alloc::vec![0; 8 + blocks as usize * 8];
            put(&mut b, 0, 0x3b);
            put(&mut b, 4, blocks);
            for i in 0..blocks as usize {
                let (v, w) = if i < 2 {
                    ((valid >> (32 * i)) as u32, (wanted >> (32 * i)) as u32)
                } else {
                    (0, 0)
                };
                put(&mut b, 8 + i * 8, v);
                put(&mut b, 12 + i * 8, w);
            }
            crate::ethtool::execute_with_result(&name.0, &mut b)
        };
        let filtering = || crate::iface::active_features(&name.0).unwrap_or(0) & F_VLAN_FILTER != 0;
        // ETHTOOL_DEV_FEATURE_WORDS is 2 (64 features): 1 or 3 blocks and
        // VLAN_CHALLENGED (bit 10) in `valid` are -EINVAL.
        if sfeatures(1, F_VLAN_FILTER, F_VLAN_FILTER) != Err(22)
            || sfeatures(3, F_VLAN_FILTER, F_VLAN_FILTER) != Err(22)
            || sfeatures(2, 1 << 10, 0) != Err(22)
            || filtering()
        {
            return TestResult::Fail("SFEATURES block count / never-change check wrong");
        }
        let mut g = alloc::vec![0; 8 + 3 * 16];
        put(&mut g, 0, 0x3a);
        put(&mut g, 4, 3);
        if crate::ethtool::execute(&name.0, &mut g).is_err()
            || get(&g, 4) != 2
            || get(&g, 20) != 1 << 10
            || get(&g, 36) != 0
            || g[40..].iter().any(|b| *b != 0)
        {
            return TestResult::Fail("GFEATURES did not report 2 blocks / NEVER_CHANGE");
        }
        // Filter off: membership only. Then 300 → 200 → 100 are pushed,
        // newest first; 100 fails, so 200 and 300 are killed again.
        for vid in [100, 200, 300] {
            if crate::iface::vlan_vid_add(&name.0, q, vid).is_err() {
                return TestResult::Fail("vlan_vid_add with the filter off failed");
            }
        }
        m.fail_vid.store(100, Relaxed);
        if !take().is_empty()
            || sfeatures(2, F_VLAN_FILTER, F_VLAN_FILTER) != Ok(0)
            || take()
                != [
                    (true, 300),
                    (true, 200),
                    (true, 100),
                    (false, 200),
                    (false, 300),
                ]
            || !filtering()
        {
            return TestResult::Fail("push not newest-first / not unwound / features dropped");
        }
        // Off again: dropped newest first; on again: all pushed.
        m.fail_vid.store(0, Relaxed);
        if sfeatures(2, F_VLAN_FILTER, 0) != Ok(0)
            || take() != [(false, 300), (false, 200), (false, 100)]
            || sfeatures(2, F_VLAN_FILTER, F_VLAN_FILTER) != Ok(0)
            || take() != [(true, 300), (true, 200), (true, 100)]
        {
            return TestResult::Fail("drop / push order wrong");
        }
        // Not present: add is -ENODEV and records nothing; the last del
        // still forgets the VID; feature flips reach no driver op.
        m.present.store(false, Relaxed);
        if crate::iface::vlan_vid_add(&name.0, q, 400) != Err(19)
            || crate::iface::vlan_vid_del(&name.0, q, 300).is_err()
            || crate::iface::vlan_vids(&name.0) != [(q, 100), (q, 200)]
            || sfeatures(2, F_VLAN_FILTER, 0) != Ok(0)
            || sfeatures(2, F_VLAN_FILTER, F_VLAN_FILTER) != Ok(0)
            || !filtering()
            || !take().is_empty()
        {
            return TestResult::Fail("absent device reached the VLAN driver ops");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "net/ethtool",
        smoke_vlan_filter_sync_newest_first_unwind_enodev
    );

    /// `aq_ndo_setup_tc`-shaped mqprio offload: power-of-two TC counts up
    /// to 8, four queues per TC written back into the queue layout.
    #[derive(Debug)]
    struct TcNic(IrqSafeSpinLock<Vec<Mqprio>>);
    impl crate::iface::DeviceControl for TcNic {
        fn configure(&self, _: &crate::iface::DeviceConfig) -> Result<()> {
            Ok(())
        }
        fn nic(&self) -> Option<&dyn NicControl> {
            Some(self)
        }
    }
    impl NicControl for TcNic {
        fn setup_tc_mqprio(&self, m: &mut Mqprio) -> Result<()> {
            if m.num_tc > 8 || (m.num_tc != 0 && !m.num_tc.is_power_of_two()) {
                return Err(95);
            }
            for tc in 0..usize::from(m.num_tc) {
                m.count[tc] = 4;
                m.offset[tc] = (tc * 4) as u16;
            }
            self.0.lock().push(*m);
            Ok(())
        }
    }
    fn qdisc_request(msg_type: u16, ifindex: u32, attrs: &[u8]) -> Vec<u8> {
        let mut m = Vec::new();
        m.extend_from_slice(&((16 + 20 + attrs.len()) as u32).to_ne_bytes());
        m.extend_from_slice(&msg_type.to_ne_bytes());
        m.extend_from_slice(&(0x1u16 | 0x4 | 0x400).to_ne_bytes());
        m.extend_from_slice(&7u32.to_ne_bytes());
        m.extend_from_slice(&0u32.to_ne_bytes());
        m.extend_from_slice(&[0; 4]);
        m.extend_from_slice(&(ifindex as i32).to_ne_bytes());
        m.extend_from_slice(&0u32.to_ne_bytes());
        m.extend_from_slice(&u32::MAX.to_ne_bytes());
        m.extend_from_slice(&0u32.to_ne_bytes());
        m.extend_from_slice(attrs);
        m
    }
    /// The errno an rtnetlink ACK / error reply carries.
    fn ack_errno(replies: &[Vec<u8>]) -> i32 {
        replies.first().map_or(i32::MIN, |r| {
            -i32::from_ne_bytes(r[16..20].try_into().unwrap())
        })
    }
    fn mqprio_attrs(num_tc: u8, map: [u8; 16], tail: &[u8]) -> Vec<u8> {
        let mut opt = alloc::vec![0u8; 84];
        opt[0] = num_tc;
        opt[1..17].copy_from_slice(&map);
        opt[17] = 1;
        opt.extend_from_slice(tail);
        let mut attrs = Vec::new();
        nla(&mut attrs, 1, b"mqprio\0");
        nla(&mut attrs, 2, &opt);
        attrs
    }
    fn smoke_rtnetlink_mqprio_offload() -> TestResult {
        let name = Interface(crate::iface::register("mqprio%d", [2, 9, 9, 9, 9, 5], send));
        let m = narf_lib::tcb_arena::TcbArc::new(TcNic(IrqSafeSpinLock::new(Vec::new())));
        crate::iface::set_device_control(&name.0, m.clone());
        let Some(ifindex) = crate::netlink_route::ifindex_for_name(&name.0) else {
            return TestResult::Fail("no ifindex");
        };
        let run = |req: &[u8]| {
            ack_errno(
                &crate::netlink_route::build_replies_with_options(
                    req,
                    None,
                    crate::netlink_route::ReplyOptions {
                        net_admin: true,
                        ..Default::default()
                    },
                )
                .unwrap_or_default(),
            )
        };
        let map = [0, 0, 1, 1, 0, 0, 1, 1, 0, 0, 1, 1, 0, 0, 1, 1];
        // Channel mode, bw_rlimit shaper, per-TC max rates (bytes/s).
        let mut tail = Vec::new();
        nla(&mut tail, 1, &TC_MQPRIO_MODE_CHANNEL.to_ne_bytes());
        nla(&mut tail, 2, &TC_MQPRIO_SHAPER_BW_RATE.to_ne_bytes());
        let mut rates = Vec::new();
        nla(&mut rates, 4, &125_000_000u64.to_ne_bytes());
        nla(&mut rates, 4, &250_000_000u64.to_ne_bytes());
        nla(&mut tail, 4, &rates);
        let req = qdisc_request(36, ifindex, &mqprio_attrs(2, map, &tail));
        if run(&req) != 0 {
            return TestResult::Fail("mqprio offload rejected");
        }
        {
            let seen = m.0.lock();
            let Some(got) = seen.last() else {
                return TestResult::Fail("setup_tc_mqprio not called");
            };
            if got.num_tc != 2
                || got.prio_tc_map != map
                || got.flags != TC_MQPRIO_F_MODE | TC_MQPRIO_F_SHAPER | TC_MQPRIO_F_MAX_RATE
                || got.max_rate[..2] != [125_000_000, 250_000_000]
                || got.min_rate != [0; 16]
            {
                return TestResult::Fail("mqprio offload fields wrong");
            }
        }
        match crate::iface::mqprio(&name.0) {
            Some((stored, _)) if stored.count[1] == 4 && stored.offset[1] == 4 => {}
            _ => return TestResult::Fail("driver queue layout not kept"),
        }
        // The dump reports the root mqprio qdisc with its options.
        let mut dump = alloc::vec![0u8; 36];
        dump[..4].copy_from_slice(&36u32.to_ne_bytes());
        dump[4..6].copy_from_slice(&38u16.to_ne_bytes());
        dump[6..8].copy_from_slice(&(0x1u16 | 0x300).to_ne_bytes());
        let found = crate::netlink_route::build_dump(&dump).iter().any(|msg| {
            msg.len() > 36
                && u32::from_ne_bytes(msg[20..24].try_into().unwrap()) == ifindex
                && find_nla(&msg[36..], 1) == Some(&b"mqprio\0"[..])
                && find_nla(&msg[36..], 2).is_some_and(|o| o[0] == 2 && o[17] == 1)
        });
        if !found {
            return TestResult::Fail("mqprio qdisc missing from the dump");
        }
        // Linux validation: an out-of-range prio map is -EINVAL, a min rate
        // without the bw_rlimit shaper is -EINVAL, the driver's own refusal
        // (3 TCs) passes through.
        let mut bad = map;
        bad[3] = 2;
        if run(&qdisc_request(36, ifindex, &mqprio_attrs(2, bad, &[]))) != 22 {
            return TestResult::Fail("out-of-range prio_tc_map accepted");
        }
        let mut rate_only = Vec::new();
        nla(&mut rate_only, 3, &rates);
        if run(&qdisc_request(
            36,
            ifindex,
            &mqprio_attrs(2, map, &rate_only),
        )) != 22
        {
            return TestResult::Fail("min rate without bw_rlimit accepted");
        }
        if run(&qdisc_request(36, ifindex, &mqprio_attrs(3, [0; 16], &[]))) != 95 {
            return TestResult::Fail("driver refusal lost");
        }
        // Root delete disables the offload with the all-zero value.
        if run(&qdisc_request(37, ifindex, &[])) != 0
            || m.0.lock().last() != Some(&Mqprio::default())
            || crate::iface::mqprio(&name.0).is_some()
        {
            return TestResult::Fail("mqprio delete did not disable the offload");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/ethtool", smoke_rtnetlink_mqprio_offload);

    /// Atlantic-shaped PHY / module / LED hooks: downshift (u8) and EDPD
    /// (u16) tunables, an SFF-8472 module whose reads stop at 100 bytes,
    /// and a 2 Hz software-blinked identify LED.
    #[derive(Debug)]
    struct PhyNic {
        tunables: IrqSafeSpinLock<[u32; 2]>,
        leds: IrqSafeSpinLock<Vec<PhysIdState>>,
        blink_hz: u32,
    }
    impl crate::iface::DeviceControl for PhyNic {
        fn configure(&self, _: &crate::iface::DeviceConfig) -> Result<()> {
            Ok(())
        }
        fn nic(&self) -> Option<&dyn NicControl> {
            Some(self)
        }
    }
    impl NicControl for PhyNic {
        fn phy_tunable(&self, id: u32) -> Result<u32> {
            match id {
                ETHTOOL_PHY_DOWNSHIFT => Ok(self.tunables.lock()[0]),
                ETHTOOL_PHY_EDPD => Ok(self.tunables.lock()[1]),
                _ => Err(95),
            }
        }
        fn set_phy_tunable(&self, id: u32, value: u32) -> Result<()> {
            match id {
                ETHTOOL_PHY_DOWNSHIFT => self.tunables.lock()[0] = value,
                ETHTOOL_PHY_EDPD => self.tunables.lock()[1] = value,
                _ => return Err(95),
            }
            Ok(())
        }
        fn module_info(&self) -> Result<ModuleInfo> {
            Ok(ModuleInfo {
                kind: ETH_MODULE_SFF_8472,
                eeprom_len: ETH_MODULE_SFF_8472_LEN,
            })
        }
        fn module_eeprom(&self, offset: u32, len: u32) -> Result<Vec<u8>> {
            Ok((offset..offset + len.min(100)).map(|i| i as u8).collect())
        }
        fn set_phys_id(&self, state: PhysIdState) -> Result<u32> {
            self.leds.lock().push(state);
            Ok(if state == PhysIdState::Active {
                self.blink_hz
            } else {
                0
            })
        }
    }
    fn smoke_ethtool_phy_tunables_module_eeprom_phys_id() -> TestResult {
        let name = Interface(crate::iface::register("phyctl%d", [2, 9, 9, 9, 9, 6], send));
        let m = narf_lib::tcb_arena::TcbArc::new(PhyNic {
            tunables: IrqSafeSpinLock::new([3, 0]),
            leds: IrqSafeSpinLock::new(Vec::new()),
            blink_hz: 2,
        });
        crate::iface::set_device_control(&name.0, m.clone());
        let run = |b: &mut [u8]| crate::ethtool::execute(&name.0, b);
        // PHY_GTUNABLE downshift: u8, length 1.
        let mut t = alloc::vec![0; 17];
        put(&mut t, 0, 0x4e);
        put(&mut t, 4, ETHTOOL_PHY_DOWNSHIFT);
        put(&mut t, 8, 1);
        put(&mut t, 12, 1);
        if run(&mut t).is_err() || t[16] != 3 {
            return TestResult::Fail("PHY_GTUNABLE downshift wrong");
        }
        // Wrong width for the id is -EINVAL (ethtool_phy_tunable_valid).
        let mut bad = alloc::vec![0; 18];
        put(&mut bad, 0, 0x4e);
        put(&mut bad, 4, ETHTOOL_PHY_DOWNSHIFT);
        put(&mut bad, 8, 2);
        put(&mut bad, 12, 2);
        if run(&mut bad) != Err(22) {
            return TestResult::Fail("mis-sized tunable accepted");
        }
        // PHY_STUNABLE EDPD: u16.
        let mut e = alloc::vec![0; 18];
        put(&mut e, 0, 0x4f);
        put(&mut e, 4, ETHTOOL_PHY_EDPD);
        put(&mut e, 8, 2);
        put(&mut e, 12, 2);
        e[16..18].copy_from_slice(&ETHTOOL_PHY_EDPD_NO_TX.to_ne_bytes());
        if run(&mut e).is_err() || m.tunables.lock()[1] != u32::from(ETHTOOL_PHY_EDPD_NO_TX) {
            return TestResult::Fail("PHY_STUNABLE EDPD not applied");
        }
        // GMODULEINFO, then GMODULEEEPROM across the 100-byte partial reads.
        let mut info = alloc::vec![0; 44];
        put(&mut info, 0, 0x42);
        if run(&mut info).is_err() || get(&info, 4) != 2 || get(&info, 8) != 512 {
            return TestResult::Fail("GMODULEINFO wrong");
        }
        let mut ee = alloc::vec![0; 16 + 300];
        put(&mut ee, 0, 0x43);
        put(&mut ee, 8, 200);
        put(&mut ee, 12, 300);
        if run(&mut ee).is_err()
            || get(&ee, 8) != 200
            || get(&ee, 12) != 300
            || (0..300).any(|i| ee[16 + i] != (200 + i) as u8)
        {
            return TestResult::Fail("GMODULEEEPROM partial-read loop wrong");
        }
        let mut over = alloc::vec![0; 16 + 16];
        put(&mut over, 0, 0x43);
        put(&mut over, 8, 500);
        put(&mut over, 12, 16);
        if run(&mut over) != Err(22) {
            return TestResult::Fail("GMODULEEEPROM past eeprom_len accepted");
        }
        // Netlink MODULE_EEPROM_GET falls back to module_info/eeprom.
        let get_page = |offset: u32, len: u32, page: u8, i2c: u8| {
            let mut req = eth_request(&name.0);
            nla(&mut req, 2, &offset.to_ne_bytes());
            nla(&mut req, 3, &len.to_ne_bytes());
            nla(&mut req, 4, &[page]);
            nla(&mut req, 6, &[i2c]);
            crate::ethtool::handle_genl(31, &req, false, eth_context(false, 0))
        };
        match get_page(0, 16, 0, 0x51) {
            Ok(r) if r.len() == 1 && r[0].command == 32 => {
                if find_nla(&r[0].attrs, 7) != Some(&(0..16).collect::<Vec<u8>>()[..]) {
                    return TestResult::Fail("A2h page not at linear offset 256");
                }
            }
            _ => return TestResult::Fail("MODULE_EEPROM_GET failed"),
        }
        if get_page(0, 16, 1, 0x50).err() != Some(22)
            || get_page(100, 50, 0, 0x50).err() != Some(22)
            || get_page(0, 0, 0, 0x50).err() != Some(22)
        {
            return TestResult::Fail("MODULE_EEPROM_GET request rules not Linux");
        }
        // PHYS_ID, synchronous Linux loop: 2 Hz -> ON/OFF every 250 ms.
        let mut sleeps = Vec::new();
        let ok = crate::ethtool::phys_id(&name.0, 1, &mut |ms| {
            sleeps.push(ms);
            true
        });
        if ok.is_err()
            || sleeps != [250, 250, 250, 250]
            || *m.leds.lock()
                != [
                    PhysIdState::Active,
                    PhysIdState::On,
                    PhysIdState::Off,
                    PhysIdState::On,
                    PhysIdState::Off,
                    PhysIdState::Inactive,
                ]
        {
            return TestResult::Fail("PHYS_ID blink loop wrong");
        }
        // A second window while one runs is -EBUSY; an interrupted sleep
        // still ends with INACTIVE.
        m.leds.lock().clear();
        let mut inner = Ok(());
        let _ = crate::ethtool::phys_id(&name.0, 0, &mut |_| {
            inner = crate::ethtool::phys_id(&name.0, 1, &mut |_| true);
            false
        });
        if inner != Err(16)
            || *m.leds.lock() != [PhysIdState::Active, PhysIdState::On, PhysIdState::Inactive]
        {
            return TestResult::Fail("PHYS_ID busy / interrupt semantics wrong");
        }
        // The ioctl on a device without the hook is -EOPNOTSUPP.
        let (plain, _) = setup();
        let mut id = alloc::vec![0; 8];
        put(&mut id, 0, 0x1c);
        put(&mut id, 4, 1);
        if crate::ethtool::execute(&plain.0, &mut id) != Err(95) {
            return TestResult::Fail("PHYS_ID without set_phys_id accepted");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "net/ethtool",
        smoke_ethtool_phy_tunables_module_eeprom_phys_id
    );

    /// `aq_ndev_hwtstamp_set` / `_get`: PTPv2 filters coerce to
    /// PTP_V2_EVENT; others are -ERANGE.
    #[derive(Debug)]
    struct TstampNic(IrqSafeSpinLock<HwTstampConfig>);
    impl crate::iface::DeviceControl for TstampNic {
        fn configure(&self, _: &crate::iface::DeviceConfig) -> Result<()> {
            Ok(())
        }
        fn nic(&self) -> Option<&dyn NicControl> {
            Some(self)
        }
    }
    impl NicControl for TstampNic {
        fn hwtstamp_get(&self) -> Result<HwTstampConfig> {
            Ok(*self.0.lock())
        }
        fn hwtstamp_set(&self, mut c: HwTstampConfig) -> Result<HwTstampConfig> {
            if c.tx_type > HWTSTAMP_TX_ON {
                return Err(34);
            }
            c.rx_filter = match c.rx_filter {
                HWTSTAMP_FILTER_PTP_V2_L4_EVENT
                | HWTSTAMP_FILTER_PTP_V2_L4_SYNC
                | HWTSTAMP_FILTER_PTP_V2_L4_DELAY_REQ
                | HWTSTAMP_FILTER_PTP_V2_L2_EVENT
                | HWTSTAMP_FILTER_PTP_V2_L2_SYNC
                | HWTSTAMP_FILTER_PTP_V2_L2_DELAY_REQ
                | HWTSTAMP_FILTER_PTP_V2_SYNC
                | HWTSTAMP_FILTER_PTP_V2_DELAY_REQ => HWTSTAMP_FILTER_PTP_V2_EVENT,
                HWTSTAMP_FILTER_PTP_V2_EVENT | HWTSTAMP_FILTER_NONE => c.rx_filter,
                _ => return Err(34),
            };
            *self.0.lock() = c;
            Ok(c)
        }
    }
    fn smoke_nic_hwtstamp_filter_coercion() -> TestResult {
        let name = Interface(crate::iface::register("tstamp%d", [2, 9, 9, 9, 9, 7], send));
        crate::iface::set_device_control(
            &name.0,
            narf_lib::tcb_arena::TcbArc::new(TstampNic(IrqSafeSpinLock::new(
                HwTstampConfig::default(),
            ))),
        );
        let req = |tx_type, rx_filter| HwTstampConfig {
            flags: 0,
            tx_type,
            rx_filter,
        };
        if hwtstamp_set(&name.0, req(HWTSTAMP_TX_ON, HWTSTAMP_FILTER_PTP_V2_L4_SYNC))
            != Ok(req(HWTSTAMP_TX_ON, HWTSTAMP_FILTER_PTP_V2_EVENT))
            || hwtstamp_get(&name.0) != Ok(req(HWTSTAMP_TX_ON, HWTSTAMP_FILTER_PTP_V2_EVENT))
        {
            return TestResult::Fail("PTPv2 filter not coerced / reported");
        }
        // net_hwtstamp_validate: bad flags -EINVAL, out-of-enum -ERANGE;
        // the driver's own refusal passes through.
        let mut bad_flags = req(HWTSTAMP_TX_OFF, HWTSTAMP_FILTER_NONE);
        bad_flags.flags = 2;
        if hwtstamp_set(&name.0, bad_flags) != Err(22)
            || hwtstamp_set(&name.0, req(4, 0)) != Err(34)
            || hwtstamp_set(&name.0, req(0, 16)) != Err(34)
            || hwtstamp_set(&name.0, req(0, HWTSTAMP_FILTER_ALL)) != Err(34)
        {
            return TestResult::Fail("hwtstamp validation wrong");
        }
        // A boolean-only driver keeps the bridge: no timestamps hook here.
        let (plain, _) = setup();
        if hwtstamp_set(&plain.0, req(HWTSTAMP_TX_ONESTEP_SYNC, 0)) != Err(34)
            || hwtstamp_set(&plain.0, req(HWTSTAMP_TX_ON, HWTSTAMP_FILTER_ALL)) != Err(95)
        {
            return TestResult::Fail("boolean bridge semantics wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("net", smoke_nic_hwtstamp_filter_coercion);

    /// One per-op ethtool set hook call (Linux `ethtool_ops` set members).
    #[derive(Clone, Debug, PartialEq, Eq)]
    enum SetCall {
        Link(LinkKsettingsSet),
        Wol(WolInfo),
        Ring(RingParam),
        Pause(Pause),
        Eee(KeeeSet),
        Rxfh(Option<Vec<u32>>, Option<Vec<u8>>, u8, u8),
    }
    /// Overrides every per-op set hook and records the calls; `settings()`
    /// follows what the hooks stored (`get_wol` / `get_ringparam` ...).
    #[derive(Debug)]
    struct PerOp(IrqSafeSpinLock<Settings>, IrqSafeSpinLock<Vec<SetCall>>);
    impl crate::iface::DeviceControl for PerOp {
        fn configure(&self, _: &crate::iface::DeviceConfig) -> Result<()> {
            Ok(())
        }
        fn nic(&self) -> Option<&dyn NicControl> {
            Some(self)
        }
    }
    impl NicControl for PerOp {
        fn settings(&self) -> Result<Settings> {
            Ok(self.0.lock().clone())
        }
        fn set_link_ksettings(&self, ks: &LinkKsettingsSet) -> Result<()> {
            self.1.lock().push(SetCall::Link(*ks));
            Ok(())
        }
        fn set_wol(&self, wol: WolInfo) -> Result<()> {
            self.0.lock().wake = wol.wolopts;
            self.1.lock().push(SetCall::Wol(wol));
            Ok(())
        }
        fn set_ringparam(&self, ring: RingParam) -> Result<()> {
            self.1.lock().push(SetCall::Ring(ring));
            Ok(())
        }
        fn set_pauseparam(&self, pause: Pause) -> Result<()> {
            self.1.lock().push(SetCall::Pause(pause));
            Ok(())
        }
        fn set_eee(&self, eee: KeeeSet) -> Result<()> {
            self.1.lock().push(SetCall::Eee(eee));
            Ok(())
        }
        fn set_rxfh(&self, r: &RxfhSet<'_>) -> Result<()> {
            self.1.lock().push(SetCall::Rxfh(
                r.indir.map(<[u32]>::to_vec),
                r.key.map(<[u8]>::to_vec),
                r.hfunc,
                r.input_xfrm,
            ));
            Ok(())
        }
    }
    /// Each set command reaches its own hook on every request (Linux
    /// `ethtool_set_settings` / `_link_ksettings` / `_ringparam` /
    /// `_pauseparam` / `_eee` / `_rxfh{,_indir}` call the driver op each
    /// time), after the Linux core's checks; `ethtool_set_wol` and the
    /// netlink `ethnl_set_*` skip a request that changes nothing.
    fn smoke_ethtool_per_op_set_hooks_follow_linux_core() -> TestResult {
        let name = Interface(crate::iface::register("per-op%d", [2, 9, 9, 9, 9, 5], send));
        let m = narf_lib::tcb_arena::TcbArc::new(PerOp(
            IrqSafeSpinLock::new(defaults()),
            IrqSafeSpinLock::new(Vec::new()),
        ));
        crate::iface::set_device_control(&name.0, m.clone());
        let run = |b: &mut [u8]| crate::ethtool::execute(&name.0, b);
        let take = || core::mem::take(&mut *m.1.lock());
        // SSET (ethtool_cmd): 1000 Mb/s full, autoneg on, advertising
        // 0x2f; called twice, the op runs twice.
        let mut sset = alloc::vec![0u8; 44];
        put(&mut sset, 0, 0x02);
        put(&mut sset, 4, 0x2f);
        put(&mut sset, 8, 0x2f);
        sset[12..14].copy_from_slice(&1000u16.to_ne_bytes());
        sset[14] = DUPLEX_FULL;
        sset[18] = AUTONEG_ENABLE;
        let want = LinkKsettingsSet {
            speed: 1000,
            duplex: DUPLEX_FULL,
            autoneg: AUTONEG_ENABLE,
            supported: 0x2f,
            advertising: 0x2f,
            legacy: true,
            ..LinkKsettingsSet::default()
        };
        if run(&mut sset).is_err()
            || run(&mut sset).is_err()
            || take() != [SetCall::Link(want), SetCall::Link(want)]
        {
            return TestResult::Fail("SSET did not reach set_link_ksettings every time");
        }
        // convert_legacy_settings_to_link_ksettings: maxtxpkt is -EINVAL.
        put(&mut sset, 20, 1);
        if run(&mut sset) != Err(22) || !take().is_empty() {
            return TestResult::Fail("SSET with maxtxpkt reached the driver");
        }
        // SLINKSETTINGS: __ETHTOOL_LINK_MODE_MASK_NU32 (4) mask words,
        // speed 2500, 2.5G advertised (bit 47, advertising word 1 at
        // 68); master_slave_cfg nonzero or a wrong word count is -EINVAL
        // before the driver.
        let mut slink = alloc::vec![0u8; 96];
        put(&mut slink, 0, 0x4d);
        put(&mut slink, 4, 2500);
        slink[8] = DUPLEX_FULL;
        slink[11] = AUTONEG_ENABLE;
        slink[15] = 4;
        put(&mut slink, 68, 1 << 15);
        let want = LinkKsettingsSet {
            speed: 2500,
            duplex: DUPLEX_FULL,
            autoneg: AUTONEG_ENABLE,
            advertising: 1 << 47,
            ..LinkKsettingsSet::default()
        };
        if run(&mut slink).is_err()
            || run(&mut slink).is_err()
            || take() != [SetCall::Link(want), SetCall::Link(want)]
        {
            return TestResult::Fail("SLINKSETTINGS did not reach set_link_ksettings");
        }
        slink[17] = 1;
        let ms = run(&mut slink);
        slink[17] = 0;
        slink[15] = 1;
        if ms != Err(22) || run(&mut slink[..48]) != Err(22) || !take().is_empty() {
            return TestResult::Fail("SLINKSETTINGS core checks wrong");
        }
        // SWOL: WAKE_MAGIC (0x20) once; the same options again do not
        // call the driver; WAKE_ARP (0x10) is outside igc's 0x2f.
        let mut wol = alloc::vec![0u8; 20];
        put(&mut wol, 0, 0x06);
        put(&mut wol, 8, 0x20);
        let first = run(&mut wol);
        let repeat = run(&mut wol);
        let calls = take();
        if first.is_err()
            || repeat.is_err()
            || calls
                != [SetCall::Wol(WolInfo {
                    supported: 0x2f,
                    wolopts: 0x20,
                    sopass: [0; 6],
                })]
        {
            return TestResult::Fail("SWOL did not skip unchanged options");
        }
        wol[12] = 7;
        let sopass = run(&mut wol);
        wol[12] = 0;
        put(&mut wol, 8, 0x10);
        if sopass.is_err() || run(&mut wol) != Err(22) || take().len() != 1 {
            return TestResult::Fail("SWOL sopass / supported check wrong");
        }
        // SRINGPARAM: every request; above max (4096) or any mini count
        // is -EINVAL first.
        let mut ring = alloc::vec![0u8; 36];
        put(&mut ring, 0, 0x11);
        put(&mut ring, 20, 512);
        put(&mut ring, 32, 1024);
        let want = RingParam {
            rx_pending: 512,
            tx_pending: 1024,
            ..RingParam::default()
        };
        if run(&mut ring).is_err()
            || run(&mut ring).is_err()
            || take() != [SetCall::Ring(want), SetCall::Ring(want)]
        {
            return TestResult::Fail("SRINGPARAM did not reach set_ringparam");
        }
        put(&mut ring, 24, 1);
        let mini = run(&mut ring);
        put(&mut ring, 24, 0);
        put(&mut ring, 20, 4097);
        if mini != Err(22) || run(&mut ring) != Err(22) || !take().is_empty() {
            return TestResult::Fail("SRINGPARAM maxima not enforced by the core");
        }
        // SPAUSEPARAM / SEEE: no core check, the op runs every time.
        let mut pause = alloc::vec![0u8; 16];
        put(&mut pause, 0, 0x13);
        put(&mut pause, 8, 1);
        let mut eee = alloc::vec![0u8; 40];
        put(&mut eee, 0, 0x45);
        put(&mut eee, 8, 1 << 5);
        put(&mut eee, 20, 1);
        put(&mut eee, 28, 7);
        let p = SetCall::Pause(Pause {
            autoneg: false,
            rx: true,
            tx: false,
        });
        let e = SetCall::Eee(KeeeSet {
            advertised: 1 << 5,
            eee_enabled: true,
            tx_lpi_enabled: false,
            tx_lpi_timer: 7,
        });
        if run(&mut pause).is_err()
            || run(&mut pause).is_err()
            || run(&mut eee).is_err()
            || run(&mut eee).is_err()
            || take() != [p.clone(), p, e.clone(), e]
        {
            return TestResult::Fail("SPAUSEPARAM / SEEE did not reach their ops");
        }
        // SRXFHINDIR size 0: ethtool_rxfh_indir_default (i % 2 rings);
        // a queue past the rings or a short table is -EINVAL.
        let mut indir = alloc::vec![0u8; 8];
        put(&mut indir, 0, 0x39);
        let default: Vec<u32> = (0..128).map(|i| i % 2).collect();
        if run(&mut indir).is_err()
            || take() != [SetCall::Rxfh(Some(default.clone()), None, 0, 0xff)]
        {
            return TestResult::Fail("SRXFHINDIR size 0 did not install the default table");
        }
        let mut indir = alloc::vec![0u8; 8 + 128 * 4];
        put(&mut indir, 0, 0x39);
        put(&mut indir, 4, 128);
        put(&mut indir, 8 + 5 * 4, 2);
        let mut short = alloc::vec![0u8; 8 + 64 * 4];
        put(&mut short, 0, 0x39);
        put(&mut short, 4, 64);
        if run(&mut indir) != Err(22) || run(&mut short) != Err(22) || !take().is_empty() {
            return TestResult::Fail("SRXFHINDIR ring / size checks wrong");
        }
        // SRSSH: key only (indir NO_CHANGE), then hfunc TOP with
        // indir_size 0 (default table).
        let rssh = |n: u32, k: u32, hfunc: u8, xfrm: u8| {
            let entries = if n == u32::MAX { 0 } else { n as usize };
            let mut b = alloc::vec![0u8; 24 + entries * 4 + k as usize];
            put(&mut b, 0, 0x47);
            put(&mut b, 8, n);
            put(&mut b, 12, k);
            b[16] = hfunc;
            b[17] = xfrm;
            for i in 0..k as usize {
                b[24 + entries * 4 + i] = i as u8;
            }
            b
        };
        let key: Vec<u8> = (0..40).collect();
        if run(&mut rssh(u32::MAX, 40, 0, 0xff)).is_err()
            || run(&mut rssh(0, 0, 1, 0xff)).is_err()
            || take()
                != [
                    SetCall::Rxfh(None, Some(key), 0, 0xff),
                    SetCall::Rxfh(Some(default), None, 1, 0xff),
                ]
        {
            return TestResult::Fail("SRSSH did not reach set_rxfh");
        }
        let mut rsvd = rssh(u32::MAX, 40, 0, 0xff);
        rsvd[18] = 1;
        let mut ctx = rssh(u32::MAX, 40, 0, 0xff);
        put(&mut ctx, 4, 1);
        if run(&mut rsvd) != Err(22)
            || run(&mut ctx) != Err(95)
            || run(&mut rssh(u32::MAX, 40, 0, 3)) != Err(22)
            || run(&mut rssh(u32::MAX, 40, 0, 1)) != Err(95)
            || run(&mut rssh(u32::MAX, 0, 0, 0xff)) != Err(22)
            || run(&mut rssh(64, 0, 0, 0xff)) != Err(22)
            || !take().is_empty()
        {
            return TestResult::Fail("SRSSH core checks wrong");
        }
        // Netlink RINGS_SET / PAUSE_SET: nothing changed, no driver call
        // (`!mod`); a changed RX count reaches set_ringparam.
        let req = eth_request(&name.0);
        let mut same = req.clone();
        nla(&mut same, 6, &256u32.to_ne_bytes());
        let mut more = req.clone();
        nla(&mut more, 6, &1024u32.to_ne_bytes());
        let mut pause_same = req.clone();
        nla(&mut pause_same, 3, &[0]);
        let nl =
            |cmd: u8, r: &[u8]| crate::ethtool::handle_genl(cmd, r, false, eth_context(true, 0));
        if nl(16, &same).is_err() || nl(22, &pause_same).is_err() || !take().is_empty() {
            return TestResult::Fail("unchanged netlink set reached the driver");
        }
        if nl(16, &more).is_err()
            || take()
                != [SetCall::Ring(RingParam {
                    rx_pending: 1024,
                    tx_pending: 256,
                    ..RingParam::default()
                })]
        {
            return TestResult::Fail("netlink RINGS_SET did not reach set_ringparam");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "net/ethtool",
        smoke_ethtool_per_op_set_hooks_follow_linux_core
    );

    /// A driver with its own `get_wol` / `get_ringparam` /
    /// `get_pauseparam` / `get_channels` / `set_channels`; `settings()`
    /// counts its calls (Atlantic's runs a firmware EEE read).
    #[derive(Debug)]
    struct GetOps {
        settings_calls: core::sync::atomic::AtomicU32,
        wol: IrqSafeSpinLock<WolInfo>,
        channels: IrqSafeSpinLock<Channels>,
        rules: IrqSafeSpinLock<Vec<FlowRule>>,
        calls: IrqSafeSpinLock<Vec<&'static str>>,
    }
    impl crate::iface::DeviceControl for GetOps {
        fn configure(&self, _: &crate::iface::DeviceConfig) -> Result<()> {
            Ok(())
        }
        fn nic(&self) -> Option<&dyn NicControl> {
            Some(self)
        }
    }
    impl NicControl for GetOps {
        fn settings(&self) -> Result<Settings> {
            self.settings_calls
                .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            Ok(Settings {
                channels: self.channels.lock().combined_count as u16,
                rss: crate::rss::RssConfig::standard(4, 128),
                ..defaults()
            })
        }
        fn wol(&self) -> Result<WolInfo> {
            Ok(*self.wol.lock())
        }
        fn set_wol(&self, wol: WolInfo) -> Result<()> {
            *self.wol.lock() = wol;
            self.calls.lock().push("set_wol");
            Ok(())
        }
        fn ringparam(&self) -> Result<RingParamInfo> {
            Ok(RingParamInfo {
                rx_max_pending: 4096,
                tx_max_pending: 2048,
                rx_pending: 512,
                tx_pending: 256,
                ..RingParamInfo::default()
            })
        }
        fn set_ringparam(&self, _: RingParam) -> Result<()> {
            self.calls.lock().push("set_ringparam");
            Ok(())
        }
        fn pauseparam(&self) -> Result<Pause> {
            Ok(Pause {
                autoneg: false,
                rx: true,
                tx: false,
            })
        }
        fn channels(&self) -> Result<Channels> {
            Ok(*self.channels.lock())
        }
        fn set_channels(&self, ch: Channels) -> Result<()> {
            *self.channels.lock() = ch;
            self.calls.lock().push("set_channels");
            Ok(())
        }
        fn set_rxfh(&self, _: &RxfhSet<'_>) -> Result<()> {
            Ok(())
        }
        fn flow_rules(&self) -> Result<Vec<FlowRule>> {
            Ok(self.rules.lock().clone())
        }
    }
    /// The gets and SWOL / SRINGPARAM / SCHANNELS as `net/ethtool/ioctl.c`:
    /// GWOL / GRINGPARAM / GPAUSEPARAM / GCHANNELS call only their
    /// `get_*` op; `ethtool_set_wol` compares against `get_wol`'s
    /// wolopts *and* sopass; `ethtool_set_ringparam` bounds against
    /// `get_ringparam`'s maxima (mini / jumbo included);
    /// `ethtool_set_channels` returns 0 for unchanged counts, -EINVAL
    /// above the maxima or without an RX / TX channel, and
    /// `ethtool_check_max_channel` keeps the RX count above every ring an
    /// ntuple rule or the user-configured RSS table uses.
    fn smoke_ethtool_per_op_gets_and_set_channels() -> TestResult {
        use core::sync::atomic::Ordering;
        let name = Interface(crate::iface::register("get-op%d", [2, 9, 9, 9, 8, 5], send));
        let m = narf_lib::tcb_arena::TcbArc::new(GetOps {
            settings_calls: core::sync::atomic::AtomicU32::new(0),
            wol: IrqSafeSpinLock::new(WolInfo {
                supported: 0x21,
                wolopts: 0x20,
                sopass: [1, 2, 3, 4, 5, 6],
            }),
            channels: IrqSafeSpinLock::new(Channels {
                max_other: 1,
                max_combined: 8,
                other_count: 1,
                combined_count: 4,
                ..Channels::default()
            }),
            rules: IrqSafeSpinLock::new(Vec::new()),
            calls: IrqSafeSpinLock::new(Vec::new()),
        });
        crate::iface::set_device_control(&name.0, m.clone());
        let run = |b: &mut [u8]| crate::ethtool::execute(&name.0, b);
        let take = || core::mem::take(&mut *m.calls.lock());
        let mut gwol = alloc::vec![0u8; 20];
        put(&mut gwol, 0, 0x05);
        let mut gring = alloc::vec![0u8; 36];
        put(&mut gring, 0, 0x10);
        let mut gpause = alloc::vec![0u8; 16];
        put(&mut gpause, 0, 0x12);
        if run(&mut gwol).is_err()
            || get(&gwol, 4) != 0x21
            || get(&gwol, 8) != 0x20
            || gwol[12..18] != [1, 2, 3, 4, 5, 6]
            || run(&mut gring).is_err()
            || [4, 8, 12, 16, 20, 24, 28, 32].map(|at| get(&gring, at))
                != [4096, 0, 0, 2048, 512, 0, 0, 256]
            || run(&mut gpause).is_err()
            || [get(&gpause, 4), get(&gpause, 8), get(&gpause, 12)] != [0, 1, 0]
        {
            return TestResult::Fail("GWOL / GRINGPARAM / GPAUSEPARAM wrong");
        }
        // SWOL: same wolopts + sopass → no call; same wolopts with
        // another sopass → a call; a mode outside supported → -EINVAL.
        let mut swol = gwol.clone();
        put(&mut swol, 0, 0x06);
        let mut other_pass = swol.clone();
        other_pass[12..18].fill(0);
        let mut bad = swol.clone();
        put(&mut bad, 8, 0x10);
        if run(&mut swol).is_err()
            || !take().is_empty()
            || run(&mut other_pass).is_err()
            || take() != ["set_wol"]
            || run(&mut bad) != Err(22)
        {
            return TestResult::Fail("SWOL did not compare with get_wol");
        }
        // SRINGPARAM: get_ringparam's maxima, including the 0 mini /
        // jumbo maxima.
        let mut sring = gring.clone();
        put(&mut sring, 0, 0x11);
        let mut over = sring.clone();
        put(&mut over, 32, 2049);
        let mut mini = sring.clone();
        put(&mut mini, 24, 1);
        if run(&mut sring).is_err()
            || take() != ["set_ringparam"]
            || run(&mut over) != Err(22)
            || run(&mut mini) != Err(22)
            || !take().is_empty()
        {
            return TestResult::Fail("SRINGPARAM bounds not get_ringparam's");
        }
        if m.settings_calls.load(Ordering::Relaxed) != 0 {
            return TestResult::Fail("a WoL / ring / pause op read the whole settings()");
        }
        // GCHANNELS, then SCHANNELS.
        let mut gch = alloc::vec![0u8; 36];
        put(&mut gch, 0, 0x3c);
        if run(&mut gch).is_err() || [12, 16, 28, 32].map(|at| get(&gch, at)) != [1, 8, 1, 4] {
            return TestResult::Fail("GCHANNELS not get_channels'");
        }
        let sch = |combined: u32, rx: u32, tx: u32| {
            let mut b = gch.clone();
            put(&mut b, 0, 0x3d);
            put(&mut b, 20, rx);
            put(&mut b, 24, tx);
            put(&mut b, 32, combined);
            b
        };
        if run(&mut sch(4, 0, 0)).is_err()
            || !take().is_empty()
            || run(&mut sch(9, 0, 0)) != Err(22)
            || run(&mut sch(0, 0, 0)) != Err(22)
            || run(&mut sch(4, 1, 0)) != Err(22)
            || !take().is_empty()
        {
            return TestResult::Fail("SCHANNELS core checks wrong");
        }
        // An ntuple rule on ring 5 needs more than 5 RX channels; a drop
        // rule does not count.
        m.rules.lock().push(FlowRule {
            location: 0,
            queue: 5,
            ..FlowRule::default()
        });
        m.rules.lock().push(FlowRule {
            location: 1,
            queue: 7,
            drop: true,
            ..FlowRule::default()
        });
        if run(&mut sch(5, 0, 0)) != Err(22)
            || !take().is_empty()
            || run(&mut sch(6, 0, 0)).is_err()
            || take() != ["set_channels"]
        {
            return TestResult::Fail("SCHANNELS ignored the ntuple rules");
        }
        m.rules.lock().clear();
        // A user RSS table using rings 0..=3 (`standard(4, 128)`) needs
        // more than 3; the driver default table does not count.
        if run(&mut sch(2, 0, 0)).is_err() || take() != ["set_channels"] {
            return TestResult::Fail("SCHANNELS below a default RSS table refused");
        }
        crate::iface::with_features(&name.0, |e| e.rss_indir_user_size = 128).unwrap();
        if run(&mut sch(3, 0, 0)) != Err(22)
            || run(&mut sch(4, 0, 0)).is_err()
            || take() != ["set_channels"]
        {
            return TestResult::Fail("SCHANNELS ignored the user RSS table");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/ethtool", smoke_ethtool_per_op_gets_and_set_channels);

    /// `ethtool_set_channels`' busy-queue check (`netdev_queue_busy` →
    /// `xsk_get_pool_from_qid`): counts that drop a queue an AF_XDP socket
    /// is bound to — copy mode (a claim) or zero copy (a native
    /// reservation) — are -EINVAL without a `set_channels`; dropping other
    /// queues, or adding queues, is not.
    fn smoke_ethtool_set_channels_xsk_busy() -> TestResult {
        use crate::bypass::{classifier, FlowKey, XdpSocket};
        let name = Interface(crate::iface::register("xsk-ch%d", [2, 9, 9, 9, 8, 6], send));
        let m = narf_lib::tcb_arena::TcbArc::new(GetOps {
            settings_calls: core::sync::atomic::AtomicU32::new(0),
            wol: IrqSafeSpinLock::new(WolInfo::default()),
            channels: IrqSafeSpinLock::new(Channels {
                max_combined: 8,
                combined_count: 6,
                ..Channels::default()
            }),
            rules: IrqSafeSpinLock::new(Vec::new()),
            calls: IrqSafeSpinLock::new(Vec::new()),
        });
        crate::iface::set_device_control(&name.0, m.clone());
        let Ok(umem) = crate::bypass::Umem::register(8192, 2048) else {
            return TestResult::Skip("Umem::register NoMemory (no DMA in test env)");
        };
        let run = |combined: u32| {
            let mut b = alloc::vec![0u8; 36];
            put(&mut b, 0, 0x3d);
            put(&mut b, 32, combined);
            crate::ethtool::execute(&name.0, &mut b)
        };
        let take = || core::mem::take(&mut *m.calls.lock());
        // No other test's claims (an unbound claim blocks a reservation).
        crate::bypass::__reset_for_test();
        let copy = XdpSocket::create(umem.clone());
        if copy
            .socket
            .bind(alloc::string::String::from(&*name.0), 3)
            .is_err()
        {
            return TestResult::Fail("copy-mode bind failed");
        }
        let Ok(seq) = classifier::register_flow(FlowKey::default(), copy.socket.clone()) else {
            return TestResult::Fail("register_flow failed");
        };
        let held = run(3) == Err(22) && take().is_empty();
        let others = run(4).is_ok() && take() == ["set_channels"];
        let grow = run(7).is_ok() && take() == ["set_channels"];
        classifier::unregister_flow(seq);
        if !held || !others || !grow {
            return TestResult::Fail("SCHANNELS ignored a copy-mode AF_XDP queue");
        }
        let zc = XdpSocket::create(umem);
        if classifier::reserve_native(&name.0, 5, zc.socket.clone()).is_err() {
            return TestResult::Fail("native reservation failed");
        }
        let held = run(5) == Err(22) && take().is_empty();
        classifier::release_native(&name.0, 5);
        if !held || run(5).is_err() || take() != ["set_channels"] {
            return TestResult::Fail("SCHANNELS ignored a zero-copy AF_XDP queue");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/ethtool", smoke_ethtool_set_channels_xsk_busy);

    /// The netlink set paths' `mod` logic: LINKMODES_SET
    /// (`ethnl_update_linkmodes` + `ethnl_auto_linkmodes`), DEBUG_SET,
    /// PRIVFLAGS_SET and WOL_SET (`ethnl_set_wol` with SOPASS).
    #[derive(Debug)]
    struct NlSets {
        ks: IrqSafeSpinLock<LinkKsettings>,
        msglevel: IrqSafeSpinLock<u32>,
        pflags: IrqSafeSpinLock<u32>,
        wol: IrqSafeSpinLock<WolInfo>,
        links: IrqSafeSpinLock<Vec<LinkKsettingsSet>>,
        calls: IrqSafeSpinLock<Vec<&'static str>>,
        /// `cap_link_lanes_supported`.
        lanes_cap: bool,
    }
    impl crate::iface::DeviceControl for NlSets {
        fn configure(&self, _: &crate::iface::DeviceConfig) -> Result<()> {
            Ok(())
        }
        fn nic(&self) -> Option<&dyn NicControl> {
            Some(self)
        }
    }
    impl NicControl for NlSets {
        fn link_ksettings(&self) -> Result<LinkKsettings> {
            Ok(*self.ks.lock())
        }
        fn set_link_ksettings(&self, ks: &LinkKsettingsSet) -> Result<()> {
            let mut cur = self.ks.lock();
            cur.advertising = ks.advertising;
            cur.autoneg = ks.autoneg != 0;
            cur.speed_mbps = Some(ks.speed);
            cur.full_duplex = Some(ks.duplex == DUPLEX_FULL);
            cur.lanes = ks.lanes;
            self.links.lock().push(*ks);
            Ok(())
        }
        fn cap_link_lanes_supported(&self) -> bool {
            self.lanes_cap
        }
        fn msglevel(&self) -> Result<u32> {
            Ok(*self.msglevel.lock())
        }
        fn set_msglevel(&self, v: u32) -> Result<()> {
            *self.msglevel.lock() = v;
            self.calls.lock().push("set_msglevel");
            Ok(())
        }
        fn priv_flags(&self) -> Result<u32> {
            Ok(*self.pflags.lock())
        }
        fn set_priv_flags(&self, v: u32) -> Result<()> {
            *self.pflags.lock() = v;
            self.calls.lock().push("set_priv_flags");
            Ok(())
        }
        fn priv_flag_names(&self) -> &'static [&'static str] {
            &["first", "second"]
        }
        fn wol(&self) -> Result<WolInfo> {
            Ok(*self.wol.lock())
        }
        fn set_wol(&self, wol: WolInfo) -> Result<()> {
            *self.wol.lock() = wol;
            self.calls.lock().push("set_wol");
            Ok(())
        }
    }
    /// `ksettings->lanes` through netlink LINKMODES (`net/ethtool/
    /// linkmodes.c`): LINKMODES_GET reports LANES only for a driver with
    /// `cap_link_lanes_supported` and a nonzero count
    /// (`linkmodes_prepare_data`, `linkmodes_fill_reply`); LINKMODES_SET
    /// sends the driver's lanes with LANES applied, takes LANES with
    /// autoneg off from such a driver, makes no call when LANES repeats
    /// the current count, and zeroes the count when autoneg goes off
    /// without LANES (`ethnl_update_linkmodes`). The ioctl SLINKSETTINGS
    /// always sends 0 (`struct ethtool_link_settings` has no lanes).
    fn smoke_ethtool_netlink_linkmodes_lanes() -> TestResult {
        let name = Interface(crate::iface::register(
            "nl-lane%d",
            [2, 9, 9, 9, 7, 6],
            send,
        ));
        let modes: u128 = (1 << 5) | (1 << ETHTOOL_LINK_MODE_AUTONEG);
        let mk = |lanes_cap: bool| {
            narf_lib::tcb_arena::TcbArc::new(NlSets {
                ks: IrqSafeSpinLock::new(LinkKsettings {
                    supported: modes,
                    advertising: modes,
                    autoneg: true,
                    speed_mbps: Some(1000),
                    full_duplex: Some(true),
                    lanes: 4,
                    ..LinkKsettings::default()
                }),
                msglevel: IrqSafeSpinLock::new(0),
                pflags: IrqSafeSpinLock::new(0),
                wol: IrqSafeSpinLock::new(WolInfo::default()),
                links: IrqSafeSpinLock::new(Vec::new()),
                calls: IrqSafeSpinLock::new(Vec::new()),
                lanes_cap,
            })
        };
        let get_lanes = || {
            let r =
                crate::ethtool::handle_genl(4, &eth_request(&name.0), false, eth_context(true, 0))
                    .ok()?;
            find_nla(&r.first()?.attrs, 9).map(|p| u32::from_ne_bytes(p.try_into().unwrap()))
        };
        let nl = |attrs: &[(u16, &[u8])]| {
            let mut r = eth_request(&name.0);
            for (k, p) in attrs {
                nla(&mut r, *k, p);
            }
            crate::ethtool::handle_genl(5, &r, false, eth_context(true, 0)).map(|_| ())
        };
        let plain = mk(false);
        crate::iface::set_device_control(&name.0, plain.clone());
        if get_lanes().is_some() {
            return TestResult::Fail("LINKMODES_GET reported lanes without the capability");
        }
        let m = mk(true);
        crate::iface::set_device_control(&name.0, m.clone());
        let links = || core::mem::take(&mut *m.links.lock());
        if get_lanes() != Some(4) {
            return TestResult::Fail("LINKMODES_GET did not report the driver's lanes");
        }
        let one = 1u32.to_ne_bytes();
        let speed = 1000u32.to_ne_bytes();
        // SPEED alone keeps the driver's 4 lanes in the request.
        if nl(&[(5, &speed), (6, &[DUPLEX_HALF])]).is_err()
            || links().iter().map(|l| l.lanes).collect::<Vec<_>>() != [4]
        {
            return TestResult::Fail("LINKMODES_SET dropped the driver's lanes");
        }
        // Autoneg off + LANES 1 from a lanes-capable driver; LANES 1 again
        // changes nothing; autoneg stays off without LANES: 0 lanes.
        if nl(&[(2, &[0]), (9, &one)]).is_err()
            || links()
                .iter()
                .map(|l| (l.autoneg, l.lanes))
                .collect::<Vec<_>>()
                != [(0, 1)]
            || nl(&[(9, &one)]).is_err()
            || !links().is_empty()
            || nl(&[(5, &speed)]).is_err()
            || links().iter().map(|l| l.lanes).collect::<Vec<_>>() != [0]
        {
            return TestResult::Fail("LINKMODES_SET lanes update wrong");
        }
        // SLINKSETTINGS: lanes 0 whatever the driver reports.
        m.ks.lock().lanes = 2;
        let mut glink = alloc::vec![0u8; 48 + 3 * 16];
        put(&mut glink, 0, 0x4c);
        glink[15] = ETHTOOL_LINK_MODE_MASK_NU32 as u8;
        if crate::ethtool::execute(&name.0, &mut glink).is_err() {
            return TestResult::Fail("GLINKSETTINGS failed");
        }
        put(&mut glink, 0, 0x4d);
        if crate::ethtool::execute(&name.0, &mut glink).is_err()
            || links().iter().map(|l| l.lanes).collect::<Vec<_>>() != [0]
        {
            return TestResult::Fail("SLINKSETTINGS carried lanes");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/ethtool", smoke_ethtool_netlink_linkmodes_lanes);
    fn smoke_ethtool_netlink_sets_mod_and_auto_linkmodes() -> TestResult {
        let name = Interface(crate::iface::register("nl-set%d", [2, 9, 9, 9, 7, 5], send));
        // 10/100/1000 half + full, 2500baseT, Autoneg, TP; advertising all
        // of it, autoneg on, 1000 full.
        let speeds: u128 = 0x3f | (1 << 47);
        let specials: u128 = (1 << ETHTOOL_LINK_MODE_AUTONEG) | (1 << ETHTOOL_LINK_MODE_TP);
        let m = narf_lib::tcb_arena::TcbArc::new(NlSets {
            ks: IrqSafeSpinLock::new(LinkKsettings {
                supported: speeds | specials,
                advertising: speeds | specials,
                autoneg: true,
                speed_mbps: Some(1000),
                full_duplex: Some(true),
                ..LinkKsettings::default()
            }),
            msglevel: IrqSafeSpinLock::new(0x5),
            pflags: IrqSafeSpinLock::new(0x1),
            wol: IrqSafeSpinLock::new(WolInfo {
                supported: 0x20,
                wolopts: 0x20,
                sopass: [0; 6],
            }),
            links: IrqSafeSpinLock::new(Vec::new()),
            calls: IrqSafeSpinLock::new(Vec::new()),
            lanes_cap: false,
        });
        crate::iface::set_device_control(&name.0, m.clone());
        let nl = |cmd: u8, attrs: &[(u16, &[u8])]| {
            let mut r = eth_request(&name.0);
            for (k, p) in attrs {
                nla(&mut r, *k, p);
            }
            crate::ethtool::handle_genl(cmd, &r, false, eth_context(true, 0)).map(|_| ())
        };
        let links = || core::mem::take(&mut *m.links.lock());
        let calls = || core::mem::take(&mut *m.calls.lock());
        let speed = 1000u32.to_ne_bytes();
        // SPEED 1000 alone: advertise the supported 1000 modes (half and
        // full), keep Autoneg / TP.
        let r = nl(5, &[(5, &speed)]);
        let got = links().iter().map(|l| l.advertising).collect::<Vec<_>>();
        if r.is_err() || got != [(1 << 4) | (1 << 5) | specials] {
            narf_console::klog!(
                "ethtool auto-linkmodes: set {:?}, advertising sets {:x?}, want {:x}",
                r,
                got,
                (1u128 << 4) | (1 << 5) | specials
            );
            return TestResult::Fail("ethnl_auto_linkmodes for SPEED wrong");
        }
        // SPEED + DUPLEX full: 1000baseT/Full only. Repeating it changes
        // nothing: no set_link_ksettings.
        if nl(5, &[(5, &speed), (6, &[DUPLEX_FULL])]).is_err()
            || links().iter().map(|l| l.advertising).collect::<Vec<_>>() != [(1 << 5) | specials]
            || nl(5, &[(5, &speed), (6, &[DUPLEX_FULL])]).is_err()
            || !links().is_empty()
        {
            return TestResult::Fail("ethnl_auto_linkmodes for SPEED + DUPLEX wrong");
        }
        // LANES 1 (autoneg on): every 1-lane BASE-T mode, all speeds, and
        // `ksettings->lanes` 0 → 1 (`ethnl_update_u32`) reaches the driver.
        if nl(5, &[(9, &1u32.to_ne_bytes())]).is_err()
            || links()
                .iter()
                .map(|l| (l.advertising, l.lanes))
                .collect::<Vec<_>>()
                != [(speeds | specials, 1)]
        {
            return TestResult::Fail("ethnl_auto_linkmodes for LANES wrong");
        }
        // LANES checks, MASTER_SLAVE_CFG (unsupported device), then an
        // autoneg-off SPEED (no auto) with an autoneg value the driver
        // decides on.
        if nl(5, &[(9, &3u32.to_ne_bytes())]) != Err(22)
            || nl(5, &[(9, &16u32.to_ne_bytes())]) != Err(34)
            || nl(5, &[(7, &[9])]) != Err(95)
            || nl(5, &[(7, &[2])]) != Err(95)
            || nl(5, &[(2, &[0]), (9, &2u32.to_ne_bytes())]) != Err(95)
            || !links().is_empty()
        {
            return TestResult::Fail("LINKMODES_SET checks wrong");
        }
        let hundred = 100u32.to_ne_bytes();
        let l = (nl(5, &[(2, &[0]), (5, &hundred)]), links());
        // Autoneg off without LANES clears the reported lane count.
        if l.0.is_err()
            || l.1.len() != 1
            || l.1[0].autoneg != 0
            || l.1[0].speed != 100
            || l.1[0].lanes != 0
            || l.1[0].advertising != speeds | specials
            || nl(5, &[(2, &[2])]).is_err()
            || links().first().map(|l| l.autoneg) != Some(2)
        {
            return TestResult::Fail("autoneg-off / raw autoneg LINKMODES_SET wrong");
        }
        // DEBUG_SET / PRIVFLAGS_SET: an unchanged mask makes no call.
        let bits = |value: u32, mask: u32, n: u32| {
            let mut b = Vec::new();
            nla(&mut b, 2, &n.to_ne_bytes());
            nla(&mut b, 4, &value.to_ne_bytes());
            nla(&mut b, 5, &mask.to_ne_bytes());
            b
        };
        if nl(8, &[(0x8002, &bits(0x5, 0x5, 15))]).is_err()
            || !calls().is_empty()
            || nl(8, &[(0x8002, &bits(0x0, 0x1, 15))]).is_err()
            || calls() != ["set_msglevel"]
            || *m.msglevel.lock() != 0x4
            || nl(14, &[(0x8002, &bits(0x1, 0x1, 2))]).is_err()
            || !calls().is_empty()
            || nl(14, &[(0x8002, &bits(0x2, 0x3, 2))]).is_err()
            || calls() != ["set_priv_flags"]
            || *m.pflags.lock() != 0x2
        {
            return TestResult::Fail("DEBUG_SET / PRIVFLAGS_SET !mod wrong");
        }
        // WOL_SET: SOPASS needs WAKE_MAGICSECURE in supported; an
        // unchanged one makes no call.
        let pass = [1u8, 2, 3, 4, 5, 6];
        if nl(10, &[(3, &pass)]) != Err(22) || !calls().is_empty() {
            return TestResult::Fail("WOL_SET SOPASS without magicsecure accepted");
        }
        m.wol.lock().supported = 0x60;
        if nl(10, &[(3, &pass)]).is_err()
            || calls() != ["set_wol"]
            || m.wol.lock().sopass != pass
            || nl(10, &[(3, &pass)]).is_err()
            || !calls().is_empty()
        {
            return TestResult::Fail("WOL_SET SOPASS did not follow ethnl_set_wol");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "net/ethtool",
        smoke_ethtool_netlink_sets_mod_and_auto_linkmodes
    );
}
