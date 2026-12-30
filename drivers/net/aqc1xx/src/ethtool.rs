// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

//! ethtool operations — Linux `atlantic/aq_ethtool.c` (every member of
//! `aq_ethtool_ops`) over NARF's `narf_net::nic::NicControl`, plus the
//! ndo hooks NARF routes through the same trait (`aq_main.c`'s
//! `aq_ndev_hwtstamp_{get,set}`, `aq_ndo_setup_tc` /
//! `aq_validate_mqprio_opt`, `aq_ndev_fix_features` /
//! `aq_ndev_set_features`, `aq_ndo_vlan_rx_{add,kill}_vid`).
//!
//! Each Linux op keeps its name as a function over the NIC; the
//! `NicControl` impl at the bottom is the dispatcher. Every set member
//! of `aq_ethtool_ops` has its own `NicControl` op (`set_link_ksettings`,
//! `set_wol`, `set_ringparam`, `set_pauseparam`, `set_eee`, `set_rxfh`),
//! which the codec calls on every request after the ethtool core's
//! checks, so a repeated set re-runs the firmware call as in Linux; the
//! gets the core reads for SWOL / SRINGPARAM (`aq_ethtool_get_wol`,
//! `aq_get_ringparam`, `aq_ethtool_get_pauseparam`) are their own ops
//! too, so they do not run the firmware EEE read of `settings()`.
//! Atlantic has no `get_channels` / `set_channels`, so the
//! whole-settings `set_settings` is -EOPNOTSUPP.
//!
//! Locking: Linux's `fwreq_mutex` / rtnl are the NIC lock here
//! ([`AqNic::lock`]); `aq_ndev_close` / `aq_ndev_open` (Linux
//! `dev_close` / `dev_open`) run with it released.

#![allow(dead_code)]

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::os::{narf_bus, narf_net};
use narf_net::nic::{
    Coalesce, EeeStatus, FlowRule, HwTstampConfig, KeeeSet, LinkKsettings, LinkKsettingsSet,
    LinkSettings, ModuleInfo, Mqprio, NicControl, Pause, PhysIdState, RingBounds, RingParam,
    RingParamInfo, RxfhSet, RxnfcCaps, Settings, SettingsBounds, Statistic, WolInfo,
};

use crate::hw::{
    netif_f, AqResult, FwOp, HwOp, NicError, AQ_CFG_DRV_NAME, AQ_CFG_INTERRUPT_MODERATION_AUTO,
    AQ_CFG_INTERRUPT_MODERATION_ON, AQ_CFG_INTERRUPT_MODERATION_USEC_MAX, AQ_CFG_RSS_HASHKEY_SIZE,
    AQ_CFG_RSS_INDIRECTION_TABLE_MAX, AQ_CFG_TCS_MAX, AQ_HW_LED_BLINK, AQ_HW_LED_DEFAULT,
    AQ_HW_LOOPBACK_DMA_NET, AQ_HW_LOOPBACK_MASK, AQ_HW_MEDIA_DETECT_CNT, AQ_HW_MEDIA_TYPE_FIBRE,
    AQ_HW_RXD_MULTIPLE, AQ_HW_TXD_MULTIPLE, AQ_MBPS_DIVISOR, AQ_NIC_FC_RX, AQ_NIC_FC_TX,
    AQ_NIC_RATE_100M, AQ_NIC_RATE_100M_HALF, AQ_NIC_RATE_10G, AQ_NIC_RATE_10M,
    AQ_NIC_RATE_10M_HALF, AQ_NIC_RATE_1G, AQ_NIC_RATE_1G_HALF, AQ_NIC_RATE_2G5, AQ_NIC_RATE_5G,
    AQ_NIC_RATE_EEE_100M, AQ_NIC_RATE_EEE_10G, AQ_NIC_RATE_EEE_1G, AQ_NIC_RATE_EEE_MSK,
    AQ_NIC_WOL_MODES, ATL_HW_CHIP_ANTIGUA,
};
use crate::netdev::AqNetIf;
use crate::nic::{link_mode, AqDuplex, AqLinkKsettings, AqNic, AqNicInner, AqPort};
use crate::os::narf_lib::tcb_arena::TcbArc;
use crate::ring::AtlRingType;

type R<T> = narf_net::nic::Result<T>;

/// `NicError` → the positive errno the trait carries.
fn errno(e: NicError) -> i32 {
    e.errno()
}

// ── aq_ethtool.h ────────────────────────────────────────────────────

/// `AQ_PRIV_FLAGS_MASK`.
pub const AQ_PRIV_FLAGS_MASK: u32 = AQ_HW_LOOPBACK_MASK;
/// `SFF_8472_ID_ADDR` / `SFF_8472_DIAGNOSTICS_ADDR` (A0h / A2h).
pub const SFF_8472_ID_ADDR: u8 = 0x50;
pub const SFF_8472_DIAGNOSTICS_ADDR: u8 = 0x51;
/// `SFF_8472_COMP_ADDR` / `SFF_8472_DOM_TYPE_ADDR`.
pub const SFF_8472_COMP_ADDR: u8 = 0x5e;
pub const SFF_8472_DOM_TYPE_ADDR: u8 = 0x5c;
/// `SFF_8472_ADDRESS_CHANGE_REQ_MASK`.
pub const SFF_8472_ADDRESS_CHANGE_REQ_MASK: u8 = 0x4;

// ── String tables ───────────────────────────────────────────────────

/// `aq_ethtool_stat_names[]`.
pub const AQ_ETHTOOL_STAT_NAMES: [&str; 22] = [
    "InPackets",
    "InUCast",
    "InMCast",
    "InBCast",
    "InErrors",
    "OutPackets",
    "OutUCast",
    "OutMCast",
    "OutBCast",
    "InUCastOctets",
    "OutUCastOctets",
    "InMCastOctets",
    "OutMCastOctets",
    "InBCastOctets",
    "OutBCastOctets",
    "InOctets",
    "OutOctets",
    "InPacketsDma",
    "OutPacketsDma",
    "InOctetsDma",
    "OutOctetsDma",
    "InDroppedDma",
];

/// `aq_ethtool_queue_rx_stat_names[]` (after `"%sQueue[%d] "`).
pub const AQ_ETHTOOL_QUEUE_RX_STAT_NAMES: [&str; 16] = [
    "InPackets",
    "InJumboPackets",
    "InLroPackets",
    "InErrors",
    "AllocFails",
    "SkbAllocFails",
    "Polls",
    "PageFlips",
    "PageReuses",
    "PageFrees",
    "XdpAbort",
    "XdpDrop",
    "XdpPass",
    "XdpTx",
    "XdpInvalid",
    "XdpRedirect",
];

/// `aq_ethtool_queue_tx_stat_names[]` (after `"%sQueue[%d] "`).
pub const AQ_ETHTOOL_QUEUE_TX_STAT_NAMES: [&str; 2] = ["OutPackets", "Restarts"];

/// `aq_macsec_stat_names[]`.
pub const AQ_MACSEC_STAT_NAMES: [&str; 22] = [
    "MACSec InCtlPackets",
    "MACSec InTaggedMissPackets",
    "MACSec InUntaggedMissPackets",
    "MACSec InNotagPackets",
    "MACSec InUntaggedPackets",
    "MACSec InBadTagPackets",
    "MACSec InNoSciPackets",
    "MACSec InUnknownSciPackets",
    "MACSec InCtrlPortPassPackets",
    "MACSec InUnctrlPortPassPackets",
    "MACSec InCtrlPortFailPackets",
    "MACSec InUnctrlPortFailPackets",
    "MACSec InTooLongPackets",
    "MACSec InIgpocCtlPackets",
    "MACSec InEccErrorPackets",
    "MACSec InUnctrlHitDropRedir",
    "MACSec OutCtlPackets",
    "MACSec OutUnknownSaPackets",
    "MACSec OutUntaggedPackets",
    "MACSec OutTooLong",
    "MACSec OutEccErrorPackets",
    "MACSec OutUnctrlHitDropRedir",
];

/// `aq_macsec_txsc_stat_names[]` (after `"MACSecTXSC%d "`).
pub const AQ_MACSEC_TXSC_STAT_NAMES: [&str; 4] = [
    "ProtectedPkts",
    "EncryptedPkts",
    "ProtectedOctets",
    "EncryptedOctets",
];

/// `aq_macsec_txsa_stat_names[]` (after `"MACSecTXSC%dSA%d "`).
pub const AQ_MACSEC_TXSA_STAT_NAMES: [&str; 4] = [
    "HitDropRedirect",
    "Protected2Pkts",
    "ProtectedPkts",
    "EncryptedPkts",
];

/// `aq_macsec_rxsa_stat_names[]` (after `"MACSecRXSC%dSA%d "`).
pub const AQ_MACSEC_RXSA_STAT_NAMES: [&str; 12] = [
    "UntaggedHitPkts",
    "CtrlHitDrpRedir",
    "NotUsingSa",
    "UnusedSa",
    "NotValidPkts",
    "InvalidPkts",
    "OkPkts",
    "LatePkts",
    "DelayedPkts",
    "UncheckedPkts",
    "ValidatedOctets",
    "DecryptedOctets",
];

/// `aq_ethtool_priv_flag_names[]`.
pub const AQ_ETHTOOL_PRIV_FLAG_NAMES: [&str; 5] = [
    "DMASystemLoopback",
    "PKTSystemLoopback",
    "DMANetworkLoopback",
    "PHYInternalLoopback",
    "PHYExternalLoopback",
];

/// `MACSEC_NUM_AN`.
const MACSEC_NUM_AN: u32 = 4;

/// `test_bit(nr, &word)` over an `unsigned long` busy map.
#[allow(clippy::unnecessary_cast)]
fn test_bit(nr: u32, word: u64) -> bool {
    nr < 64 && (word as u64 >> nr) & 1 != 0
}

/// `"%sQueue[%d] %s"` with `ethtool_sprintf`'s 31-character cut.
fn queue_stat_name(tc_string: &str, ring: u32, name: &str) -> String {
    let mut s = format!("{tc_string}Queue[{ring}] {name}");
    s.truncate(31);
    s
}

/// `aq_ethtool_n_stats`: the fixed block, the per-TC per-vector ring
/// counters, the PTP rings, and (with MACsec) the global, per-TX-SC,
/// per-TX-SA and per-RX-SA blocks.
pub fn aq_ethtool_n_stats(nic: &AqNicInner) -> u32 {
    let rx_stat_cnt = AQ_ETHTOOL_QUEUE_RX_STAT_NAMES.len() as u32;
    let tx_stat_cnt = AQ_ETHTOOL_QUEUE_TX_STAT_NAMES.len() as u32;
    let cfg = nic.aq_nic_get_cfg();
    let mut n_stats = AQ_ETHTOOL_STAT_NAMES.len() as u32
        + (rx_stat_cnt + tx_stat_cnt) * cfg.vecs * u32::from(cfg.tcs);
    n_stats += rx_stat_cnt * crate::ptp::aq_ptp_get_ring_cnt(nic, AtlRingType::Rx)
        + tx_stat_cnt * crate::ptp::aq_ptp_get_ring_cnt(nic, AtlRingType::Tx);
    if nic.macsec_cfg.is_some() {
        n_stats += AQ_MACSEC_STAT_NAMES.len() as u32
            + AQ_MACSEC_TXSC_STAT_NAMES.len() as u32 * crate::macsec::aq_macsec_tx_sc_cnt(nic)
            + AQ_MACSEC_TXSA_STAT_NAMES.len() as u32 * crate::macsec::aq_macsec_tx_sa_cnt(nic)
            + AQ_MACSEC_RXSA_STAT_NAMES.len() as u32 * crate::macsec::aq_macsec_rx_sa_cnt(nic);
    }
    n_stats
}

/// `aq_ethtool_get_strings(ETH_SS_STATS)`.
pub fn aq_ethtool_get_strings(nic: &AqNicInner) -> Vec<String> {
    let cfg = nic.aq_nic_get_cfg();
    let mut p: Vec<String> = AQ_ETHTOOL_STAT_NAMES
        .iter()
        .map(|s| String::from(*s))
        .collect();

    for tc in 0..u32::from(cfg.tcs) {
        let tc_string = if cfg.is_qos {
            format!("TC{tc} ")
        } else {
            String::new()
        };
        for i in 0..cfg.vecs {
            let ring = cfg.tcvec2ring(tc, i);
            for name in AQ_ETHTOOL_QUEUE_RX_STAT_NAMES {
                p.push(queue_stat_name(&tc_string, ring, name));
            }
            for name in AQ_ETHTOOL_QUEUE_TX_STAT_NAMES {
                p.push(queue_stat_name(&tc_string, ring, name));
            }
        }
    }

    if nic.aq_ptp.is_some() {
        let rx_ring_cnt = crate::ptp::aq_ptp_get_ring_cnt(nic, AtlRingType::Rx);
        let tx_ring_cnt = crate::ptp::aq_ptp_get_ring_cnt(nic, AtlRingType::Tx);
        let ptp_ring_idx = crate::ptp::aq_ptp_ring_idx(cfg.tc_mode);
        for i in 0..rx_ring_cnt.max(tx_ring_cnt) {
            let ring = if i != 0 {
                crate::ptp::PTP_HWST_RING_IDX
            } else {
                ptp_ring_idx
            };
            for name in AQ_ETHTOOL_QUEUE_RX_STAT_NAMES {
                p.push(queue_stat_name("PTP ", ring, name));
            }
            if i >= tx_ring_cnt {
                continue;
            }
            for name in AQ_ETHTOOL_QUEUE_TX_STAT_NAMES {
                p.push(queue_stat_name("PTP ", ring, name));
            }
        }
    }

    if let Some(macsec) = nic.macsec_cfg.as_deref() {
        p.extend(AQ_MACSEC_STAT_NAMES.iter().map(|s| String::from(*s)));
        for (i, txsc) in macsec.aq_txsc.iter().enumerate() {
            if !test_bit(i as u32, macsec.txsc_idx_busy) {
                continue;
            }
            for name in AQ_MACSEC_TXSC_STAT_NAMES {
                p.push(format!("MACSecTXSC{i} {name}"));
            }
            for sa in 0..MACSEC_NUM_AN {
                if !test_bit(sa, txsc.tx_sa_idx_busy) {
                    continue;
                }
                for name in AQ_MACSEC_TXSA_STAT_NAMES {
                    p.push(format!("MACSecTXSC{i}SA{sa} {name}"));
                }
            }
        }
        for (i, rxsc) in macsec.aq_rxsc.iter().enumerate() {
            if !test_bit(i as u32, macsec.rxsc_idx_busy) {
                continue;
            }
            for sa in 0..MACSEC_NUM_AN {
                if !test_bit(sa, rxsc.rx_sa_idx_busy) {
                    continue;
                }
                for name in AQ_MACSEC_RXSA_STAT_NAMES {
                    p.push(format!("MACSecRXSC{i}SA{sa} {name}"));
                }
            }
        }
    }
    p
}

/// `aq_ethtool_stats`: `n_stats` zeroed values, overwritten by
/// `aq_nic_get_stats`, `aq_ptp_get_stats` and `aq_macsec_get_stats` in
/// turn.
pub fn aq_ethtool_stats(nic: &mut AqNicInner) -> Vec<u64> {
    let n = aq_ethtool_n_stats(nic) as usize;
    // Each block is padded (or truncated) to its counted length before
    // the next block appends: a block that under-fills — no hardware
    // stats (`aq_nic_get_stats` early return), fewer vectors than
    // `cfg.vecs`, absent PTP rings — must not shift the PTP/MACsec
    // values against `aq_ethtool_get_strings`' names.
    let rx_stat_cnt = AQ_ETHTOOL_QUEUE_RX_STAT_NAMES.len();
    let tx_stat_cnt = AQ_ETHTOOL_QUEUE_TX_STAT_NAMES.len();
    let cfg = nic.aq_nic_get_cfg();
    let nic_block = AQ_ETHTOOL_STAT_NAMES.len()
        + (rx_stat_cnt + tx_stat_cnt) * cfg.vecs as usize * usize::from(cfg.tcs);
    let ptp_block = rx_stat_cnt * crate::ptp::aq_ptp_get_ring_cnt(nic, AtlRingType::Rx) as usize
        + tx_stat_cnt * crate::ptp::aq_ptp_get_ring_cnt(nic, AtlRingType::Tx) as usize;
    let mut data = Vec::with_capacity(n);
    nic.aq_nic_get_stats(&mut data);
    data.resize(nic_block, 0);
    crate::ptp::aq_ptp_get_stats(nic, &mut data);
    data.resize(nic_block + ptp_block, 0);
    crate::macsec::aq_macsec_get_stats(nic, &mut data);
    data.resize(n, 0);
    data
}

// ── Link modes ──────────────────────────────────────────────────────

/// `AQ_NIC_RATE_*` → native `narf_net::nic::LINK_*` modes.
const RATE_TO_NATIVE: [(u32, u32); 9] = [
    (AQ_NIC_RATE_10G, narf_net::nic::LINK_10000_FULL),
    (AQ_NIC_RATE_5G, narf_net::nic::LINK_5000_FULL),
    (AQ_NIC_RATE_2G5, narf_net::nic::LINK_2500_FULL),
    (AQ_NIC_RATE_1G, narf_net::nic::LINK_1000_FULL),
    (AQ_NIC_RATE_1G_HALF, narf_net::nic::LINK_1000_HALF),
    (AQ_NIC_RATE_100M, narf_net::nic::LINK_100_FULL),
    (AQ_NIC_RATE_100M_HALF, narf_net::nic::LINK_100_HALF),
    (AQ_NIC_RATE_10M, narf_net::nic::LINK_10_FULL),
    (AQ_NIC_RATE_10M_HALF, narf_net::nic::LINK_10_HALF),
];

/// An `AQ_NIC_RATE_*` mask as native link modes.
pub fn aq_rate_to_link_modes(msk: u32) -> u32 {
    RATE_TO_NATIVE
        .iter()
        .filter(|(r, _)| msk & r != 0)
        .fold(0, |a, (_, m)| a | m)
}

/// `nic.rs`'s `link_mode::*` bits → `ETHTOOL_LINK_MODE_*_BIT` numbers.
const KSETTINGS_TO_ETHTOOL: [(u64, u32); 14] = [
    (link_mode::T10000_FULL, 12),
    (link_mode::T5000_FULL, 48),
    (link_mode::T2500_FULL, 47),
    (link_mode::T1000_FULL, 5),
    (link_mode::T1000_HALF, 4),
    (link_mode::T100_FULL, 3),
    (link_mode::T100_HALF, 2),
    (link_mode::T10_FULL, 1),
    (link_mode::T10_HALF, 0),
    (link_mode::PAUSE, narf_net::nic::ETHTOOL_LINK_MODE_PAUSE),
    (
        link_mode::ASYM_PAUSE,
        narf_net::nic::ETHTOOL_LINK_MODE_ASYM_PAUSE,
    ),
    (link_mode::AUTONEG, narf_net::nic::ETHTOOL_LINK_MODE_AUTONEG),
    (link_mode::TP, narf_net::nic::ETHTOOL_LINK_MODE_TP),
    (link_mode::FIBRE, narf_net::nic::ETHTOOL_LINK_MODE_FIBRE),
];

/// `ethtool_link_ksettings_add_link_mode` for a `link_mode::*` mask
/// (a `__ETHTOOL_LINK_MODE_MASK_NBITS` bitmap).
pub fn ksettings_to_ethtool(msk: u64) -> u128 {
    KSETTINGS_TO_ETHTOOL
        .iter()
        .filter(|(m, _)| msk & m != 0)
        .fold(0, |a, (_, b)| a | (1u128 << b))
}

/// `ETHTOOL_LINK_MODE_*` bits → `link_mode::*` (bits with no Atlantic
/// mode drop; `aq_nic_set_link_ksettings` never reads the masks).
pub fn ksettings_from_ethtool(bits: u128) -> u64 {
    KSETTINGS_TO_ETHTOOL
        .iter()
        .filter(|(_, b)| bits & (1u128 << b) != 0)
        .fold(0, |a, (m, _)| a | m)
}

/// `eee_mask_to_ethtool_mask`: only 10G, 1G and 100M EEE map.
pub fn eee_mask_to_ethtool_mask(speed: u32) -> u32 {
    let mut mode = 0;
    if speed & AQ_NIC_RATE_EEE_10G != 0 {
        mode |= narf_net::nic::LINK_10000_FULL;
    }
    if speed & AQ_NIC_RATE_EEE_1G != 0 {
        mode |= narf_net::nic::LINK_1000_FULL;
    }
    if speed & AQ_NIC_RATE_EEE_100M != 0 {
        mode |= narf_net::nic::LINK_100_FULL;
    }
    mode
}

/// `aq_ethtool_get_link_ksettings`: `aq_nic_get_link_ksettings` with
/// the speed reported only while the carrier is up (0 otherwise).
pub fn aq_ethtool_get_link_ksettings(nic: &AqNic) -> LinkKsettings {
    let carrier = crate::netdev::netif_carrier_ok(nic);
    let g = nic.lock();
    let ks = g.aq_nic_get_link_ksettings();
    LinkKsettings {
        supported: ksettings_to_ethtool(ks.supported),
        advertising: ksettings_to_ethtool(ks.advertising),
        lp_advertising: ksettings_to_ethtool(ks.lp_advertising),
        port: match ks.port {
            AqPort::Fibre => narf_net::nic::PORT_FIBRE,
            AqPort::Tp => narf_net::nic::PORT_TP,
        },
        autoneg: ks.autoneg,
        speed_mbps: Some(if carrier {
            g.aq_nic_get_link_speed()
        } else {
            0
        }),
        full_duplex: match ks.duplex {
            AqDuplex::Full => Some(true),
            AqDuplex::Half => Some(false),
            AqDuplex::Unknown => None,
        },
        // `aq_ethtool_ops` has no `cap_link_lanes_supported`; the lanes
        // stay 0 (not reported).
        lanes: 0,
    }
}

/// `aq_ethtool_set_link_ksettings` → `aq_nic_set_link_ksettings`, which
/// reads `cmd->base.duplex == DUPLEX_FULL`, `cmd->base.autoneg ==
/// AUTONEG_ENABLE` and `cmd->base.speed` (the masks are not used).
pub fn aq_ethtool_set_link_ksettings(nic: &AqNic, ks: &LinkKsettingsSet) -> AqResult {
    let cmd = AqLinkKsettings {
        port: if ks.port == narf_net::nic::PORT_FIBRE {
            AqPort::Fibre
        } else {
            AqPort::Tp
        },
        duplex: match ks.duplex {
            narf_net::nic::DUPLEX_FULL => AqDuplex::Full,
            narf_net::nic::DUPLEX_HALF => AqDuplex::Half,
            _ => AqDuplex::Unknown,
        },
        autoneg: ks.autoneg == narf_net::nic::AUTONEG_ENABLE,
        speed: ks.speed,
        supported: ksettings_from_ethtool(ks.supported),
        advertising: ksettings_from_ethtool(ks.advertising),
        lp_advertising: ksettings_from_ethtool(ks.lp_advertising),
    };
    nic.lock().aq_nic_set_link_ksettings(&cmd)
}

// ── EEE / pause / WoL / rings / RSS / coalesce ──────────────────────

/// `aq_ethtool_get_eee`: `-EOPNOTSUPP` without `get_eee_rate`; the
/// supported modes from the firmware's supported rates, advertised =
/// supported while `cfg.eee_speeds` is set, the partner modes from the
/// active rates, enabled = advertised non-empty, tx-lpi = enabled,
/// active when supported and active rates share an EEE bit. Returns
/// the status, `eee_enabled` and the supported native modes.
pub fn aq_ethtool_get_eee(nic: &mut AqNicInner) -> R<(EeeStatus, bool, u32)> {
    let fw = nic.hw.fw().map_err(errno)?;
    if !fw.supports(FwOp::GetEeeRate) {
        return Err(95);
    }
    let (rate, supported_rates) = fw.get_eee_rate(&mut nic.hw).map_err(errno)?;
    let supported = eee_mask_to_ethtool_mask(supported_rates);
    let advertised = if nic.hw.cfg.eee_speeds != 0 {
        supported
    } else {
        0
    };
    let eee_enabled = advertised != 0;
    let st = EeeStatus {
        advertised,
        partner: eee_mask_to_ethtool_mask(rate),
        active: (supported_rates & rate) & AQ_NIC_RATE_EEE_MSK != 0,
        tx_lpi: eee_enabled,
    };
    Ok((st, eee_enabled, supported))
}

/// `aq_ethtool_set_eee`: `-EOPNOTSUPP` without both rate ops; enabling
/// requests every supported rate (`cfg.eee_speeds` = them), disabling
/// requests none.
pub fn aq_ethtool_set_eee(nic: &mut AqNicInner, eee_enabled: bool) -> AqResult {
    let fw = nic.hw.fw()?;
    if !fw.supports(FwOp::GetEeeRate) || !fw.supports(FwOp::SetEeeRate) {
        return Err(NicError::NotSupported);
    }
    let (_, supported_rates) = fw.get_eee_rate(&mut nic.hw)?;
    let rate = if eee_enabled { supported_rates } else { 0 };
    nic.hw.cfg.eee_speeds = rate;
    fw.set_eee_rate(&mut nic.hw, rate)
}

/// `aq_ethtool_nway_reset`: `-EOPNOTSUPP` without `renegotiate`; only
/// a running device renegotiates.
pub fn aq_ethtool_nway_reset(nic: &AqNic) -> AqResult {
    let running = crate::netdev::netif_running(nic);
    let mut g = nic.lock();
    let fw = g.hw.fw()?;
    if !fw.supports(FwOp::Renegotiate) {
        return Err(NicError::NotSupported);
    }
    if running {
        fw.renegotiate(&mut g.hw)?;
    }
    Ok(())
}

/// `aq_ethtool_get_pauseparam`: never autonegotiated; RX / TX from the
/// requested flow control.
pub fn aq_ethtool_get_pauseparam(nic: &AqNicInner) -> Pause {
    let fc = nic.hw.cfg.fc.req;
    Pause {
        autoneg: false,
        rx: fc & AQ_NIC_FC_RX != 0,
        tx: fc & AQ_NIC_FC_TX != 0,
    }
}

/// `aq_ethtool_set_pauseparam`: `-EOPNOTSUPP` without
/// `set_flow_control` or with pause autoneg; update the request, then
/// the firmware.
pub fn aq_ethtool_set_pauseparam(nic: &mut AqNicInner, pause: &Pause) -> AqResult {
    let fw = nic.hw.fw()?;
    if !fw.supports(FwOp::SetFlowControl) {
        return Err(NicError::NotSupported);
    }
    if pause.autoneg {
        return Err(NicError::NotSupported);
    }
    if pause.rx {
        nic.hw.cfg.fc.req |= AQ_NIC_FC_RX;
    } else {
        nic.hw.cfg.fc.req &= !AQ_NIC_FC_RX;
    }
    if pause.tx {
        nic.hw.cfg.fc.req |= AQ_NIC_FC_TX;
    } else {
        nic.hw.cfg.fc.req &= !AQ_NIC_FC_TX;
    }
    fw.set_flow_control(&mut nic.hw)
}

/// `aq_ethtool_get_wol`: `supported` = `AQ_NIC_WOL_MODES`, `wolopts` =
/// `cfg->wol` (no SecureOn password).
pub fn aq_ethtool_get_wol(nic: &AqNicInner) -> WolInfo {
    WolInfo {
        supported: AQ_NIC_WOL_MODES,
        wolopts: nic.aq_nic_get_cfg().wol,
        sopass: [0; 6],
    }
}

/// `aq_get_ringparam`: the configured descriptor counts and the caps
/// maxima (no mini / jumbo rings).
pub fn aq_get_ringparam(nic: &AqNicInner) -> RingParamInfo {
    let cfg = nic.aq_nic_get_cfg();
    let caps = nic.hw.caps();
    RingParamInfo {
        rx_max_pending: caps.rxds_max,
        tx_max_pending: caps.txds_max,
        rx_pending: cfg.rxds,
        tx_pending: cfg.txds,
        ..RingParamInfo::default()
    }
}

/// `aq_ethtool_set_wol`: `-EOPNOTSUPP` outside `AQ_NIC_WOL_MODES`,
/// else the new `cfg.wol` (consumed by `aq_nic_set_power`). The
/// caller then runs `device_set_wakeup_enable` (`pci.rs`), which
/// `aq_pci_shutdown`'s `pci_wake_from_d3` reads.
pub fn aq_ethtool_set_wol(nic: &mut AqNicInner, wolopts: u32) -> AqResult {
    if wolopts & !AQ_NIC_WOL_MODES != 0 {
        return Err(NicError::NotSupported);
    }
    nic.hw.cfg.wol = wolopts;
    Ok(())
}

/// `ALIGN(x, a)`.
const fn align(x: u32, a: u32) -> u32 {
    x.div_ceil(a) * a
}

/// `aq_set_ringparam`: `-EOPNOTSUPP` for mini / jumbo rings; close a
/// running device, clamp both ring sizes to the caps and round up to
/// the descriptor multiple, reallocate the vectors, reopen.
pub fn aq_set_ringparam(nic: &TcbArc<AqNic>, ring: &RingParam) -> AqResult {
    if ring.rx_mini_pending != 0 || ring.rx_jumbo_pending != 0 {
        return Err(NicError::NotSupported);
    }
    let ndev_running = crate::netdev::netif_running(nic);
    if ndev_running {
        let _ = crate::netdev::aq_ndev_close(nic);
    }
    {
        let mut g = nic.lock();
        let caps = g.hw.caps();
        let cfg = &mut g.hw.cfg;
        cfg.rxds = ring.rx_pending.max(caps.rxds_min);
        cfg.rxds = cfg.rxds.min(caps.rxds_max);
        cfg.rxds = align(cfg.rxds, AQ_HW_RXD_MULTIPLE);
        cfg.txds = ring.tx_pending.max(caps.txds_min);
        cfg.txds = cfg.txds.min(caps.txds_max);
        cfg.txds = align(cfg.txds, AQ_HW_TXD_MULTIPLE);
        g.aq_nic_realloc_vectors()?;
    }
    if ndev_running {
        crate::netdev::aq_ndev_open(nic)?;
    }
    Ok(())
}

/// `aq_ethtool_get_rss` key: `cfg.aq_rss.hash_secret_key` as bytes.
pub fn aq_rss_key_bytes(nic: &AqNicInner) -> Vec<u8> {
    nic.hw
        .cfg
        .aq_rss
        .hash_secret_key
        .iter()
        .flat_map(|w| w.to_le_bytes())
        .collect()
}

/// `aq_ethtool_set_rss`: `-EOPNOTSUPP` for a hash function other than
/// Toeplitz; copy `indirection_table_size` entries of the new table
/// (the `u8` table takes the low byte), then (with a key) the key +
/// `hw_rss_hash_set`, then `hw_rss_set`.
pub fn aq_ethtool_set_rss(nic: &mut AqNicInner, rxfh: &RxfhSet<'_>) -> AqResult {
    let rss_entries = usize::from(nic.hw.cfg.aq_rss.indirection_table_size);
    if rxfh.hfunc != narf_net::nic::ETH_RSS_HASH_NO_CHANGE
        && rxfh.hfunc != narf_net::nic::ETH_RSS_HASH_TOP
    {
        return Err(NicError::NotSupported);
    }
    if let Some(indir) = rxfh.indir {
        for (i, q) in indir.iter().enumerate().take(rss_entries) {
            nic.hw.cfg.aq_rss.indirection_table[i] = *q as u8;
        }
    }
    let ops = nic.aq_hw_ops;
    if let Some(key) = rxfh.key {
        for (w, k) in nic
            .hw
            .cfg
            .aq_rss
            .hash_secret_key
            .iter_mut()
            .zip(key.chunks(4))
        {
            let mut b = [0u8; 4];
            b[..k.len()].copy_from_slice(k);
            *w = u32::from_le_bytes(b);
        }
        let rss = nic.hw.cfg.aq_rss;
        ops.hw_rss_hash_set(&mut nic.hw, &rss)?;
    }
    let rss = nic.hw.cfg.aq_rss;
    ops.hw_rss_set(&mut nic.hw, &rss)
}

/// `aq_ethtool_get_coalesce`: the per-direction usecs while moderation
/// is on / auto (frames 0), else 0 usecs and 1 frame.
pub fn aq_ethtool_get_coalesce(nic: &AqNicInner) -> Coalesce {
    let cfg = nic.aq_nic_get_cfg();
    if cfg.itr == AQ_CFG_INTERRUPT_MODERATION_ON || cfg.itr == AQ_CFG_INTERRUPT_MODERATION_AUTO {
        Coalesce {
            rx_usecs: u32::from(cfg.rx_itr),
            rx_max_frames: 0,
            tx_usecs: u32::from(cfg.tx_itr),
            tx_max_frames: 0,
        }
    } else {
        Coalesce {
            rx_usecs: 0,
            rx_max_frames: 1,
            tx_usecs: 0,
            tx_max_frames: 1,
        }
    }
}

/// `aq_ethtool_set_coalesce`: timer-based only (frames ≤ 1, and frames
/// must be 1 exactly when usecs is 0, `-EOPNOTSUPP`), usecs ≤
/// `AQ_CFG_INTERRUPT_MODERATION_USEC_MAX` (`-EINVAL`); moderation on
/// with the new timers.
pub fn aq_ethtool_set_coalesce(nic: &mut AqNicInner, coal: &Coalesce) -> AqResult {
    if coal.rx_max_frames > 1 || coal.tx_max_frames > 1 {
        return Err(NicError::NotSupported);
    }
    if coal.rx_max_frames != u32::from(coal.rx_usecs == 0) {
        return Err(NicError::NotSupported);
    }
    if coal.tx_max_frames != u32::from(coal.tx_usecs == 0) {
        return Err(NicError::NotSupported);
    }
    if coal.rx_usecs > AQ_CFG_INTERRUPT_MODERATION_USEC_MAX
        || coal.tx_usecs > AQ_CFG_INTERRUPT_MODERATION_USEC_MAX
    {
        return Err(NicError::Invalid);
    }
    let cfg = &mut nic.hw.cfg;
    cfg.itr = AQ_CFG_INTERRUPT_MODERATION_ON;
    cfg.rx_itr = coal.rx_usecs as u16;
    cfg.tx_itr = coal.tx_usecs as u16;
    nic.aq_nic_update_interrupt_moderation_settings()
}

// ── Private flags / PHY tunables / LED / module EEPROM ──────────────

/// `aq_ethtool_set_priv_flags`: `-EOPNOTSUPP` outside the loopback
/// flags, `-EINVAL` when the old and new flags together name more than
/// one loopback; a DMA-network loopback change restarts a running
/// device, any other loopback change goes to `aq_nic_set_loopback`.
pub fn aq_ethtool_set_priv_flags(nic: &TcbArc<AqNic>, flags: u32) -> AqResult {
    let priv_flags = {
        let mut g = nic.lock();
        let priv_flags = g.hw.cfg.priv_flags;
        if flags & !AQ_PRIV_FLAGS_MASK != 0 {
            return Err(NicError::NotSupported);
        }
        if ((flags | priv_flags) & AQ_HW_LOOPBACK_MASK).count_ones() > 1 {
            narf_net::netdev_info!(
                nic.ifname(),
                "Can't enable more than one loopback simultaneously"
            );
            return Err(NicError::Invalid);
        }
        g.hw.cfg.priv_flags = flags;
        priv_flags
    };
    if (priv_flags ^ flags) & (1 << AQ_HW_LOOPBACK_DMA_NET) != 0 {
        if crate::netdev::netif_running(nic) {
            let _ = crate::netdev::aq_ndev_close(nic);
            let _ = crate::netdev::aq_ndev_open(nic);
        }
        Ok(())
    } else if (priv_flags ^ flags) & AQ_HW_LOOPBACK_MASK != 0 {
        nic.lock().aq_nic_set_loopback()
    } else {
        Ok(())
    }
}

/// `aq_ethtool_get_phy_tunable`: EDPD reports the media-detect count
/// while on, downshift the retry counter.
pub fn aq_ethtool_get_phy_tunable(nic: &AqNicInner, id: u32) -> R<u32> {
    let cfg = nic.aq_nic_get_cfg();
    match id {
        narf_net::nic::ETHTOOL_PHY_EDPD => Ok(if cfg.is_media_detect {
            AQ_HW_MEDIA_DETECT_CNT
        } else {
            0
        }),
        narf_net::nic::ETHTOOL_PHY_DOWNSHIFT => Ok(u32::from(cfg.downshift_counter as u8)),
        _ => Err(95),
    }
}

/// `aq_ethtool_set_phy_tunable` → `aq_nic_set_media_detect` /
/// `aq_nic_set_downshift`.
pub fn aq_ethtool_set_phy_tunable(nic: &mut AqNicInner, id: u32, value: u32) -> R<()> {
    match id {
        narf_net::nic::ETHTOOL_PHY_EDPD => nic
            .aq_nic_set_media_detect(i32::from(value as u16))
            .map_err(errno),
        narf_net::nic::ETHTOOL_PHY_DOWNSHIFT => nic
            .aq_nic_set_downshift(i32::from(value as u8))
            .map_err(errno),
        _ => Err(95),
    }
}

/// `aq_ethtool_set_phys_id`: `-EOPNOTSUPP` without `led_control`;
/// ACTIVE blinks all three LEDs in firmware (so the core does not
/// toggle: `Ok(0)`), INACTIVE restores the default, ON / OFF do
/// nothing.
pub fn aq_ethtool_set_phys_id(nic: &mut AqNicInner, state: PhysIdState) -> AqResult<u32> {
    let fw = nic.hw.fw()?;
    if !fw.supports(FwOp::LedControl) {
        return Err(NicError::NotSupported);
    }
    match state {
        PhysIdState::Active => fw.led_control(
            &mut nic.hw,
            AQ_HW_LED_BLINK | (AQ_HW_LED_BLINK << 2) | (AQ_HW_LED_BLINK << 4),
        )?,
        PhysIdState::Inactive => fw.led_control(&mut nic.hw, AQ_HW_LED_DEFAULT)?,
        PhysIdState::On | PhysIdState::Off => {}
    }
    Ok(0)
}

/// `aq_ethtool_can_read_module_eeprom`.
pub fn aq_ethtool_can_read_module_eeprom(nic: &AqNicInner) -> bool {
    nic.hw
        .fw()
        .is_ok_and(|fw| fw.supports(FwOp::ReadModuleEeprom))
        || nic.aq_hw_ops.supports(HwOp::ReadModuleEeprom)
}

/// `aq_ethtool_read_module_eeprom`: the firmware SMBus path first; only
/// its `-EOPNOTSUPP` (firmware too old) falls back to the MAC's SMBus
/// master.
pub fn aq_ethtool_read_module_eeprom(
    nic: &mut AqNicInner,
    dev_addr: u8,
    reg_start_addr: u8,
    data: &mut [u8],
) -> AqResult {
    let mut err = Err(NicError::NotSupported);
    if let Ok(fw) = nic.hw.fw() {
        if fw.supports(FwOp::ReadModuleEeprom) {
            err = fw.read_module_eeprom(&mut nic.hw, dev_addr, reg_start_addr, data);
            if err != Err(NicError::NotSupported) {
                return err;
            }
        }
    }
    let ops = nic.aq_hw_ops;
    if ops.supports(HwOp::ReadModuleEeprom) {
        err = ops.hw_read_module_eeprom(&mut nic.hw, dev_addr, reg_start_addr, data);
    }
    err
}

/// `aq_ethtool_get_module_info`: fibre boards with an EEPROM path only;
/// SFF-8079 (256 bytes) when the module needs an address change or has
/// no compliance code, else SFF-8472 (512 bytes).
pub fn aq_ethtool_get_module_info(nic: &mut AqNicInner) -> AqResult<ModuleInfo> {
    if nic.hw.caps().media_type != AQ_HW_MEDIA_TYPE_FIBRE || !aq_ethtool_can_read_module_eeprom(nic)
    {
        return Err(NicError::NotSupported);
    }
    let mut compliance_val = [0u8; 1];
    aq_ethtool_read_module_eeprom(
        nic,
        SFF_8472_ID_ADDR,
        SFF_8472_COMP_ADDR,
        &mut compliance_val,
    )?;
    let mut dom_type = [0u8; 1];
    aq_ethtool_read_module_eeprom(nic, SFF_8472_ID_ADDR, SFF_8472_DOM_TYPE_ADDR, &mut dom_type)?;
    Ok(
        if dom_type[0] & SFF_8472_ADDRESS_CHANGE_REQ_MASK != 0 || compliance_val[0] == 0x00 {
            ModuleInfo {
                kind: narf_net::nic::ETH_MODULE_SFF_8079,
                eeprom_len: narf_net::nic::ETH_MODULE_SFF_8079_LEN,
            }
        } else {
            ModuleInfo {
                kind: narf_net::nic::ETH_MODULE_SFF_8472,
                eeprom_len: narf_net::nic::ETH_MODULE_SFF_8472_LEN,
            }
        },
    )
}

/// `aq_ethtool_get_module_eeprom`: bytes below 256 from A0h, the rest
/// (to 512) from A2h, in one read each.
pub fn aq_ethtool_get_module_eeprom(
    nic: &mut AqNicInner,
    offset: u32,
    len: u32,
) -> AqResult<Vec<u8>> {
    if !aq_ethtool_can_read_module_eeprom(nic) {
        return Err(NicError::NotSupported);
    }
    let sff_8079 = narf_net::nic::ETH_MODULE_SFF_8079_LEN;
    let sff_8472 = narf_net::nic::ETH_MODULE_SFF_8472_LEN;
    let mut data = alloc::vec![0u8; len as usize];
    let mut first = offset;
    let last = offset.wrapping_add(len);
    let mut at = 0usize;
    if first < sff_8079 {
        let n = last.min(sff_8079) - first;
        aq_ethtool_read_module_eeprom(
            nic,
            SFF_8472_ID_ADDR,
            first as u8,
            &mut data[at..at + n as usize],
        )?;
        first += n;
        at += n as usize;
    }
    if first < sff_8472 && last > sff_8079 {
        let n = last.min(sff_8472) - first;
        first -= sff_8079;
        let end = (at + n as usize).min(data.len());
        aq_ethtool_read_module_eeprom(
            nic,
            SFF_8472_DIAGNOSTICS_ADDR,
            first as u8,
            &mut data[at..end],
        )?;
    }
    Ok(data)
}

// ── Driver info / features (NARF probe-time publication) ────────────

/// `aq_ethtool_get_drvinfo`'s `fw_version`: `"%u.%u.%u"` of
/// `ver >> 24`, `(ver >> 16) & 0xFF`, `ver & 0xFFFF`.
pub fn aq_fw_version_string(ver: u32) -> String {
    format!("{}.{}.{}", ver >> 24, (ver >> 16) & 0xFF, ver & 0xFFFF)
}

/// `netdev_features_t` bit (`NETIF_F_*_BIT`) ↔ the crate's
/// [`netif_f`] bit, for every feature `aq_ndev_fix_features` /
/// `aq_ndev_set_features` look at.
const NETIF_FEATURE_MAP: [(u32, u64); 14] = [
    (0, netif_f::SG),
    (3, netif_f::HW_CSUM),
    (7, netif_f::HW_VLAN_CTAG_TX),
    (8, netif_f::HW_VLAN_CTAG_RX),
    (9, netif_f::HW_VLAN_CTAG_FILTER),
    (15, netif_f::LRO),
    (16, netif_f::TSO),
    (20, netif_f::TSO6),
    (28, netif_f::GSO_PARTIAL),
    (33, netif_f::GSO_UDP_L4),
    (38, netif_f::NTUPLE),
    (39, netif_f::RXHASH),
    (40, netif_f::RXCSUM),
    (49, netif_f::HW_TC),
];

/// `NETIF_F_HW_MACSEC_BIT`.
const NETIF_F_HW_MACSEC_BIT: u32 = 58;

/// The driver-owned toggles NARF's feature policy carries
/// (`iface::set_hw_features`): LRO, VLAN RX strip / filter, ntuple,
/// RX hash, HW TC and MACsec. Checksum / TSO / VLAN insert stay with
/// the frame contract (`set_offloads`).
const DRIVER_FEATURE_BITS: u64 = (1 << 8)
    | (1 << 9)
    | (1 << 15)
    | (1 << 38)
    | (1 << 39)
    | (1 << 49)
    | (1 << NETIF_F_HW_MACSEC_BIT);

/// Crate feature bits → `NETIF_F_*_BIT` numbering.
pub fn netif_features_from_aq(f: u64) -> u64 {
    NETIF_FEATURE_MAP
        .iter()
        .filter(|(_, b)| f & b != 0)
        .fold(0, |a, (n, _)| a | (1u64 << n))
}

/// `NETIF_F_*_BIT` numbering → crate feature bits (unmapped bits drop).
pub fn aq_features_from_netif(f: u64) -> u64 {
    NETIF_FEATURE_MAP
        .iter()
        .filter(|(n, _)| f & (1u64 << n) != 0)
        .fold(0, |a, (_, b)| a | b)
}

/// The `NETIF_F_*` bits the map covers.
fn netif_mapped_mask() -> u64 {
    NETIF_FEATURE_MAP
        .iter()
        .fold(0, |a, (n, _)| a | (1u64 << n))
}

/// NARF's probe-time `ETHTOOL_GDRVINFO` data (Linux answers
/// `aq_ethtool_get_drvinfo` per call): driver `AQ_CFG_DRV_NAME`, the
/// PCI name as bus info, the `"%u.%u.%u"` firmware version; and the
/// netdev's driver-owned `hw_features` / `features`
/// (`iface::set_hw_features`). `n_stats` / `regdump_len` follow
/// `statistics()` / `registers_len()` on every call.
pub fn aq_ethtool_init(nic: &TcbArc<AqNic>) {
    let name = nic.ifname();
    if name.is_empty() {
        return;
    }
    let bus_info = match nic.pci_addr() {
        Some(narf_bus::BusAddr::Pcie(pci)) => format!("{pci:?}"),
        _ => String::new(),
    };
    narf_net::iface::set_driver_info(name, AQ_CFG_DRV_NAME, None, bus_info);
    let (fw_version, hw_features, features) = {
        let mut g = nic.lock();
        let mut hw = netif_features_from_aq(g.ndev.hw_features) & DRIVER_FEATURE_BITS;
        let mut active = netif_features_from_aq(g.ndev.features) & DRIVER_FEATURE_BITS;
        // `aq_macsec_init` sets `NETIF_F_HW_MACSEC` in `features` only
        // (not `hw_features`): it is not user-toggleable.
        hw &= !(1 << NETIF_F_HW_MACSEC_BIT);
        if g.macsec_cfg.is_some() {
            active |= 1 << NETIF_F_HW_MACSEC_BIT;
        }
        (g.aq_nic_get_fw_version(), hw, active)
    };
    narf_net::iface::set_driver_fw_version(name, aq_fw_version_string(fw_version));
    let _ = narf_net::iface::set_hw_features(name, hw_features, features);
}

// ── ndo hooks routed through NicControl (aq_main.c) ─────────────────

/// `aq_ndev_hwtstamp_get`: `-EOPNOTSUPP` without PTP.
pub fn aq_ndev_hwtstamp_get(nic: &AqNicInner) -> R<HwTstampConfig> {
    let Some(ptp) = nic.aq_ptp.as_deref() else {
        return Err(95);
    };
    Ok(crate::ptp::aq_ptp_hwtstamp_config_get(ptp))
}

/// `aq_ndev_hwtstamp_set`: `-EOPNOTSUPP` without PTP, TX OFF / ON only
/// (`-ERANGE`), every PTPv2 L2 / L4 / any-layer SYNC / DELAY_REQ / EVENT
/// filter coerced to `PTP_V2_EVENT`, NONE kept, anything else
/// `-ERANGE`; then `aq_ptp_hwtstamp_config_set`.
pub fn aq_ndev_hwtstamp_set(nic: &mut AqNicInner, mut config: HwTstampConfig) -> R<HwTstampConfig> {
    use narf_net::nic as n;
    if nic.aq_ptp.is_none() {
        return Err(95);
    }
    match config.tx_type {
        n::HWTSTAMP_TX_OFF | n::HWTSTAMP_TX_ON => {}
        _ => return Err(34),
    }
    match config.rx_filter {
        n::HWTSTAMP_FILTER_PTP_V2_L4_EVENT
        | n::HWTSTAMP_FILTER_PTP_V2_L4_SYNC
        | n::HWTSTAMP_FILTER_PTP_V2_L4_DELAY_REQ
        | n::HWTSTAMP_FILTER_PTP_V2_L2_EVENT
        | n::HWTSTAMP_FILTER_PTP_V2_L2_SYNC
        | n::HWTSTAMP_FILTER_PTP_V2_L2_DELAY_REQ
        | n::HWTSTAMP_FILTER_PTP_V2_SYNC
        | n::HWTSTAMP_FILTER_PTP_V2_DELAY_REQ => {
            config.rx_filter = n::HWTSTAMP_FILTER_PTP_V2_EVENT;
        }
        n::HWTSTAMP_FILTER_PTP_V2_EVENT | n::HWTSTAMP_FILTER_NONE => {}
        _ => return Err(34),
    }
    crate::ptp::aq_ptp_hwtstamp_config_set(nic, &config).map_err(errno)?;
    Ok(config)
}

/// `aq_validate_mqprio_opt`: at most `min(tcs_max, AQ_CFG_TCS_MAX)`
/// TCs, a power of two, and a min rate only on Antigua
/// (`-EOPNOTSUPP` each).
pub fn aq_validate_mqprio_opt(nic: &AqNicInner, mqprio: &Mqprio, num_tc: u32) -> AqResult {
    match aq_mqprio_opt_error(nic, mqprio, num_tc) {
        Some(_) => Err(NicError::NotSupported),
        None => Ok(()),
    }
}

/// The `netdev_err` text of the first `aq_validate_mqprio_opt` check
/// that fails, `None` when the request is valid.
fn aq_mqprio_opt_error(nic: &AqNicInner, mqprio: &Mqprio, num_tc: u32) -> Option<&'static str> {
    let has_min_rate = mqprio.flags & narf_net::nic::TC_MQPRIO_F_MIN_RATE != 0;
    let tcs_max = u32::from(nic.hw.caps().tcs_max).min(AQ_CFG_TCS_MAX);
    if num_tc > tcs_max {
        return Some("Too many TCs requested");
    }
    if num_tc != 0 && !num_tc.is_power_of_two() {
        return Some("TC count should be power of 2");
    }
    if has_min_rate && !nic.hw.is_chip_feature(ATL_HW_CHIP_ANTIGUA) {
        return Some("Min tx rate is not supported");
    }
    None
}

/// `aq_ndo_setup_tc(TC_SETUP_QDISC_MQPRIO)`: validate, set the per-TC
/// max / min rates (bytes/s → Mbit/s), then `aq_nic_setup_tc_mqprio`
/// with the first eight priorities of the map. The qdisc's queue view
/// is the netdev's view: `num_tc` (`netdev_set_num_tc` in
/// `aq_nic_setup_tc_mqprio`) and `tc_to_txq` as `aq_nic_start` last set it
/// (`netdev_set_tc_queue`; `netdev_set_num_tc` does not clear it in 7.4).
pub fn aq_ndo_setup_tc_mqprio(nic: &TcbArc<AqNic>, mqprio: &mut Mqprio) -> AqResult {
    let has_min_rate = mqprio.flags & narf_net::nic::TC_MQPRIO_F_MIN_RATE != 0;
    let has_max_rate = mqprio.flags & narf_net::nic::TC_MQPRIO_F_MAX_RATE != 0;
    let num_tc = u32::from(mqprio.num_tc);
    {
        let mut g = nic.lock();
        if let Some(msg) = aq_mqprio_opt_error(&g, mqprio, num_tc) {
            narf_net::netdev_err!(nic.ifname(), "{}", msg);
            return Err(NicError::NotSupported);
        }
        for i in 0..num_tc {
            if has_max_rate {
                let max_rate = mqprio.max_rate[i as usize] / u64::from(AQ_MBPS_DIVISOR);
                let _ = g.aq_nic_setup_tc_max_rate(i, max_rate as u32);
            }
            if has_min_rate {
                let min_rate = mqprio.min_rate[i as usize] / u64::from(AQ_MBPS_DIVISOR);
                let _ = g.aq_nic_setup_tc_min_rate(i, min_rate as u32);
            }
        }
    }
    let mut map = [0u8; 8];
    map.copy_from_slice(&mqprio.prio_tc_map[..8]);
    nic.aq_nic_setup_tc_mqprio(num_tc, Some(map))?;

    let g = nic.lock();
    for i in 0..mqprio.count.len() {
        let (count, offset) = if i < usize::from(g.ndev.num_tc) && num_tc != 0 {
            g.ndev.tc_queue.get(i).copied().unwrap_or((0, 0))
        } else {
            (0, 0)
        };
        mqprio.count[i] = count;
        mqprio.offset[i] = offset;
    }
    Ok(())
}

// ── The NicControl dispatcher (aq_ethtool_ops) ──────────────────────

impl AqNetIf {
    /// `ETHTOOL_GSET`-family view of the configuration (Linux answers
    /// each get op from `aq_nic_cfg` the same way).
    fn aq_settings(&self) -> Settings {
        let carrier = crate::netdev::netif_carrier_ok(&self.nic);
        let mut g = self.nic.lock();
        let eee = aq_ethtool_get_eee(&mut g)
            .map(|(_, en, _)| en)
            .unwrap_or(false);
        let cfg = g.aq_nic_get_cfg();
        let coal = aq_ethtool_get_coalesce(&g);
        let rss_len =
            usize::from(cfg.aq_rss.indirection_table_size).min(cfg.aq_rss.indirection_table.len());
        Settings {
            rx_entries: cfg.rxds,
            tx_entries: cfg.txds,
            // `aq_ethtool_get_rx_ring_count`.
            channels: cfg.vecs as u16,
            coalesce_us: coal.rx_usecs,
            rss: narf_net::rss::RssConfig {
                key: aq_rss_key_bytes(&g),
                indirection: cfg.aq_rss.indirection_table[..rss_len].to_vec(),
            },
            link: LinkSettings {
                advertised: aq_rate_to_link_modes(cfg.link_speed_msk),
                autoneg: cfg.is_autoneg,
                speed_mbps: if carrier {
                    g.aq_nic_get_link_speed()
                } else {
                    0
                },
                // GLINKSETTINGS reports DUPLEX_UNKNOWN (0xff) while the
                // link is down, which reads back as full.
                full_duplex: g.link_status.mbps == 0 || g.link_status.full_duplex,
            },
            pause: aq_ethtool_get_pauseparam(&g),
            eee,
            wake: cfg.wol,
        }
    }
}

/// `aq_ethtool_ops`.
impl NicControl for AqNetIf {
    /// `get_link_ksettings` / `get_wolinfo` / `get_ringparam` /
    /// `get_pauseparam` / `get_eee` / `get_rxfh` / `get_rx_ring_count`.
    fn settings(&self) -> R<Settings> {
        Ok(self.aq_settings())
    }

    /// No whole-settings commit: each `aq_ethtool_ops` set member is its
    /// own op below. Atlantic has no `get_channels` / `set_channels`: the
    /// trait defaults refuse both (no `other_channels` bound), so
    /// GCHANNELS / SCHANNELS are -EOPNOTSUPP as in Linux.
    fn set_settings(&self, _: Settings) -> R<()> {
        Err(95)
    }

    /// `aq_ethtool_get_wol` (GWOL and SWOL's current value, without the
    /// rest of `settings()`).
    fn wol(&self) -> R<WolInfo> {
        Ok(aq_ethtool_get_wol(&self.nic.lock()))
    }

    /// `aq_get_ringparam` (GRINGPARAM and SRINGPARAM's maxima).
    fn ringparam(&self) -> R<RingParamInfo> {
        Ok(aq_get_ringparam(&self.nic.lock()))
    }

    /// `aq_ethtool_get_pauseparam`.
    fn pauseparam(&self) -> R<Pause> {
        Ok(aq_ethtool_get_pauseparam(&self.nic.lock()))
    }

    /// `aq_ethtool_set_link_ksettings`.
    fn set_link_ksettings(&self, ks: &LinkKsettingsSet) -> R<()> {
        aq_ethtool_set_link_ksettings(&self.nic, ks).map_err(errno)
    }

    /// `aq_ethtool_set_wol`: `cfg->wol`, then return
    /// `device_set_wakeup_enable(&pdev->dev, !!cfg->wol)` (the PCI
    /// function, outside the NIC lock): -EINVAL for a function that
    /// cannot wake, -EEXIST for a second enable, with `cfg->wol` already
    /// stored, as in Linux.
    fn set_wol(&self, wol: WolInfo) -> R<()> {
        aq_ethtool_set_wol(&mut self.nic.lock(), wol.wolopts).map_err(errno)?;
        crate::pci::device_set_wakeup_enable(&self.nic, wol.wolopts != 0).map_err(errno)?;
        Ok(())
    }

    /// `aq_set_ringparam`.
    fn set_ringparam(&self, ring: RingParam) -> R<()> {
        aq_set_ringparam(&self.nic, &ring).map_err(errno)
    }

    /// `aq_ethtool_set_pauseparam`.
    fn set_pauseparam(&self, pause: Pause) -> R<()> {
        aq_ethtool_set_pauseparam(&mut self.nic.lock(), &pause).map_err(errno)
    }

    /// `aq_ethtool_set_eee` (only `eee_enabled` is read).
    fn set_eee(&self, eee: KeeeSet) -> R<()> {
        aq_ethtool_set_eee(&mut self.nic.lock(), eee.eee_enabled).map_err(errno)
    }

    /// `aq_ethtool_set_rss`.
    fn set_rxfh(&self, rxfh: &RxfhSet<'_>) -> R<()> {
        aq_ethtool_set_rss(&mut self.nic.lock(), rxfh).map_err(errno)
    }

    /// `get_eee`.
    fn eee_status(&self) -> R<EeeStatus> {
        aq_ethtool_get_eee(&mut self.nic.lock()).map(|(st, _, _)| st)
    }

    /// `get_sset_count(ETH_SS_STATS)` + `get_strings` +
    /// `get_ethtool_stats`, from one lock hold.
    fn statistics(&self) -> R<Vec<Statistic>> {
        let mut g = self.nic.lock();
        let names = aq_ethtool_get_strings(&g);
        let values = aq_ethtool_stats(&mut g);
        Ok(names
            .into_iter()
            .zip(values.into_iter().chain(core::iter::repeat(0)))
            .map(|(name, value)| Statistic { name, value })
            .collect())
    }

    /// `aq_ethtool_get_regs`: `aq_nic_get_regs_count` zeroed words, then
    /// `aq_nic_get_regs`.
    fn registers(&self) -> R<Vec<u32>> {
        let mut g = self.nic.lock();
        let mut regs = alloc::vec![0u32; g.aq_nic_get_regs_count() as usize];
        let _ = g.aq_nic_get_regs(&mut regs);
        Ok(regs)
    }

    /// `aq_ethtool_get_regs_len`.
    fn registers_len(&self) -> R<u32> {
        Ok(self.nic.lock().aq_nic_get_regs_count() * 4)
    }

    /// `aq_ethtool_get_regs` → `aq_nic_get_regs`: `regs->version = 1`
    /// (every Atlantic `aq_hw_ops` has `hw_get_regs`).
    fn registers_version(&self) -> u32 {
        1
    }

    /// `aq_get_msg_level`.
    fn msglevel(&self) -> R<u32> {
        Ok(self.nic.lock().msg_enable)
    }

    /// `aq_set_msg_level`.
    fn set_msglevel(&self, level: u32) -> R<()> {
        self.nic.lock().msg_enable = level;
        Ok(())
    }

    /// `aq_ethtool_get_priv_flags`.
    fn priv_flags(&self) -> R<u32> {
        Ok(self.nic.lock().hw.cfg.priv_flags)
    }

    /// `aq_ethtool_set_priv_flags`.
    fn set_priv_flags(&self, flags: u32) -> R<()> {
        aq_ethtool_set_priv_flags(&self.nic, flags).map_err(errno)
    }

    /// `get_strings(ETH_SS_PRIV_FLAGS)`.
    fn priv_flag_names(&self) -> &'static [&'static str] {
        &AQ_ETHTOOL_PRIV_FLAG_NAMES
    }

    /// `supported_coalesce_params`.
    fn coalesce_supported(&self) -> Option<u32> {
        Some(narf_net::nic::ETHTOOL_COALESCE_USECS | narf_net::nic::ETHTOOL_COALESCE_MAX_FRAMES)
    }

    /// `aq_ethtool_get_coalesce`.
    fn coalesce(&self) -> R<Coalesce> {
        Ok(aq_ethtool_get_coalesce(&self.nic.lock()))
    }

    /// `aq_ethtool_set_coalesce`.
    fn set_coalesce(&self, c: Coalesce) -> R<()> {
        aq_ethtool_set_coalesce(&mut self.nic.lock(), &c).map_err(errno)
    }

    /// `ETHTOOL_GPERMADDR`: `ndev->perm_addr`.
    fn permanent_mac(&self) -> R<[u8; 6]> {
        Ok(self.nic.lock().ndev.perm_addr)
    }

    /// `aq_ethtool_get_phy_tunable`.
    fn phy_tunable(&self, id: u32) -> R<u32> {
        aq_ethtool_get_phy_tunable(&self.nic.lock(), id)
    }

    /// `aq_ethtool_set_phy_tunable`.
    fn set_phy_tunable(&self, id: u32, value: u32) -> R<()> {
        aq_ethtool_set_phy_tunable(&mut self.nic.lock(), id, value)
    }

    /// `aq_ethtool_get_module_info`.
    fn module_info(&self) -> R<ModuleInfo> {
        aq_ethtool_get_module_info(&mut self.nic.lock()).map_err(errno)
    }

    /// `aq_ethtool_get_module_eeprom`.
    fn module_eeprom(&self, offset: u32, len: u32) -> R<Vec<u8>> {
        aq_ethtool_get_module_eeprom(&mut self.nic.lock(), offset, len).map_err(errno)
    }

    /// `aq_ethtool_set_phys_id`.
    fn set_phys_id(&self, state: PhysIdState) -> R<u32> {
        aq_ethtool_set_phys_id(&mut self.nic.lock(), state).map_err(errno)
    }

    /// `aq_hw_caps.link_speed_msk` as native link modes.
    fn supported_link_modes(&self) -> u32 {
        aq_rate_to_link_modes(self.nic.lock().hw.caps().link_speed_msk as u32)
    }

    /// The Atlantic limits: caps ring sizes (capped by NARF's copy-buffer
    /// rings) in multiples of 8, 1022 µs coalescing, a 40-byte key and
    /// 64-entry table, any caps speed forced, `AQ_NIC_WOL_MODES`, no
    /// channel ops.
    fn bounds(&self) -> SettingsBounds {
        let g = self.nic.lock();
        let caps = g.hw.caps();
        let modes = aq_rate_to_link_modes(caps.link_speed_msk as u32);
        SettingsBounds {
            max_queues: caps.vecs as u16,
            rx_ring: RingBounds {
                min: caps.rxds_min,
                max: caps.rxds_max,
                multiple: AQ_HW_RXD_MULTIPLE,
            },
            tx_ring: RingBounds {
                min: caps.txds_min,
                max: caps.txds_max,
                multiple: AQ_HW_TXD_MULTIPLE,
            },
            coalesce_max: AQ_CFG_INTERRUPT_MODERATION_USEC_MAX,
            rss_key_len: AQ_CFG_RSS_HASHKEY_SIZE as u16,
            rss_indirection_len: AQ_CFG_RSS_INDIRECTION_TABLE_MAX as u16,
            link_modes: modes,
            forced_link_modes: modes,
            forced_rejects_eee: false,
            wake_modes: AQ_NIC_WOL_MODES,
            other_channels: None,
        }
    }

    /// `aq_ethtool_get_link_ksettings`.
    fn link_ksettings(&self) -> R<LinkKsettings> {
        Ok(aq_ethtool_get_link_ksettings(&self.nic))
    }

    /// `get_eee`'s supported mask.
    fn eee_supported(&self) -> u32 {
        aq_ethtool_get_eee(&mut self.nic.lock())
            .map(|(_, _, sup)| sup)
            .unwrap_or(0)
    }

    /// `aq_ethtool_set_eee` accepts every request shape.
    fn check_eee(&self, _current: bool, _enabled: bool, _tx_lpi: bool, _timer: u32) -> R<()> {
        Ok(())
    }

    /// `aq_ethtool_nway_reset`.
    fn restart_link(&self) -> R<()> {
        aq_ethtool_nway_reset(&self.nic).map_err(errno)
    }

    /// `aq_ethtool_get_ts_info`'s `phc_index`.
    fn clock_index(&self) -> i32 {
        let g = self.nic.lock();
        g.aq_ptp
            .as_deref()
            .and_then(crate::ptp::aq_ptp_get_ptp_clock)
            .map_or(-1, |i| i as i32)
    }

    /// `aq_ethtool_get_ts_info`: software timestamping always
    /// (`ethtool_op_get_ts_info` + the core's RX software bits); with
    /// PTP, hardware TX / RX / raw, TX OFF / ON and the NONE / PTPv2 L4
    /// / L2 / any-layer event filters.
    fn timestamp_info(&self) -> (u32, u32, u32) {
        const SOF_TIMESTAMPING_TX_HARDWARE: u32 = 1 << 0;
        const SOF_TIMESTAMPING_TX_SOFTWARE: u32 = 1 << 1;
        const SOF_TIMESTAMPING_RX_HARDWARE: u32 = 1 << 2;
        const SOF_TIMESTAMPING_RX_SOFTWARE: u32 = 1 << 3;
        const SOF_TIMESTAMPING_SOFTWARE: u32 = 1 << 4;
        const SOF_TIMESTAMPING_RAW_HARDWARE: u32 = 1 << 6;
        use narf_net::nic as n;
        let mut so =
            SOF_TIMESTAMPING_TX_SOFTWARE | SOF_TIMESTAMPING_RX_SOFTWARE | SOF_TIMESTAMPING_SOFTWARE;
        if self.nic.lock().aq_ptp.is_none() {
            return (so, 0, 0);
        }
        so |= SOF_TIMESTAMPING_TX_HARDWARE
            | SOF_TIMESTAMPING_RX_HARDWARE
            | SOF_TIMESTAMPING_RAW_HARDWARE;
        let tx_types = (1 << n::HWTSTAMP_TX_OFF) | (1 << n::HWTSTAMP_TX_ON);
        let rx_filters = (1 << n::HWTSTAMP_FILTER_NONE)
            | (1 << n::HWTSTAMP_FILTER_PTP_V2_L4_EVENT)
            | (1 << n::HWTSTAMP_FILTER_PTP_V2_L2_EVENT)
            | (1 << n::HWTSTAMP_FILTER_PTP_V2_EVENT);
        (so, tx_types, rx_filters)
    }

    /// `aq_ndev_hwtstamp_get`.
    fn hwtstamp_get(&self) -> R<HwTstampConfig> {
        aq_ndev_hwtstamp_get(&self.nic.lock())
    }

    /// `aq_ndev_hwtstamp_set`.
    fn hwtstamp_set(&self, c: HwTstampConfig) -> R<HwTstampConfig> {
        aq_ndev_hwtstamp_set(&mut self.nic.lock(), c)
    }

    /// `aq_ndo_setup_tc(TC_SETUP_QDISC_MQPRIO)`.
    fn setup_tc_mqprio(&self, m: &mut Mqprio) -> R<()> {
        aq_ndo_setup_tc_mqprio(&self.nic, m).map_err(errno)
    }

    /// `ETHTOOL_GRXCLSRLALL` + `GRXCLSRULE` for every location.
    fn flow_rules(&self) -> R<Vec<FlowRule>> {
        let g = self.nic.lock();
        let locs = crate::filters::aq_get_rxnfc_all_rules(&g, u32::MAX).map_err(errno)?;
        locs.into_iter()
            .map(|l| crate::filters::aq_get_rxnfc_rule(&g, l).map_err(errno))
            .collect()
    }

    /// `filters::AQ_RXNFC_CAPS`: locations `0..=AQ_RX_MAX_RXNFC_LOC`, the lossless decoder (the
    /// driver's `aq_check_rule` validates), Linux's `data` semantics.
    fn rxnfc_caps(&self) -> RxnfcCaps {
        crate::filters::AQ_RXNFC_CAPS
    }

    /// `aq_get_rxnfc_rule`.
    fn flow_rule(&self, location: u16) -> R<FlowRule> {
        crate::filters::aq_get_rxnfc_rule(&self.nic.lock(), u32::from(location)).map_err(errno)
    }

    /// `aq_add_rxnfc_rule`.
    fn insert_flow_rule(&self, rule: FlowRule) -> R<()> {
        crate::filters::aq_add_rxnfc_rule(&mut self.nic.lock(), &rule).map_err(errno)
    }

    /// `aq_del_rxnfc_rule`.
    fn delete_flow_rule(&self, location: u16) -> R<()> {
        crate::filters::aq_del_rxnfc_rule(&mut self.nic.lock(), u32::from(location)).map_err(errno)
    }

    /// `aq_ndev_fix_features` over the `NETIF_F_*` bits it knows;
    /// others pass through.
    fn fix_features(&self, features: u64) -> u64 {
        let fixed =
            crate::netdev::aq_ndev_fix_features(&self.nic, aq_features_from_netif(features));
        (features & !netif_mapped_mask()) | netif_features_from_aq(fixed)
    }

    /// `aq_ndev_set_features` with the changed bits applied to the
    /// netdev's current feature word.
    fn set_features(&self, features: u64, changed: u64) -> R<()> {
        let mut f = self.nic.lock().ndev.features;
        for (n, b) in NETIF_FEATURE_MAP {
            if changed & (1u64 << n) != 0 {
                if features & (1u64 << n) != 0 {
                    f |= b;
                } else {
                    f &= !b;
                }
            }
        }
        crate::netdev::aq_ndev_set_features(&self.nic, f).map_err(errno)
    }

    /// `aq_ndo_vlan_rx_add_vid`.
    fn vlan_rx_add_vid(&self, proto: u16, vid: u16) -> R<()> {
        crate::filters::aq_ndo_vlan_rx_add_vid(&mut self.nic.lock(), proto, vid).map_err(errno)
    }

    /// `aq_ndo_vlan_rx_kill_vid`.
    fn vlan_rx_kill_vid(&self, proto: u16, vid: u16) -> R<()> {
        crate::filters::aq_ndo_vlan_rx_kill_vid(&mut self.nic.lock(), proto, vid).map_err(errno)
    }

    /// `netif_device_present(ndev)`: cleared by `netif_device_detach`
    /// (`aq_suspend_common`, `aq_pci_remove`, surprise unplug), so the
    /// VLAN core answers -ENODEV instead of calling the two ops above.
    fn device_present(&self) -> bool {
        crate::netdev::netif_device_present(&self.nic)
    }
}
