// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux ethtool Generic Netlink adapters for the native control surface.
use super::*;
use crate::iface::walk::{devices_from, Place};
use crate::netlink_generic::{
    DumpSkb, GenlOperation, GenlReply, NetlinkCallback, RequestContext, GENL_UNS_ADMIN_PERM,
};
use alloc::{vec, vec::Vec};

pub(super) const OPS: &[GenlOperation] = &[
    GenlOperation {
        command: 1,
        flags: 0x02 | 0x04,
    },
    GenlOperation {
        command: 2,
        flags: 0x02 | 0x04,
    },
    GenlOperation {
        command: 4,
        flags: 0x02 | 0x04,
    },
    GenlOperation {
        command: 5,
        flags: 0x02 | GENL_UNS_ADMIN_PERM,
    },
    GenlOperation {
        command: 6,
        flags: 0x02 | 0x04,
    },
    GenlOperation {
        command: 7,
        flags: 0x02 | 0x04,
    },
    GenlOperation {
        command: 8,
        flags: 0x02 | GENL_UNS_ADMIN_PERM,
    },
    GenlOperation {
        command: 9,
        flags: 0x02 | GENL_UNS_ADMIN_PERM,
    },
    GenlOperation {
        command: 10,
        flags: 0x02 | GENL_UNS_ADMIN_PERM,
    },
    GenlOperation {
        command: 11,
        flags: 0x02 | 0x04,
    },
    GenlOperation {
        command: 12,
        flags: 0x02 | GENL_UNS_ADMIN_PERM,
    },
    GenlOperation {
        command: 13,
        flags: 0x02 | 0x04,
    },
    GenlOperation {
        command: 14,
        flags: 0x02 | GENL_UNS_ADMIN_PERM,
    },
    GenlOperation {
        command: 15,
        flags: 0x02 | 0x04,
    },
    GenlOperation {
        command: 16,
        flags: 0x02 | GENL_UNS_ADMIN_PERM,
    },
    GenlOperation {
        command: 17,
        flags: 0x02 | 0x04,
    },
    GenlOperation {
        command: 18,
        flags: 0x02 | GENL_UNS_ADMIN_PERM,
    },
    GenlOperation {
        command: 19,
        flags: 0x02 | 0x04,
    },
    GenlOperation {
        command: 20,
        flags: 0x02 | GENL_UNS_ADMIN_PERM,
    },
    GenlOperation {
        command: 21,
        flags: 0x02 | 0x04,
    },
    GenlOperation {
        command: 22,
        flags: 0x02 | GENL_UNS_ADMIN_PERM,
    },
    GenlOperation {
        command: 23,
        flags: 0x02 | 0x04,
    },
    GenlOperation {
        command: 24,
        flags: 0x02 | GENL_UNS_ADMIN_PERM,
    },
    GenlOperation {
        command: 25,
        flags: 0x02 | 0x04,
    },
    GenlOperation {
        command: 31,
        flags: 0x02 | 0x04,
    },
    GenlOperation {
        command: 42,
        flags: 0x02 | 0x04,
    },
    GenlOperation {
        command: 43,
        flags: 0x02 | GENL_UNS_ADMIN_PERM,
    },
];
/// Linux `ethtool_get_global_strings` sets: ETH_SS_FEATURES (4) lives in
/// `features`; ETH_SS_LINK_MODES (9) is `link_mode_names` (one per
/// `ETHTOOL_LINK_MODE_*_BIT`, `__ETHTOOL_LINK_MODE_MASK_NBITS` of them),
/// ETH_SS_MSG_CLASSES (10) `netif_msg_class_names`, ETH_SS_WOL_MODES (11)
/// `wol_mode_names`, ETH_SS_SOF_TIMESTAMPING (12), ETH_SS_TS_TX_TYPES (13)
/// and ETH_SS_TS_RX_FILTERS (14).
pub(super) fn global_strings(id: u32) -> Option<&'static [&'static str]> {
    Some(match id {
        9 => &[
            "10baseT/Half",
            "10baseT/Full",
            "100baseT/Half",
            "100baseT/Full",
            "1000baseT/Half",
            "1000baseT/Full",
            "Autoneg",
            "TP",
            "AUI",
            "MII",
            "FIBRE",
            "BNC",
            "10000baseT/Full",
            "Pause",
            "Asym_Pause",
            "2500baseX/Full",
            "Backplane",
            "1000baseKX/Full",
            "10000baseKX4/Full",
            "10000baseKR/Full",
            "10000baseR_FEC",
            "20000baseMLD2/Full",
            "20000baseKR2/Full",
            "40000baseKR4/Full",
            "40000baseCR4/Full",
            "40000baseSR4/Full",
            "40000baseLR4/Full",
            "56000baseKR4/Full",
            "56000baseCR4/Full",
            "56000baseSR4/Full",
            "56000baseLR4/Full",
            "25000baseCR/Full",
            "25000baseKR/Full",
            "25000baseSR/Full",
            "50000baseCR2/Full",
            "50000baseKR2/Full",
            "100000baseKR4/Full",
            "100000baseSR4/Full",
            "100000baseCR4/Full",
            "100000baseLR4_ER4/Full",
            "50000baseSR2/Full",
            "1000baseX/Full",
            "10000baseCR/Full",
            "10000baseSR/Full",
            "10000baseLR/Full",
            "10000baseLRM/Full",
            "10000baseER/Full",
            "2500baseT/Full",
            "5000baseT/Full",
            "None",
            "RS",
            "BASER",
            "50000baseKR/Full",
            "50000baseSR/Full",
            "50000baseCR/Full",
            "50000baseLR_ER_FR/Full",
            "50000baseDR/Full",
            "100000baseKR2/Full",
            "100000baseSR2/Full",
            "100000baseCR2/Full",
            "100000baseLR2_ER2_FR2/Full",
            "100000baseDR2/Full",
            "200000baseKR4/Full",
            "200000baseSR4/Full",
            "200000baseLR4_ER4_FR4/Full",
            "200000baseDR4/Full",
            "200000baseCR4/Full",
            "100baseT1/Full",
            "1000baseT1/Full",
            "400000baseKR8/Full",
            "400000baseSR8/Full",
            "400000baseLR8_ER8_FR8/Full",
            "400000baseDR8/Full",
            "400000baseCR8/Full",
            "LLRS",
            "100000baseKR/Full",
            "100000baseSR/Full",
            "100000baseLR_ER_FR/Full",
            "100000baseDR/Full",
            "100000baseCR/Full",
            "200000baseKR2/Full",
            "200000baseSR2/Full",
            "200000baseLR2_ER2_FR2/Full",
            "200000baseDR2/Full",
            "200000baseCR2/Full",
            "400000baseKR4/Full",
            "400000baseSR4/Full",
            "400000baseLR4_ER4_FR4/Full",
            "400000baseDR4/Full",
            "400000baseCR4/Full",
            "100baseFX/Half",
            "100baseFX/Full",
            "10baseT1L/Full",
            "800000baseCR8/Full",
            "800000baseKR8/Full",
            "800000baseDR8/Full",
            "800000baseDR8_2/Full",
            "800000baseSR8/Full",
            "800000baseVR8/Full",
            "10baseT1S/Full",
            "10baseT1S/Half",
            "10baseT1S_P2MP/Half",
            "10baseT1BRR/Full",
            "200000baseCR/Full",
            "200000baseKR/Full",
            "200000baseDR/Full",
            "200000baseDR_2/Full",
            "200000baseSR/Full",
            "200000baseVR/Full",
            "400000baseCR2/Full",
            "400000baseKR2/Full",
            "400000baseDR2/Full",
            "400000baseDR2_2/Full",
            "400000baseSR2/Full",
            "400000baseVR2/Full",
            "800000baseCR4/Full",
            "800000baseKR4/Full",
            "800000baseDR4/Full",
            "800000baseDR4_2/Full",
            "800000baseSR4/Full",
            "800000baseVR4/Full",
            "1600000baseCR8/Full",
            "1600000baseKR8/Full",
            "1600000baseDR8/Full",
            "1600000baseDR8_2/Full",
        ],
        10 => &[
            "drv",
            "probe",
            "link",
            "timer",
            "ifdown",
            "ifup",
            "rx_err",
            "tx_err",
            "tx_queued",
            "intr",
            "tx_done",
            "rx_status",
            "pktdata",
            "hw",
            "wol",
        ],
        11 => &[
            "phy",
            "ucast",
            "mcast",
            "bcast",
            "arp",
            "magic",
            "magicsecure",
            "filter",
        ],
        12 => &[
            "hardware-transmit",
            "software-transmit",
            "hardware-receive",
            "software-receive",
            "software-system-clock",
            "hardware-legacy-clock",
            "hardware-raw-clock",
            "option-id",
            "sched-transmit",
            "ack-transmit",
            "option-cmsg",
            "option-tsonly",
            "option-stats",
            "option-pktinfo",
            "option-tx-swhw",
            "bind-phc",
            "option-id-tcp",
            "option-rx-filter",
            "tx-completion",
        ],
        13 => &["off", "on", "onestep-sync", "onestep-p2p"],
        14 => &[
            "none",
            "all",
            "some",
            "ptpv1-l4-event",
            "ptpv1-l4-sync",
            "ptpv1-l4-delay-req",
            "ptpv2-l4-event",
            "ptpv2-l4-sync",
            "ptpv2-l4-delay-req",
            "ptpv2-l2-event",
            "ptpv2-l2-sync",
            "ptpv2-l2-delay-req",
            "ptpv2-event",
            "ptpv2-sync",
            "ptpv2-delay-req",
            "ntp-all",
        ],
        _ => return None,
    })
}
const SPEED_UNKNOWN: u32 = u32::MAX;
const DUPLEX_HALF: u8 = nic::DUPLEX_HALF;
const DUPLEX_FULL: u8 = nic::DUPLEX_FULL;
const DUPLEX_UNKNOWN: u8 = nic::DUPLEX_UNKNOWN;
/// Linux `link_mode_params[]` (net/ethtool/common.c): `(speed, lanes,
/// duplex)` per `ETHTOOL_LINK_MODE_*_BIT`; the special modes (Autoneg,
/// TP, Pause, FEC_* ...) have `SPEED_UNKNOWN`, except 10000baseR_FEC.
#[rustfmt::skip]
const LINK_MODE_PARAMS: [(u32, u8, u8); nic::ETHTOOL_LINK_MODE_MASK_NBITS as usize] = [
    (10, 1, DUPLEX_HALF), (10, 1, DUPLEX_FULL), (100, 1, DUPLEX_HALF),
    (100, 1, DUPLEX_FULL), (1000, 1, DUPLEX_HALF), (1000, 1, DUPLEX_FULL),
    (SPEED_UNKNOWN, 0, DUPLEX_UNKNOWN), (SPEED_UNKNOWN, 0, DUPLEX_UNKNOWN), (SPEED_UNKNOWN, 0, DUPLEX_UNKNOWN),
    (SPEED_UNKNOWN, 0, DUPLEX_UNKNOWN), (SPEED_UNKNOWN, 0, DUPLEX_UNKNOWN), (SPEED_UNKNOWN, 0, DUPLEX_UNKNOWN),
    (10000, 1, DUPLEX_FULL), (SPEED_UNKNOWN, 0, DUPLEX_UNKNOWN), (SPEED_UNKNOWN, 0, DUPLEX_UNKNOWN),
    (2500, 1, DUPLEX_FULL), (SPEED_UNKNOWN, 0, DUPLEX_UNKNOWN), (1000, 1, DUPLEX_FULL),
    (10000, 4, DUPLEX_FULL), (10000, 1, DUPLEX_FULL), (10000, 1, DUPLEX_FULL),
    (20000, 2, DUPLEX_FULL), (20000, 2, DUPLEX_FULL), (40000, 4, DUPLEX_FULL),
    (40000, 4, DUPLEX_FULL), (40000, 4, DUPLEX_FULL), (40000, 4, DUPLEX_FULL),
    (56000, 4, DUPLEX_FULL), (56000, 4, DUPLEX_FULL), (56000, 4, DUPLEX_FULL),
    (56000, 4, DUPLEX_FULL), (25000, 1, DUPLEX_FULL), (25000, 1, DUPLEX_FULL),
    (25000, 1, DUPLEX_FULL), (50000, 2, DUPLEX_FULL), (50000, 2, DUPLEX_FULL),
    (100000, 4, DUPLEX_FULL), (100000, 4, DUPLEX_FULL), (100000, 4, DUPLEX_FULL),
    (100000, 4, DUPLEX_FULL), (50000, 2, DUPLEX_FULL), (1000, 1, DUPLEX_FULL),
    (10000, 1, DUPLEX_FULL), (10000, 1, DUPLEX_FULL), (10000, 1, DUPLEX_FULL),
    (10000, 1, DUPLEX_FULL), (10000, 1, DUPLEX_FULL), (2500, 1, DUPLEX_FULL),
    (5000, 1, DUPLEX_FULL), (SPEED_UNKNOWN, 0, DUPLEX_UNKNOWN), (SPEED_UNKNOWN, 0, DUPLEX_UNKNOWN),
    (SPEED_UNKNOWN, 0, DUPLEX_UNKNOWN), (50000, 1, DUPLEX_FULL), (50000, 1, DUPLEX_FULL),
    (50000, 1, DUPLEX_FULL), (50000, 1, DUPLEX_FULL), (50000, 1, DUPLEX_FULL),
    (100000, 2, DUPLEX_FULL), (100000, 2, DUPLEX_FULL), (100000, 2, DUPLEX_FULL),
    (100000, 2, DUPLEX_FULL), (100000, 2, DUPLEX_FULL), (200000, 4, DUPLEX_FULL),
    (200000, 4, DUPLEX_FULL), (200000, 4, DUPLEX_FULL), (200000, 4, DUPLEX_FULL),
    (200000, 4, DUPLEX_FULL), (100, 1, DUPLEX_FULL), (1000, 1, DUPLEX_FULL),
    (400000, 8, DUPLEX_FULL), (400000, 8, DUPLEX_FULL), (400000, 8, DUPLEX_FULL),
    (400000, 8, DUPLEX_FULL), (400000, 8, DUPLEX_FULL), (SPEED_UNKNOWN, 0, DUPLEX_UNKNOWN),
    (100000, 1, DUPLEX_FULL), (100000, 1, DUPLEX_FULL), (100000, 1, DUPLEX_FULL),
    (100000, 1, DUPLEX_FULL), (100000, 1, DUPLEX_FULL), (200000, 2, DUPLEX_FULL),
    (200000, 2, DUPLEX_FULL), (200000, 2, DUPLEX_FULL), (200000, 2, DUPLEX_FULL),
    (200000, 2, DUPLEX_FULL), (400000, 4, DUPLEX_FULL), (400000, 4, DUPLEX_FULL),
    (400000, 4, DUPLEX_FULL), (400000, 4, DUPLEX_FULL), (400000, 4, DUPLEX_FULL),
    (100, 1, DUPLEX_HALF), (100, 1, DUPLEX_FULL), (10, 1, DUPLEX_FULL),
    (800000, 8, DUPLEX_FULL), (800000, 8, DUPLEX_FULL), (800000, 8, DUPLEX_FULL),
    (800000, 8, DUPLEX_FULL), (800000, 8, DUPLEX_FULL), (800000, 8, DUPLEX_FULL),
    (10, 1, DUPLEX_FULL), (10, 1, DUPLEX_HALF), (10, 1, DUPLEX_HALF),
    (10, 1, DUPLEX_FULL), (200000, 1, DUPLEX_FULL), (200000, 1, DUPLEX_FULL),
    (200000, 1, DUPLEX_FULL), (200000, 1, DUPLEX_FULL), (200000, 1, DUPLEX_FULL),
    (200000, 1, DUPLEX_FULL), (400000, 2, DUPLEX_FULL), (400000, 2, DUPLEX_FULL),
    (400000, 2, DUPLEX_FULL), (400000, 2, DUPLEX_FULL), (400000, 2, DUPLEX_FULL),
    (400000, 2, DUPLEX_FULL), (800000, 4, DUPLEX_FULL), (800000, 4, DUPLEX_FULL),
    (800000, 4, DUPLEX_FULL), (800000, 4, DUPLEX_FULL), (800000, 4, DUPLEX_FULL),
    (800000, 4, DUPLEX_FULL), (1600000, 8, DUPLEX_FULL), (1600000, 8, DUPLEX_FULL),
    (1600000, 8, DUPLEX_FULL), (1600000, 8, DUPLEX_FULL),
];
/// Linux `ethnl_auto_linkmodes`: with autoneg on and a requested speed /
/// lanes / duplex but no explicit OURS bitset, advertise exactly the
/// supported modes matching them (special modes untouched). Returns
/// whether advertising changed.
fn ethnl_auto_linkmodes(
    advertising: &mut u128,
    supported: u128,
    speed: Option<u32>,
    lanes: Option<u32>,
    duplex: Option<u8>,
) -> bool {
    let old = *advertising;
    for (i, &(mode_speed, mode_lanes, mode_duplex)) in LINK_MODE_PARAMS.iter().enumerate() {
        if mode_speed == SPEED_UNKNOWN {
            continue;
        }
        let bit = 1u128 << i;
        if supported & bit != 0
            && speed.is_none_or(|s| s == mode_speed)
            && lanes.is_none_or(|l| l == u32::from(mode_lanes))
            && duplex.is_none_or(|d| d == mode_duplex)
        {
            *advertising |= bit;
        } else {
            *advertising &= !bit;
        }
    }
    *advertising != old
}
fn u32_value(p: &[u8]) -> Result<u32, i32> {
    Ok(u32::from_ne_bytes(p.try_into().map_err(|_| 22)?))
}
/// Bitsets carry at most 128 bits: the largest set is the link modes
/// (`__ETHTOOL_LINK_MODE_MASK_NBITS` = 125).
fn low_mask(n: usize) -> u128 {
    if n >= 128 {
        u128::MAX
    } else {
        (1u128 << n) - 1
    }
}
/// The `n`-bit bitmap as Linux's u32 word array (`ethnl_put_bitset32`'s
/// `ETHTOOL_A_BITSET_VALUE` / `_MASK`).
fn bitmap_words(v: u128, n: usize) -> Vec<u8> {
    (0..n.div_ceil(32))
        .flat_map(|i| ((v >> (32 * i)) as u32).to_ne_bytes())
        .collect()
}
/// Linux `ethnl_put_bitset32`.
fn bitset(
    out: &mut Vec<u8>,
    kind: u16,
    value: u128,
    mask: Option<u128>,
    names: &[&str],
    compact: bool,
) {
    let value = value & low_mask(names.len());
    let mask = mask.map(|m| m & low_mask(names.len()));
    let mut nest = Vec::new();
    if mask.is_none() {
        push_nla(&mut nest, 1, &[]);
    }
    push_nla(&mut nest, 2, &(names.len() as u32).to_ne_bytes());
    if compact {
        push_nla(&mut nest, 4, &bitmap_words(value, names.len()));
        if let Some(m) = mask {
            push_nla(&mut nest, 5, &bitmap_words(m, names.len()));
        }
    } else {
        let mut bits = Vec::new();
        for (i, name) in names.iter().enumerate() {
            if mask.unwrap_or(value) & (1u128 << i) == 0 {
                continue;
            }
            let mut bit = Vec::new();
            push_nla(&mut bit, 1, &(i as u32).to_ne_bytes());
            if !name.is_empty() {
                let mut text = name.as_bytes().to_vec();
                text.push(0);
                push_nla(&mut bit, 2, &text);
            }
            if value & (1u128 << i) != 0 {
                push_nla(&mut bit, 3, &[]);
            }
            push_nla(&mut bits, 1 | NLA_F_NESTED, &bit);
        }
        push_nla(&mut nest, 3 | NLA_F_NESTED, &bits);
    }
    push_nla(out, kind | NLA_F_NESTED, &nest);
}
/// Linux `ethnl_update_bitset32` input side: `(value, mask)`.
fn parse_bitset(raw: &[u8], names: &[&str]) -> Result<(u128, u128), i32> {
    let mut attrs = [None; 6];
    walk_nla(raw, |k, p| {
        let slot = attrs.get_mut(k as usize).filter(|_| k != 0).ok_or(22)?;
        if slot.replace(p).is_some() {
            return Err(22);
        }
        Ok(())
    })?;
    if attrs[1].is_some_and(|p| !p.is_empty()) {
        return Err(22);
    }
    let nomask = attrs[1].is_some();
    let size = attrs[2]
        .map(u32_value)
        .transpose()?
        .unwrap_or(names.len() as u32) as usize;
    if size > names.len() {
        return Err(22);
    }
    let mut value = 0u128;
    let mut mask = 0u128;
    if let Some(bits) = attrs[3] {
        if attrs[4].is_some() || attrs[5].is_some() {
            return Err(22);
        }
        walk_nla(bits, |k, p| {
            if k != 1 {
                return Err(22);
            }
            let mut index = None;
            let mut name = None;
            let mut enabled = false;
            let mut seen = 0u8;
            walk_nla(p, |k, p| {
                if !(1..=3).contains(&k) || seen & (1 << k) != 0 {
                    return Err(22);
                }
                seen |= 1 << k;
                match k {
                    1 => index = Some(u32_value(p)? as usize),
                    2 => {
                        name = Some(
                            core::str::from_utf8(p.strip_suffix(&[0]).ok_or(22)?)
                                .map_err(|_| 22)?,
                        )
                    }
                    3 => {
                        if !p.is_empty() {
                            return Err(22);
                        }
                        enabled = true;
                    }
                    _ => return Err(22),
                }
                Ok(())
            })?;
            let i = match (index, name) {
                (Some(i), Some(n)) => {
                    if names.get(i) != Some(&n) {
                        return Err(22);
                    }
                    i
                }
                (Some(i), None) => i,
                (None, Some(n)) => names.iter().position(|s| *s == n).ok_or(22)?,
                _ => return Err(22),
            };
            if i >= size || mask & (1u128 << i) != 0 {
                return Err(22);
            }
            mask |= 1u128 << i;
            if enabled || nomask {
                value |= 1u128 << i;
            }
            Ok(())
        })?;
        if nomask {
            mask = low_mask(size);
        }
    } else {
        let bytes = size.div_ceil(32) * 4;
        let words = |p: &[u8]| -> Result<u128, i32> {
            if p.len() != bytes {
                return Err(22);
            }
            Ok(p.chunks(4).enumerate().fold(0u128, |v, (i, w)| {
                v | (u128::from(u32::from_ne_bytes(w.try_into().unwrap())) << (32 * i))
            }))
        };
        value = words(attrs[4].ok_or(22)?)?;
        if nomask {
            if attrs[5].is_some() {
                return Err(22);
            }
            mask = low_mask(size);
        } else {
            mask = words(attrs[5].ok_or(22)?)?;
        }
        if (value | mask) & !low_mask(size) != 0 {
            return Err(22);
        }
    }
    Ok((value, mask))
}
fn reply_header(name: &str, index: u32) -> Vec<u8> {
    let mut h = Vec::new();
    push_nla(&mut h, 1, &index.to_ne_bytes());
    let mut n = crate::iface::ifname_of(name).as_bytes().to_vec();
    n.push(0);
    push_nla(&mut h, 2, &n);
    let mut out = Vec::new();
    push_nla(&mut out, 1 | NLA_F_NESTED, &h);
    out
}
fn wire(name: &str, cmd: u32) -> Result<Vec<u8>, i32> {
    let mut b = vec![0; header_size(cmd).ok_or(95)?];
    put(&mut b, 0, cmd);
    if cmd == 0x4c {
        // The completed GLINKSETTINGS handshake: base + three masks of
        // `__ETHTOOL_LINK_MODE_MASK_NU32` words.
        b.resize(48 + LINK_MASKS_LEN, 0);
        b[15] = nic::ETHTOOL_LINK_MODE_MASK_NU32 as u8;
    }
    execute(name, &mut b)?;
    Ok(b)
}
// Scalar netlink attribute -> ioctl offset and scalar width. SET rejects
// every attribute absent from the write map, before invoking the driver.
type ScalarMap = (u32, u8, &'static [(u16, usize, usize)]);
fn map(command: u8, set: bool) -> Option<ScalarMap> {
    Some(match (command, set) {
        (15, false) => (
            0x10,
            16,
            &[
                (2, 4, 4),
                (3, 8, 4),
                (4, 12, 4),
                (5, 16, 4),
                (6, 20, 4),
                (7, 24, 4),
                (8, 28, 4),
                (9, 32, 4),
            ],
        ),
        (16, true) => (0x10, 16, &[(6, 20, 4), (7, 24, 4), (8, 28, 4), (9, 32, 4)]),
        (17, false) => (
            0x3c,
            18,
            &[
                (2, 4, 4),
                (3, 8, 4),
                (4, 12, 4),
                (5, 16, 4),
                (6, 20, 4),
                (7, 24, 4),
                (8, 28, 4),
                (9, 32, 4),
            ],
        ),
        (18, true) => (0x3c, 18, &[(6, 20, 4), (7, 24, 4), (8, 28, 4), (9, 32, 4)]),
        (21, false) => (0x12, 22, &[(2, 4, 1), (3, 8, 1), (4, 12, 1)]),
        (22, true) => (0x12, 22, &[(2, 4, 1), (3, 8, 1), (4, 12, 1)]),
        (23, false) => (0x44, 24, &[(4, 16, 1), (5, 20, 1), (6, 24, 1), (7, 28, 4)]),
        _ => return None,
    })
}
/// `ETHTOOL_A_RINGS_TX_PUSH`, `_TX_PUSH_BUF_LEN` and `_TX_PUSH_BUF_LEN_MAX`.
const RINGS_TX_PUSH: usize = 13;
const RINGS_TX_PUSH_BUF_LEN: usize = 15;
const RINGS_TX_PUSH_BUF_LEN_MAX: u16 = 16;

/// The half of `ethnl_set_rings` about the push mode. `rings` is the
/// `ethtool_ringparam` with the request's counts. Returns whether the driver
/// was called, with both; a request that leaves the push mode as it is goes
/// the ioctl's way.
fn set_rings_push(attrs: &[Option<&[u8]>; 32], name: &str, rings: &[u8]) -> Result<bool, i32> {
    let (on, len) = (attrs[RINGS_TX_PUSH], attrs[RINGS_TX_PUSH_BUF_LEN]);
    if on.is_none() && len.is_none() {
        return Ok(false);
    }
    nic::with_control(name, |driver| {
        // `ethnl_set_rings_validate`.
        let current = driver.tx_push().ok_or(95)?;
        let mut push = current;
        match on {
            None => {}
            Some([v @ (0 | 1)]) => push.on = *v != 0,
            Some(_) => return Err(22),
        }
        if let Some(len) = len {
            push.len = u32_value(len)?;
        }
        if push == current {
            return Ok(false);
        }
        let ring = super::checked_rings(driver, rings)?;
        if push.len > push.max {
            return Err(22);
        }
        driver.set_ringparam_push(ring, push).map(|()| true)
    })
}
fn is_set(cmd: u8) -> bool {
    matches!(cmd, 5 | 8 | 10 | 12 | 14 | 16 | 18 | 20 | 22 | 24)
}
/// The attributes of a request by their type.
type Attributes<'a> = [Option<&'a [u8]>; 32];

/// Those in `raw` for `command`, by its policy.
fn attributes(command: u8, raw: &[u8]) -> Result<Attributes<'_>, i32> {
    if raw.len() > 65536 {
        return Err(22);
    }
    if !OPS.iter().any(|op| op.command == command) {
        return Err(95);
    }
    let mut attrs = [None; 32];
    walk_nla(raw, |k, p| {
        let slot = attrs.get_mut(k as usize).filter(|_| k != 0).ok_or(22)?;
        if slot.replace(p).is_some() {
            return Err(22);
        }
        Ok(())
    })?;
    if command == 1 {
        // `strsets` does the rest.
        return Ok(attrs);
    }
    let set = is_set(command);
    for (k, p) in attrs.iter().enumerate().skip(2) {
        if p.is_none() {
            continue;
        }
        let valid = if set {
            match command {
                // LINKMODES_SET: AUTONEG, OURS, SPEED, DUPLEX,
                // MASTER_SLAVE_CFG, LANES (`ethnl_linkmodes_set_policy`).
                5 => matches!(k, 2 | 3 | 5 | 6 | 7 | 9),
                // WOL_SET also takes SOPASS (`ethnl_wol_set_policy`).
                10 => k == 2 || k == 3,
                8 | 14 => k == 2,
                // COALESCE_SET: the policy covers every scalar; the
                // driver's supported mask is applied per device.
                20 => (2..=COALESCE_LAST_ATTR).contains(&k),
                12 => k == 3,
                16 => matches!(k, 6..=9 | RINGS_TX_PUSH | RINGS_TX_PUSH_BUF_LEN),
                24 => matches!(k, 2 | 5 | 6 | 7),
                _ => {
                    map(command, true).is_some_and(|(_, _, m)| m.iter().any(|x| x.0 as usize == k))
                }
            }
        } else {
            // MODULE_EEPROM_GET request attributes (OFFSET..I2C_ADDRESS).
            command == 31 && (2..=6).contains(&k)
        };
        if !valid {
            return Err(22);
        }
    }
    Ok(attrs)
}

/// `struct ethnl_dump_ctx` in `cb->args`: the [`Place`] behind the last device in
/// the first, and here the flags of the request's header.
const ARG_FLAGS: usize = 2;

/// `ethnl_default_start`: what is wrong with the request, for a dump of nothing
/// too.
pub(super) fn dump_start(
    command: u8,
    raw: &[u8],
    cb: &mut NetlinkCallback,
    context: RequestContext<'_>,
) -> Result<(), i32> {
    let header = if command == ETHTOOL_MSG_MM_GET {
        mm_get_header(raw)?
    } else {
        attributes(command, raw)?[1]
    };
    if command == 1 {
        return strsets(&attributes(command, raw)?, context).map(|_| ());
    }
    let flags = header_flags(header)?;
    if command != ETHTOOL_MSG_MM_GET && flags & !7 != 0 {
        return Err(22);
    }
    cb.args[ARG_FLAGS] = u64::from(flags);
    Ok(())
}

/// `ethnl_default_dumpit`: the answer of each device from the place in `cb` on;
/// one that does not have what is asked for gives none.
pub(super) fn dumpit(
    command: u8,
    raw: &[u8],
    skb: &mut DumpSkb<'_>,
    cb: &mut NetlinkCallback,
    context: RequestContext<'_>,
) -> Result<(), i32> {
    let none = NetlinkCallback::default();
    if command == 1 {
        // The string sets of the request, once.
        for reply in strsets(&attributes(command, raw)?, context)? {
            if cb.args[0] == 0 && skb.put(&none, &reply, false) {
                cb.args[0] = 1;
            }
        }
        return Ok(());
    }
    let attrs = match command {
        ETHTOOL_MSG_MM_GET => [None; 32],
        _ => attributes(command, raw)?,
    };
    let flags = cb.args[ARG_FLAGS] as u32;
    let mut place = Some(Place::kept(cb.args[0]));
    while let Some(from) = place {
        let (devices, next) = devices_from(context.net_ns_id, from);
        for (at, dev) in devices {
            let replies = if command == ETHTOOL_MSG_MM_GET {
                mm_get(dev.ifindex, &dev.name, flags).or(Err(95))
            } else {
                one(command, &attrs, &dev.name, dev.ifindex, flags, context)
            };
            match replies {
                Ok(replies) => {
                    // One for a device.
                    if !replies.iter().all(|reply| skb.put(&none, reply, false)) {
                        return Ok(());
                    }
                }
                Err(95) => {}
                Err(errno) => return Err(errno),
            }
            cb.args[0] = at.keep();
        }
        place = next;
    }
    Ok(())
}

pub(super) fn handle(
    command: u8,
    raw: &[u8],
    context: RequestContext<'_>,
) -> Result<Vec<GenlReply>, i32> {
    let attrs = attributes(command, raw)?;
    if command == 1 {
        return strsets(&attrs, context);
    }
    let set = is_set(command);
    let (index, name, flags) = parse_header_dev(attrs[1].ok_or(22)?, context.net_ns_id)?;
    if flags & !7 != 0 {
        return Err(22);
    }
    if set && !context.capable {
        context
            .admin
            .ok_or(1)?
            .authorize_interface(&name, context.net_ns_id)
            .map_err(|_| 1)?;
    }
    one(command, &attrs, &name, index, flags, context)
}
fn one(
    command: u8,
    attrs: &[Option<&[u8]>; 32],
    name: &str,
    index: u32,
    flags: u32,
    _context: RequestContext<'_>,
) -> Result<Vec<GenlReply>, i32> {
    let compact = flags & 1 != 0;
    let mut out = reply_header(name, index);
    let mut reply = command;
    let set = is_set(command);
    if matches!(command, 19 | 20) {
        coalesce(command, attrs, name, &mut out)?;
        reply = 20;
    } else if command == 24 {
        nic::with_control(name, |driver| {
            let status = driver.eee_status()?;
            let current = nic::KeeeSet {
                advertised: nic::link_modes_to_ethtool(status.advertised),
                eee_enabled: driver.settings()?.eee,
                tx_lpi_enabled: status.tx_lpi,
                tx_lpi_timer: driver.eee_tx_lpi_timer()?,
            };
            let mut request = current;
            if let Some(bits) = attrs[2] {
                let (value, mask) = parse_bitset(bits, global_strings(9).unwrap())?;
                request.advertised = (current.advertised & !mask) | (value & mask);
                if request.advertised & !nic::link_modes_to_ethtool(driver.eee_supported()) != 0 {
                    return Err(22);
                }
            }
            for (attr, field) in [
                (5, &mut request.eee_enabled),
                (6, &mut request.tx_lpi_enabled),
            ] {
                if let Some(raw) = attrs[attr] {
                    *field = match raw {
                        [0] => false,
                        [1] => true,
                        _ => return Err(22),
                    };
                }
            }
            if let Some(timer) = attrs[7] {
                request.tx_lpi_timer = u32_value(timer)?;
            }
            if request != current {
                driver.set_eee(request)?;
            }
            Ok(())
        })?;
    } else if let Some((cmd, response, fields)) = map(command, set) {
        let mut b = wire(name, cmd)?;
        reply = response;
        if set {
            let current = b.clone();
            for &(kind, offset, width) in fields {
                if let Some(p) = attrs[kind as usize] {
                    if p.len() != width {
                        return Err(22);
                    }
                    let v = if width == 1 {
                        if p[0] > 1 {
                            return Err(22);
                        }
                        u32::from(p[0])
                    } else {
                        u32_value(p)?
                    };
                    put(&mut b, offset, v);
                }
            }
            if command == 16 && set_rings_push(attrs, name, &b)? {
                ethtool_notify(name, ETHTOOL_MSG_RINGS_NTF);
                return Ok(Vec::new());
            }
            // Linux `ethnl_set_rings` / `_channels` / `_pause` / `_eee`:
            // a request that changes nothing (`!mod`) returns 0 without
            // reaching the driver.
            if b != current {
                put(&mut b, 0, cmd + 1);
                execute(name, &mut b)?;
                // `ethnl_default_set_doit`: a set that changed something
                // notifies `ops->set_ntf_cmd`.
                ethtool_notify(name, command + 1);
            }
        } else {
            for &(kind, offset, width) in fields {
                let v = get(&b, offset).to_ne_bytes();
                push_nla(&mut out, kind, &v[..width]);
            }
            if command == 15 {
                // `rings_fill_reply`.
                if let Some(push) = nic::with_control(name, |d| Ok(d.tx_push()))? {
                    push_nla(&mut out, RINGS_TX_PUSH as u16, &[u8::from(push.on)]);
                    push_nla(
                        &mut out,
                        RINGS_TX_PUSH_BUF_LEN as u16,
                        &push.len.to_ne_bytes(),
                    );
                    let max = push.max.to_ne_bytes();
                    push_nla(&mut out, RINGS_TX_PUSH_BUF_LEN_MAX, &max);
                }
            }
            if command == 23 {
                // The netlink masks are full link-mode bitsets, so the
                // multi-gig EEE modes the legacy ioctl words cannot carry
                // (2.5G/5G) come straight from the driver.
                let names = global_strings(9).unwrap();
                let (supported, advertised, partner) = nic::with_control(name, |d| {
                    let status = d.eee_status()?;
                    let supported = d.eee_supported() & nic::LINK_EEE_MODES;
                    Ok((
                        nic::link_modes_to_ethtool(supported),
                        nic::link_modes_to_ethtool(status.advertised & supported),
                        nic::link_modes_to_ethtool(status.partner & nic::LINK_EEE_MODES),
                    ))
                })?;
                bitset(&mut out, 2, advertised, Some(supported), names, compact);
                bitset(&mut out, 3, partner, None, names, compact);
            }
        }
    } else {
        match command {
            2 => {
                // ETHTOOL_A_LINKINFO_PORT from the ksettings `port` byte.
                let b = wire(name, 0x4c)?;
                push_nla(&mut out, 2, &[b[9]]);
            }
            4 | 5 => {
                let u8_attr = |k: usize| -> Result<Option<u8>, i32> {
                    attrs[k]
                        .map(|p| if p.len() == 1 { Ok(p[0]) } else { Err(22) })
                        .transpose()
                };
                let mut lanes = None;
                if set {
                    // `ethnl_check_linkmodes`: an invalid master/slave
                    // value is -EOPNOTSUPP; LANES is `NLA_POLICY_RANGE(1,
                    // 8)` (-ERANGE) and a power of two (-EINVAL).
                    if u8_attr(7)?.is_some_and(|cfg| !(2..=5).contains(&cfg)) {
                        return Err(95);
                    }
                    lanes = attrs[9].map(u32_value).transpose()?;
                    if let Some(l) = lanes {
                        if !(1..=8).contains(&l) {
                            return Err(34);
                        }
                        if !l.is_power_of_two() {
                            return Err(22);
                        }
                    }
                }
                let mut b = wire(name, 0x4c)?;
                // `netif_get_link_ksettings`' `ksettings->lanes` and the
                // driver's `cap_link_lanes_supported`.
                let (cur_lanes, lanes_cap) = link_lanes(name)?;
                if set {
                    // `ethnl_update_linkmodes`. The device reports
                    // MASTER_SLAVE_CFG_UNSUPPORTED (NARF models no
                    // master/slave): a MASTER_SLAVE_CFG is -EOPNOTSUPP.
                    if attrs[7].is_some() {
                        return Err(95);
                    }
                    let current = b.clone();
                    // NLA_U8: any value reaches the driver (it decides
                    // what an autoneg of 2 or DUPLEX_UNKNOWN means).
                    if let Some(v) = u8_attr(2)? {
                        b[11] = v;
                    }
                    let autoneg = b[11] != 0;
                    // LANES with autoneg off needs
                    // `cap_link_lanes_supported` (-EOPNOTSUPP); without
                    // LANES, autoneg off clears a reported lane count.
                    // Then `ethnl_update_u32(&ksettings->lanes, ..)`.
                    let mut new_lanes = cur_lanes;
                    let mut lanes_mod = false;
                    match lanes {
                        Some(_) if !autoneg && !lanes_cap => return Err(95),
                        Some(l) => {
                            lanes_mod = l != new_lanes;
                            new_lanes = l;
                        }
                        None if !autoneg && new_lanes != 0 => {
                            new_lanes = 0;
                            lanes_mod = true;
                        }
                        None => {}
                    }
                    if let Some(p) = attrs[3] {
                        let (v, m) = parse_bitset(p, global_strings(9).unwrap())?;
                        let old = link_mask_get(&b, LINK_ADVERTISING_AT);
                        link_mask_put(&mut b, LINK_ADVERTISING_AT, (old & !m) | (v & m));
                    }
                    if let Some(p) = attrs[5] {
                        put(&mut b, 4, u32_value(p)?);
                    }
                    if let Some(v) = u8_attr(6)? {
                        b[8] = v;
                    }
                    if attrs[3].is_none() && autoneg {
                        let speed = attrs[5].is_some().then(|| get(&b, 4));
                        let duplex = attrs[6].is_some().then_some(b[8]);
                        if speed.is_some() || lanes.is_some() || duplex.is_some() {
                            let mut adv = link_mask_get(&b, LINK_ADVERTISING_AT);
                            let supported = link_mask_get(&b, LINK_SUPPORTED_AT);
                            if ethnl_auto_linkmodes(&mut adv, supported, speed, lanes, duplex) {
                                link_mask_put(&mut b, LINK_ADVERTISING_AT, adv);
                            }
                        }
                    }
                    // Linux `ethnl_set_linkmodes`: nothing changed
                    // (`!mod`), no `set_link_ksettings`.
                    if b != current || lanes_mod {
                        put(&mut b, 0, 0x4d);
                        set_link_ksettings_netlink(name, &b, new_lanes)?;
                        ethtool_notify(name, ETHTOOL_MSG_LINKMODES_NTF);
                    }
                } else {
                    push_nla(&mut out, 2, &[b[11]]);
                    push_nla(&mut out, 5, &b[4..8]);
                    push_nla(&mut out, 6, &[b[8]]);
                    // `linkmodes_fill_reply`: LANES when nonzero, which
                    // `linkmodes_prepare_data` keeps only for a driver with
                    // `cap_link_lanes_supported`.
                    let lanes = if lanes_cap { cur_lanes } else { 0 };
                    if lanes != 0 {
                        push_nla(&mut out, 9, &lanes.to_ne_bytes());
                    }
                    let supported = link_mask_get(&b, LINK_SUPPORTED_AT);
                    let adv = link_mask_get(&b, LINK_ADVERTISING_AT);
                    let peer = link_mask_get(&b, LINK_LP_ADVERTISING_AT);
                    bitset(
                        &mut out,
                        3,
                        adv,
                        Some(supported),
                        global_strings(9).unwrap(),
                        compact,
                    );
                    bitset(&mut out, 4, peer, None, global_strings(9).unwrap(), compact);
                }
            }
            6 => {
                let e = crate::iface::lookup(name).ok_or(19)?;
                push_nla(&mut out, 2, &[u8::from(e.link_up && e.carrier)]);
            }
            7 | 8 | 9 | 10 | 13 | 14 => {
                let cmd = match command {
                    7 | 8 => 0x07,
                    9 | 10 => 0x05,
                    _ => 0x27,
                };
                let mut b = wire(name, cmd)?;
                let names: Vec<alloc::string::String> = if command >= 13 {
                    strings(Some(name), 2)?
                } else {
                    strings(None, if command <= 8 { 10 } else { 11 })?
                };
                if names.len() > 64 {
                    return Err(95);
                }
                let names: Vec<&str> = names.iter().map(|n| n.as_str()).collect();
                let offset = if cmd == 5 { 8 } else { 4 };
                let value = u128::from(get(&b, offset));
                if set {
                    // `ethnl_set_debug` / `ethnl_set_wol` /
                    // `ethnl_set_privflags`: `ethnl_update_bitset32`, then
                    // (WOL) the supported check and SOPASS, and no driver
                    // call when nothing changed (`!mod`).
                    let (v, m) = match attrs[2] {
                        Some(p) => parse_bitset(p, &names)?,
                        // WOL_SET may carry only SOPASS.
                        None if command == 10 => (0, 0),
                        None => return Err(22),
                    };
                    let new = (value & !m) | (v & m);
                    if new > u128::from(u32::MAX) {
                        return Err(22);
                    }
                    let mut changed = new != value;
                    put(&mut b, offset, new as u32);
                    if command == 10 {
                        const WAKE_MAGICSECURE: u32 = 1 << 6;
                        let supported = get(&b, 4);
                        if new as u32 & !supported != 0 {
                            return Err(22);
                        }
                        if let Some(p) = attrs[3] {
                            // NLA_BINARY, `.len = SOPASS_MAX`.
                            if p.len() > 6 {
                                return Err(34);
                            }
                            if supported & WAKE_MAGICSECURE == 0 {
                                return Err(22);
                            }
                            // `ethnl_update_binary`: a shorter attribute
                            // updates its prefix.
                            if b[12..12 + p.len()] != *p {
                                b[12..12 + p.len()].copy_from_slice(p);
                                changed = true;
                            }
                        }
                    }
                    if changed {
                        put(&mut b, 0, cmd + 1);
                        execute(name, &mut b)?;
                        // DEBUG_NTF 8, WOL_NTF 10, PRIVFLAGS_NTF 15.
                        ethtool_notify(name, if command == 14 { 15 } else { command });
                    }
                } else {
                    bitset(
                        &mut out,
                        2,
                        value,
                        Some(if cmd == 5 {
                            u128::from(get(&b, 4))
                        } else {
                            low_mask(names.len())
                        }),
                        &names,
                        compact,
                    );
                    reply = if command == 13 { 14 } else { command };
                }
            }
            11 | 12 => {
                let (hw, wanted, active) = features::snapshot(name)?;
                if set {
                    let (v, m) = parse_bitset(attrs[3].ok_or(22)?, features::NAMES)?;
                    // `features::NAMES` has 64 entries: nothing above bit 63.
                    let (v, m) = (v as u64, m as u64);
                    features::update(name, m, v)?;
                    let (_, _, new) = features::snapshot(name)?;
                    let wanted_diff = (v ^ new) & m;
                    let active_diff = active ^ new;
                    bitset(
                        &mut out,
                        3,
                        u128::from(v & wanted_diff),
                        Some(u128::from(wanted_diff)),
                        features::NAMES,
                        compact,
                    );
                    bitset(
                        &mut out,
                        4,
                        u128::from(new & active_diff),
                        Some(u128::from(active_diff)),
                        features::NAMES,
                        compact,
                    );
                } else {
                    let all = Some(u128::from(u64::MAX));
                    bitset(&mut out, 2, u128::from(hw), all, features::NAMES, compact);
                    bitset(
                        &mut out,
                        3,
                        u128::from(wanted),
                        None,
                        features::NAMES,
                        compact,
                    );
                    bitset(
                        &mut out,
                        4,
                        u128::from(active),
                        None,
                        features::NAMES,
                        compact,
                    );
                    bitset(&mut out, 5, 0, None, features::NAMES, compact);
                }
            }
            31 => {
                out.extend_from_slice(&module_eeprom(attrs, name)?);
                reply = 32;
            }
            25 => {
                let b = wire(name, 0x41)?;
                reply = 26;
                for (kind, offset, id) in [(2, 4, 12), (3, 12, 13), (4, 28, 14)] {
                    bitset(
                        &mut out,
                        kind,
                        u128::from(get(&b, offset)),
                        None,
                        global_strings(id).unwrap(),
                        compact,
                    );
                }
                push_nla(&mut out, 5, &b[8..12]);
            }
            _ => return Err(95),
        }
    }
    if set && (command != 12 || flags & 2 != 0) {
        Ok(Vec::new())
    } else {
        Ok(vec![GenlReply {
            command: reply,
            attrs: out,
        }])
    }
}
/// Linux `ETHTOOL_MSG_MODULE_EEPROM_GET`: `eeprom_parse_request` (OFFSET,
/// LENGTH, PAGE, I2C_ADDRESS required; offset ≤ 255, length 1..=128,
/// address ≤ 0x7f; no lower half of a non-zero page; no half-page
/// crossing), then `get_module_eeprom_by_page`, falling back on -EOPNOTSUPP
/// to `get_module_info` + `get_module_eeprom` with `fallback_set_params`
/// (page `n` → linear `n * 128 + offset`; SFF-8472 address 0x51 → +256).
/// Returns the `ETHTOOL_A_MODULE_EEPROM_DATA` attribute.
fn module_eeprom(attrs: &[Option<&[u8]>; 32], name: &str) -> Result<Vec<u8>, i32> {
    let u8_attr = |k: usize| -> Result<Option<u8>, i32> {
        attrs[k]
            .map(|p| if p.len() == 1 { Ok(p[0]) } else { Err(22) })
            .transpose()
    };
    let offset = attrs[2].map(u32_value).transpose()?.ok_or(22)?;
    let length = attrs[3].map(u32_value).transpose()?.ok_or(22)?;
    let page = u8_attr(4)?.ok_or(22)?;
    let bank = u8_attr(5)?.unwrap_or(0);
    let i2c = u8_attr(6)?.ok_or(22)?;
    const HALF: u32 = 128;
    if offset > 2 * HALF - 1 || !(1..=HALF).contains(&length) || i2c > 0x7f {
        return Err(22);
    }
    if page != 0 && offset < HALF {
        return Err(22);
    }
    if (offset < HALF && offset + length > HALF) || offset + length > 2 * HALF {
        return Err(22);
    }
    let data = nic::with_control(name, |d| {
        match d.module_eeprom_by_page(i2c, page, bank, offset, length) {
            Err(95) => {}
            other => return other,
        }
        let info = d.module_info()?;
        let mut linear = offset + u32::from(page) * HALF;
        if info.kind == nic::ETH_MODULE_SFF_8472 && i2c == 0x51 {
            linear += 2 * HALF;
        }
        if linear >= info.eeprom_len || length > info.eeprom_len - linear {
            return Err(22);
        }
        d.module_eeprom(linear, length)
    })?;
    let mut out = Vec::new();
    push_nla(&mut out, 7, &data[..data.len().min(length as usize)]);
    Ok(out)
}

/// Last `ETHTOOL_A_COALESCE_*` scalar NARF carries (`RATE_SAMPLE_INTERVAL`).
const COALESCE_LAST_ATTR: usize = 23;
/// Netlink COALESCE_GET / COALESCE_SET over the ioctl codec. Attribute
/// `k` is `ethtool_coalesce` field `k - 2` (byte offset `4 + 4 (k - 2)`,
/// `supported_coalesce_params` bit `k - 2`); USE_ADAPTIVE_RX/TX (11, 12)
/// are u8. GET reports the driver's supported attributes
/// (`coalesce_put_u32` skips the rest); SET refuses an unsupported one
/// with -EINVAL (`ethnl_set_coalesce_validate`). A driver without a
/// mask reports / accepts rx and tx usecs only.
fn coalesce(
    command: u8,
    attrs: &[Option<&[u8]>; 32],
    name: &str,
    out: &mut Vec<u8>,
) -> Result<(), i32> {
    let mask = nic::with_control(name, |d| Ok(d.coalesce_supported()))?
        .unwrap_or(nic::ETHTOOL_COALESCE_USECS);
    let mut b = wire(name, 0x0e)?;
    let current = b.clone();
    let width = |k: usize| if matches!(k, 11 | 12) { 1 } else { 4 };
    for k in 2..=COALESCE_LAST_ATTR {
        let offset = 4 + (k - 2) * 4;
        let supported = mask & (1 << (k - 2)) != 0;
        if command == 20 {
            let Some(p) = attrs[k] else { continue };
            if !supported || p.len() != width(k) {
                return Err(22);
            }
            let v = if width(k) == 1 {
                u32::from(p[0])
            } else {
                u32_value(p)?
            };
            put(&mut b, offset, v);
        } else if supported {
            let v = get(&b, offset).to_ne_bytes();
            push_nla(out, k as u16, &v[..width(k)]);
        }
    }
    // `__ethnl_set_coalesce`: nothing changed (`!mod && !mod_mode`), no
    // driver call and no notification.
    if command == 20 && b != current {
        put(&mut b, 0, 0x0f);
        execute(name, &mut b)?;
        ethtool_notify(name, ETHTOOL_MSG_COALESCE_NTF);
    }
    Ok(())
}
fn strsets(
    attrs: &[Option<&[u8]>; 32],
    context: RequestContext<'_>,
) -> Result<Vec<GenlReply>, i32> {
    if attrs.iter().skip(4).any(Option::is_some) || attrs[3].is_some_and(|p| !p.is_empty()) {
        return Err(22);
    }
    let name = if let Some(h) = attrs[1] {
        // Empty global header has no device.
        let mut device = false;
        walk_nla(h, |k, _| {
            device |= k == 1 || k == 2;
            Ok(())
        })?;
        if device {
            Some(parse_header_dev(h, context.net_ns_id)?)
        } else {
            header_flags(Some(h))?;
            None
        }
    } else {
        None
    };
    let mut ids = Vec::new();
    if let Some(sets) = attrs[2] {
        walk_nla(sets, |k, p| {
            if k != 1 {
                return Err(22);
            }
            let mut id = None;
            walk_nla(p, |k, p| {
                if k != 1 || id.is_some() {
                    return Err(22);
                }
                id = Some(u32_value(p)?);
                Ok(())
            })?;
            let id = id.ok_or(22)?;
            if id >= 64 || ids.contains(&id) {
                return Err(22);
            }
            ids.push(id);
            Ok(())
        })?;
    }
    if ids.is_empty() {
        ids = vec![4, 9, 10, 11, 12, 13, 14];
        if name.is_some() {
            ids.extend([0, 1, 2]);
        }
    }
    let mut sets = Vec::new();
    for id in ids {
        let ns = match strings(name.as_ref().map(|(_, n, _)| n.as_str()), id) {
            Ok(ns) => ns,
            Err(95) => continue,
            Err(e) => return Err(e),
        };
        let mut set = Vec::new();
        push_nla(&mut set, 1, &id.to_ne_bytes());
        push_nla(&mut set, 2, &(ns.len() as u32).to_ne_bytes());
        if attrs[3].is_none() {
            let mut entries = Vec::new();
            for (i, n) in ns.iter().enumerate() {
                let mut entry = Vec::new();
                push_nla(&mut entry, 1, &(i as u32).to_ne_bytes());
                let mut text = n.as_bytes().to_vec();
                text.push(0);
                push_nla(&mut entry, 2, &text);
                push_nla(&mut entries, 1 | NLA_F_NESTED, &entry);
            }
            push_nla(&mut set, 3 | NLA_F_NESTED, &entries);
        }
        push_nla(&mut sets, 1 | NLA_F_NESTED, &set);
    }
    let mut out = if let Some((i, n, _)) = name {
        reply_header(&n, i)
    } else {
        Vec::new()
    };
    push_nla(&mut out, 2 | NLA_F_NESTED, &sets);
    if out.len() > 65536 {
        return Err(90);
    }
    Ok(vec![GenlReply {
        command: 1,
        attrs: out,
    }])
}

/// `ETHNL_MCGRP_MONITOR`, the family's "monitor" multicast group (NARF's
/// generic-netlink group numbering).
pub(crate) const ETHNL_MCGRP_MONITOR: u32 = 50;

/// The `ETHTOOL_MSG_*_NTF` kernel message ids (`ethtool_netlink_generated.h`).
pub const ETHTOOL_MSG_LINKINFO_NTF: u8 = 3;
pub const ETHTOOL_MSG_LINKMODES_NTF: u8 = 5;
pub const ETHTOOL_MSG_DEBUG_NTF: u8 = 8;
pub const ETHTOOL_MSG_WOL_NTF: u8 = 10;
pub const ETHTOOL_MSG_FEATURES_NTF: u8 = 13;
pub const ETHTOOL_MSG_PRIVFLAGS_NTF: u8 = 15;
pub const ETHTOOL_MSG_RINGS_NTF: u8 = 17;
pub const ETHTOOL_MSG_CHANNELS_NTF: u8 = 19;
pub const ETHTOOL_MSG_COALESCE_NTF: u8 = 21;
pub const ETHTOOL_MSG_PAUSE_NTF: u8 = 23;
pub const ETHTOOL_MSG_EEE_NTF: u8 = 25;
pub const ETHTOOL_MSG_MM_NTF: u8 = 43;

/// `ethnl_default_notify_ops`: the GET request whose reply data a
/// notification carries.
fn notify_get(cmd: u8) -> Option<u8> {
    Some(match cmd {
        ETHTOOL_MSG_LINKINFO_NTF => 2,
        ETHTOOL_MSG_LINKMODES_NTF => 4,
        ETHTOOL_MSG_DEBUG_NTF => 7,
        ETHTOOL_MSG_WOL_NTF => 9,
        ETHTOOL_MSG_FEATURES_NTF => 11,
        ETHTOOL_MSG_PRIVFLAGS_NTF => 13,
        ETHTOOL_MSG_RINGS_NTF => 15,
        ETHTOOL_MSG_CHANNELS_NTF => 17,
        ETHTOOL_MSG_COALESCE_NTF => 19,
        ETHTOOL_MSG_PAUSE_NTF => 21,
        ETHTOOL_MSG_EEE_NTF => 23,
        _ => return None,
    })
}

/// Linux `ethtool_notify(dev, cmd)` → `ethnl_default_notify`: the reply of
/// `cmd`'s GET request for device `name` (`ETHTOOL_FLAG_COMPACT_BITSETS`,
/// the device header), sent as `cmd` to the "monitor" group of the device's
/// namespace (`ethnl_multicast`). A notification whose data cannot be
/// prepared is not sent (`err_rep`); an unknown `cmd` is Linux's "notification
/// %u not implemented" WARN and nothing else.
pub fn ethtool_notify(name: &str, cmd: u8) {
    let Some(dev) = crate::iface::lookup(name) else {
        return;
    };
    let attrs = if cmd == ETHTOOL_MSG_MM_NTF {
        match nic::with_control(name, |d| d.preemption()) {
            Ok((cfg, status)) => super::encode_mm_reply(dev.ifindex, name, cfg, status, None).attrs,
            Err(_) => return,
        }
    } else {
        let Some(get) = notify_get(cmd) else {
            return;
        };
        let context = RequestContext {
            net_ns_id: dev.net_ns_id,
            capable: true,
            ..RequestContext::default()
        };
        match one(get, &[None; 32], name, dev.ifindex, 1, context) {
            Ok(mut replies) if !replies.is_empty() => replies.swap_remove(0).attrs,
            _ => return,
        }
    };
    crate::netlink_generic::publish_event(
        super::GENL_ID_ETHTOOL,
        ETHNL_MCGRP_MONITOR,
        dev.net_ns_id,
        GenlReply {
            command: cmd,
            attrs,
        },
    );
}

/// `ethnl_netdev_event`: NETDEV_FEAT_CHANGE → `ETHTOOL_MSG_FEATURES_NTF`
/// (`ethnl_notify_features`).
fn ethnl_netdev_event(event: u32, info: &crate::netdev_notifier::NetdevNotifierInfo<'_>) -> i32 {
    if event == crate::netdev_notifier::NETDEV_FEAT_CHANGE {
        ethtool_notify(&info.dev.name, ETHTOOL_MSG_FEATURES_NTF);
    }
    crate::netdev_notifier::NOTIFY_DONE
}

/// `ethnl_netdev_notifier`.
pub(super) static ETHNL_NETDEV_NOTIFIER: crate::netdev_notifier::NotifierBlock =
    crate::netdev_notifier::NotifierBlock {
        notifier_call: ethnl_netdev_event,
        priority: 0,
    };

/// Linux `dev_ethtool`'s change notifications for an `SIOCETHTOOL` set
/// (`ethtool_set_*` in `net/ethtool/ioctl.c`), by ioctl command.
pub(super) fn ioctl_notifications(cmd: u32) -> &'static [u8] {
    match cmd {
        // ETHTOOL_SSET, ETHTOOL_SLINKSETTINGS.
        0x02 | 0x4d => &[ETHTOOL_MSG_LINKINFO_NTF, ETHTOOL_MSG_LINKMODES_NTF],
        0x06 => &[ETHTOOL_MSG_WOL_NTF],
        0x08 => &[ETHTOOL_MSG_DEBUG_NTF],
        0x0f => &[ETHTOOL_MSG_COALESCE_NTF],
        0x11 => &[ETHTOOL_MSG_RINGS_NTF],
        0x13 => &[ETHTOOL_MSG_PAUSE_NTF],
        0x28 => &[ETHTOOL_MSG_PRIVFLAGS_NTF],
        0x3d => &[ETHTOOL_MSG_CHANNELS_NTF],
        0x45 => &[ETHTOOL_MSG_EEE_NTF],
        _ => &[],
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod notify_tests {
    use super::*;
    use core::sync::atomic::{AtomicBool, Ordering};
    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_lib::sync::SharedRegistryLock;

    const NAME: &str = "ethntf0";
    static CAPTURE: AtomicBool = AtomicBool::new(false);
    /// `(namespace, group, genl command)` of captured ethtool messages.
    static EVENTS: SharedRegistryLock<Vec<(u64, u32, u8)>> = SharedRegistryLock::new(Vec::new());
    fn sink(ns: u64, group: u32, msg: &[u8]) {
        let ours = msg.len() > 20
            && u16::from_ne_bytes([msg[4], msg[5]]) == crate::ethtool::GENL_ID_ETHTOOL
            && msg.windows(NAME.len()).any(|w| w == NAME.as_bytes());
        if CAPTURE.load(Ordering::Acquire) && ours {
            EVENTS.lock().push((ns, group, msg[16]));
        }
    }
    fn take() -> Vec<(u64, u32, u8)> {
        core::mem::take(&mut *EVENTS.lock())
    }

    /// Rings `(rx, tx)` and WoL options of a test device.
    #[derive(Debug)]
    struct Nic(SharedRegistryLock<(u32, u32, u32)>);
    impl crate::iface::DeviceControl for Nic {
        fn configure(&self, _: &crate::iface::DeviceConfig) -> core::result::Result<(), i32> {
            Ok(())
        }
        fn nic(&self) -> Option<&dyn nic::NicControl> {
            Some(self)
        }
    }
    impl nic::NicControl for Nic {
        fn ringparam(&self) -> nic::Result<nic::RingParamInfo> {
            let (rx, tx, _) = *self.0.lock();
            Ok(nic::RingParamInfo {
                rx_max_pending: 4096,
                tx_max_pending: 4096,
                rx_pending: rx,
                tx_pending: tx,
                ..Default::default()
            })
        }
        fn set_ringparam(&self, ring: nic::RingParam) -> nic::Result<()> {
            let mut g = self.0.lock();
            g.0 = ring.rx_pending;
            g.1 = ring.tx_pending;
            Ok(())
        }
        fn wol(&self) -> nic::Result<nic::WolInfo> {
            Ok(nic::WolInfo {
                supported: 0x20,
                wolopts: self.0.lock().2,
                sopass: [0; 6],
            })
        }
        fn set_wol(&self, wol: nic::WolInfo) -> nic::Result<()> {
            self.0.lock().2 = wol.wolopts;
            Ok(())
        }
    }
    fn send(_: &[u8], _: crate::TxMeta) -> core::result::Result<(), ()> {
        Ok(())
    }

    /// Linux `ethtool_notify`: the GET reply data as `ETHTOOL_MSG_*_NTF` on
    /// the "monitor" group of the device's namespace, after an ioctl set
    /// (`ethtool_set_ringparam`; `ethtool_set_wol` only when it changes
    /// something), a netlink set that changed something
    /// (`ethnl_default_set_doit`), and NETDEV_FEAT_CHANGE
    /// (`ethnl_notify_features`).
    fn smoke_ethtool_change_notifications() -> TestResult {
        crate::ethtool::ensure_genl_registered();
        let previous = crate::netlink_generic::install_event_sink(sink);
        let name = crate::iface::register(NAME, [2, 0x45, 0x4e, 0, 0, 1], send);
        crate::iface::set_device_control(
            &name,
            alloc::sync::Arc::new(Nic(SharedRegistryLock::new((256, 256, 0)))),
        );
        take();
        CAPTURE.store(true, Ordering::Release);
        let result = (|| {
            let mut ring = alloc::vec![0u8; 36];
            put(&mut ring, 0, 0x11);
            put(&mut ring, 20, 1024);
            put(&mut ring, 32, 512);
            crate::ethtool::dev_ethtool(&name, &mut ring).map_err(|_| "SRINGPARAM")?;
            if take() != [(0, ETHNL_MCGRP_MONITOR, ETHTOOL_MSG_RINGS_NTF)] {
                return Err("SRINGPARAM did not send RINGS_NTF on the monitor group");
            }
            let mut wol = alloc::vec![0u8; 20];
            put(&mut wol, 0, 0x06);
            crate::ethtool::dev_ethtool(&name, &mut wol).map_err(|_| "SWOL same")?;
            if !take().is_empty() {
                return Err("an unchanged SWOL notified");
            }
            put(&mut wol, 0, 0x06);
            put(&mut wol, 8, 0x20);
            crate::ethtool::dev_ethtool(&name, &mut wol).map_err(|_| "SWOL")?;
            if take() != [(0, ETHNL_MCGRP_MONITOR, ETHTOOL_MSG_WOL_NTF)] {
                return Err("a changing SWOL did not send WOL_NTF");
            }
            // RINGS_SET over netlink: the same RX count is no change.
            let rings_set = |rx: u32| {
                let mut hdr = Vec::new();
                let mut n = Vec::from(NAME.as_bytes());
                n.push(0);
                push_nla(&mut hdr, 2, &n);
                let mut raw = Vec::new();
                push_nla(&mut raw, 1 | NLA_F_NESTED, &hdr);
                push_nla(&mut raw, 6, &rx.to_ne_bytes());
                let context = RequestContext {
                    capable: true,
                    ..RequestContext::default()
                };
                handle(16, &raw, context)
            };
            rings_set(1024).map_err(|_| "RINGS_SET same")?;
            if !take().is_empty() {
                return Err("an unchanged RINGS_SET notified");
            }
            rings_set(2048).map_err(|_| "RINGS_SET")?;
            if take() != [(0, ETHNL_MCGRP_MONITOR, ETHTOOL_MSG_RINGS_NTF)] {
                return Err("a changing RINGS_SET did not send RINGS_NTF");
            }
            crate::iface::set_hw_features(&name, 1 << 39, 1 << 39);
            if take() != [(0, ETHNL_MCGRP_MONITOR, ETHTOOL_MSG_FEATURES_NTF)] {
                return Err("NETDEV_FEAT_CHANGE did not send FEATURES_NTF");
            }
            Ok(())
        })();
        CAPTURE.store(false, Ordering::Release);
        if let Some(previous) = previous {
            crate::netlink_generic::install_event_sink(previous);
        }
        crate::iface::unregister(&name);
        take();
        match result {
            Ok(()) => TestResult::Pass,
            Err(e) => TestResult::Fail(e),
        }
    }
    kernel_test_in!("net/ethtool", smoke_ethtool_change_notifications);
}

#[cfg(any(test, feature = "kernel-test"))]
mod push_tests {
    use super::*;
    use alloc::sync::Arc;
    use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};
    use narf_lib::sync::SharedRegistryLock;

    #[derive(Copy, Clone, Debug, Default)]
    struct State {
        ring: nic::RingParam,
        push: nic::TxPush,
        coalesce: nic::Coalesce,
        adaptive: bool,
        sets: u32,
    }
    /// A device with a transmit push mode, adaptive receive delays and a
    /// CRC receive hash.
    #[derive(Debug)]
    struct Nic(SharedRegistryLock<State>);
    impl crate::iface::DeviceControl for Nic {
        fn configure(&self, _: &crate::iface::DeviceConfig) -> core::result::Result<(), i32> {
            Ok(())
        }
        fn nic(&self) -> Option<&dyn nic::NicControl> {
            Some(self)
        }
    }
    impl nic::NicControl for Nic {
        fn ringparam(&self) -> nic::Result<nic::RingParamInfo> {
            let ring = self.0.lock().ring;
            Ok(nic::RingParamInfo {
                rx_max_pending: 4096,
                tx_max_pending: 4096,
                rx_pending: ring.rx_pending,
                tx_pending: ring.tx_pending,
                ..Default::default()
            })
        }
        fn tx_push(&self) -> Option<nic::TxPush> {
            Some(self.0.lock().push)
        }
        fn set_ringparam_push(&self, ring: nic::RingParam, push: nic::TxPush) -> nic::Result<()> {
            let mut g = self.0.lock();
            (g.ring, g.push) = (ring, push);
            g.sets += 1;
            Ok(())
        }
        fn coalesce_supported(&self) -> Option<u32> {
            Some(nic::ETHTOOL_COALESCE_USECS | nic::ETHTOOL_COALESCE_USE_ADAPTIVE_RX)
        }
        fn coalesce(&self) -> nic::Result<nic::Coalesce> {
            Ok(self.0.lock().coalesce)
        }
        fn set_coalesce(&self, c: nic::Coalesce) -> nic::Result<()> {
            self.0.lock().coalesce = c;
            Ok(())
        }
        fn adaptive_rx(&self) -> bool {
            self.0.lock().adaptive
        }
        fn set_adaptive_rx(&self, on: bool) -> nic::Result<()> {
            self.0.lock().adaptive = on;
            Ok(())
        }
    }

    /// `ethnl_set_rings` with the transmit push attributes, and
    /// `use_adaptive_rx_coalesce` by ioctl and netlink.
    fn smoke_ethtool_push_and_adaptive() -> TestResult {
        let dev = Arc::new(Nic(SharedRegistryLock::new(State {
            ring: nic::RingParam {
                rx_pending: 512,
                tx_pending: 512,
                ..Default::default()
            },
            push: nic::TxPush {
                on: true,
                len: 96,
                max: 224,
            },
            ..State::default()
        })));
        let name = crate::iface::register("ethpush%d", [2, 0x45, 0x50, 0, 0, 1], |_, _| Ok(()));
        crate::iface::set_device_control(&name, dev.clone());
        let ask = |command: u8, attrs: &[(usize, &[u8])]| {
            let mut text = Vec::from(name.as_bytes());
            text.push(0);
            let mut hdr = Vec::new();
            push_nla(&mut hdr, 2, &text);
            let mut raw = Vec::new();
            push_nla(&mut raw, 1 | NLA_F_NESTED, &hdr);
            for (kind, value) in attrs {
                push_nla(&mut raw, *kind as u16, value);
            }
            let context = RequestContext {
                capable: true,
                ..RequestContext::default()
            };
            handle(command, &raw, context)
        };
        let has = |reply: &Result<Vec<GenlReply>, i32>, kind: usize, value: &[u8]| {
            let mut want = Vec::new();
            push_nla(&mut want, kind as u16, value);
            matches!(reply, Ok(r) if r.len() == 1
                && r[0].attrs.windows(want.len()).any(|w| w == want))
        };
        let result = (|| {
            let got = ask(15, &[]);
            kt_assert!(has(&got, RINGS_TX_PUSH, &[1]));
            kt_assert!(has(&got, RINGS_TX_PUSH_BUF_LEN, &96u32.to_ne_bytes()));
            let max = usize::from(RINGS_TX_PUSH_BUF_LEN_MAX);
            kt_assert!(has(&got, max, &224u32.to_ne_bytes()));

            // Set with the sizes in one call to the driver, without a reply.
            let len = |n: u32| n.to_ne_bytes();
            let set = ask(16, &[(9, &len(1024)), (RINGS_TX_PUSH_BUF_LEN, &len(224))]);
            kt_assert!(set.is_ok_and(|r| r.is_empty()));
            let now = *dev.0.lock();
            kt_assert_eq!((now.ring.tx_pending, now.ring.rx_pending), (1024, 512));
            kt_assert_eq!((now.push.on, now.push.len, now.sets), (true, 224, 1));
            // The same again is no change.
            let set = ask(
                16,
                &[(RINGS_TX_PUSH, &[1]), (RINGS_TX_PUSH_BUF_LEN, &len(224))],
            );
            kt_assert!(set.is_ok_and(|r| r.is_empty()) && dev.0.lock().sets == 1);
            for refused in [
                ask(16, &[(RINGS_TX_PUSH_BUF_LEN, &len(225))]),
                ask(16, &[(RINGS_TX_PUSH, &[2])]),
                ask(16, &[(9, &len(8192)), (RINGS_TX_PUSH, &[0])]),
            ] {
                kt_assert_eq!(refused.err(), Some(22));
            }
            kt_assert_eq!(dev.0.lock().sets, 1);

            let mut b = alloc::vec![0; 92];
            put(&mut b, 0, 0x0E);
            kt_assert_eq!(crate::ethtool::execute(&name, &mut b), Ok(()));
            kt_assert_eq!(get(&b, 40), 0);
            put(&mut b, 0, 0x0F);
            put(&mut b, 4, 20);
            put(&mut b, 40, 1);
            kt_assert_eq!(crate::ethtool::execute(&name, &mut b), Ok(()));
            let now = *dev.0.lock();
            kt_assert_eq!((now.adaptive, now.coalesce.rx_usecs), (true, 20));
            kt_assert!(has(&ask(19, &[]), 11, &[1]));
            kt_assert!(ask(20, &[(11, &[0])]).is_ok());
            let now = *dev.0.lock();
            kt_assert_eq!((now.adaptive, now.coalesce.rx_usecs), (false, 20));
            TestResult::Pass
        })();
        crate::iface::unregister(&name);
        result
    }
    kernel_test_in!("net/ethtool", smoke_ethtool_push_and_adaptive);
}
