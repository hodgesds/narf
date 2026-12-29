// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Interface offload policy shared by ioctl and Generic Netlink.
use super::{get, nic, put};
use crate::iface::NetIfaceEntry;

pub(super) const NAMES: &[&str] = &[
    "tx-scatter-gather",
    "tx-checksum-ipv4",
    "",
    "tx-checksum-ip-generic",
    "tx-checksum-ipv6",
    "highdma",
    "tx-scatter-gather-fraglist",
    "tx-vlan-hw-insert",
    "rx-vlan-hw-parse",
    "rx-vlan-filter",
    "vlan-challenged",
    "tx-generic-segmentation",
    "",
    "",
    "rx-gro",
    "rx-lro",
    "tx-tcp-segmentation",
    "tx-gso-robust",
    "tx-tcp-ecn-segmentation",
    "tx-tcp-mangleid-segmentation",
    "tx-tcp6-segmentation",
    "tx-fcoe-segmentation",
    "tx-gre-segmentation",
    "tx-gre-csum-segmentation",
    "tx-ipxip4-segmentation",
    "tx-ipxip6-segmentation",
    "tx-udp_tnl-segmentation",
    "tx-udp_tnl-csum-segmentation",
    "tx-gso-partial",
    "tx-tunnel-remcsum-segmentation",
    "tx-sctp-segmentation",
    "tx-esp-segmentation",
    "",
    "tx-udp-segmentation",
    "tx-gso-list",
    "tx-tcp-accecn-segmentation",
    "tx-checksum-fcoe-crc",
    "tx-checksum-sctp",
    "rx-ntuple-filter",
    "rx-hashing",
    "rx-checksum",
    "tx-nocache-copy",
    "loopback",
    "rx-fcs",
    "rx-all",
    "tx-vlan-stag-hw-insert",
    "rx-vlan-stag-hw-parse",
    "rx-vlan-stag-filter",
    "l2-fwd-offload",
    "hw-tc-offload",
    "esp-hw-offload",
    "esp-tx-csum-hw-offload",
    "rx-udp_tunnel-port-offload",
    "tls-hw-tx-offload",
    "tls-hw-rx-offload",
    "rx-gro-hw",
    // Bit 56 was NETIF_F_HW_TLS_RECORD; Linux 7.3 retired it
    // (`__UNUSED_NETIF_F_56`) and ethtool no longer names it.
    "",
    "rx-gro-list",
    "macsec-hw-offload",
    "rx-udp-gro-forwarding",
    "hsr-tag-ins-offload",
    "hsr-tag-rm-offload",
    "hsr-fwd-offload",
    "hsr-dup-offload",
];
const IP_CSUM: u64 = 1 << 1;
const TX: u64 = 1 << 3;
const TLS_TX: u64 = crate::ktls::device::NETIF_F_HW_TLS_TX;
const TLS_RX: u64 = crate::ktls::device::NETIF_F_HW_TLS_RX;
const RX: u64 = 1 << 40;
const VLAN: u64 = 1 << 7;
const GRO: u64 = 1 << 14;
const TSO: u64 = (1 << 16) | (1 << 20);
/// `NETIF_F_TSO6`, for a driver that switches it apart from `NETIF_F_TSO`.
const TSO6: u64 = crate::vlan::NETIF_F_TSO6;
const USO: u64 = crate::vlan::NETIF_F_GSO_UDP_L4;
const TUNNEL: u64 = crate::vlan::NETIF_F_GSO_UDP_TUNNEL;
const TUNNEL_CSUM: u64 = crate::vlan::NETIF_F_GSO_UDP_TUNNEL_CSUM;
/// `NETIF_F_HW_VLAN_CTAG_FILTER` / `NETIF_F_HW_VLAN_STAG_FILTER`.
const CTAG_FILTER: u64 = 1 << 9;
const STAG_FILTER: u64 = 1 << 47;
/// `NETIF_F_NEVER_CHANGE` (`NETIF_F_VLAN_CHALLENGED`): the one feature
/// outside `NETIF_F_ETHTOOL_BITS`.
const NEVER_CHANGE: u64 = 1 << 10;
/// `ETHTOOL_DEV_FEATURE_WORDS`: `DIV_ROUND_UP(NETDEV_FEATURE_COUNT, 32)`
/// with Linux 7.4's 64 feature bits (`netdev_features_t` is a `u64`;
/// `ethtool_get_features` BUILD_BUG_ONs more than two words).
pub(super) const ETHTOOL_DEV_FEATURE_WORDS: u32 = 2;

/// What `OffloadCapabilities` is in feature bits.
fn capability_bits(c: &crate::OffloadCapabilities) -> u64 {
    let tso = if c.tso6_apart {
        (u64::from(c.max_tso_bytes > 0) * (TSO & !TSO6)) | (u64::from(c.max_tso6_bytes > 0) * TSO6)
    } else {
        u64::from(c.max_tso_bytes > 0) * TSO
    };
    (u64::from(c.tx_checksum) * TX)
        | (u64::from(c.rx_checksum) * RX)
        | (u64::from(c.vlan_insert) * VLAN)
        | tso
        | (u64::from(c.max_uso_bytes > 0) * USO)
        | (u64::from(c.tunnel_gso) * TUNNEL)
        | (u64::from(c.tunnel_gso_csum) * TUNNEL_CSUM)
}
/// Frame-contract capabilities (`OffloadCapabilities` + software GRO).
fn contract(e: &NetIfaceEntry) -> u64 {
    capability_bits(&e.offload_hardware) | (u64::from(e.gro_supported) * GRO)
}
/// Linux `hw_features`: contract capabilities plus the driver's own bits.
pub(super) fn hardware(e: &NetIfaceEntry) -> u64 {
    contract(e) | e.driver_hw_features
}
/// Linux `dev->features`.
fn active(e: &NetIfaceEntry) -> u64 {
    capability_bits(&e.offloads) | (u64::from(e.software_gro) * GRO) | e.driver_features
}
pub(crate) fn active_bits(e: &NetIfaceEntry) -> u64 {
    active(e)
}
/// The feature set the wanted policy resolves to, before the driver's
/// `fix_features`.
fn resolve(e: &NetIfaceEntry) -> u64 {
    let wanted = e
        .feature_wanted
        .unwrap_or((contract(e) & !GRO) | (u64::from(e.software_gro) * GRO) | e.driver_features);
    contract_rules(wanted & hardware(e), e.offload_hardware.tso6_apart)
}
/// The frame contract has a single IPv4/IPv6 TSO capability, unless the driver
/// has them apart, and segmentation requires checksum generation. Never claim
/// a partially applied setting.
fn contract_rules(mut bits: u64, tso6_apart: bool) -> u64 {
    if bits & TX == 0 || (bits & TSO != TSO && !tso6_apart) {
        bits &= !TSO;
    }
    if bits & (IP_CSUM | TX) == 0 {
        bits &= !USO;
    }
    // `netdev_fix_features`: TLS TX offload needs IP or HW checksum
    // offload, TLS RX offload needs RX checksum offload.
    if bits & TLS_TX != 0 && bits & (IP_CSUM | TX) == 0 {
        bits &= !TLS_TX;
    }
    if bits & TLS_RX != 0 && bits & RX == 0 {
        bits &= !TLS_RX;
    }
    bits
}
fn commit(e: &mut NetIfaceEntry, bits: u64) {
    e.offloads = e.offload_hardware;
    e.offloads.tx_checksum &= bits & TX != 0;
    e.offloads.tx_udp_checksum &= bits & TX != 0;
    e.offloads.rx_checksum &= bits & RX != 0;
    e.offloads.vlan_insert &= bits & VLAN != 0;
    if bits & TSO & !TSO6 == 0 {
        e.offloads.max_tso_bytes = 0;
    }
    if bits & TSO6 == 0 {
        e.offloads.max_tso6_bytes = 0;
    }
    if bits & USO == 0 {
        e.offloads.max_uso_bytes = 0;
    }
    e.offloads.tunnel_gso &= bits & TUNNEL != 0;
    e.offloads.tunnel_gso_csum &= bits & TUNNEL_CSUM != 0;
    e.software_gro = bits & GRO != 0;
    e.driver_features = bits & e.driver_hw_features;
}
/// Re-derive the active set from the wanted policy without calling the
/// driver (driver (re)registration, `set_offloads`, `set_hw_features`).
pub(crate) fn apply(e: &mut NetIfaceEntry) {
    let bits = resolve(e);
    commit(e, bits);
}
pub(crate) fn snapshot(name: &str) -> nic::Result<(u64, u64, u64)> {
    crate::iface::with_features(name, |e| {
        (
            hardware(e),
            e.feature_wanted.unwrap_or_else(|| active(e)),
            active(e),
        )
    })
}
/// Linux `ethtool_set_features` + `__netdev_update_features`: a `valid`
/// bit outside `NETIF_F_ETHTOOL_BITS` is -EINVAL; commit the wanted bits,
/// resolve them, run the driver's `ndo_fix_features` and, when the result
/// differs from the active set, `ndo_set_features(new, changed)`. A
/// driver error leaves the active set unchanged (the caller sees the WISH
/// flag for the requested bits, as in Linux). A HW_VLAN_{C,S}TAG_FILTER
/// flip then pushes / drops the registered VLAN ids
/// (`vlan_get_rx_ctag_filter_info` / `vlan_drop_rx_ctag_filter_info`); a
/// failed push has unwound itself and, as in Linux, the new features stay
/// committed. An active-set change raises NETDEV_FEAT_CHANGE (as the
/// ethtool core does after the command). No lock is held across driver
/// code.
pub(super) fn update(name: &str, valid: u64, requested: u64) -> nic::Result<u32> {
    if valid & NEVER_CHANGE != 0 {
        return Err(22);
    }
    let (old, candidate, hw, wanted, tso6_apart) = crate::iface::with_features(name, |e| {
        let hw = hardware(e);
        let old = e.feature_wanted.unwrap_or_else(|| active(e));
        let mask = valid & hw;
        let wanted = (old & !mask) | (requested & mask);
        e.feature_wanted = Some(wanted);
        let tso6_apart = e.offload_hardware.tso6_apart;
        (active(e), resolve(e), hw, wanted, tso6_apart)
    })?;
    let control = crate::iface::device_control(name);
    let driver = control.as_deref().and_then(|c| c.nic());
    let features = match driver {
        Some(d) => contract_rules(d.fix_features(candidate) & hw, tso6_apart),
        None => candidate,
    };
    let mut current = old;
    if features != old {
        let changed = features ^ old;
        crate::netdev_dbg!(
            name,
            "Features changed: {:#018x} -> {:#018x}",
            old,
            features
        );
        let result = driver.map_or(Ok(()), |d| d.set_features(features, changed));
        if let Err(e) = result {
            crate::netdev_err!(
                name,
                "set_features() failed ({}); wanted {:#018x}, left {:#018x}",
                -e,
                features,
                old
            );
        }
        if result.is_ok() {
            current = crate::iface::with_features(name, |e| {
                commit(e, features);
                active(e)
            })?;
            // `err |= vlan_get_rx_{c,s}tag_filter_info(dev)`: both are
            // attempted; the result has no consumer here (see above).
            for (bit, proto) in [
                (CTAG_FILTER, crate::iface::ETH_P_8021Q),
                (STAG_FILTER, crate::iface::ETH_P_8021AD),
            ] {
                if changed & bit != 0 {
                    let _ = crate::iface::vlan_filter_sync(name, proto, features & bit != 0);
                }
            }
        }
    }
    // `__dev_ethtool` / `ethnl_set_features`: an active-feature change
    // is NETDEV_FEAT_CHANGE (`netdev_features_change`).
    if current != old {
        crate::netdev_notifier::call_netdevice_notifiers_by_name(
            crate::netdev_notifier::NETDEV_FEAT_CHANGE,
            name,
        );
    }
    // ETHTOOL_F_UNSUPPORTED for bits outside hw_features; ETHTOOL_F_WISH
    // only for the bits this request named, as Linux's
    // `(dev->wanted_features ^ dev->features) & valid` with `valid` already
    // narrowed to hw_features. An older wish that fix_features still holds
    // back (LRO while RXCSUM is off) is not reported again.
    Ok(u32::from(valid & !hw != 0) | (u32::from((wanted ^ current) & valid & hw != 0) << 1))
}
pub(super) fn legacy(name: &str, b: &mut [u8]) -> nic::Result<Option<u32>> {
    let cmd = get(b, 0);
    match cmd {
        0x3a => {
            // Linux `ethtool_get_features`: the reply says
            // ETHTOOL_DEV_FEATURE_WORDS blocks and copies
            // `min(user size, ETHTOOL_DEV_FEATURE_WORDS)` of them
            // (available, requested, active, NETIF_F_NEVER_CHANGE).
            let blocks = get(b, 4).min(ETHTOOL_DEV_FEATURE_WORDS) as usize;
            let (hw, wanted, active) = snapshot(name)?;
            put(b, 4, ETHTOOL_DEV_FEATURE_WORDS);
            for i in 0..blocks {
                put(b, 8 + i * 16, (hw >> (i * 32)) as u32);
                put(b, 12 + i * 16, (wanted >> (i * 32)) as u32);
                put(b, 16 + i * 16, (active >> (i * 32)) as u32);
                put(b, 20 + i * 16, (NEVER_CHANGE >> (i * 32)) as u32);
            }
        }
        0x3b => {
            // Linux `ethtool_set_features`: -EINVAL unless the request
            // carries exactly ETHTOOL_DEV_FEATURE_WORDS blocks.
            if get(b, 4) != ETHTOOL_DEV_FEATURE_WORDS {
                return Err(22);
            }
            let mut valid = 0u64;
            let mut wanted = 0u64;
            for i in 0..ETHTOOL_DEV_FEATURE_WORDS as usize {
                valid |= u64::from(get(b, 8 + i * 8)) << (i * 32);
                wanted |= u64::from(get(b, 12 + i * 8)) << (i * 32);
            }
            return update(name, valid, wanted).map(Some);
        }
        0x25 => {
            put(
                b,
                4,
                if snapshot(name)?.2 & VLAN != 0 {
                    1 << 7
                } else {
                    0
                },
            );
        }
        0x26 => {
            let flags = get(b, 4);
            if flags & !(1 << 7) != 0 {
                return Err(95);
            }
            let (hw, _, a) = snapshot(name)?;
            if (flags ^ if a & VLAN != 0 { 1 << 7 } else { 0 }) != 0 && hw & VLAN == 0 {
                return Err(95);
            }
            update(name, VLAN, u64::from(flags & (1 << 7) != 0) * VLAN)?;
        }
        0x14 | 0x16 | 0x18 | 0x1e | 0x21 | 0x23 | 0x2b => {
            let a = snapshot(name)?.2;
            let bit = match cmd {
                0x14 => RX,
                0x16 => TX,
                0x1e => TSO,
                0x2b => GRO,
                _ => 0,
            };
            put(b, 4, u32::from(a & bit != 0));
        }
        0x15 | 0x17 | 0x19 | 0x1f | 0x22 | 0x24 | 0x2c => {
            let value = get(b, 4);
            if value > 1 {
                return Err(22);
            }
            let bit = match cmd {
                0x15 => RX,
                0x17 => TX,
                0x1f => TSO,
                0x2c => GRO,
                _ => return Err(95),
            };
            let (hw, _, _) = snapshot(name)?;
            if hw & bit == 0 {
                return Err(95);
            }
            update(name, bit, if value != 0 { bit } else { 0 })?;
        }
        _ => return Ok(None),
    }
    Ok(Some(0))
}
