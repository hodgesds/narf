// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! TDLS on a station interface: NL80211_CMD_TDLS_MGMT / TDLS_OPER
//! (cfg80211 `nl80211_tdls_mgmt`, `nl80211_tdls_oper`), the TDLS-peer
//! cases of `nl80211_new_station` / `nl80211_set_station`
//! (`nl80211_set_station_tdls`, `cfg80211_check_station_change`), the
//! routing of a TPK NEW_KEY / DEL_KEY, and the driver-initiated
//! `cfg80211_tdls_oper_request` event. The driver applies mac80211's
//! tdls.c rules (`crate::tdls`).
use super::*;
use crate::tdls::{Mgmt, Oper, Request, STA_FLAG_AUTHORIZED, STA_FLAG_TDLS_PEER, STA_FLAG_WME};

pub(super) const TDLS_OPER: u8 = 81;
pub(super) const TDLS_MGMT: u8 = 82;

/// TDLS_MGMT / TDLS_OPER after the NEED_NETDEV_UP pre_doit.
pub(super) fn handle(
    command: u8,
    bytes: &[u8],
    context: RequestContext<'_>,
) -> Result<Vec<GenlReply>, i32> {
    let attrs = message_attributes(bytes)?;
    let (_index, iface) = netdev_from_attrs(&attrs, context.net_ns_id)?;
    let _admin = authority(&context, iface.as_ref())?;
    station::netdev_up(iface.as_ref())?;
    if !iface.supports_tdls() {
        return Err(EOPNOTSUPP);
    }
    let request = match command {
        TDLS_MGMT => {
            let (Some(action), Some(status), Some(dialog_token), Some(ies), Some(peer)) = (
                u8_attr(&attrs, 136)?,
                u16_attr(&attrs, 72)?,
                u8_attr(&attrs, 137)?,
                attr(&attrs, 42),
                mac_attr(&attrs, 6)?,
            ) else {
                return Err(EINVAL);
            };
            Request::Mgmt(Mgmt {
                peer,
                link_id: u8_attr(&attrs, 313)?,
                action,
                dialog_token,
                status,
                peer_capability: u32_attr(&attrs, 203)?.unwrap_or(0),
                initiator: attr(&attrs, 207).is_some(),
                ies: ies.to_vec(),
            })
        }
        _ => {
            let (Some(operation), Some(peer)) = (u8_attr(&attrs, 138)?, mac_attr(&attrs, 6)?)
            else {
                return Err(EINVAL);
            };
            // mac80211's ieee80211_tdls_oper has no other operation.
            Request::Oper(peer, Oper::from_u8(operation).ok_or(EOPNOTSUPP)?)
        }
    };
    iface.tdls(request)?;
    Ok(Vec::new())
}

/// `parse_station_flags` for a station / P2P-client interface: the
/// STA_FLAGS2 mask/set pair, else the old nested flags with the
/// AUTHORIZED | TDLS_PEER mask. Returns (mask, set).
fn station_flags(attrs: &[(u16, &[u8])]) -> Result<(u32, u32), i32> {
    if let Some(raw) = attr(attrs, 67) {
        if raw.len() < 8 {
            return Err(ERANGE);
        }
        let mask = u32::from_ne_bytes(raw[0..4].try_into().unwrap());
        let set = u32::from_ne_bytes(raw[4..8].try_into().unwrap()) & mask;
        if mask & 1 != 0 {
            return Err(EINVAL); // __NL80211_STA_FLAG_INVALID
        }
        return Ok((mask, set));
    }
    let Some(raw) = attr(attrs, 17) else {
        return Ok((0, 0));
    };
    let mut set = 0;
    for (flag, _) in attributes(raw).map_err(|_| EINVAL)? {
        // NL80211_STA_FLAG_MAX_OLD_API = TDLS_PEER (6).
        if flag > 6 {
            return Err(EINVAL);
        }
        if flag != 0 {
            set |= 1 << flag;
        }
    }
    let mask = STA_FLAG_AUTHORIZED | STA_FLAG_TDLS_PEER;
    Ok((mask, set & mask))
}

fn exact(attrs: &[(u16, &[u8])], kind: u16, len: usize) -> Result<Option<Vec<u8>>, i32> {
    match attr(attrs, kind) {
        None => Ok(None),
        Some(raw) if raw.len() == len => Ok(Some(raw.to_vec())),
        Some(_) => Err(ERANGE),
    }
}

fn bounded(
    attrs: &[(u16, &[u8])],
    kind: u16,
    range: core::ops::RangeInclusive<usize>,
) -> Result<Option<Vec<u8>>, i32> {
    match attr(attrs, kind) {
        None => Ok(None),
        Some(raw) if range.contains(&raw.len()) => Ok(Some(raw.to_vec())),
        Some(_) => Err(ERANGE),
    }
}

/// The peer parameters NEW_STATION and SET_STATION share for a TDLS peer
/// (`nl80211_set_station_tdls`, STA_CAPABILITY / EXT_CAPABILITY, WME).
/// "HT/VHT requires QoS": without WME set, HT/VHT are dropped and HE is
/// refused (nl80211_new_station).
fn peer_config(
    attrs: &[(u16, &[u8])],
    mac: [u8; 6],
    aid: u16,
    mask: u32,
    set: u32,
    new: bool,
) -> Result<crate::StationConfig, i32> {
    let rates = attr(attrs, 19).unwrap_or(&[]);
    if rates.len() > 32 {
        return Err(EINVAL);
    }
    let wme_set = set & STA_FLAG_WME != 0;
    let mut ht = exact(attrs, 31, 26)?;
    let mut vht = exact(attrs, 157, 12)?;
    let he = bounded(attrs, 269, 17..=255)?;
    let he_6ghz = u16_attr(attrs, 293)?;
    if new && !wme_set {
        ht = None;
        vht = None;
        if he.is_some() || he_6ghz.is_some() || attr(attrs, 310).is_some() {
            return Err(EINVAL);
        }
    }
    if he_6ghz.is_some() && (ht.is_some() || vht.is_some()) {
        return Err(EINVAL);
    }
    let wme = ap_station_wme(attrs)?;
    Ok(crate::StationConfig {
        mac,
        aid,
        listen_interval: u16_attr(attrs, 18)?.unwrap_or(0),
        supported_rates: rates.to_vec(),
        wme: (mask & STA_FLAG_WME != 0).then_some(wme_set),
        // nl80211_new_station ignores uAPSD data on a station interface;
        // SET_STATION on a TDLS peer in setup applies it.
        uapsd_queues: if new {
            None
        } else {
            wme.as_ref().and_then(|w| w.uapsd_queues)
        },
        uapsd_max_sp: if new {
            None
        } else {
            wme.as_ref().and_then(|w| w.max_sp)
        },
        mfp: None,
        capability: u16_attr(attrs, 171)?,
        ext_capability: bounded(attrs, 172, 0..=255)?,
        ht_capability: ht,
        vht_capability: vht,
        he_capability: he,
        he_6ghz_capability: he_6ghz,
        authorized: if new {
            // "Older wpa_supplicant versions always mark the TDLS peer as
            // authorized, but it shouldn't yet be."
            None
        } else {
            (mask & STA_FLAG_AUTHORIZED != 0).then_some(set & STA_FLAG_AUTHORIZED != 0)
        },
        station_tx_power: None,
    })
}

/// `nl80211_new_station` on a station / P2P-client interface: only a
/// TDLS peer, only with TDLS support and external setup.
pub(super) fn new_station(
    bytes: &[u8],
    context: RequestContext<'_>,
) -> Result<Vec<GenlReply>, i32> {
    let attrs = attributes(bytes)?;
    let (_index, iface) = netdev_from_attrs(&attrs, context.net_ns_id)?;
    let _admin = authority(&context, iface.as_ref())?;
    station::netdev_up(iface.as_ref())?;
    let mac = mac_attr(&attrs, 6)?.ok_or(EINVAL)?;
    // SUPPORTED_RATES may be empty (NLA_BINARY with only a maximum):
    // wpa_supplicant's dummy TDLS entry carries none yet.
    if attr(&attrs, 18).is_none() || attr(&attrs, 19).is_none() {
        return Err(EINVAL);
    }
    let aid = match (u16_attr(&attrs, 181)?, u16_attr(&attrs, 16)?) {
        (Some(aid), _) | (None, Some(aid)) => aid,
        (None, None) => return Err(EINVAL),
    };
    if !(1..=2007).contains(&aid) || attr(&attrs, 313).is_some() {
        // NLA_POLICY_RANGE(1, IEEE80211_MAX_AID); no link id without MLO.
        return Err(EINVAL);
    }
    let (mask, set) = station_flags(&attrs)?;
    if mask & ((1 << 5) | (1 << 7)) != 0 || set & STA_FLAG_TDLS_PEER == 0 {
        // AUTHENTICATED/ASSOCIATED disallowed; only TDLS peers are added.
        return Err(EINVAL);
    }
    if !iface.supports_tdls() {
        return Err(EOPNOTSUPP);
    }
    let config = peer_config(&attrs, mac, aid, mask & !STA_FLAG_AUTHORIZED, set, true)?;
    iface.tdls(Request::AddPeer(alloc::boxed::Box::new(config)))?;
    Ok(Vec::new())
}

/// `nl80211_set_station` for a non-AP peer of a station interface:
/// `cfg80211_check_station_change` with statype TDLS_PEER_SETUP (an
/// active peer refuses any change in the driver).
pub(super) fn set_station(
    iface: &dyn crate::WirelessNetIface,
    attrs: &[(u16, &[u8])],
    mac: [u8; 6],
) -> Result<Vec<GenlReply>, i32> {
    let (mask, set) = station_flags(attrs)?;
    if attr(attrs, 18).is_some() || set & STA_FLAG_TDLS_PEER == 0 {
        // listen interval, or a TDLS statype without the TDLS flag.
        return Err(EINVAL);
    }
    let mask = mask & !STA_FLAG_TDLS_PEER;
    if mask & !(STA_FLAG_AUTHORIZED | STA_FLAG_WME) != 0 {
        return Err(EINVAL);
    }
    let aid = u16_attr(attrs, 181)?.or(u16_attr(attrs, 16)?).unwrap_or(0);
    if aid > 2007 {
        return Err(EINVAL);
    }
    let config = peer_config(attrs, mac, aid, mask, set & mask, false)?;
    iface.tdls(Request::ChangePeer(alloc::boxed::Box::new(config)))?;
    Ok(Vec::new())
}

/// `cfg80211_tdls_oper_request`: NL80211_CMD_TDLS_OPER with WIPHY,
/// IFINDEX, the operation, the peer and a non-zero reason, on `mlme`.
pub fn notify_tdls_oper_request(name: &str, peer: [u8; 6], oper: Oper, reason: u16) {
    let Some(ifindex) = narf_net::netlink_route::ifindex_for_name(name) else {
        return;
    };
    let Some(net) = narf_net::iface::lookup(name) else {
        return;
    };
    let Some(wiphy) = super::super::wiphy_for_name(name) else {
        return;
    };
    let mut attrs = Vec::new();
    push_attr(&mut attrs, 1, &wiphy.to_ne_bytes());
    push_attr(&mut attrs, 3, &ifindex.to_ne_bytes());
    push_attr(&mut attrs, 138, &[oper as u8]);
    push_attr(&mut attrs, 6, &peer);
    if reason > 0 {
        push_attr(&mut attrs, 54, &reason.to_ne_bytes());
    }
    publish_event(
        NL80211_FAMILY_ID,
        19,
        net.net_ns_id,
        GenlReply {
            command: TDLS_OPER,
            attrs,
        },
    );
}

#[cfg(any(test, feature = "kernel-test"))]
pub(super) fn set_station_for_test(
    iface: &dyn crate::WirelessNetIface,
    attrs: &[(u16, &[u8])],
    mac: [u8; 6],
) -> Result<Vec<GenlReply>, i32> {
    set_station(iface, attrs, mac)
}
