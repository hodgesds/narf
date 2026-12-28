// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `MACVLAN_MODE_SOURCE`: a device gets the frames of the senders on its list,
//! whomever they are for (`macvlan_forward_source`).

use alloc::vec::Vec;

use super::port::{count_rx, mac_at, Mac, Port, PortState, Skb};
use super::{Data, EINVAL, MACVLAN_FLAG_NODST};
use crate::iface::{self, NetIfaceSnapshot};
use crate::raw_sock::{eth_skb_pkt_type, PACKET_HOST};

/// `enum macvlan_macaddr_mode` (`IFLA_MACVLAN_MACADDR_MODE`).
pub const MACVLAN_MACADDR_ADD: u32 = 0;
pub const MACVLAN_MACADDR_DEL: u32 = 1;
pub const MACVLAN_MACADDR_FLUSH: u32 = 2;
pub const MACVLAN_MACADDR_SET: u32 = 3;

impl PortState {
    /// `macvlan_hash_add_source`.
    fn add_source(&mut self, id: u64, addr: Mac) {
        let owners = self.sources.entry(addr).or_default();
        if !owners.contains(&id) {
            owners.push(id);
        }
    }

    /// `macvlan_flush_sources` for device `id`.
    pub(super) fn flush_sources(&mut self, id: u64) {
        self.sources.retain(|_, owners| {
            owners.retain(|owner| *owner != id);
            !owners.is_empty()
        });
    }

    /// The senders on the list of device `id`.
    pub(super) fn sources_of(&self, id: u64) -> Vec<Mac> {
        let mine = self.sources.iter().filter(|(_, ids)| ids.contains(&id));
        mine.map(|(addr, _)| *addr).collect()
    }

    /// `macvlan_changelink_sources` for device `id`: `EINVAL` where `mode` needs
    /// an address and there is none.
    pub(super) fn change_sources(&mut self, id: u64, mode: u32, data: &Data) -> Result<(), i32> {
        match mode {
            MACVLAN_MACADDR_ADD => self.add_source(id, data.macaddr.ok_or(EINVAL)?),
            MACVLAN_MACADDR_DEL => {
                let addr = data.macaddr.ok_or(EINVAL)?;
                if let Some(owners) = self.sources.get_mut(&addr) {
                    owners.retain(|owner| *owner != id);
                    if owners.is_empty() {
                        self.sources.remove(&addr);
                    }
                }
            }
            MACVLAN_MACADDR_FLUSH => self.flush_sources(id),
            MACVLAN_MACADDR_SET => {
                self.flush_sources(id);
                for addr in data.macaddr.iter().chain(&data.macaddr_data) {
                    self.add_source(id, *addr);
                }
            }
            _ => return Err(EINVAL),
        }
        Ok(())
    }
}

impl Port {
    /// `macvlan_forward_source`: every source device that has the sender of the
    /// frame, which `lower` received, on its list gets it. `true` when one of
    /// them wants nobody else to (`MACVLAN_FLAG_NODST`).
    pub(super) fn forward_source(&self, lower: &NetIfaceSnapshot, skb: &Skb<'_>) -> bool {
        let mut consume = false;
        let mut targets = Vec::new();
        {
            let state = self.state.lock();
            let Some(owners) = state.sources.get(&mac_at(skb.frame, 6)) else {
                return false;
            };
            for vlan in owners.iter().filter_map(|id| state.vlan(*id)) {
                consume |= vlan.flags & MACVLAN_FLAG_NODST != 0;
                if vlan.up {
                    targets.push((vlan.uid, alloc::sync::Arc::clone(&vlan.name), vlan.mac));
                }
            }
        }
        // `macvlan_forward_source_one`: the frame stays what it is to the lower
        // device, unless it is for this one.
        let there = eth_skb_pkt_type(skb.frame, lower.mac, lower.hatype());
        for (uid, name, mac) in targets {
            let own = mac_at(skb.frame, 0) == mac;
            let pkt_type = if own { PACKET_HOST } else { there };
            let dev = iface::lookup_uid(uid);
            let success = dev.is_some_and(|dev| skb.netif_rx(&dev, pkt_type));
            count_rx(&name, skb.frame.len(), success, false);
        }
        consume
    }
}
