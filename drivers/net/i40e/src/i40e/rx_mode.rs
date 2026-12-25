// SPDX-License-Identifier: GPL-2.0-only
// Copyright(c) 2013 - 2021 Intel Corporation.
// Linux sources for portions of this file:
// - drivers/net/ethernet/intel/i40e/i40e_main.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/ethernet/intel/i40e/i40e_main.c
//   Original authors: Intel Corporation
// - drivers/net/ethernet/intel/i40e/i40e_common.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/ethernet/intel/i40e/i40e_common.c
//   Original authors: Intel Corporation
// Modified for NARF. Attribution updated 2026-12-24.

//! What the main VSI receives beside its own address and broadcast.
//!
//! As in Linux, a new receive mode is only noted (`i40e_set_rx_mode`), and
//! [`Hardware::sync_filters`] (`i40e_sync_vsi_filters`) tells the firmware what
//! changed since the last time. That happens at once if it can; if the Admin
//! Queue is in use, a command fails or the PF is being rebuilt, the admin pump
//! does it later (`i40e_sync_filters_subtask`).

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use super::vsi::{
    encode_macvlan_element, BROADCAST_MAC, MACVLAN_ADD_IGNORE_VLAN, MACVLAN_ADD_PERFECT_MATCH,
    MACVLAN_ADD_USE_SHARED_MAC, MACVLAN_CMD_SEID_VALID, MACVLAN_ELEMENT_BYTES,
    MACVLAN_MM_ERR_NO_RES,
};
use super::{AqOpcode, Hardware, I40eError, AQ_BUF_BYTES};

/// The receive mode the stack asks for (`dev->flags`, `dev->uc`, `dev->mc`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RxMode {
    /// `IFF_PROMISC`.
    pub promiscuous: bool,
    /// `IFF_ALLMULTI`.
    pub all_multicast: bool,
    /// The unicast addresses and groups.
    pub addresses: Vec<[u8; 6]>,
}

/// What the firmware was told of it. It forgets everything with a reset.
#[derive(Debug, Default)]
pub(super) struct Synced {
    /// The addresses a filter was asked for, and whether there is one
    /// (`I40E_FILTER_ACTIVE`, else `I40E_FILTER_FAILED`).
    filters: BTreeMap<[u8; 6], bool>,
    unicast_promiscuous: bool,
    multicast_promiscuous: bool,
    /// `__I40E_VSI_OVERFLOW_PROMISC`: an address got no filter, so every frame
    /// is taken until fewer than `threshold` filters are left.
    overflow: bool,
    threshold: usize,
}

/// `I40E_AQC_SET_VSI_PROMISC_*`.
const PROMISC_UNICAST: u16 = 0x01;
const PROMISC_MULTICAST: u16 = 0x02;
const PROMISC_RX_ONLY: u16 = 0x8000;
/// `I40E_AQC_MACVLAN_DEL_PERFECT_MATCH` and `_IGNORE_VLAN`.
const MACVLAN_DEL_PERFECT_MATCH: u8 = 0x01;
const MACVLAN_DEL_IGNORE_VLAN: u8 = 0x08;
/// `match_method` in an element of `add_macvlan`.
const MATCH_METHOD: usize = 12;
/// How many addresses fit into the buffer of one command.
const BATCH: usize = AQ_BUF_BYTES / MACVLAN_ELEMENT_BYTES;

impl Hardware {
    /// The parameters of `add_macvlan` and `remove_macvlan` for `count`
    /// elements (`struct i40e_aqc_macvlan`).
    fn macvlan_params(&self, count: usize) -> [u8; 16] {
        let mut params = [0u8; 16];
        params[0..2].copy_from_slice(&(count as u16).to_le_bytes());
        params[2..4].copy_from_slice(&(self.vsi_seid | MACVLAN_CMD_SEID_VALID).to_le_bytes());
        params
    }

    /// `i40e_aqc_add_filters` for at most [`BATCH`] addresses: whether each has
    /// a filter now. "We don't need to check the firmware return status
    /// because we pre-set the filter status".
    fn aq_add_filters(&self, addrs: &[[u8; 6]]) -> Result<Vec<bool>, I40eError> {
        let mut elements = Vec::with_capacity(addrs.len() * MACVLAN_ELEMENT_BYTES);
        for addr in addrs {
            let mut flags = MACVLAN_ADD_PERFECT_MATCH | MACVLAN_ADD_IGNORE_VLAN;
            if addr[0] & 1 != 0 {
                // `i40e_prepare_add_macvlan`.
                flags |= MACVLAN_ADD_USE_SHARED_MAC;
            }
            let mut element = encode_macvlan_element(*addr, flags, 0);
            element[MATCH_METHOD] = MACVLAN_MM_ERR_NO_RES;
            elements.extend_from_slice(&element);
        }
        let (answer, _) = self.aq_exchange(
            AqOpcode::AddMacvlan,
            self.macvlan_params(addrs.len()),
            Some(&elements),
            elements.len() as u16,
        )?;
        let active = |i: usize| {
            let method = answer.get(i * MACVLAN_ELEMENT_BYTES + MATCH_METHOD);
            method.is_some_and(|method| *method != MACVLAN_MM_ERR_NO_RES)
        };
        Ok((0..addrs.len()).map(active).collect())
    }

    /// `i40e_aqc_del_filters` for at most [`BATCH`] addresses. What the
    /// firmware says about it is of no use: the filters are gone.
    fn aq_remove_filters(&self, addrs: &[[u8; 6]]) -> Result<(), I40eError> {
        let mut elements = Vec::with_capacity(addrs.len() * MACVLAN_ELEMENT_BYTES);
        for addr in addrs {
            let mut element = [0u8; MACVLAN_ELEMENT_BYTES];
            element[0..6].copy_from_slice(addr);
            element[8] = MACVLAN_DEL_PERFECT_MATCH | MACVLAN_DEL_IGNORE_VLAN;
            elements.extend_from_slice(&element);
        }
        self.aq_exchange(
            AqOpcode::RemoveMacvlan,
            self.macvlan_params(addrs.len()),
            Some(&elements),
            elements.len() as u16,
        )?;
        Ok(())
    }

    /// `set_vsi_promiscuous_modes` (0x0254): set the bits of `valid` to those
    /// in `flags`.
    fn aq_set_promiscuous_modes(&self, flags: u16, valid: u16) -> Result<(), I40eError> {
        let mut params = [0u8; 16];
        params[0..2].copy_from_slice(&flags.to_le_bytes());
        params[2..4].copy_from_slice(&valid.to_le_bytes());
        params[4..6].copy_from_slice(&self.vsi_seid.to_le_bytes());
        self.aq_send(AqOpcode::SetVsiPromiscuousModes, params, None, 0)?;
        Ok(())
    }

    /// `i40e_aq_set_vsi_unicast_promiscuous` with `rx_only_promisc`: what this
    /// host sends is not looped back.
    fn aq_set_unicast_promiscuous(&self, on: bool) -> Result<(), I40eError> {
        let mut valid = PROMISC_UNICAST;
        // `i40e_is_aq_api_ver_ge(hw, 1, 5)`.
        if (self.fw.api_major, self.fw.api_minor) >= (1, 5) {
            valid |= PROMISC_RX_ONLY;
        }
        self.aq_set_promiscuous_modes(if on { valid } else { 0 }, valid)
    }

    /// `i40e_aq_set_vsi_multicast_promiscuous`.
    fn aq_set_multicast_promiscuous(&self, on: bool) -> Result<(), I40eError> {
        let flags = if on { PROMISC_MULTICAST } else { 0 };
        self.aq_set_promiscuous_modes(flags, PROMISC_MULTICAST)
    }

    /// `i40e_sync_vsi_filters`: make the main VSI receive what `mode` says. One
    /// caller at a time. After an error it is to be called again, and goes on
    /// where it stopped.
    pub(super) fn sync_filters(&self, mode: &RxMode) -> Result<(), I40eError> {
        let mut synced = core::mem::take(&mut *self.synced.lock());
        let result = self.sync_filters_from(&mut synced, mode);
        *self.synced.lock() = synced;
        result
    }

    fn sync_filters_from(&self, synced: &mut Synced, mode: &RxMode) -> Result<(), I40eError> {
        // `i40e_addr_unsync`: the device's own address stays whatever the
        // lists say. Bring-up set its filter and that of broadcast.
        let mut wanted: Vec<[u8; 6]> = mode.addresses.clone();
        wanted.retain(|addr| *addr != self.mac && *addr != BROADCAST_MAC);
        wanted.sort_unstable();
        wanted.dedup();

        // "This one never got added by the FW. Just remove it."
        synced
            .filters
            .retain(|addr, active| *active || wanted.binary_search(addr).is_ok());
        let gone: Vec<[u8; 6]> = synced
            .filters
            .keys()
            .filter(|addr| wanted.binary_search(addr).is_err())
            .copied()
            .collect();
        for batch in gone.chunks(BATCH) {
            self.aq_remove_filters(batch)?;
            for addr in batch {
                synced.filters.remove(addr);
            }
        }
        wanted.retain(|addr| !synced.filters.contains_key(addr));
        for batch in wanted.chunks(BATCH) {
            for (addr, active) in batch.iter().zip(self.aq_add_filters(batch)?) {
                synced.filters.insert(*addr, active);
                synced.overflow |= !active;
            }
        }

        // The filters of the own address and of broadcast count too.
        let active = 2 + synced.filters.values().filter(|active| **active).count();
        let failed = synced.filters.values().any(|active| !active);
        if synced.overflow && !failed && active < synced.threshold {
            synced.overflow = false;
            synced.threshold = 0;
        } else if synced.overflow && synced.threshold == 0 {
            synced.threshold = active * 3 / 4;
        }

        // `i40e_set_promiscuous` for a PF without a VEB. Linux ends multicast
        // promiscuity there even while IFF_ALLMULTI is set; here it stays.
        let promiscuous = mode.promiscuous || synced.overflow;
        if promiscuous != synced.unicast_promiscuous {
            self.aq_set_unicast_promiscuous(promiscuous)?;
            synced.unicast_promiscuous = promiscuous;
        }
        let multicast = promiscuous || mode.all_multicast;
        if multicast != synced.multicast_promiscuous {
            self.aq_set_multicast_promiscuous(multicast)?;
            synced.multicast_promiscuous = multicast;
        }
        Ok(())
    }
}
