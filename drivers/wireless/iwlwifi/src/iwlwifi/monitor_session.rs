// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
//! Retained MLD-API monitor MAC/link/PHY/station owner (Sc/Bz MLD and the
//! API89 mvm MLD-API consumer). Linux mld/mac80211.c
//! (`iwl_mld_mac80211_add_interface` → `iwl_mld_add_vif`,
//! `iwl_mld_assign_vif_chanctx` → link activation + `iwl_mld_add_mon_sta`)
//! and mvm/mld-mac80211.c (`iwl_mvm_mld_mac_ctxt_cmd_listener`,
//! `iwl_mvm_mld_add_snif_sta`). Teardown is the device's ordinary bounded
//! transport stop, as for the retained AP owner.
use super::{
    monitor_rx::{Capture, Decoder, Layout},
    monitor_wire::{self, Plan},
    runtime::Hardware,
    station_api,
};

/// The firmware command consumers this owner drives: MAC_CONFIG,
/// LINK_CONFIG and PHY_CONTEXT at the versions the retained AP/station
/// owners already speak, DQA queue allocation v3 and a rate format the
/// receive decoder understands.
pub(super) fn supported(hw: &Hardware) -> bool {
    let tuple: &[(u8, u8, u8)] = if hw.is_mvm89() {
        &[(3, 8, 2), (3, 9, 2), (1, 8, 4)]
    } else if hw.uses_mld_station_protocol() {
        &[(3, 8, 3), (3, 9, 8), (1, 8, 6)]
    } else {
        return false;
    };
    tuple
        .iter()
        .all(|&(group, command, version)| hw.command_version(group, command) == Some(version))
        && hw.command_version(5, 0x17) == Some(3)
        && super::sc_he::rates_version(hw).is_some()
}

/// The live listener. Its station queue (`mon_sta.queue_id`) is retired
/// with the transport; no injection producer exists (see spec §3.110).
pub(super) struct Session {
    pub capture: Capture,
}

impl Session {
    /// MAC (LISTENER) → link → PHY → link activation → monitor station →
    /// its queue, each with its firmware receipt. A failure leaves the
    /// caller's ordinary transport stop to retire partial contexts.
    pub async fn start(hw: &mut Hardware, plan: Plan, own: [u8; 6]) -> Result<Self, &'static str> {
        if !supported(hw) {
            return Err("native monitor command consumer unsupported");
        }
        let rates = super::sc_he::rates_version(hw).ok_or("monitor rate format unknown")?;
        let mld = hw.uses_mld_station_protocol();
        let capture = Capture::new(
            if mld { Decoder::Mld } else { Decoder::Mvm },
            Layout::V3,
            rates,
            hw.band_in_rx_supported(),
        )
        .ok_or("monitor rate format unsupported")?;
        // A receive-only owner holds no emission program.
        hw.clear_rf_policy();
        hw.source_fence()?.invoke(|| Ok(()))?;
        hw.prepare_receive_queues().await?;
        let eht = mld && hw.eht_supported();
        // Replace the ordinary inactive default, never relabel a station.
        command(
            hw,
            3,
            9,
            &station_api::link(3, own, false, plan.primary.number, 0, 1),
        )
        .await?;
        command(hw, 3, 8, &station_api::mac(3, own, None)).await?;
        command(hw, 3, 8, &monitor_wire::mac(1, own, mld, eht)).await?;
        command(
            hw,
            3,
            9,
            &station_api::link_channel(1, own, false, plan.primary, 0, 1),
        )
        .await?;
        hw.ap_phy(&plan.phy(1)).await?;
        command(
            hw,
            3,
            9,
            &station_api::link_channel(2, own, true, plan.primary, 0, 1),
        )
        .await?;
        hw.ap_peer(&monitor_wire::station(0)).await?;
        hw.allocate_tx(0, monitor_wire::TID).await?;
        hw.source_fence()?.invoke(|| Ok(()))?;
        Ok(Self { capture })
    }
}

async fn command(hw: &mut Hardware, group: u8, id: u8, body: &[u8]) -> Result<(), &'static str> {
    let receipt = hw.command(group, id, body).await?;
    if !receipt.payload.is_empty() {
        return Err("monitor native context receipt payload unexpected");
    }
    Ok(())
}
