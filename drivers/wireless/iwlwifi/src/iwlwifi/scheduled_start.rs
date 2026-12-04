// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! The Gen3 (UMAC) scheduled-scan firmware owner's shared steps, for the
//! built-in device (`sc_scheduled.rs`, `mld_net_detect.rs`) and the
//! loadable module (`module/scheduled.rs`): channel and address selection,
//! the firmware start (`iwl_mvm_sched_scan_start` / `iwl_mld_sched_scan_start`),
//! the notification pass, and the abort (`iwl_umac_scan_stop`).
#[cfg(feature = "module")]
use crate::iwlwifi::module::kernel::*;

use super::connection::Beacon;
use super::native_band::{Band, Channel};
use super::runtime::Hardware;
use super::scheduled_wire as wire;
use super::{ht_vht, mld_policy, station_api};
use alloc::vec::Vec;
use narf_wireless::{BssInfo, SchedScanRequest};

/// The scan channels of a scheduled request: its frequencies, else every
/// NVM channel; non-PSC 6 GHz entries are removed as Linux does.
pub(super) fn channels(
    nvm: &[u8],
    six: &[Channel],
    request: &SchedScanRequest,
) -> Result<Vec<Channel>, i32> {
    let supported: Vec<_> = nvm
        .iter()
        .filter_map(|&ch| Channel::legacy(ch))
        .chain(six.iter().copied())
        .collect();
    let mut channels = if request.frequencies_mhz.is_empty() {
        supported.clone()
    } else {
        let mut channels = Vec::new();
        for &frequency in &request.frequencies_mhz {
            let channel = supported
                .iter()
                .copied()
                .find(|ch| ch.frequency() == frequency)
                .ok_or(22)?;
            if !channels.contains(&channel) {
                channels.push(channel);
            }
        }
        channels
    };
    // Linux removes non-PSC6GHz from periodic scans and transmits no
    // probes on the surviving6GHz entries. Geometry grants no RF right.
    channels.retain(|ch| ch.band != Band::Six || ch.number % 16 == 5);
    if channels.is_empty() {
        return Err(22);
    }
    Ok(channels)
}

/// The probe source address: the request's random address under its mask
/// (`get_random_mask_addr`), else the station's.
pub(super) fn address(own: [u8; 6], request: &SchedScanRequest) -> Result<[u8; 6], i32> {
    let Some(random) = &request.random_mac else {
        return Ok(own);
    };
    let mut bytes = [0; 6];
    narf_crypto::try_fill_random_bytes(&mut bytes).map_err(|_| 5)?;
    bytes[0] = (bytes[0] | 2) & !1;
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = (*byte & !random.mask[i]) | (random.addr[i] & random.mask[i]);
    }
    if bytes[0] & 1 != 0 || bytes == [0; 6] {
        return Err(22);
    }
    Ok(bytes)
}

/// The firmware start of a scheduled scan, also the WoWLAN net-detect scan
/// (`iwl_mvm_sched_scan_start` / `iwl_mld_sched_scan_start` with
/// `IWL_*_SCAN_NETDETECT`: the same commands): the RF policy, MCC and probe
/// power for directed probes, then SCAN_OFFLOAD_UPDATE_PROFILES and
/// SCAN_REQ_UMAC. `home` is the serving link of an associated MLD station
/// with the RF authority that also admits the scan.
#[allow(clippy::too_many_arguments)]
pub(super) async fn firmware_start(
    hw: &mut Hardware,
    policy: &mld_policy::Source,
    local_phy: ht_vht::Local,
    channels: &[Channel],
    request: &SchedScanRequest,
    local: [u8; 6],
    profile: &[u8],
    version: u8,
    home: Option<(&mld_policy::Program, mld_policy::Authority)>,
) -> Result<(), &'static str> {
    let associated = home.is_some();
    let home = match home {
        Some((program, authority)) => {
            hw.install_rf_policy(authority)?;
            Some(program)
        }
        None => {
            hw.clear_rf_policy();
            None
        }
    };
    let mut permitted = alloc::vec![false;channels.len()];
    let mut phy = local_phy;
    if !request.probe_ssids.is_empty() {
        if let Ok(domain) = policy.snapshot() {
            if !associated {
                hw.install_rf_policy(mld_policy::Authority::Transaction(
                    policy.transaction(&domain)?,
                ))?;
            }
            let mcc = super::connection::regulatory_channels_in_domain(hw, &domain).await?;
            if let Some(home) = home {
                // A correlated response updates current facts for every
                // old home capture, preserving its original geometry.
                home.refresh_mcc(&domain, mcc.clone())?;
            }
            let powers: Vec<_> = channels
                .iter()
                .map(|&channel| {
                    if channel.band == Band::Six {
                        None
                    } else {
                        super::connection::channel_power(
                            &domain,
                            channel.number,
                            &mcc.channels,
                            true,
                        )
                    }
                })
                .collect();
            if let Some(power) = powers.iter().flatten().min() {
                // SET_DEVICE is a lasting additional global bound.
                // Never loosen the existing serving-link ceiling.
                let power = home.map_or(*power, |home| (*power).min(home.power()));
                hw.ensure_platform_power().await?;
                let mut body = station_api::tx_power(
                    hw.version(1, 0x9f)
                        .ok_or("scheduled TX power version absent")?
                        .0,
                    power,
                )?;
                body[0] = 1;
                let receipt = hw.command(1, 0x9f, &body).await?;
                if !receipt.payload.is_empty() {
                    return Err("scheduled global power receipt ambiguous");
                }
            }
            permitted = powers.iter().map(Option::is_some).collect();
            phy.he &= mcc.he_allowed;
        }
    }
    let mut body = wire::request_channels(version, channels, &permitted, local, phy, request)?;
    if associated {
        // scan.h GENERAL_PARAMS_API_VER_12: link0 is our actual
        // single serving link; WILD timing for the current low-load
        // owner, with no additional host PHY or channel switch.
        body[11] = 0;
        body[20..24].copy_from_slice(&120u32.to_le_bytes());
        body[28..32].copy_from_slice(&30u32.to_le_bytes());
    }
    discard_notifications(hw, associated);
    // Linux MLD sends this fixed API3 layout. The narrow ID is
    // normalized to LONG_GROUP by the HostCommand owner; actual
    // Sc metadata reports command3 in that normalized group.
    hw.command(0, 0x6e, profile).await?;
    hw.command(1, 0xd, &body).await?;
    Ok(())
}

/// What one notification pass of a running scheduled scan found.
#[derive(Default)]
pub(super) struct Pass {
    /// SCAN_COMPLETE_UMAC of the scheduled UID: firmware ended it.
    pub stopped: bool,
    /// A match (SCAN_MATCH_FOUND / a wildcard iteration): publish.
    pub publish: bool,
    /// A malformed scan notification: the transport needs a repair.
    pub malformed: bool,
    /// The queue prefix inspected (an associated station keeps the rest).
    pub inspected: usize,
}

/// One pass over the queued notifications (`scheduled_step_with_budget`):
/// scan notifications are consumed, default-queue MPDUs are copied as
/// beacons/results, and an idle owner drops everything else.
pub(super) fn drain(
    hw: &mut Hardware,
    associated: bool,
    channels: &[Channel],
    request: &SchedScanRequest,
    beacons: &mut Vec<Beacon>,
    results: &mut Vec<(BssInfo, Vec<u8>)>,
) -> Pass {
    let mut pass = Pass::default();
    let mut index = 0;
    for _ in 0..64 {
        let Some(packet) = hw.notifications.get(index) else {
            break;
        };
        let consumed =
            packet.header.group_id == 0 && matches!(packet.header.cmd, 0xf | 0xb2 | 0xb5 | 0xd9);
        let copy =
            packet.header.group_id == 0 && packet.header.cmd == 0xc1 && packet.receive_queue == 0;
        if !consumed && !copy {
            if associated {
                index += 1;
            } else {
                hw.notifications.remove(index);
            }
            continue;
        }
        if copy {
            // Parse only scan facts from the borrowed fallback MPDU. Data
            // packets incur no duplicate allocation or owner replacement.
            let copied = wire::copied_bss_channels(
                packet,
                false,
                hw.band_in_rx_supported(),
                channels,
                request,
            );
            if associated {
                index += 1;
            } else {
                hw.notifications.remove(index);
            }
            if let Some((beacon, bss)) = copied {
                if let Some(old) = beacons.iter_mut().find(|old| {
                    old.bssid == beacon.bssid
                        && old.band == beacon.band
                        && old.channel == beacon.channel
                }) {
                    old.update(beacon.clone());
                } else if beacons.len() < 256 {
                    beacons.push(beacon.clone());
                }
                let entry = (bss, beacon.information_elements);
                if let Some(old) = results.iter_mut().find(|old| {
                    old.0.bssid == entry.0.bssid && old.0.frequency_mhz == entry.0.frequency_mhz
                }) {
                    *old = entry;
                } else if results.len() < 256 {
                    results.push(entry);
                }
            }
            continue;
        }
        let packet = hw.notifications.remove(index).unwrap();
        match packet.header.cmd {
            0xf => match wire::complete(&packet.payload) {
                Ok(Some(_)) => pass.stopped = true,
                Ok(None) => {}
                Err(_) => {
                    pass.malformed = true;
                    break;
                }
            },
            0xb5 => {
                if packet.payload.len() < 16 {
                    pass.malformed = true;
                    break;
                }
                if packet.payload[..4] == wire::UID.to_le_bytes()
                    && request.matches.first().is_none_or(|m| m.ssid.is_empty())
                {
                    pass.publish = true;
                }
            }
            0xd9 => pass.publish = true,
            _ => {}
        }
    }
    pass.inspected = index;
    pass
}

/// SCAN_ABORT_UMAC of the scheduled slot and its terminal UID
/// (`iwl_umac_scan_stop`), as `iwl_mvm_scan_stop(SCHED | NETDETECT)`.
pub(super) async fn abort(hw: &mut Hardware, associated: bool) -> Result<(), &'static str> {
    let mut abort = [0; 8];
    abort[..4].copy_from_slice(&wire::UID.to_le_bytes());
    let reply = hw.command(1, 0xe, &abort).await?;
    if !wire::aborted_reply(&reply.payload)? {
        let deadline = narf_time::Deadline::after_ms(2000);
        loop {
            let activity = hw.activity();
            hw.poll()?;
            if let Some(index) = hw.notifications.iter().position(|p| {
                p.header.group_id == 0
                    && p.header.cmd == 0xf
                    && p.payload.get(..4) == Some(wire::UID.to_le_bytes().as_slice())
            }) {
                wire::complete(&hw.notifications.remove(index).unwrap().payload)?;
                break;
            }
            if deadline.expired() {
                return Err("scheduled abort terminal UID timed out");
            }
            activity.await;
        }
    }
    discard_notifications(hw, associated);
    Ok(())
}

pub(super) fn discard_notifications(hw: &mut Hardware, associated: bool) {
    hw.notifications.retain(|p| {
        !(p.header.group_id == 0
            && (matches!(p.header.cmd, 0xf | 0xb2 | 0xb5 | 0xd9)
                || !associated && p.header.cmd == 0xc1))
    });
}
