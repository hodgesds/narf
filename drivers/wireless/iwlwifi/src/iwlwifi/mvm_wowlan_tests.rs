// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

//! Gen2/API77 WoWLAN: an associated native station enters D3 through the
//! exact `mvm_d3` command sequence, the fixture firmware answers resume with
//! WOWLAN_INFO/WAKE_PKT/D3_END notifications, and the same publication
//! either keeps its association and counters or restarts like Linux.
use super::*;
use crate::iwlwifi::mvm_d3;

fn wake_config() -> narf_wireless::WowlanConfig {
    narf_wireless::WowlanConfig {
        disconnect: true,
        magic_packet: true,
        ..narf_wireless::WowlanConfig::default()
    }
}

/// `struct iwl_wowlan_info_notif_v1` with `reasons`, a raised TID1 PTK
/// floor, and TID0 QoS sequence `last` (firmware's last-used value).
fn info(reasons: u32, ptk_tid1: u64, last: u16) -> Vec<u8> {
    let mut b = vec![0; mvm_d3::INFO_V1_LEN];
    b[44 + 8..44 + 16].copy_from_slice(&ptk_tid1.to_le_bytes());
    b[44 + 196..44 + 200].copy_from_slice(&[0xff; 4]);
    b[580..582].copy_from_slice(&last.to_le_bytes());
    b[596..600].copy_from_slice(&reasons.to_le_bytes());
    b
}

fn resume_notifications(h: &Harness, info_body: &[u8], packet: Option<&[u8]>, reset: bool) {
    let mut actor = h.actor.lock();
    actor.inject(0xfd, 0xb, 0x8000, info_body);
    if let Some(packet) = packet {
        let mut body = (packet.len() as u32).to_le_bytes().to_vec();
        body.extend_from_slice(&[0; 4]);
        body.extend_from_slice(packet);
        actor.inject(0xfc, 0xb, 0x8000, &body);
    }
    actor.inject(0xfe, 0xb, 0x8000, &u32::from(reset).to_le_bytes());
}

fn d3_commands(h: &Harness, start: usize) -> Vec<u8> {
    h.actor.lock().commands[start..]
        .iter()
        .filter(|(g, c, _)| *g == 1 && matches!(c, 0xe0..=0xe4 | 0xd3 | 0xd4))
        .map(|(_, c, _)| *c)
        .collect()
}

/// The harness image: KEK/KCK v4, no BTM capability.
const HARNESS_D3: mvm_d3::D3Api = mvm_d3::D3Api {
    btm: false,
    rekey: true,
    nd_profiles: 8,
};

fn next_sequence(h: &Harness) -> u16 {
    let state = h.device.state.try_lock().unwrap();
    state.owner.as_ref().unwrap().model_wowlan_sequence()
}

fn smoke_mvm_gen2_wowlan_magic_wake_keeps_association_and_counters() -> TestResult {
    check(|| {
        let h = Harness::new(true)?;
        // max_nd_match_sets follows this image's SCAN_OFFLOAD_UPDATE_PROFILES
        // version (iwl_umac_scan_get_max_profiles: 8 at v3+, else 11), which
        // mvm_d3_tests pins; every other advertised field must match exactly.
        let nd_profiles = h
            .device
            .wowlan_support()
            .map_or(HARNESS_D3.nd_profiles, |s| s.net_detect_max_match_sets);
        let expected = mvm_d3::D3Api {
            nd_profiles,
            ..HARNESS_D3
        };
        if !matches!(nd_profiles, 8 | 11)
            || h.device.wowlan_support() != Some(mvm_d3::support(&expected))
        {
            return Err("admitted API77 image did not advertise WoWLAN");
        }
        h.join()?;
        h.device
            .set_wowlan(Some(wake_config()))
            .map_err(|_| "WoWLAN configuration refused")?;
        let start = h.actor.lock().commands.len();
        let sequence = next_sequence(&h);
        run(h.device.system_suspend())??;
        // Linux order: RSC/TSC, KEK/KCK, configuration, (patterns),
        // offload, D3 last.
        if d3_commands(&h, start) != [0xe2, 0xe4, 0xe1, 0xd4, 0xd3]
            || !h.device.wowlan_d3.load(Ordering::Acquire)
            || !h.device.suspended.load(Ordering::Acquire)
            || h.device.terminal.load(Ordering::Acquire)
            || h.device.link_up()
            || h.device.connected_bssid() != Some(AP)
        {
            return Err("associated suspend did not hand the station to D3");
        }
        if run(h.device.associate(h.request()))?.is_ok() {
            return Err("D3 owner accepted association");
        }
        let packet = [0xff; 102];
        resume_notifications(
            &h,
            &info(
                mvm_d3::reason::MAGIC_PACKET,
                1000,
                (sequence << 4).wrapping_sub(0x10),
            ),
            Some(&packet),
            false,
        );
        run(h.device.system_resume())??;
        let report = h.device.wowlan_wakeup().ok_or("wake report missing")?;
        if !report.magic_packet || report.disconnect || report.packet != packet {
            return Err("magic-packet wake report differs");
        }
        if h.device.suspended.load(Ordering::Acquire)
            || h.device.wowlan_d3.load(Ordering::Acquire)
            || !h.device.link_up()
            || next_sequence(&h) != sequence
        {
            return Err("kept connection did not reopen the same station");
        }
        {
            let state = h.device.state.try_lock().unwrap();
            if state.owner.as_ref().unwrap().model_pairwise_floor(1) != 1000 {
                return Err("firmware PTK RX counter was not restored");
            }
        }
        // The same RSNA keeps carrying traffic after D3.
        let lease = narf_net::dhcp::dhcp_acquire(h.device.name(), 0)
            .map_err(|_| "DHCP after WoWLAN resume")?;
        if !NETWORK.matches_lease(&lease) {
            return Err("WoWLAN resume leased wrong address");
        }
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/gen2/wowlan",
    smoke_mvm_gen2_wowlan_magic_wake_keeps_association_and_counters
);

fn smoke_mvm_gen2_wowlan_disconnect_wake_restarts_and_rejoins() -> TestResult {
    check(|| {
        let h = Harness::new(false)?;
        h.join()?;
        h.device
            .set_wowlan(Some(wake_config()))
            .map_err(|_| "WoWLAN configuration refused")?;
        run(h.device.system_suspend())??;
        // Open BSS: no RSC/TSC command is sent (`have_rsc` false).
        if !h.device.wowlan_d3.load(Ordering::Acquire) {
            return Err("open station did not enter D3");
        }
        resume_notifications(&h, &info(mvm_d3::reason::DEAUTH, 0, 0), None, false);
        run(h.device.system_resume())??;
        let report = h.device.wowlan_wakeup().ok_or("wake report missing")?;
        if !report.disconnect
            || h.device.suspended.load(Ordering::Acquire)
            || h.device.terminal.load(Ordering::Acquire)
            || h.device.link_up()
        {
            return Err("disconnect wake did not restart a disconnected station");
        }
        {
            let mut a = h.actor.lock();
            a.security.ap = ap(false)?;
            a.m1_sent = false;
            a.data_added = false;
            a.closing = false;
            a.server = DhcpServer::new(NETWORK);
        }
        h.join()?;
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/gen2/wowlan",
    smoke_mvm_gen2_wowlan_disconnect_wake_restarts_and_rejoins
);

fn smoke_mvm_gen2_wowlan_reset_required_or_idle_uses_ordinary_paths() -> TestResult {
    check(|| {
        // Idle with WoWLAN configured: `__iwl_mvm_suspend` returns 1 and the
        // ordinary stop runs.
        let h = Harness::new(false)?;
        h.device
            .set_wowlan(Some(wake_config()))
            .map_err(|_| "WoWLAN configuration refused")?;
        let bad = narf_wireless::WowlanConfig {
            patterns: vec![narf_wireless::WowlanPattern {
                mask: vec![0xff; 2],
                pattern: vec![0; 16],
                offset: 1,
            }],
            ..narf_wireless::WowlanConfig::default()
        };
        if h.device.set_wowlan(Some(bad)).is_ok() || h.device.wowlan_config() != Some(wake_config())
        {
            return Err("unadvertised trigger replaced the retained configuration");
        }
        let start = h.actor.lock().commands.len();
        run(h.device.system_suspend())??;
        if h.device.wowlan_d3.load(Ordering::Acquire) || !d3_commands(&h, start).is_empty() {
            return Err("idle station entered D3");
        }
        run(h.device.system_resume())??;
        // Associated, but firmware requires a reset at D3 end.
        h.join()?;
        run(h.device.system_suspend())??;
        resume_notifications(
            &h,
            &info(mvm_d3::reason::MAGIC_PACKET, 0, 0),
            Some(&[1; 16]),
            true,
        );
        run(h.device.system_resume())??;
        if !h.device.wowlan_wakeup().is_some_and(|r| r.magic_packet)
            || h.device.suspended.load(Ordering::Acquire)
            || h.device.link_up()
        {
            return Err("D0I3 reset-required resume kept the association");
        }
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/gen2/wowlan",
    smoke_mvm_gen2_wowlan_reset_required_or_idle_uses_ordinary_paths
);

/// `struct iwl_wowlan_info_notif_v1` after firmware rekeyed in D3: gtk[0]
/// is key index 2 with `gtk`, the RSC map points index 2 at mcast_rsc[0]
/// (500 + TID) and index 1 at mcast_rsc[1]; `rekeys` rekeys up to `replay`.
fn rekeyed_info(reasons: u32, gtk: [u8; 16], rekeys: u32, replay: u64, last: u16) -> Vec<u8> {
    let mut b = info(reasons, 0, last);
    b[..16].copy_from_slice(&gtk);
    b[32] = 16;
    b[33] = 0x80 | 2;
    for tid in 0..8 {
        b[44 + 64 + tid * 8..44 + 72 + tid * 8].copy_from_slice(&(500 + tid as u64).to_le_bytes());
    }
    b[44 + 196..44 + 200].copy_from_slice(&[0xff, 1, 0, 0xff]);
    b[568..576].copy_from_slice(&replay.to_le_bytes());
    b[600..604].copy_from_slice(&rekeys.to_le_bytes());
    b
}

fn smoke_mvm_gen2_wowlan_rekey_offload_hands_ptk_and_adopts_firmware_gtk() -> TestResult {
    check(|| {
        let h = Harness::new(true)?;
        let support = h.device.wowlan_support().ok_or("WoWLAN unadvertised")?;
        if !support.gtk_rekey
            || !support.gtk_rekey_failure
            || !h.device.supports_gtk_rekey_offload()
            || !h.device.supports_ext_kek_kck()
        {
            return Err("KEK/KCK v4 image did not advertise GTK rekey offload");
        }
        h.join()?;
        let config = narf_wireless::WowlanConfig {
            gtk_rekey_failure: true,
            ..wake_config()
        };
        h.device
            .set_wowlan(Some(config))
            .map_err(|_| "GTK failure trigger refused")?;
        // An external supplicant's material never replaces the in-driver
        // PTK the driver itself negotiated.
        let external = narf_wireless::GtkRekeyMaterial::new(&[0xee; 16], &[0xdd; 16], [0; 8], None)
            .ok_or("material")?;
        h.device
            .set_gtk_rekey_material(external)
            .map_err(|_| "associated rekey data refused")?;
        let start = h.actor.lock().commands.len();
        let sequence = next_sequence(&h);
        let replay = {
            let state = h.device.state.try_lock().unwrap();
            state
                .owner
                .as_ref()
                .unwrap()
                .model_session_replay()
                .ok_or("in-driver session replay counter absent")?
        };
        run(h.device.system_suspend())??;
        {
            let actor = h.actor.lock();
            let (kck, kek) = actor.security.kck_kek().ok_or("authenticator PTK absent")?;
            let body = actor.commands[start..]
                .iter()
                .find(|(g, c, _)| *g == 1 && *c == 0xe4)
                .map(|(_, _, b)| b.clone())
                .ok_or("WOWLAN_KEK_KCK_MATERIAL absent")?;
            if body.len() != 96
                || body[..4] != [0; 4]
                || body[4..20] != *kck
                || body[20..36] != [0; 16]
                || body[36..52] != *kek
                || body[68..72] != [16, 0, 16, 0]
                || body[72..80] != replay.to_le_bytes()
                || body[80..84] != [2, 0, 0, 0]
                || body[84..88] != [2, 0, 0, 0]
                || body[88..96] != [0; 8]
            {
                return Err("KEK/KCK material differs from the in-driver PTK");
            }
            let configuration = actor.commands[start..]
                .iter()
                .find(|(g, c, _)| *g == 1 && *c == 0xe1)
                .map(|(_, _, b)| b.clone())
                .ok_or("WOWLAN_CONFIGURATION absent")?;
            if u32::from_le_bytes(configuration[..4].try_into().unwrap())
                & mvm_d3::filter::GTK_REKEY_FAIL
                == 0
            {
                return Err("GTK rekey failure trigger not programmed");
            }
        }
        let resumed_at = h.actor.lock().commands.len();
        resume_notifications(
            &h,
            &rekeyed_info(
                mvm_d3::reason::MAGIC_PACKET,
                [0x99; 16],
                1,
                replay + 3,
                (sequence << 4).wrapping_sub(0x10),
            ),
            Some(&[0xff; 102]),
            false,
        );
        run(h.device.system_resume())??;
        if !h.device.link_up() || h.device.suspended.load(Ordering::Acquire) {
            return Err("rekeyed wake did not keep the association");
        }
        // Firmware already holds the new key: no ADD_STA_KEY on resume.
        if h.actor.lock().commands[resumed_at..]
            .iter()
            .any(|(g, c, _)| *g == 1 && *c == 0x17)
        {
            return Err("resume reprogrammed a key firmware already holds");
        }
        let state = h.device.state.try_lock().unwrap();
        let owner = state.owner.as_ref().unwrap();
        if owner.model_group_key(2, 3) != Some((vec![0x99; 16], 503))
            || owner.model_session_replay() != Some(replay + 3)
        {
            return Err("firmware GTK or replay counter not adopted");
        }
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/gen2/wowlan",
    smoke_mvm_gen2_wowlan_rekey_offload_hands_ptk_and_adopts_firmware_gtk
);

fn smoke_mvm_gen2_wowlan_rekey_report_fails_closed_without_offload_or_on_reuse() -> TestResult {
    check(|| {
        // Open BSS: no material, so a reported rekey cannot be firmware's.
        let h = Harness::new(false)?;
        if h.device
            .set_gtk_rekey_material(
                narf_wireless::GtkRekeyMaterial::new(&[1; 16], &[2; 16], [0; 8], None).unwrap(),
            )
            .is_ok()
        {
            return Err("rekey data admitted while disconnected");
        }
        h.join()?;
        h.device
            .set_wowlan(Some(wake_config()))
            .map_err(|_| "WoWLAN configuration refused")?;
        let start = h.actor.lock().commands.len();
        run(h.device.system_suspend())??;
        if d3_commands(&h, start).contains(&0xe4) {
            return Err("open BSS handed rekey material");
        }
        resume_notifications(
            &h,
            &rekeyed_info(mvm_d3::reason::MAGIC_PACKET, [0x99; 16], 1, 9, 0),
            Some(&[0xff; 32]),
            false,
        );
        run(h.device.system_resume())??;
        if h.device.link_up() {
            return Err("unoffloaded rekey report kept the association");
        }
        // The harness is a singleton: release the open-BSS one first
        // (shadowing would keep it owned).
        drop(h);
        // Protected: firmware reports the current GTK again (-EALREADY) and
        // no new key; the association stays.
        let h = Harness::new(true)?;
        h.join()?;
        h.device
            .set_wowlan(Some(wake_config()))
            .map_err(|_| "WoWLAN configuration refused")?;
        let current = {
            let state = h.device.state.try_lock().unwrap();
            let owner = state.owner.as_ref().unwrap();
            (1..4)
                .find_map(|id| owner.model_group_key(id, 0).map(|(key, _)| (id, key)))
                .ok_or("installed GTK absent")?
        };
        run(h.device.system_suspend())??;
        let mut gtk = [0; 16];
        gtk.copy_from_slice(&current.1);
        let mut body = rekeyed_info(mvm_d3::reason::MAGIC_PACKET, gtk, 1, 50, 0);
        body[33] = 0x80 | current.0;
        let mut map = [0xff; 4];
        map[usize::from(current.0)] = 0;
        body[44 + 196..44 + 200].copy_from_slice(&map);
        resume_notifications(&h, &body, Some(&[0xff; 32]), false);
        run(h.device.system_resume())??;
        if !h.device.link_up() {
            return Err("an already-installed reported GTK dropped the association");
        }
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/gen2/wowlan",
    smoke_mvm_gen2_wowlan_rekey_report_fails_closed_without_offload_or_on_reuse
);

fn smoke_mvm_gen2_wowlan_offloads_interface_arp_and_ns_addresses() -> TestResult {
    check(|| {
        let h = Harness::new(false)?;
        h.join()?;
        let name = h.device.name();
        narf_net::iface::set_iface_ipv4_fields(name, NETWORK.lease_ip, [0; 4]);
        let link_local = narf_net::ipv6::addrs::link_local_from_mac(OWN);
        let entry = |addr: [u8; 16], state| narf_net::ipv6::addrs::Ipv6IfAddr {
            iface: name.into(),
            addr,
            prefix_len: 64,
            state,
            scope: narf_net::ipv6::addrs::AddrScope::LinkLocal,
            preferred_deadline_ns: u64::MAX,
            valid_deadline_ns: u64::MAX,
            temporary: false,
        };
        let mut tentative = link_local;
        tentative[15] ^= 1;
        // The newest address of a scope is listed first (ipv6_link_dev_addr).
        narf_net::ipv6::addrs::add(entry(
            tentative,
            narf_net::ipv6::addrs::AddrState::Tentative,
        ));
        narf_net::ipv6::addrs::add(entry(
            link_local,
            narf_net::ipv6::addrs::AddrState::Preferred,
        ));
        let result = (|| {
            h.device
                .set_wowlan(Some(wake_config()))
                .map_err(|_| "WoWLAN configuration refused")?;
            let start = h.actor.lock().commands.len();
            run(h.device.system_suspend())??;
            let body = h.actor.lock().commands[start..]
                .iter()
                .find(|(g, c, _)| *g == 1 && *c == 0xd4)
                .map(|(_, _, b)| b.clone())
                .ok_or("PROT_OFFLOAD_CONFIG_CMD absent")?;
            let solicited = narf_net::ipv6::addrs::solicited_node_multicast(&link_local);
            let ns = 28 + 12 * 20;
            // iwl_mvm_send_proto_offload: ARP with the primary address, NS
            // for the preferred link-local only (RFC 4862: skip tentative).
            if body[4..8] != [0x0f, 0, 0, 0]
                || body[12..16] != NETWORK.lease_ip
                || body[16..22] != OWN
                || body[24..28] != [1, 0, 0, 0]
                || body[28..44] != link_local
                || body[ns + 16..ns + 32] != solicited
                || body[ns + 32..ns + 38] != OWN
            {
                return Err("protocol offload does not carry the interface addresses");
            }
            resume_notifications(
                &h,
                &info(mvm_d3::reason::MAGIC_PACKET, 0, 0),
                Some(&[1; 16]),
                false,
            );
            run(h.device.system_resume())??;
            Ok(())
        })();
        narf_net::ipv6::addrs::remove(name, &link_local);
        narf_net::ipv6::addrs::remove(name, &tentative);
        result
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/gen2/wowlan",
    smoke_mvm_gen2_wowlan_offloads_interface_arp_and_ns_addresses
);

/// `iwl_mvm_set_wakeup`: a SET_WOWLAN that enables or clears the
/// configuration enables or disables device wakeup, which the PCI PM layer
/// turns into PME arming (`device_may_wakeup`).
fn smoke_mvm_gen2_wowlan_set_wakeup_follows_configuration() -> TestResult {
    check(|| {
        let h = Harness::new(false)?;
        let pci = &h.device.source.pci;
        pci.model_wakeup_capable(true);
        let result = (|| {
            if pci.may_wakeup() {
                return Err("device wakeup enabled before SET_WOWLAN");
            }
            for _ in 0..2 {
                h.device
                    .set_wowlan(Some(wake_config()))
                    .map_err(|_| "WoWLAN configuration refused")?;
                if !pci.may_wakeup() {
                    return Err("SET_WOWLAN did not enable device wakeup");
                }
            }
            h.device
                .set_wowlan(None)
                .map_err(|_| "WoWLAN clear refused")?;
            if pci.may_wakeup() {
                return Err("clearing WoWLAN left device wakeup enabled");
            }
            Ok(())
        })();
        let _ = h.device.set_wowlan(None);
        pci.model_wakeup_capable(false);
        result
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/gen2/wowlan",
    smoke_mvm_gen2_wowlan_set_wakeup_follows_configuration
);
