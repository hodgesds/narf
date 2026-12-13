// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

//! Gen3 WoWLAN on the native MLD-API station: an associated AX210 API89
//! (mvm/d3.c) or Bz core103 (mld/d3.c) station enters D3 through the exact
//! command sequence of its op-mode, the fixture firmware answers resume
//! with WOWLAN_INFO/WAKE_PKT/D3_END (and RSC_NOTIF on mld), and the same
//! publication either keeps its association and counters or restarts.
use super::super::super::mld_d3::{self, Api, OpMode};
use super::super::super::mvm_d3::{self as d3, D3Api};
use super::*;

const MVM: Api = Api {
    base: D3Api {
        btm: true,
        rekey: true,
        nd_profiles: 0,
    },
    op: OpMode::Mvm,
    info: 3,
    rsc_notif: false,
};
const MLD: Api = Api {
    base: D3Api {
        btm: true,
        rekey: true,
        nd_profiles: 0,
    },
    op: OpMode::Mld,
    info: 5,
    rsc_notif: true,
};

fn wake_config() -> narf_wireless::WowlanConfig {
    narf_wireless::WowlanConfig {
        disconnect: true,
        magic_packet: true,
        ..narf_wireless::WowlanConfig::default()
    }
}

fn associated(guard: &Guard) -> R {
    scan(guard.device())?;
    run(
        guard.device().associate_in_domain(request(true), &policy()),
        service,
    )?
    .map_err(|error| dma_or(error, "Gen3 WoWLAN setup association"))?;
    carrier(guard.device(), true)?;
    let lease = narf_net::dhcp::dhcp_acquire(guard.device().name(), 0)
        .map_err(|_| "Gen3 WoWLAN setup DHCP")?;
    require(NETWORK.matches_lease(&lease), "Gen3 WoWLAN setup lease")
}

fn d3_commands(start: usize) -> Vec<(u8, Vec<u8>)> {
    HARNESS.lock().as_ref().unwrap().1.commands[start..]
        .iter()
        .filter(|(g, c, _)| *g == 1 && matches!(c, 0xe0..=0xe4 | 0xd3 | 0xd4))
        .map(|(_, c, body)| (*c, body.clone()))
        .collect()
}

fn command_count() -> usize {
    HARNESS.lock().as_ref().unwrap().1.commands.len()
}

/// PTK floor of queue `queue`, TID `tid` and the shared TX sequence.
fn view(device: &Device, queue: usize, tid: usize) -> R<(u64, u16)> {
    let state = device.state.try_lock().ok_or("Gen3 WoWLAN state busy")?;
    let connection = state
        .connection
        .as_ref()
        .ok_or("Gen3 WoWLAN station lost")?;
    let (ptk, _, sequence) = connection
        .model_wowlan_view(queue, tid, 0)
        .ok_or("Gen3 WoWLAN fixture RX queue absent")?;
    Ok((ptk, sequence))
}

/// WOWLAN_INFO of `version`: `reasons`, PTK TID 1 PN `ptk` in `gtk[0].sc`,
/// and the offload-TID `qos` last-used value (v3: every TID).
fn info(version: u8, reasons: u32, ptk: u64, qos: u16) -> Vec<u8> {
    let (len, tail) = match version {
        3 => (696, 648),
        _ => (680, 648),
    };
    let mut b = vec![0; len];
    b[44 + 8..44 + 16].copy_from_slice(&ptk.to_le_bytes());
    b[44 + 196..44 + 200].copy_from_slice(&[0xff; 4]);
    if version == 3 {
        for tid in 0..8 {
            b[tail + 12 + 2 * tid..tail + 14 + 2 * tid].copy_from_slice(&qos.to_le_bytes());
        }
        b[tail + 28..tail + 32].copy_from_slice(&reasons.to_le_bytes());
    } else {
        b[tail + 10..tail + 12].copy_from_slice(&qos.to_le_bytes());
        b[tail + 12..tail + 16].copy_from_slice(&reasons.to_le_bytes());
    }
    b
}

/// Firmware's answer to the resume doorbell.
fn resume_notifications(info_body: &[u8], packet: Option<&[u8]>, rsc_ptk: Option<u64>) {
    let mut slot = HARNESS.lock();
    let wire = &mut slot.as_mut().unwrap().1;
    if let Some(pn) = rsc_ptk {
        let mut rsc = vec![0; mld_d3::RSC_LEN];
        rsc[8..16].copy_from_slice(&pn.to_le_bytes());
        rsc[196..200].copy_from_slice(&[0xff; 4]);
        wire.firmware
            .inject(mld_d3::RSC_NOTIF, mld_d3::DATA_PATH_GROUP, 0x8000, &rsc);
    }
    wire.firmware.inject(0xfd, 0xb, 0x8000, info_body);
    if let Some(packet) = packet {
        let mut body = (packet.len() as u32).to_le_bytes().to_vec();
        body.extend_from_slice(&[0; 4]);
        body.extend_from_slice(packet);
        wire.firmware.inject(0xfc, 0xb, 0x8000, &body);
    }
    wire.firmware.inject(0xfe, 0xb, 0x8000, &0u32.to_le_bytes());
}

fn suspend(device: &Device, api: Api) -> R<Vec<(u8, Vec<u8>)>> {
    device.wowlan.model_set_capable(Some(api));
    require(
        device.wowlan_support() == Some(api.support()) && device.supports_gtk_rekey_offload(),
        "admitted Gen3 image did not advertise WoWLAN",
    )?;
    device
        .set_wowlan(Some(wake_config()))
        .map_err(|_| "Gen3 WoWLAN configuration refused")?;
    let start = command_count();
    run(device.system_suspend(), service)?.map_err(|_| "Gen3 WoWLAN suspend failed")?;
    require(
        device.wowlan.in_d3()
            && device.suspended.load(Ordering::Acquire)
            && device.link_up()
            && device.connected_bssid() == Some(AP),
        "associated suspend did not hand the station to D3",
    )?;
    Ok(d3_commands(start))
}

fn smoke_gen3_wowlan_api89_magic_wake_keeps_association_and_counters() -> TestResult {
    check(|| {
        let guard =
            gen3_station_tests::setup(gen3_station_tests::Case::Ty, true, None, None, Fault::None)?;
        associated(&guard)?;
        let device = guard.device();
        let (_, sequence) = view(device, 0, 1)?;
        let commands = suspend(device, MVM)?;
        // mvm order: RSC/TSC, KEK/KCK, configuration v6, offload, D3 last.
        let order: Vec<u8> = commands.iter().map(|(c, _)| *c).collect();
        require(
            order == [0xe2, 0xe4, 0xe1, 0xd4, 0xd3],
            "API89 WoWLAN command order differs from iwl_mvm_wowlan_config",
        )?;
        let config = &commands[2].1;
        let handed = u16::from_le_bytes([config[6], config[7]]);
        require(
            config.len() == 28 && handed == ((sequence & 0xfff) << 4).wrapping_sub(0x10),
            "WOWLAN_CONFIGURATION v6 did not hand the host QoS sequence",
        )?;
        require(
            commands[4].1 == d3::d3_config(),
            "mvm D3_CONFIG lost its minimum sleep",
        )?;
        let packet = [0xff; 102];
        resume_notifications(
            &info(3, d3::reason::MAGIC_PACKET, 5000, handed),
            Some(&packet),
            None,
        );
        run(device.system_resume(), service)?.map_err(|_| "Gen3 WoWLAN resume failed")?;
        let report = device.wowlan_wakeup().ok_or("wake report missing")?;
        require(
            report.magic_packet && !report.disconnect && report.packet == packet,
            "magic-packet wake report differs",
        )?;
        require(
            !device.suspended.load(Ordering::Acquire) && !device.wowlan.in_d3() && device.link_up(),
            "kept connection did not continue",
        )?;
        // mvm hands one set of counters to every RX queue.
        for queue in [0, 1] {
            require(
                view(device, queue, 1)?.0 == 5000,
                "firmware PTK RX counter was not restored on every queue",
            )?;
        }
        require(
            view(device, 0, 1)?.1 == sequence,
            "idle firmware moved the TX sequence",
        )?;
        let lease = narf_net::dhcp::dhcp_acquire(device.name(), 0)
            .map_err(|_| "DHCP after Gen3 WoWLAN resume")?;
        require(
            NETWORK.matches_lease(&lease),
            "lease after Gen3 WoWLAN resume",
        )
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/gen3/wowlan",
    smoke_gen3_wowlan_api89_magic_wake_keeps_association_and_counters
);

fn smoke_gen3_wowlan_bz_mld_order_rsc_notif_and_keep() -> TestResult {
    check(|| {
        let guard = Box::new(Guard::build_native_profile(
            true,
            Fault::None,
            None,
            None,
            None,
            NativeModel {
                receive_model: ReceiveModel::NativeSc,
                tx_model: None,
                api89: None,
                bz: Some(super::super::super::bz_fixture::Case::FmDiscrete),
                six: None,
            },
        )?);
        associated(&guard)?;
        let device = guard.device();
        let commands = suspend(device, MLD)?;
        // mld order: configuration v7 first, then RSC/TSC and KEK/KCK.
        let order: Vec<u8> = commands.iter().map(|(c, _)| *c).collect();
        require(
            order == [0xe1, 0xe2, 0xe4, 0xd4, 0xd3],
            "Bz WoWLAN command order differs from iwl_mld_wowlan_config",
        )?;
        require(
            commands[0].1.len() == 12 && commands[4].1 == [0; 12],
            "mld WOWLAN_CONFIGURATION v7 / zeroed D3_CONFIG differ",
        )?;
        // mld always offloads BTM (IWL_D3_PROTO_OFFLOAD_BTM).
        require(
            u32::from_le_bytes(commands[3].1[4..8].try_into().unwrap()) & (1 << 4) != 0,
            "mld protocol offload lost BTM",
        )?;
        let next = device
            .wowlan
            .model_handoff()
            .ok_or("Gen3 WoWLAN handoff missing")?
            .tid0_next;
        // Firmware sent nothing on TID 0; RSC_NOTIF carries the counters.
        resume_notifications(
            &info(
                5,
                d3::reason::MAGIC_PACKET,
                0,
                (next << 4).wrapping_sub(0x10),
            ),
            Some(&[0xee; 64]),
            Some(7000),
        );
        run(device.system_resume(), service)?.map_err(|_| "Gen3 WoWLAN resume failed")?;
        require(
            device.wowlan_wakeup().is_some_and(|r| r.magic_packet)
                && !device.suspended.load(Ordering::Acquire)
                && device.link_up(),
            "Bz kept connection did not continue",
        )?;
        require(
            view(device, 0, 1)?.0 == 7000,
            "RSC_NOTIF counters were not adopted",
        )?;
        let lease = narf_net::dhcp::dhcp_acquire(device.name(), 0)
            .map_err(|_| "DHCP after Bz WoWLAN resume")?;
        require(
            NETWORK.matches_lease(&lease),
            "lease after Bz WoWLAN resume",
        )
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/gen3/wowlan",
    smoke_gen3_wowlan_bz_mld_order_rsc_notif_and_keep
);

fn smoke_gen3_wowlan_disconnect_wake_restarts() -> TestResult {
    check(|| {
        let guard =
            gen3_station_tests::setup(gen3_station_tests::Case::Ty, true, None, None, Fault::None)?;
        associated(&guard)?;
        let device = guard.device();
        let commands = suspend(device, MVM)?;
        let config = &commands[2].1;
        let handed = u16::from_le_bytes([config[6], config[7]]);
        let restarts = || {
            HARNESS
                .lock()
                .as_ref()
                .unwrap()
                .1
                .commands
                .iter()
                .filter(|(g, c, _)| (*g, *c) == (0xc, 2))
                .count()
        };
        let before = restarts();
        resume_notifications(&info(3, d3::reason::DEAUTH, 0, handed), None, None);
        run(device.system_resume(), service)?.map_err(|_| "Gen3 WoWLAN restart failed")?;
        require(
            device.wowlan_wakeup().is_some_and(|r| r.disconnect),
            "deauthentication wake was not reported as disconnect",
        )?;
        require(
            !device.suspended.load(Ordering::Acquire)
                && !device.wowlan.in_d3()
                && device.connected_bssid().is_none()
                && restarts() == before + 1,
            "lost connection did not restart the firmware",
        )?;
        carrier(device, false)
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/gen3/wowlan",
    smoke_gen3_wowlan_disconnect_wake_restarts
);

fn smoke_gen3_wowlan_idle_station_takes_the_ordinary_suspend() -> TestResult {
    check(|| {
        let guard =
            gen3_station_tests::setup(gen3_station_tests::Case::Ty, true, None, None, Fault::None)?;
        let device = guard.device();
        device.wowlan.model_set_capable(Some(MVM));
        device
            .set_wowlan(Some(wake_config()))
            .map_err(|_| "Gen3 WoWLAN configuration refused")?;
        // Net-detect is not advertised without its profiles.
        let mut detect = wake_config();
        detect.net_detect = Some(narf_wireless::NetDetectConfig {
            probe_ssids: Vec::new(),
            frequencies_mhz: Vec::new(),
            probe_ies: Vec::new(),
            matches: Vec::new(),
            plans: vec![narf_wireless::NetDetectScanPlan {
                interval_secs: 30,
                iterations: None,
            }],
            delay_secs: 0,
            random_mac: None,
        });
        require(
            device.set_wowlan(Some(detect)).is_err(),
            "Gen3 accepted net-detect",
        )?;
        let start = command_count();
        run(device.system_suspend(), service)?.map_err(|_| "Gen3 idle suspend failed")?;
        require(
            d3_commands(start).is_empty()
                && !device.wowlan.in_d3()
                && device.suspended.load(Ordering::Acquire),
            "idle station entered D3 instead of the ordinary suspend",
        )?;
        run(device.system_resume(), service)?.map_err(|_| "Gen3 idle resume failed")?;
        require(
            !device.suspended.load(Ordering::Acquire),
            "idle resume did not restart",
        )
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/gen3/wowlan",
    smoke_gen3_wowlan_idle_station_takes_the_ordinary_suspend
);

/// The admitted API89 surface with SCAN_OFFLOAD_UPDATE_PROFILES v3
/// (`iwl_umac_scan_get_max_profiles`: 8 match sets).
const MVM_ND: Api = Api {
    base: D3Api {
        btm: true,
        rekey: true,
        nd_profiles: 8,
    },
    ..MVM
};

fn net_detect_request() -> narf_wireless::NetDetectConfig {
    narf_wireless::NetDetectConfig {
        probe_ssids: Vec::new(),
        frequencies_mhz: vec![2412],
        probe_ies: Vec::new(),
        matches: vec![narf_wireless::NetDetectMatch {
            ssid: b"narf".to_vec(),
            rssi_threshold_dbm: None,
        }],
        plans: vec![narf_wireless::NetDetectScanPlan {
            interval_secs: 30,
            iterations: None,
        }],
        delay_secs: 0,
        random_mac: None,
    }
}

fn smoke_gen3_wowlan_net_detect_scans_in_d3_and_reports_the_match() -> TestResult {
    check(|| {
        let guard =
            gen3_station_tests::setup(gen3_station_tests::Case::Ty, true, None, None, Fault::None)?;
        let device = guard.device();
        let version = device
            .state
            .try_lock()
            .ok_or("Gen3 net-detect state busy")?
            .hardware
            .version(1, 0xd)
            .ok_or("Gen3 net-detect scan version absent")?
            .0;
        HARNESS.lock().as_mut().unwrap().1.scheduled = Some(super::scheduled_tests::Model::new(
            net_detect_request(),
            version,
        ));
        device.wowlan.model_set_capable(Some(MVM_ND));
        require(
            device
                .wowlan_support()
                .is_some_and(|s| s.net_detect_max_match_sets == 8 && s.net_detect_random_mac)
                && device
                    .wowlan_net_detect_limits()
                    .is_some_and(|l| l.max_match_sets == 8 && l.max_scan_plans == 2),
            "Gen3 net-detect not advertised with 8 match sets",
        )?;
        let config = narf_wireless::WowlanConfig {
            net_detect: Some(net_detect_request()),
            ..narf_wireless::WowlanConfig::default()
        };
        device
            .set_wowlan(Some(config))
            .map_err(|_| "Gen3 net-detect configuration refused")?;
        let start = command_count();
        run(device.system_suspend(), service)?.map_err(|_| "Gen3 net-detect suspend failed")?;
        let commands: Vec<_> = HARNESS.lock().as_ref().unwrap().1.commands[start..]
            .iter()
            .filter(|(g, c, _)| *g == 1 && matches!(c, 0x6e | 0xd | 0xd3 | 0xe0..=0xe4 | 0xd4))
            .map(|(_, c, body)| (*c, body.clone()))
            .collect();
        let order: Vec<u8> = commands.iter().map(|(c, _)| *c).collect();
        require(
            order == [0x6e, 0xd, 0xd3]
                && commands[2].1 == d3::d3_config()
                && device.wowlan.in_d3()
                && device.suspended.load(Ordering::Acquire),
            "net-detect suspend is not profiles, scan, D3_CONFIG then D3",
        )?;
        // Resume: no wake reason, profile 0 matched on the request's
        // first channel.
        let mut matched = vec![0; 24 + 8 * 18];
        matched[0] = 1;
        matched[24 + 11] = 1;
        HARNESS
            .lock()
            .as_mut()
            .unwrap()
            .1
            .firmware
            .inject(0xfc, 6, 0x8000, &matched);
        resume_notifications(&info(3, 0, 0, 0), None, None);
        let start = command_count();
        run(device.system_resume(), service)?.map_err(|_| "Gen3 net-detect resume failed")?;
        let stopped = HARNESS.lock().as_ref().unwrap().1.commands[start..]
            .iter()
            .any(|(g, c, _)| (*g, *c) == (1, 0xe));
        require(
            stopped && !device.wowlan.in_d3() && !device.suspended.load(Ordering::Acquire),
            "net-detect resume did not stop the scan and keep the idle station",
        )?;
        require(
            device.wowlan_wakeup().and_then(|report| report.net_detect)
                == Some(vec![(b"narf".to_vec(), vec![2412])]),
            "net-detect match not reported with its frequency",
        )
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/gen3/wowlan",
    smoke_gen3_wowlan_net_detect_scans_in_d3_and_reports_the_match
);

fn smoke_gen3_freeze_refuses_wowlan_and_suspends_cold() -> TestResult {
    check(|| {
        let guard =
            gen3_station_tests::setup(gen3_station_tests::Case::Ty, true, None, None, Fault::None)?;
        associated(&guard)?;
        let device = guard.device();
        device.wowlan.model_set_capable(Some(MVM));
        device
            .set_wowlan(Some(wake_config()))
            .map_err(|_| "Gen3 freeze WoWLAN configuration refused")?;
        let start = command_count();
        // S4 freeze: WoWLAN must not arm even though it is configured
        // and the station is associated; the cold quiesce/stop runs.
        run(device.system_suspend_target(false), service)?
            .map_err(|_| "Gen3 freeze suspend failed")?;
        require(
            !device.wowlan.in_d3()
                && device.suspended.load(Ordering::Acquire)
                && !device.link_up()
                && d3_commands(start).is_empty(),
            "freeze armed WoWLAN instead of suspending cold",
        )?;
        run(device.system_resume(), service)?.map_err(|_| "Gen3 freeze resume failed")?;
        require(
            !device.suspended.load(Ordering::Acquire) && !device.link_up(),
            "freeze resume did not restart unassociated",
        )
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/gen3/wowlan",
    smoke_gen3_freeze_refuses_wowlan_and_suspends_cold
);
