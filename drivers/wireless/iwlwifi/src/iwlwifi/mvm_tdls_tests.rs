// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

fn word(body: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(body[at..at + 4].try_into().unwrap())
}

/// ADD_STA v12 for a TDLS peer against `struct iwl_mvm_add_sta_cmd`
/// (add_modify@0, tid_disable_tx@2, mac_id_n_color@4, addr@8, sta_id@16,
/// modify_mask@17, station_flags@20, station_flags_msk@24,
/// station_type@35, assoc_id@36, sp_length@46, uapsd_acs@47), as
/// `iwl_mvm_sta_send_to_fw` sends `IWL_STA_TDLS_LINK` before and after
/// authorization.
fn smoke_iwl_mvm_tdls_station_layout() -> TestResult {
    let peer = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
    let add = station(2, peer, false, None);
    let mask = (3u32 << 26) | (3 << 28) | (1 << 17);
    if add[0] != 0
        || add[2..4] != [0xff, 0xff]
        || word(&add, 4) != 0
        || add[8..14] != peer
        || add[16] != 2
        || add[17] != 0
        || word(&add, 20) != 0
        || word(&add, 24) != mask
        || add[35] != STA_TDLS_LINK
        || add[36..38] != [0, 0]
        || add[46] != 0
        || add[47] != 0
    {
        return TestResult::Fail("TDLS ADD_STA differs from iwl_mvm_sta_send_to_fw");
    }
    let authorized = station(3, peer, true, Some(0x1234));
    if authorized[0] != 1
        || authorized[16] != 3
        || authorized[17] != 1 << 2
        || authorized[36..38] != [0x34, 0x12]
        || authorized[46] != 128
        || authorized[47] != 0
        || authorized[35] != 3
    {
        return TestResult::Fail("TDLS authorized ADD_STA update (AID, WMM SP) differs");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/tdls",
    smoke_iwl_mvm_tdls_station_layout
);

/// The TPK as ADD_STA_KEY (`struct iwl_mvm_add_sta_key_cmd` v2/v3:
/// sta_id@0, key_offset@1, key_flags@2, key@4, rx_secur_seq_cnt@36,
/// transmit_seq_cnt@68), its removal, and TDLS_CONFIG_CMD
/// (`struct iwl_tdls_config_cmd`: id_and_color@0, tdls_peer_count@4,
/// tx_to_ap_tid@5, sta_info[4]@8 of 8 octets, PTI fields zero).
fn smoke_iwl_mvm_tdls_key_and_config_layout() -> TestResult {
    use narf_wireless::rsn::{CIPHER_CCMP_128, CIPHER_TKIP};
    let Some(key) = security::Key::new(CIPHER_CCMP_128, &[0xa5; 16]) else {
        return TestResult::Fail("CCMP fixture key refused");
    };
    let pn = 0x0000_0102_0304_0506u64;
    let Ok(v3) = tpk_command(2, &key, pn, 3, false) else {
        return TestResult::Fail("TDLS TPK v3 refused");
    };
    if v3[0] != 2
        || v3[1] != KEY_OFFSET + 1
        || u16::from_le_bytes([v3[2], v3[3]]) != 8 | 2
        || v3[4..20] != [0xa5; 16]
        || v3[20..36] != [0; 16]
        || v3[36..38] != [1, 2]
        || v3[38..42] != [3, 4, 5, 6]
        || v3[68..76] != [0; 8]
    {
        return TestResult::Fail("TDLS TPK ADD_STA_KEY v3 differs from iwl_mvm_send_sta_key");
    }
    let Ok(v2) = tpk_command(2, &key, pn, 2, false) else {
        return TestResult::Fail("TDLS TPK v2 refused");
    };
    if v2[36..38] != [1, 2] || v2[38..40] != [0, 0] || v2[40..44] != [3, 4, 5, 6] {
        return TestResult::Fail("TDLS TPK ADD_STA_KEY v2 PN hole differs");
    }
    let Ok(remove) = tpk_command(2, &key, pn, 3, true) else {
        return TestResult::Fail("TDLS TPK removal refused");
    };
    if remove[0] != 2
        || remove[1] != KEY_OFFSET + 1
        || u16::from_le_bytes([remove[2], remove[3]]) != 8 | 1 << 11
        || remove[4..] != [0; 72]
    {
        return TestResult::Fail("TDLS TPK removal is not NOT_VALID/NO_ENC");
    }
    let tkip = security::Key::new(CIPHER_TKIP, &[0x11; 32]);
    if tkip.is_some_and(|tkip| tpk_command(2, &tkip, 0, 3, false).is_ok())
        || tpk_command(2, &key, 0, 4, false).is_ok()
    {
        return TestResult::Fail("TDLS TPK admitted a non-AEAD cipher or unknown API");
    }
    let config = config_command(&[(1, false), (3, true)]);
    if config.len() != 100
        || word(&config, 0) != 0
        || config[4] != 2
        || config[5] != FW_TID
        || config[6..8] != [0, 0]
        || config[8..16] != [1, FW_TID, 0, 0, 0, 0, 0, 0]
        || config[16..24] != [3, FW_TID, 0, 0, 1, 0, 0, 0]
        || config[24..] != [0; 76]
    {
        return TestResult::Fail("TDLS_CONFIG_CMD differs from iwl_mvm_tdls_config");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/tdls",
    smoke_iwl_mvm_tdls_key_and_config_layout
);

/// The TLC `non_ht_rates` bitmap of a peer's rates per band
/// (`rs_fw_set_supp_rates`): CCK only below channel 14's OFDM ban, OFDM
/// only on 5 GHz, and the basic-rate bit ignored.
fn smoke_iwl_mvm_tdls_rate_bitmap() -> TestResult {
    let rates = [0x82, 0x84, 0x8b, 0x96, 12, 18, 24, 36, 48, 72, 96, 108];
    if rate_bitmap(&rates, 6) != 0xfff
        || rate_bitmap(&rates, 36) != 0xff0
        || rate_bitmap(&rates, 14) != 0xf
        || rate_bitmap(&[0x8c, 24, 7], 1) != (1 << 4) | (1 << 6)
        || rate_bitmap(&[2, 4], 36) != 0
    {
        return TestResult::Fail("TDLS TLC rate bitmap differs from the legacy rate indices");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/tdls",
    smoke_iwl_mvm_tdls_rate_bitmap
);

/// `struct iwl_time_event_cmd` VER_2 as `iwl_mvm_protect_session` fills it
/// for TDLS discovery (id_and_color@0, action@4, id@8, apply_time@12,
/// max_delay@16, depends_on@20, interval@24, duration@28, repeat@32,
/// max_frags@33, policy@34).
fn smoke_iwl_mvm_tdls_discovery_time_event_layout() -> TestResult {
    // dtim 2, beacon interval 100 TU: 400 TU, not MSEC_TO_TU-converted.
    let body = time_event(2 * 2 * 100);
    if word(&body, 0) != 0
        || word(&body, 4) != 1
        || word(&body, 8) != 0
        || word(&body, 12) != 0
        || word(&body, 16) != 100
        || word(&body, 20) != 0
        || word(&body, 24) != 1
        || word(&body, 28) != 400
        || body[32] != 1
        || body[33] != 0
        || u16::from_le_bytes([body[34], body[35]]) != 0x0803
    {
        return TestResult::Fail("TDLS discovery TIME_EVENT_CMD layout");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/tdls",
    smoke_iwl_mvm_tdls_discovery_time_event_layout
);

fn smoke_iwl_mvm_tdls_time_event_ownership() -> TestResult {
    // Literal iwl_time_event_resp: success, aggressive association, UID,
    // MAC 0/color 0. A different event or MAC cannot protect discovery.
    let reply = [1, 0, 0, 0, 0, 0, 0, 0, 0x78, 0x56, 0x34, 0x12, 0, 0, 0, 0];
    let uid = 0x1234_5678;
    if time_event_uid(&reply) != Some(uid) {
        return TestResult::Fail("TDLS time-event UID not retained");
    }
    for at in [0, 4, 12] {
        let mut wrong = reply;
        wrong[at] ^= 1;
        if time_event_uid(&wrong).is_some() {
            return TestResult::Fail("TDLS accepted a refused or foreign time event");
        }
    }
    for len in 0..reply.len() {
        if time_event_uid(&reply[..len]).is_some() {
            return TestResult::Fail("TDLS accepted a truncated time-event response");
        }
    }
    let mut extended = reply.to_vec();
    extended.push(0);
    if time_event_uid(&extended).is_some() {
        return TestResult::Fail("TDLS accepted an unknown time-event response layout");
    }
    // iwl_time_event_notif: timestamp, session ID, UID, MAC/color,
    // HOST_EVENT_START, success. Session ID is distinct from event UID.
    let notification = [
        9, 0, 0, 0, 7, 0, 0, 0, 0x78, 0x56, 0x34, 0x12, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0,
    ];
    if !time_event_notification(&notification, uid)
        || time_event_notification(&notification, 7)
        || time_event_notification(&notification, uid + 1)
    {
        return TestResult::Fail("TDLS notification confused session ID with event UID");
    }
    let mut foreign = notification;
    foreign[12] = 1;
    if time_event_notification(&foreign, uid) {
        return TestResult::Fail("TDLS consumed another MAC's time event");
    }
    for len in 0..notification.len() {
        if time_event_notification(&notification[..len], uid) {
            return TestResult::Fail("TDLS accepted a truncated time-event notification");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/tdls",
    smoke_iwl_mvm_tdls_time_event_ownership
);

/// Drive the first discovery through the actual command/RX queues before
/// NEW_STATION, including foreign notifications and acknowledged teardown.
fn smoke_iwl_mvm_tdls_first_discovery_native_event() -> TestResult {
    use super::super::data::tests::{associated, policy, prepare};
    use core::task::{Context, Waker};

    fn poll<T>(future: core::pin::Pin<&mut impl Future<Output = T>>) -> Poll<T> {
        let result = future.poll(&mut Context::from_waker(Waker::noop()));
        if result.is_pending() {
            narf_scheduler::block_on_spin(narf_time::sleep_cycles(narf_time::wall::ns_to_cycles(
                2_000_000,
            )));
        }
        result
    }

    let run = || -> Result<(), &'static str> {
        let mut f = associated(false, 3, false)?;
        prepare(&mut f, false)?;
        while f.trace.take().is_some() {}
        let owner = f.owner.as_mut().unwrap();
        owner.firmware = super::super::super::firmware_parser_tests::mvm_image();
        owner.beacons[0].dtim = 2;
        if owner.tdls_peers().is_some() {
            return Err("first TDLS discovery fixture already has peers");
        }
        {
            let mut domain = || Ok(policy());
            let mut protect = pin!(owner.tdls_protect(&mut domain));
            if !poll(protect.as_mut()).is_pending() {
                return Err("first TDLS discovery skipped native protection");
            }
            let command = f.trace.take().ok_or("TDLS time event was not published")?;
            // Literal MAC_TIME_EVENT_CMD_API_S_VER_2: ADD on MAC 0,
            // max_delay 100 TU, interval 1, duration 400 TU, policy 0x803.
            let expected = [
                0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 100, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0,
                0, 0x90, 1, 0, 0, 1, 0, 3, 8,
            ];
            if command.bytes.len() != 44
                || command.bytes[..4] != [0x29, 1, 17, 0]
                || command.bytes[8..] != expected
            {
                return Err("first TDLS discovery native command mismatch");
            }
            f.firmware.inject(
                0x29,
                0,
                17,
                &[1, 0, 0, 0, 0, 0, 0, 0, 0x78, 0x56, 0x34, 0x12, 0, 0, 0, 0],
            );
            if !poll(protect.as_mut()).is_pending() {
                return Err("TDLS discovery skipped time-event start wait");
            }
            let foreign = [
                0, 0, 0, 0, 7, 0, 0, 0, 0x79, 0x56, 0x34, 0x12, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0,
            ];
            f.firmware.inject(0x2a, 0, 0x8000, &foreign);
            if !poll(protect.as_mut()).is_pending() {
                return Err("foreign time event completed TDLS discovery protection");
            }
            let mut ours = foreign;
            ours[8] = 0x78;
            f.firmware.inject(0x2a, 0, 0x8000, &ours);
            if !matches!(poll(protect.as_mut()), Poll::Ready(Ok(()))) {
                return Err("owned time event did not complete TDLS discovery protection");
            }
        }
        let peers = owner
            .tdls_peers()
            .ok_or("discovery protection state absent")?;
        if !peers.links.links.is_empty()
            || peers.time_event != Some(0x1234_5678)
            || !owner
                .hardware
                .notifications
                .iter()
                .any(|p| p.header.cmd == 0x2a && p.payload.get(8).copied() == Some(0x79))
        {
            return Err("TDLS discovery stole a foreign event or invented a peer");
        }
        {
            let mut remove = pin!(owner.remove_tdls_peers());
            if !poll(remove.as_mut()).is_pending() {
                return Err("TDLS time event dropped before REMOVE receipt");
            }
            let command = f.trace.take().ok_or("TDLS time-event REMOVE absent")?;
            if command.bytes[..4] != [0x29, 1, 18, 0]
                || word(&command.bytes, 12) != 2
                || word(&command.bytes, 16) != 0x1234_5678
            {
                return Err("TDLS time-event REMOVE identity mismatch");
            }
            f.firmware.inject(0x29, 0, 18, &[]);
            if !matches!(poll(remove.as_mut()), Poll::Ready(Ok(()))) {
                return Err("TDLS time-event REMOVE did not finish on receipt");
            }
        }
        if owner.tdls_peers().unwrap().time_event.is_some() {
            return Err("TDLS time-event ownership survived acknowledged REMOVE");
        }
        Ok(())
    };
    run().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/tdls",
    smoke_iwl_mvm_tdls_first_discovery_native_event
);
