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
