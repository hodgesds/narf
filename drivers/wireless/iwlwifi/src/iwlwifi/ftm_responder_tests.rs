// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

const OWN: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];

fn word(body: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(body[at..at + 4].try_into().unwrap())
}

fn chandef(freq: u32, width: u32, center: u32) -> pmsr::Chandef {
    pmsr::Chandef {
        center_freq: freq,
        width,
        center_freq1: center,
        center_freq2: 0,
    }
}

fn smoke_iwl_ftm_responder_config_layouts() -> TestResult {
    let ht20 = chandef(2437, pmsr::WIDTH_20, 2437);
    // TOF_RESPONDER_CONFIG_CMD v6..v8 are 28 octets, v9/v10 32.
    for (version, length, valid, format) in [
        (6u8, 28usize, 1 | 1 << 4 | 1 << 12, 1u8),
        (7, 28, 1 | 1 << 4 | 1 << 12, 1),
        (8, 28, 1 | 1 << 4 | 1 << 12 | 1 << 23, 1),
        (9, 32, 1 | 1 << 4 | 1 << 12 | 1 << 23 | 1 << 26 | 1 << 27, 1),
        (
            10,
            32,
            1 | 1 << 4 | 1 << 12 | 1 << 23 | 1 << 26 | 1 << 27,
            1,
        ),
    ] {
        let Ok(cmd) = config_command(version, &ht20, OWN, 1) else {
            return TestResult::Fail("HT20 responder refused");
        };
        if cmd.len() != length
            || word(&cmd, 0) != valid
            || word(&cmd, 4) != 0
            || cmd[8] != format
            || cmd[10] != 6
            || cmd[11] != 0
            || cmd[12] != 1
            || cmd[20..26] != OWN
        {
            return TestResult::Fail("responder config fields");
        }
        if version >= 8 && (cmd[26] != 207 || cmd[27] != 207) {
            return TestResult::Fail("NDP params");
        }
        if version >= 9 && (cmd[9] != 1 || cmd[28..30] != [7, 0] || cmd[30..32] != [0xe8, 3]) {
            return TestResult::Fail("BSS colour / measurement spacing");
        }
        // PHY_BAND_24 from v10 only.
        if cmd[13] != if version >= 10 { 1 } else { 0 } {
            return TestResult::Fail("band");
        }
    }
    // VHT80 at 5180 (centre 5210): TOF_BW_80 / VHT|80, ctrl position 1.
    let vht = chandef(5180, pmsr::WIDTH_80, 5210);
    let (Ok(v6), Ok(v10)) = (
        config_command(6, &vht, OWN, 1),
        config_command(10, &vht, OWN, 1),
    ) else {
        return TestResult::Fail("VHT80 responder refused");
    };
    if v6[8] != 3 || v10[8] != 0x22 || v6[11] != 1 || v10[13] != 0 {
        return TestResult::Fail("VHT80 encoding");
    }
    // 160 MHz needs v9; legacy 20 is format 0.
    let wide = chandef(5180, pmsr::WIDTH_160, 5250);
    if config_command(8, &wide, OWN, 1) != Err(EOPNOTSUPP)
        || config_command(9, &wide, OWN, 1).map(|cmd| cmd[8]) != Ok(0x33)
        || config_command(7, &chandef(2412, pmsr::WIDTH_20_NOHT, 2412), OWN, 1).map(|cmd| cmd[8])
            != Ok(0)
    {
        return TestResult::Fail("160 MHz / legacy format");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/ftm",
    smoke_iwl_ftm_responder_config_layouts
);

fn smoke_iwl_ftm_responder_dynamic_config() -> TestResult {
    // v2: LE32 lengths (+2), then 4-aligned Measurement Report elements.
    let Ok(v2) = dynamic_command(2, &[1, 2, 3], &[9]) else {
        return TestResult::Fail("v2 refused");
    };
    if v2 != [5, 0, 0, 0, 3, 0, 0, 0, 39, 3, 1, 2, 3, 0, 0, 0, 39, 1, 9, 0] {
        return TestResult::Fail("v2 layout");
    }
    // v3: fixed buffers and LCI | CIVIC valid flags.
    let Ok(v3) = dynamic_command(3, &[1, 2, 3], &[]) else {
        return TestResult::Fail("v3 refused");
    };
    if v3.len() != 364
        || v3[..4] != [0, 3, 5, 2]
        || v3[4..9] != [39, 3, 1, 2, 3]
        || v3[164..166] != [39, 0]
    {
        return TestResult::Fail("v3 layout");
    }
    let big = alloc::vec![0u8; 200];
    if dynamic_command(3, &big, &[]) != Err(ENOBUFS)
        || dynamic_command(2, &big, &big) != Err(ENOBUFS)
        || dynamic_command(4, &[], &[]) != Err(EOPNOTSUPP)
    {
        return TestResult::Fail("size and version limits");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/ftm",
    smoke_iwl_ftm_responder_dynamic_config
);
