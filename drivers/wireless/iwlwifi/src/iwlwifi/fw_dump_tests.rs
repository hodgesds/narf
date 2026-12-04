// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Firmware error logs against Linux fw/dump.c, fw/img.c and iwl-drv.c.
use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

fn region(sub_type: u8, base: u32, offset: u32) -> Vec<u8> {
    let mut tlv = alloc::vec![0u8; 64];
    tlv[12] = 17; // IWL_FW_INI_REGION_SPECIAL_DEVICE_MEMORY
    tlv[13] = sub_type;
    tlv[52..56].copy_from_slice(&base.to_le_bytes());
    tlv[60..64].copy_from_slice(&offset.to_le_bytes());
    tlv
}

/// Error-table addresses: debug-address TLVs, ini special-memory regions
/// (cache-control bits masked) and ALIVE, with TLVs taking precedence.
fn smoke_iwl_fw_dump_error_table_sources() -> TestResult {
    let mut tables = ErrorTables::default();
    let mut umac = alloc::vec![0u8; 8];
    umac[..4].copy_from_slice(&0xC080_0000u32.to_le_bytes());
    if tables.debug_addrs_tlv(TLV_UMAC_DEBUG_ADDRS, &umac).is_err()
        || tables.umac != 0x0080_0000
        || tables
            .debug_addrs_tlv(TLV_LMAC_DEBUG_ADDRS, &[0; 8])
            .is_ok()
    {
        return TestResult::Fail("debug address TLVs differ from iwl-drv.c");
    }
    tables.region_tlv(&region(14, 0x8040_0000, 0x10));
    tables.region_tlv(&region(18, 0x0040_1000, 0));
    tables.region_tlv(&region(99, 0x1234, 0));
    let mut other = region(14, 0x1, 0);
    other[12] = 9;
    tables.region_tlv(&other);
    tables.region_tlv(&region(16, 0x1, 0)[..63]);
    if tables.tcm(0) != Some(0x0040_0010)
        || tables.rcm(0) != Some(0x0040_1000)
        || tables.tcm(1).is_some()
    {
        return TestResult::Fail(
            "REGIONS assert tables differ from iwl_parse_dbg_tlv_assert_tables",
        );
    }
    let mut alive = alloc::vec![0u8; 144];
    alive[20..24].copy_from_slice(&0x0080_1000u32.to_le_bytes());
    alive[68..72].copy_from_slice(&0x0080_2000u32.to_le_bytes());
    alive[108..112].copy_from_slice(&0xC0A0_0000u32.to_le_bytes());
    tables.alive(&alive, true);
    if tables.lmac != [0x0080_1000, 0x0080_2000] || tables.umac != 0x0080_0000 {
        return TestResult::Fail("ALIVE overrode a TLV table or misplaced LMAC pointers");
    }
    let mut fresh = ErrorTables::default();
    fresh.alive(&alive, true);
    if fresh.umac != 0x00A0_0000 || !fresh.umac_dumped() || fresh.tcm(0).is_some() {
        return TestResult::Fail("ALIVE UMAC pointer not masked or TCM dumped without a TLV");
    }
    TestResult::Pass
}

/// The printed log lines and `iwl_fw_lookup_assert_desc`.
fn smoke_iwl_fw_dump_log_format() -> TestResult {
    if assert_desc(0x2000_0071) != "NMI_INTERRUPT_UMAC_FATAL"
        || assert_desc(0x0010_070d) != "PNVM_MISSING"
        || assert_desc(0x1234) != "ADVANCED_SYSASSERT"
    {
        return TestResult::Fail("assert descriptions differ from advanced_lookup");
    }
    if !hw_error_value(0xa5a5_a5a2) || !hw_error_value(0x5a5a_5a5f) || hw_error_value(0) {
        return TestResult::Fail("HW error values misdetected");
    }
    let mut lmac = [0u32; LMAC_WORDS];
    lmac[0] = 1;
    lmac[1] = 0x34;
    lmac[6] = 0xdead;
    let lines = lmac_lines(&lmac, Some((77, 0x2a3b_4c5d, 3)));
    if lines.len() != 8
        || lines[0] != "Start IWL Error Log Dump:"
        || lines[2] != "Loaded firmware version: 77.2a3b4c5d.3"
        || lines[3] != "0x00000034 | NMI_INTERRUPT_WDG           "
        || lines[4] != "0x0000DEAD | interruptlink2"
    {
        return TestResult::Fail("LMAC error log lines differ from Linux");
    }
    let mut umac = [0u32; UMAC_WORDS];
    umac[1] = 0x0010_070d;
    umac[13] = 0x0001_0102;
    let lines = umac_lines(&umac);
    if lines.first().map(String::as_str)
        != Some("PNVM data is missing, please install the PNVM image")
        || lines.last().map(String::as_str) != Some("0x00010102 | last host cmd")
    {
        return TestResult::Fail("UMAC error log lines differ from Linux");
    }
    let lines = xcm_lines("rcm", 1, &[0, 7, 0, 0, 9, 0, 0, 0]);
    if lines[0] != "RCM2 status:" || lines[2] != "0x00000009 | rcm interruptlink2" {
        return TestResult::Fail("RCM error log lines differ from Linux");
    }
    let lines = iml_lines(0x0042_0001, 2, 3);
    if lines[1] != "0x0042 | IML/ROM SYSASSERT" || lines.len() != 5 {
        return TestResult::Fail("IML/ROM lines differ from Linux");
    }
    TestResult::Pass
}

kernel_test_in!(
    "drivers/wireless/iwlwifi/fw_dump",
    smoke_iwl_fw_dump_error_table_sources
);
kernel_test_in!(
    "drivers/wireless/iwlwifi/fw_dump",
    smoke_iwl_fw_dump_log_format
);
