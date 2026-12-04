// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Firmware error logs (B28): Linux fw/dump.c `iwl_fwrt_dump_error_logs`,
//! which mvm (`iwl_mvm_nic_error` -> `iwl_mvm_dump_nic_error_log`) and mld
//! (`iwl_mld_nic_error`) run on a firmware error before anything else.
//!
//! The SRAM error tables come from the firmware file (iwl-drv.c
//! `UMAC_DEBUG_ADDRS` / `LMAC_DEBUG_ADDRS` TLVs and the ini `REGIONS` TLV's
//! special-device-memory error tables, `iwl_parse_dbg_tlv_assert_tables`)
//! and otherwise from ALIVE (`iwl_m{vm,ld}_alive_fn`). The printed lines
//! keep Linux's format ("scripts rely on it").
use alloc::{format, string::String, vec::Vec};

/// `FW_ADDR_CACHE_CONTROL`.
const FW_ADDR_CACHE_CONTROL: u32 = 0xC000_0000;
/// `FW_SYSASSERT_CPU_MASK`, `FW_SYSASSERT_PNVM_MISSING`.
const SYSASSERT_CPU_MASK: u32 = 0xf000_0000;
const SYSASSERT_PNVM_MISSING: u32 = 0x0010_070d;

/// `IWL_UCODE_TLV_UMAC_DEBUG_ADDRS`, `IWL_UCODE_TLV_LMAC_DEBUG_ADDRS`,
/// `IWL_UCODE_TLV_TYPE_REGIONS`.
pub(in crate::iwlwifi) const TLV_UMAC_DEBUG_ADDRS: u32 = 54;
pub(in crate::iwlwifi) const TLV_LMAC_DEBUG_ADDRS: u32 = 55;
pub(in crate::iwlwifi) const TLV_TYPE_REGIONS: u32 = 0x100_0008;

/// `enum iwl_error_event_table_status`.
mod from_tlv {
    pub const LMAC1: u8 = 1 << 0;
    pub const LMAC2: u8 = 1 << 1;
    pub const UMAC: u8 = 1 << 2;
    pub const TCM1: u8 = 1 << 3;
    pub const TCM2: u8 = 1 << 4;
    pub const RCM1: u8 = 1 << 5;
    pub const RCM2: u8 = 1 << 6;
}

/// `IWL_FW_INI_REGION_SPECIAL_DEVICE_MEMORY` and its error-table sub types.
const REGION_SPECIAL_DEVICE_MEMORY: u8 = 17;
/// Offset of `special_mem` in `struct iwl_fw_ini_region_tlv` (8-byte
/// header, id, type bytes, 32-byte name) and its size.
const REGION_SPECIAL_MEM: usize = 48;
const REGION_SPECIAL_MEM_LEN: usize = 16;

/// `iwl_trans_dbg` error-table addresses and which came from TLVs.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(in crate::iwlwifi) struct ErrorTables {
    pub lmac: [u32; 2],
    pub umac: u32,
    pub tcm: [u32; 2],
    pub rcm: [u32; 2],
    pub tlv_status: u8,
}

fn word(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?))
}

impl ErrorTables {
    /// iwl-drv.c `UMAC_DEBUG_ADDRS` (`struct iwl_umac_debug_addrs`, 8
    /// bytes) / `LMAC_DEBUG_ADDRS` (`struct iwl_lmac_debug_addrs`, 32
    /// bytes): another length fails the firmware load, as Linux's
    /// `invalid_tlv_len`. Every family NARF claims is 22000 or later.
    pub(in crate::iwlwifi) fn debug_addrs_tlv(
        &mut self,
        tag: u32,
        data: &[u8],
    ) -> Result<(), &'static str> {
        let (len, table, flag) = match tag {
            TLV_UMAC_DEBUG_ADDRS => (8, &mut self.umac, from_tlv::UMAC),
            TLV_LMAC_DEBUG_ADDRS => (32, &mut self.lmac[0], from_tlv::LMAC1),
            _ => return Ok(()),
        };
        if data.len() != len {
            return Err("malformed firmware debug address TLV");
        }
        *table = word(data, 0).unwrap_or(0) & !FW_ADDR_CACHE_CONTROL;
        self.tlv_status |= flag;
        Ok(())
    }

    /// `iwl_parse_dbg_tlv_assert_tables` for one `REGIONS` TLV.
    pub(in crate::iwlwifi) fn region_tlv(&mut self, data: &[u8]) {
        if data.len() < REGION_SPECIAL_MEM + REGION_SPECIAL_MEM_LEN
            || data[12] != REGION_SPECIAL_DEVICE_MEMORY
        {
            return;
        }
        let base = word(data, REGION_SPECIAL_MEM + 4).unwrap_or(0);
        let offset = word(data, REGION_SPECIAL_MEM + 12).unwrap_or(0);
        let address = base.wrapping_add(offset) & !FW_ADDR_CACHE_CONTROL;
        let (table, flag) = match data[13] {
            5 => (&mut self.umac, from_tlv::UMAC),
            7 => (&mut self.lmac[0], from_tlv::LMAC1),
            10 => (&mut self.lmac[1], from_tlv::LMAC2),
            14 => (&mut self.tcm[0], from_tlv::TCM1),
            16 => (&mut self.tcm[1], from_tlv::TCM2),
            18 => (&mut self.rcm[0], from_tlv::RCM1),
            20 => (&mut self.rcm[1], from_tlv::RCM2),
            _ => return,
        };
        *table = address;
        self.tlv_status |= flag;
    }

    /// `iwl_m{vm,ld}_alive_fn` over `struct iwl_alive_ntf` v6/v7/v8
    /// (`lmac_data[2]` at 4, `umac_data` at 100): LMAC1 and UMAC unless a
    /// TLV set them (`iwl_fw_{lmac1,umac}_set_alive_err_table`), LMAC2
    /// always. mvm keeps a zero UMAC pointer out.
    pub(in crate::iwlwifi) fn alive(&mut self, payload: &[u8], mvm: bool) {
        let Some(lmac1) = word(payload, 20) else {
            return;
        };
        if self.tlv_status & from_tlv::LMAC1 == 0 {
            self.lmac[0] = lmac1;
        }
        self.lmac[1] = word(payload, 68).unwrap_or(0);
        let umac = word(payload, 108).unwrap_or(0) & !FW_ADDR_CACHE_CONTROL;
        if (umac != 0 || !mvm) && self.tlv_status & from_tlv::UMAC == 0 {
            self.umac = umac;
        }
    }

    pub(in crate::iwlwifi) fn umac_dumped(&self) -> bool {
        self.umac != 0 || self.tlv_status & from_tlv::UMAC != 0
    }
    /// TCM/RCM tables are dumped only when a TLV named them.
    pub(in crate::iwlwifi) fn tcm(&self, index: usize) -> Option<u32> {
        let flag = if index == 0 {
            from_tlv::TCM1
        } else {
            from_tlv::TCM2
        };
        let base = self.tcm[index];
        (base != 0 && self.tlv_status & flag != 0).then_some(base)
    }
    pub(in crate::iwlwifi) fn rcm(&self, index: usize) -> Option<u32> {
        let flag = if index == 0 {
            from_tlv::RCM1
        } else {
            from_tlv::RCM2
        };
        let base = self.rcm[index];
        (base != 0 && self.tlv_status & flag != 0).then_some(base)
    }
}

/// fw/img.c `advanced_lookup` / `iwl_fw_lookup_assert_desc`.
pub(in crate::iwlwifi) fn assert_desc(error_id: u32) -> &'static str {
    const LOOKUP: [(&str, u32); 22] = [
        ("NMI_INTERRUPT_WDG", 0x34),
        ("SYSASSERT", 0x35),
        ("UCODE_VERSION_MISMATCH", 0x37),
        ("BAD_COMMAND", 0x38),
        ("BAD_COMMAND", 0x39),
        ("NMI_INTERRUPT_DATA_ACTION_PT", 0x3C),
        ("FATAL_ERROR", 0x3D),
        ("NMI_TRM_HW_ERR", 0x46),
        ("NMI_INTERRUPT_TRM", 0x4C),
        ("NMI_INTERRUPT_BREAK_POINT", 0x54),
        ("NMI_INTERRUPT_WDG_RXF_FULL", 0x5C),
        ("NMI_INTERRUPT_WDG_NO_RBD_RXF_FULL", 0x64),
        ("NMI_INTERRUPT_HOST", 0x66),
        ("NMI_INTERRUPT_LMAC_FATAL", 0x70),
        ("NMI_INTERRUPT_UMAC_FATAL", 0x71),
        ("NMI_INTERRUPT_OTHER_LMAC_FATAL", 0x73),
        ("NMI_INTERRUPT_ACTION_PT", 0x7C),
        ("NMI_INTERRUPT_UNKNOWN", 0x84),
        ("NMI_INTERRUPT_INST_ACTION_PT", 0x86),
        ("NMI_INTERRUPT_PREG", 0x88),
        ("PNVM_MISSING", SYSASSERT_PNVM_MISSING),
        ("ADVANCED_SYSASSERT", 0),
    ];
    let num = error_id & !SYSASSERT_CPU_MASK;
    LOOKUP[..LOOKUP.len() - 1]
        .iter()
        .find(|(_, id)| *id == num)
        .map_or(LOOKUP[LOOKUP.len() - 1].0, |(name, _)| name)
}

/// `iwl_trans_is_hw_error_value`.
pub(in crate::iwlwifi) fn hw_error_value(value: u32) -> bool {
    let value = value & !0xf;
    value == 0xa5a5_a5a0 || value == 0x5a5a_5a50
}

/// Words of each table the dump prints from (`struct
/// iwl_error_event_table` through `data3`, `struct
/// iwl_umac_error_event_table` through `cmd_header`, TCM/RCM through
/// `data3`).
pub(in crate::iwlwifi) const LMAC_WORDS: usize = 10;
pub(in crate::iwlwifi) const UMAC_WORDS: usize = 14;
pub(in crate::iwlwifi) const XCM_WORDS: usize = 8;

/// `ERROR_START_OFFSET <= table.valid * ERROR_ELEM_SIZE`.
fn start_lines(out: &mut Vec<String>, valid: u32) {
    if valid != 0 {
        out.push("Start IWL Error Log Dump:".into());
        out.push(format!("valid: {valid}"));
    }
}

/// `iwl_fwrt_dump_lmac_error_log` once the table was read.
pub(in crate::iwlwifi) fn lmac_lines(
    table: &[u32; LMAC_WORDS],
    fw_version: Option<(u32, u32, u32)>,
) -> Vec<String> {
    let mut out = Vec::new();
    start_lines(&mut out, table[0]);
    if let Some((major, minor, local)) = fw_version {
        out.push(format!(
            "Loaded firmware version: {major}.{minor:08x}.{}",
            local as u8
        ));
    }
    let error_id = table[1];
    out.push(format!("0x{error_id:08X} | {:<28}", assert_desc(error_id)));
    out.push(format!("0x{:08X} | interruptlink2", table[6]));
    out.push(format!("0x{:08X} | data1", table[7]));
    out.push(format!("0x{:08X} | data2", table[8]));
    out.push(format!("0x{:08X} | data3", table[9]));
    out
}

/// `iwl_fwrt_dump_umac_error_log` once the table was read.
pub(in crate::iwlwifi) fn umac_lines(table: &[u32; UMAC_WORDS]) -> Vec<String> {
    let mut out = Vec::new();
    start_lines(&mut out, table[0]);
    let error_id = table[1];
    if error_id & !SYSASSERT_CPU_MASK == SYSASSERT_PNVM_MISSING {
        out.push("PNVM data is missing, please install the PNVM image".into());
    }
    out.push(format!("0x{error_id:08X} | {}", assert_desc(error_id)));
    out.push(format!("0x{:08X} | umac interruptlink2", table[5]));
    out.push(format!("0x{:08X} | umac data1", table[6]));
    out.push(format!("0x{:08X} | umac data2", table[7]));
    out.push(format!("0x{:08X} | umac data3", table[8]));
    out.push(format!("0x{:08X} | last host cmd", table[13]));
    out
}

/// `iwl_fwrt_dump_{tcm,rcm}_error_log` (`kind` "tcm" / "rcm").
pub(in crate::iwlwifi) fn xcm_lines(
    kind: &str,
    index: usize,
    table: &[u32; XCM_WORDS],
) -> Vec<String> {
    let upper = if kind == "tcm" { "TCM" } else { "RCM" };
    alloc::vec![
        format!("{upper}{} status:", index + 1),
        format!("0x{:08X} | error ID", table[1]),
        format!("0x{:08X} | {kind} interruptlink2", table[4]),
        format!("0x{:08X} | {kind} data1", table[5]),
        format!("0x{:08X} | {kind} data2", table[6]),
        format!("0x{:08X} | {kind} data3", table[7]),
    ]
}

/// `iwl_fwrt_dump_iml_error_log` registers (22000 and later, UMAC
/// peripheral space): `UMAG_SB_CPU_2_STATUS`, `UMAG_SB_CPU_1_STATUS`,
/// `SB_MODIFY_CFG_FLAG`.
pub(in crate::iwlwifi) const IML_REGS: [u32; 3] = [0xA0_38C4, 0xA0_38C0, 0xA0_3088];

pub(in crate::iwlwifi) fn iml_lines(error: u32, data1: u32, auth_key: u32) -> Vec<String> {
    let mut out = alloc::vec![String::from("IML/ROM dump:")];
    if error & 0xFFFF_0000 != 0 {
        out.push(format!("0x{:04X} | IML/ROM SYSASSERT", error >> 16));
    }
    out.push(format!("0x{error:08X} | IML/ROM error/state"));
    out.push(format!("0x{data1:08X} | IML/ROM data1"));
    out.push(format!("0x{auth_key:08X} | IML/ROM WFPM_AUTH_KEY_0"));
    out
}

/// `iwl_fwrt_dump_fseq_regs`.
pub(in crate::iwlwifi) const FSEQ_REGS: [(u32, &str); 16] = [
    (0xA3_40C8, "FSEQ_ERROR_CODE"),
    (0xA3_4038, "FSEQ_TOP_INIT_VERSION"),
    (0xA3_403C, "FSEQ_CNVIO_INIT_VERSION"),
    (0xA3_40FC, "FSEQ_OTP_VERSION"),
    (0xA3_40F4, "FSEQ_TOP_CONTENT_VERSION"),
    (0xA3_40F0, "FSEQ_ALIVE_TOKEN"),
    (0xA3_408C, "FSEQ_CNVI_ID"),
    (0xA3_4090, "FSEQ_CNVR_ID"),
    (0xA2_00B0, "CNVI_AUX_MISC_CHIP"),
    (0xA2_B800, "CNVR_AUX_MISC_CHIP"),
    (0xA2_9890, "CNVR_SCU_SD_REGS_SD_REG_DIG_DCDC_VTRIM"),
    (0xA2_9938, "CNVR_SCU_SD_REGS_SD_REG_ACTIVE_VDIG_MIRROR"),
    (0xA3_4084, "FSEQ_PREV_CNVIO_INIT_VERSION"),
    (0xA3_4040, "FSEQ_WIFI_FSEQ_VERSION"),
    (0xA3_4044, "FSEQ_BT_FSEQ_VERSION"),
    (0xA3_4078, "FSEQ_CLASS_TP_VERSION"),
];

#[cfg(any(test, feature = "kernel-test"))]
#[path = "fw_dump_tests.rs"]
mod tests;
