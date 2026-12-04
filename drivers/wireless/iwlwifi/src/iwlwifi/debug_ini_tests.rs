// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Ini debug TLVs against Linux iwl-dbg-tlv.c, fw/api/dbg-tlv.h and
//! fw/api/debug.h.
use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

const INFO: u32 = TLV_DEBUG_BASE;
const ALLOC: u32 = TLV_DEBUG_BASE + 1;
const HCMD: u32 = TLV_DEBUG_BASE + 2;
const REGION: u32 = TLV_DEBUG_BASE + 3;
const TRIGGER: u32 = TLV_DEBUG_BASE + 4;

fn tlv(version: u32, domain: u32, words: &[u32]) -> Vec<u8> {
    let mut out = Vec::new();
    for value in [version, domain].iter().chain(words) {
        out.extend_from_slice(&value.to_le_bytes());
    }
    out
}

fn trigger(point: u32, policy: u32, regions: u64, data: &[u32]) -> Vec<u8> {
    let mut words = vec![point, 0, policy, 0, 0, 0, 0, 0, 0];
    words.push(regions as u32);
    words.push((regions >> 32) as u32);
    words.extend_from_slice(data);
    tlv(1, 0, &words)
}

fn region(version: u32, id: u32, kind: u8, alloc_id: u32) -> Vec<u8> {
    let mut out = tlv(version, 0, &[id]);
    out.resize(REGION_BYTES, 0);
    out[12] = kind;
    out[48..52].copy_from_slice(&alloc_id.to_le_bytes());
    out
}

fn regions_of(node: &[u8]) -> u64 {
    u64::from_le_bytes(node[44..52].try_into().unwrap())
}

/// `iwl_dbg_tlv_alloc`: domain filter, version table, per-type checks and
/// the internal config state; `enable_ini` domain selection; and the
/// firmware parser handing every debug TLV over (REGIONS also naming
/// error tables).
fn smoke_iwl_debug_ini_tlv_alloc_follows_linux() -> TestResult {
    if ini_domains(ENABLE_INI) != Some(0)
        || ini_domains(0).is_some()
        || ini_domains(7) != Some(1 << 23)
        || ini_domains(17).is_some()
        || ini_domains(0xff) != Some(0)
    {
        return TestResult::Fail("enable_ini domains differ from iwl_drv_start");
    }
    let mut ini = Ini::default();
    // A disabled domain is skipped without touching the state.
    ini.alloc(ALLOC, &tlv(1, 1 << 23, &[1, 2, 0x10000, 1, 0]), 0);
    if ini.valid() || ini.fw_mon_cfg[1].location != 0 {
        return TestResult::Fail("disabled-domain TLV was taken");
    }
    ini.alloc(ALLOC, &tlv(1, 0, &[1, 2, 0x10000, 1, 0x1000]), 0);
    if ini.state != CfgState::Loaded || ini.fw_mon_cfg[1].req_size != 0x10000 {
        return TestResult::Fail("DRAM allocation TLV not kept");
    }
    for bad in [
        tlv(1, 0, &[2, 1, 0, 0, 0]), // SRAM is DBGC1 only
        tlv(1, 0, &[1, 2, 0, 1, 0]), // DRAM needs a size
        tlv(1, 0, &[5, 2, 1, 1, 0]), // allocation id out of range
        tlv(1, 0, &[1, 2, 1, 1]),    // wrong length
    ] {
        let mut fresh = Ini::default();
        fresh.alloc(ALLOC, &bad, 0);
        if fresh.state != CfgState::Corrupted || !fresh.valid() {
            return TestResult::Fail("invalid allocation TLV did not corrupt the config");
        }
    }
    let mut info = tlv(1, 0, &[0]);
    info.resize(76, b'A');
    let mut fresh = Ini::default();
    fresh.alloc(INFO, &info, 0);
    info[20] = 0;
    fresh.alloc(INFO, &info, 0);
    if fresh.state != CfgState::Corrupted || fresh.debug_info.len() != 1 {
        return TestResult::Fail("DEBUG_INFO name termination differs from Linux");
    }
    let mut ini = Ini::default();
    ini.alloc(HCMD, &tlv(1, 0, &[1, 0, 0x01f6, 7]), 0);
    if ini.state != CfgState::Corrupted {
        return TestResult::Fail("EARLY host command accepted");
    }
    let mut ini = Ini::default();
    ini.alloc(HCMD, &tlv(1, 0, &[2, 0, 0x01f6, 7]), 0);
    ini.alloc(REGION, &region(3, 0x0003_0005, 9, 0), 0);
    ini.alloc(REGION, &region(1, 6, 9, 0), 0);
    let mut internal = region(3, 7, 2, 1);
    internal[52..56].copy_from_slice(&0x40_0000u32.to_le_bytes());
    internal[56..60].copy_from_slice(&0x2_e000u32.to_le_bytes());
    ini.alloc(REGION, &internal, 0);
    ini.alloc(TRIGGER, &trigger(4, 1, 0x5cf9f06, &[]), 0);
    if ini.state != CfgState::Loaded
        || ini.regions[5].is_none()
        || ini.regions[6].is_none()
        || ini.imr_sram != (0x40_0000, 0x2_e000)
        || ini.hcmds(2) != [(1u8, 0xf6u8, &7u32.to_le_bytes()[..])]
        || ini.last_tp_resetfw != 0xff
    {
        return TestResult::Fail("hcmd/region/trigger TLVs not kept as Linux keeps them");
    }
    for (tag, bad) in [
        (REGION, region(4, 1, 9, 0)),           // region version 4
        (REGION, region(1, 0x0001_0001, 9, 0)), // v1 id is not masked
        (REGION, region(3, 1, 22, 0)),          // region type out of range
        (TRIGGER, trigger(32, 1, 0, &[])),      // time point out of range
        (TLV_CONF_SET, tlv(1, 0, &[4, 8, 0])),  // config type out of range
        (TLV_CONF_SET, tlv(2, 0, &[4, 5, 0])),  // version 2
    ] {
        let mut fresh = Ini::default();
        fresh.alloc(tag, &bad, 0);
        if fresh.state != CfgState::Corrupted {
            return TestResult::Fail("invalid region/trigger/config TLV accepted");
        }
    }
    // Zero occurrences become unlimited once the trigger is active.
    ini.init_cfg(|_, _| true);
    let active = ini.active_triggers(4);
    if active.len() != 1 || word(&active[0], 24) != u32::MAX {
        return TestResult::Fail("trigger occurrences not defaulted to unlimited");
    }
    // The parser keeps every debug TLV, and REGIONS still names tables.
    let mut lmac = region(3, 12, 17, 0);
    lmac[13] = 7;
    lmac[52..56].copy_from_slice(&0x0080_1000u32.to_le_bytes());
    let alloc = tlv(1, 0, &[1, 2, 0x10000, 1, 0]);
    let mut api = super::super::firmware_api::FirmwareApi::default();
    if api.consume(REGION, &lmac) != Ok(true)
        || api.consume(ALLOC, &alloc) != Ok(true)
        || api.debug_tlvs.len() != 2
        || api.error_tables.lmac[0] != 0x0080_1000
    {
        return TestResult::Fail("firmware parser does not hand debug TLVs to the ini");
    }
    if Ini::load(&api.debug_tlvs, 0).is_some()
        || Ini::load(&[(ALLOC, &tlv(1, 4, &[1, 2, 1, 1, 0])[..])], ENABLE_INI).is_some()
        || !Ini::load(&api.debug_tlvs, ENABLE_INI).is_some_and(|i| i.valid())
    {
        return TestResult::Fail("ini validity differs from iwl_trans_dbg_ini_valid");
    }
    TestResult::Pass
}

/// `iwl_dbg_tlv_gen_active_trig_list` / `iwl_dbg_tlv_override_trig_node`
/// and `iwl_dbg_tlv_init_cfg`'s failed-allocation region cleanup.
fn smoke_iwl_debug_ini_active_triggers_and_init_cfg() -> TestResult {
    let mut ini = Ini::default();
    // MATCH_TIME_POINT: the second appends data and ORs regions.
    ini.alloc(TRIGGER, &trigger(9, 1, 0x1, &[5]), 0);
    ini.alloc(TRIGGER, &trigger(9, 1, 0x4, &[6]), 0);
    // OVERRIDE_REGIONS | OVERRIDE_DATA | OVERRIDE_CFG on another point.
    ini.alloc(TRIGGER, &trigger(13, 1, 0xf0, &[1, 2]), 0);
    ini.alloc(TRIGGER, &trigger(13, 1 | 0x700, 0x8, &[3]), 0);
    // MATCH_DATA: data not contained -> a separate node.
    ini.alloc(TRIGGER, &trigger(8, 3, 0x1, &[0x0101]), 0);
    ini.alloc(TRIGGER, &trigger(8, 3, 0x2, &[0x0202]), 0);
    ini.alloc(TRIGGER, &trigger(8, 3, 0x4, &[0x0101]), 0);
    ini.alloc(ALLOC, &tlv(1, 0, &[1, 2, 0x10000, 1, 0]), 0);
    ini.alloc(ALLOC, &tlv(1, 0, &[2, 2, 0x10000, 1, 0]), 0);
    ini.alloc(REGION, &region(3, 3, REGION_DRAM_BUFFER, 2), 0);
    ini.alloc(REGION, &region(3, 4, REGION_DRAM_BUFFER, 1), 0);
    let mut calls = Vec::new();
    ini.init_cfg(|_, id| {
        calls.push(id);
        id != 2
    });
    let tp9 = ini.active_triggers(9);
    let tp13 = ini.active_triggers(13);
    let tp8 = ini.active_triggers(8);
    if tp9.len() != 1
        || regions_of(&tp9[0]) != 0x5
        || tp9[0][TRIGGER_BYTES..] != [5, 0, 0, 0, 6, 0, 0, 0]
    {
        return TestResult::Fail("MATCH_TIME_POINT trigger merge differs from Linux");
    }
    if tp13.len() != 1
        || regions_of(&tp13[0]) != 0x8
        || tp13[0].len() != TRIGGER_BYTES + 4
        || word(&tp13[0], 16) != 0x701
    {
        return TestResult::Fail("override policy trigger merge differs from Linux");
    }
    if tp8.len() != 2 || regions_of(&tp8[0]) != 0x5 || regions_of(&tp8[1]) != 0x2 {
        return TestResult::Fail("MATCH_DATA trigger merge differs from Linux");
    }
    if calls != [1, 2]
        || ini.ini_dest != location::DRAM
        || ini.regions[3].is_some()
        || ini.regions[4].is_none()
        || ini.unsupported_regions & (1 << 3) == 0
        || ini.unsupported_regions & (1 << 0) == 0
        || ini.unsupported_regions & (1 << 4) != 0
    {
        return TestResult::Fail("init_cfg allocation/region cleanup differs from Linux");
    }
    // A second EARLY (DRAM destination) keeps the active lists as they are.
    ini.init_cfg(|_, _| true);
    if ini.active_triggers(9).len() != 1 || ini.active_triggers(9)[0].len() != TRIGGER_BYTES + 8 {
        return TestResult::Fail("restart regenerated the active trigger list");
    }
    // SRAM destination: no further allocation passes.
    let mut sram = Ini::default();
    sram.alloc(ALLOC, &tlv(1, 0, &[1, 1, 0, 0, 0]), 0);
    let mut passes = 0;
    sram.init_cfg(|_, _| {
        passes += 1;
        true
    });
    sram.init_cfg(|_, _| {
        passes += 1;
        true
    });
    if passes != 1 || sram.ini_dest != location::SRAM {
        return TestResult::Fail("SRAM destination re-ran init_cfg");
    }
    TestResult::Pass
}

/// DRAM monitor: `iwl_dbg_tlv_alloc_fragments` geometry and allocation,
/// `struct iwl_buf_alloc_cmd`, `struct iwl_dram_info`, the Gen3 scratch
/// `hwm_cfg` and the Gen2 DBGC destination.
fn smoke_iwl_debug_ini_dram_monitor() -> TestResult {
    let mut ini = Ini::default();
    ini.alloc(ALLOC, &tlv(1, 0, &[1, 2, 0x40_0000, 4, 0x1000]), 0);
    ini.alloc(ALLOC, &tlv(1, 0, &[2, 2, 0x2_1000, 40, 0]), 0);
    ini.alloc(ALLOC, &tlv(1, 0, &[4, 2, 0x1000, 1, 0]), 0);
    let plan = |id, family| ini.fragment_plan(id, family);
    let expect = |num_frags, frag_pages, remain_pages, req_size, min_size| {
        Ok(Some(FragmentPlan {
            num_frags,
            frag_pages,
            remain_pages,
            req_size,
            min_size,
        }))
    };
    if plan(1, Family::Gen2) != expect(1, 1024, 1024, 0x40_0000, 0x1000)
        || plan(1, Family::Ax210) != expect(4, 256, 1024, 0x40_0000, 0x1000)
        || plan(2, Family::Bz) != expect(16, 3, 33, 0x2_1000, 0)
        || plan(2, Family::Gen2).is_ok()
        || plan(4, Family::Ax210).is_ok()
        || plan(4, Family::Bz).is_err()
        || plan(3, Family::Bz) != Ok(None)
    {
        return TestResult::Fail("fragment geometry differs from iwl_dbg_tlv_alloc_fragments");
    }
    // Halving retry: 256 pages fail, 128 succeed; the next fragment has
    // 128 + the rest.
    let geometry = plan(1, Family::Ax210).unwrap().unwrap();
    let mut asked = Vec::new();
    let got = allocate_fragments(geometry, |bytes| {
        asked.push(bytes);
        (bytes <= 0x8_0000).then_some(bytes)
    });
    if asked[..2] != [0x10_0000, 0x8_0000] || got.as_ref().map(|g| g.len()) != Ok(4) {
        return TestResult::Fail("fragment allocation retry differs from Linux");
    }
    // Nothing allocatable and below min_size: everything fails.
    if allocate_fragments(geometry, |_| None::<u32>).is_ok() {
        return TestResult::Fail("allocation below min_size kept");
    }
    let command = buf_alloc_cmd(2, &[(0x1_2345_6000, 0x3000), (0x7000, 0x1000)]);
    if word(&command, 0) != 2
        || word(&command, 4) != 2
        || word(&command, 8) != 2
        || command[12..20] != 0x1_2345_6000u64.to_le_bytes()
        || word(&command, 20) != 0x3000
        || word(&command, 32) != 0x1000
        || command.len() != 204
    {
        return TestResult::Fail("BUFFER_ALLOCATION layout differs from iwl_buf_alloc_cmd");
    }
    let frags = [
        vec![],
        vec![(0x10_0000, 0x10_0000), (0x20_0000, 0x10_0000)],
        vec![(0x30_0000, 0x3000)],
        vec![],
        vec![],
    ];
    let info = ini.dram_info(&frags);
    if word(&info, 0) != 0x7654_3210
        || word(&info, 4) != 0x89AB_CDEF
        || word(&info, 8) != 1
        || word(&info, 16) != 1
        || info[20..28] != 0x20_0000u64.to_le_bytes()
        || word(&info, 8 + 204) != 2
        || info[8 + 204 + 12..8 + 204 + 20] != 0x30_0000u64.to_le_bytes()
        || info.len() != 824
    {
        return TestResult::Fail("dram_info differs from iwl_dbg_tlv_update_drams");
    }
    if ini.buffer_commands(1, &frags[1]).len() != 1
        || !ini.buffer_commands(1, &frags[1][..1]).is_empty()
        || !ini.buffer_commands(3, &frags[2]).is_empty()
    {
        return TestResult::Fail("BUFFER_ALLOCATION commands differ from apply_buffer");
    }
    ini.ucode_preset = 3;
    let (flags, hwm) = ini.scratch_debug(Some((0x1_0000_0000, 0x10_0000)));
    if flags != (1 << 4 | 1 << 8)
        || hwm[..8] != 0x1_0000_0000u64.to_le_bytes()
        || word(&hwm, 8) != 0x10_0000
        || word(&hwm, 12) != 3
        || ini.scratch_debug(None).0 != 0
    {
        return TestResult::Fail("scratch hwm_cfg differs from iwl_pcie_ctxt_info_dbg_enable");
    }
    if ini.gen2_destination(Some((0x1234_5600, 0x10_0000)))
        != (Gen2Destination::Dram {
            base: 0x12_3456,
            end: 0x12_4455,
        })
        || ini.gen2_destination(None) != Gen2Destination::None
    {
        return TestResult::Fail("Gen2 DBGC destination differs from apply_destination_ini");
    }
    let mut sram = Ini::default();
    sram.alloc(ALLOC, &tlv(1, 0, &[1, 1, 0, 0, 0]), 0);
    if sram.scratch_debug(None).0 != (1 << 4 | 1 << 9)
        || sram.gen2_destination(None) != Gen2Destination::Sram
    {
        return TestResult::Fail("SRAM monitor destination differs from Linux");
    }
    if dbgc1_info(0x1_8000_0000, 0x10_0000) != [0, 0x8000_0400, 1, 0xf_fc00] {
        return TestResult::Fail("iwl_dbgc1_info differs from Linux");
    }
    TestResult::Pass
}

/// `iwl_dbg_tlv_apply_config` decoding (the Bz firmware's always-on
/// assert configuration among them) and the time point work check.
fn smoke_iwl_debug_ini_config_sets() -> TestResult {
    let mut ini = Ini::default();
    ini.alloc(TLV_CONF_SET, &tlv(1, 0, &[4, 5, 0, 0x360, 0x2000]), 0);
    ini.alloc(TLV_CONF_SET, &tlv(1, 0, &[4, 1, 0x10, 0xa2_7d14, 1]), 0);
    ini.alloc(TLV_CONF_SET, &tlv(1, 0, &[4, 2, 0, 0xa2_0000, 1]), 0);
    ini.alloc(
        TLV_CONF_SET,
        &tlv(1, 0, &[4, 4, 0, 0x80_0000, 9, 0x80_0004, 8]),
        0,
    );
    ini.alloc(TLV_CONF_SET, &tlv(1, 0, &[4, 6, 0x100, 0x40_0000, 0]), 0);
    ini.alloc(TLV_CONF_SET, &tlv(1, 0, &[1, 7, 0, 0, 0x2a]), 0);
    if ini.state != CfgState::Loaded || ini.has_work(5) || !ini.has_work(4) {
        return TestResult::Fail("config sets not kept per time point");
    }
    let ops = ini.configs(4);
    let expected = [
        ConfigOp::Csr(vec![(0x360, 0x2000)]),
        ConfigOp::Periphery(vec![(0xa2_7d24, 1)]),
        ConfigOp::Memory(vec![(0x80_0000, 9), (0x80_0004, 8)]),
        ConfigOp::DbgcDramAddr(vec![0x40_0100]),
    ];
    if ops != expected {
        return TestResult::Fail("config set writes differ from iwl_dbg_tlv_apply_config");
    }
    if !ini.configs(1).is_empty() || ini.ucode_preset != 0x2a {
        return TestResult::Fail("PERIPH_SCRATCH_HWM did not set the ucode preset");
    }
    TestResult::Pass
}

kernel_test_in!(
    "drivers/wireless/iwlwifi/fw_dump",
    smoke_iwl_debug_ini_tlv_alloc_follows_linux
);
kernel_test_in!(
    "drivers/wireless/iwlwifi/fw_dump",
    smoke_iwl_debug_ini_active_triggers_and_init_cfg
);
kernel_test_in!(
    "drivers/wireless/iwlwifi/fw_dump",
    smoke_iwl_debug_ini_dram_monitor
);
kernel_test_in!(
    "drivers/wireless/iwlwifi/fw_dump",
    smoke_iwl_debug_ini_config_sets
);
