// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! The ini error dump file against Linux fw/dbg.c and fw/error-dump.h.
use super::*;
use alloc::vec;
use narf_kernel_test::{kernel_test_in, TestResult};

const REGION_TLV: u32 = debug_ini::TLV_DEBUG_BASE + 3;
const TRIGGER_TLV: u32 = debug_ini::TLV_DEBUG_BASE + 4;

#[derive(Default)]
struct Fake {
    nic: bool,
    grabs: u32,
    writes: Vec<(u32, u32)>,
}

impl DumpIo for Fake {
    fn grab_nic_access(&mut self) -> bool {
        self.grabs += 1;
        self.nic
    }
    fn release_nic_access(&mut self) {
        self.grabs += 100;
    }
    fn read_mem(&mut self, address: u32, out: &mut [u8]) {
        for (i, chunk) in out.chunks_exact_mut(4).enumerate() {
            chunk.copy_from_slice(&((address + 4 * i as u32) ^ 0x5a00_0000).to_le_bytes());
        }
    }
    fn read_prph(&mut self, address: u32) -> u32 {
        match address {
            WMAL_MRSPF_STTS => 1 << 15,
            0xA0_476C => 0x0002_3456,
            0xA0_4774 => 7,
            _ => address | 0x1000_0000,
        }
    }
    fn write_prph(&mut self, address: u32, value: u32) {
        self.writes.push((address, value));
    }
    fn read_umac_prph(&mut self, address: u32) -> u32 {
        if address == WFPM_LMAC1_PS_CTL_RW {
            WFPM_PHYRF_STATE_ON
        } else {
            0
        }
    }
    fn read32(&mut self, address: u32) -> u32 {
        address | 0xC000_0000
    }
    fn read_config32(&mut self, offset: u32) -> Option<u32> {
        (offset < 0x100).then_some(0x8086_0000 | offset)
    }
    fn udelay(&mut self, _us: u32) {}
    fn monitor(&self, alloc_id: usize) -> Vec<(u64, u32)> {
        if alloc_id == 1 {
            vec![(0x1_0000_0000, 8)]
        } else {
            Vec::new()
        }
    }
    fn copy_monitor(&self, _alloc_id: usize, _index: usize, out: &mut [u8]) {
        out.fill(0xab);
    }
    fn paging(&self) -> Vec<u32> {
        vec![4, 8]
    }
    fn copy_paging(&self, index: usize, out: &mut [u8]) {
        out.fill(index as u8);
    }
}

fn region(id: u32, kind: u8, params: [u32; 4], addrs: &[u32], name: &str) -> Vec<u8> {
    // v3 ids carry the dump policy above bit 16; NO_LIMIT unless given.
    let id = if id >> 16 == 0 { id | 1 << 16 } else { id };
    let mut out = Vec::new();
    for value in [3u32, 0, id] {
        out.extend_from_slice(&value.to_le_bytes());
    }
    out.extend_from_slice(&[kind, 0, 0, 0]);
    let mut label = [0u8; 32];
    label[..name.len()].copy_from_slice(name.as_bytes());
    out.extend_from_slice(&label);
    for value in params.iter().chain(addrs) {
        out.extend_from_slice(&value.to_le_bytes());
    }
    out
}

fn trigger(point: u32, regions: u64) -> Vec<u8> {
    let mut out = Vec::new();
    for value in [1u32, 0, point, 5002, 1, 0, 0, 0, 0, 2, 0] {
        out.extend_from_slice(&value.to_le_bytes());
    }
    out.extend_from_slice(&regions.to_le_bytes());
    out
}

fn facts() -> Facts {
    let mut build_tag = [0u8; 64];
    build_tag[..6].copy_from_slice(b"89.1.0");
    Facts {
        family: Family::Ax210,
        hw_rev: 0x0000_0420,
        hw_step: 0,
        hw_rf_id: 0x1010_d000,
        versions: FwVersions {
            ver_type: 3,
            ver_subtype: 1,
            lmac_major: 89,
            lmac_minor: 0x2a,
            umac_major: 89,
            umac_minor: 0x2b,
        },
        build_tag,
    }
}

/// One `iwl_fw_ini_error_dump_data` TLV of the file: (type, len, payload).
fn entries(file: &[u8]) -> Vec<(u32, &[u8])> {
    let mut out = Vec::new();
    let mut at = 8;
    while at + 8 <= file.len() {
        let len = word(file, at + 4) as usize;
        out.push((word(file, at), &file[at + 8..at + 8 + len]));
        at += 8 + len;
    }
    out
}

fn ini_with(regions: &[Vec<u8>], triggers: &[Vec<u8>]) -> Ini {
    let mut ini = Ini::default();
    let mut info = Vec::new();
    for value in [1u32, 0, 0] {
        info.extend_from_slice(&value.to_le_bytes());
    }
    let mut name = [0u8; 64];
    name[..8].copy_from_slice(b"AlwaysOn");
    info.extend_from_slice(&name);
    ini.alloc(debug_ini::TLV_DEBUG_BASE, &info, 0);
    // A DBGC1 DRAM allocation: iwl_dbg_tlv_init_cfg drops a DRAM_BUFFER
    // region whose allocation id has no buffer (fragments succeed here).
    let mut alloc = Vec::new();
    for value in [1u32, 0, 1, 2, 0x1000, 1, 0] {
        alloc.extend_from_slice(&value.to_le_bytes());
    }
    ini.alloc(debug_ini::TLV_DEBUG_BASE + 1, &alloc, 0);
    for tlv in regions {
        ini.alloc(REGION_TLV, tlv, 0);
    }
    for tlv in triggers {
        ini.alloc(TRIGGER_TLV, tlv, 0);
    }
    ini.init_cfg(|_, _| true);
    ini
}

/// The file header, the dump-info TLV and the memory, register, monitor
/// and paging region collectors in region-id order.
fn smoke_iwl_fw_ini_dump_file_layout() -> TestResult {
    let regions = [
        region(
            1,
            region::PERIPHERY_MAC,
            [4, 0x10, 0, 0],
            &[0xA0_0000, 0xA0_0100],
            "prph_mac",
        ),
        region(
            2,
            region::PERIPHERY_PHY,
            [8, 0, 0, 0],
            &[0x20],
            "prph_phy_lmac1",
        ),
        region(
            4,
            region::DEVICE_MEMORY,
            [8, 0, 0, 0],
            &[0x80_0000],
            "dccm_tcm1",
        ),
        region(
            5,
            region::SPECIAL_DEVICE_MEMORY,
            [0x0004_0002, 0x30_1000, 8, 4],
            &[],
            "error_table_tcm1",
        ),
        region(8, region::PAGING, [0; 4], &[], "paged_mem"),
        region(
            16,
            region::INTERNAL_BUFFER,
            [1, 0x40_0000, 8, 0],
            &[],
            "monitor_smem",
        ),
        region(17, region::DRAM_BUFFER, [1, 0, 0, 0], &[], "monitor_dram"),
        region(18, region::CSR, [8, 0, 0, 0], &[0x200], "csr"),
        region(
            19,
            region::PCI_IOSF_CONFIG,
            [4, 0, 0, 0],
            &[0x10],
            "pci_config",
        ),
        region(
            20,
            region::PERIPHERY_MAC_RANGE,
            [0x100, 0, 0, 0],
            &[0xA0_2000, 8],
            "prph_mac_range",
        ),
        // A v3 region whose dump policy lacks NO_LIMIT is not collected.
        region(
            0x0002_0021,
            region::CSR,
            [4, 0, 0, 0],
            &[0x300],
            "brief_only",
        ),
    ];
    let ini = ini_with(&regions, &[trigger(tp::FW_ASSERT, u64::MAX)]);
    let trig = ini.active_triggers(tp::FW_ASSERT)[0].clone();
    let mut io = Fake {
        nic: true,
        ..Fake::default()
    };
    let Some(file) = file_gen(&ini, &trig, None, &facts(), &mut io) else {
        return TestResult::Fail("no dump for a fired FW_ASSERT trigger");
    };
    if word(&file, 0) != BARKER || word(&file, 4) as usize != file.len() || io.grabs != 101 {
        return TestResult::Fail("file header or NIC access differs from iwl_dump_ini_file_gen");
    }
    let list = entries(&file);
    let (kind, info) = list[0];
    if kind != 1 << 31
        || info.len() != 148 + 72
        || word(info, 0) != 1
        || word(info, 4) != tp::FW_ASSERT
        || word(info, 8) != 5002
        || word(info, 16) != 3
        || word(info, 20) != 1
        || word(info, 28) != (0x42 | 1 << 13)
        || word(info, 44) != 0x10d
        || word(info, 48) != 89
        || word(info, 60) != 0x2b
        || u64::from_le_bytes(info[68..76].try_into().unwrap())
            != u64::MAX & !ini.unsupported_regions
        || &info[80..86] != b"89.1.0"
        || word(info, 144) != 1
        || word(info, 148 + 4) != 64
        || &info[148 + 8..148 + 16] != b"AlwaysOn"
    {
        return TestResult::Fail("dump info differs from iwl_dump_ini_info");
    }
    let regions: Vec<(u8, u32, &[u8])> = list[1..]
        .iter()
        .map(|(kind, payload)| (*kind as u8, word(payload, 4), *payload))
        .collect();
    let ids: Vec<u32> = regions.iter().map(|r| r.1).collect();
    if ids != [1, 2, 4, 5, 8, 16, 17, 18, 19, 20] {
        use core::fmt::Write;
        let _ = writeln!(
            narf_console::Writer,
            "fw_ini_dump: collected region ids {ids:?}"
        );
        return TestResult::Fail("collected regions differ from the trigger's region order");
    }
    let find = |id: u32| regions.iter().find(|r| r.1 == id).unwrap().2;
    // PERIPHERY_MAC: two 4-byte ranges at addr + offset, header named.
    let mac = find(1);
    if word(mac, 0) != 1
        || word(mac, 8) != 2
        || word(mac, 12) != 32
        || &mac[16..24] != b"prph_mac"
        || mac.len() != 48 + 2 * (12 + 4)
        || word(mac, 48) != 4
        || word(mac, 52) != 0xA0_0010
        || word(mac, 60) != 0x10A0_0010
        || word(mac, 64 + 4) != 0xA0_0110
    {
        return TestResult::Fail("PERIPHERY_MAC region differs from iwl_dump_ini_prph_mac_iter");
    }
    // PERIPHERY_PHY: WMAL indirect reads (AX210: WMAL_INDRCT_RD_CMD1).
    let phy = find(2);
    if phy.len() != 48 + 12 + 8
        || word(phy, 60) != 0x1000_0000 | WMAL_MRSPF_1
        || io.writes[..2]
            != [
                (WMAL_INDRCT_RD_CMD1, 2 << 28 | 0x20),
                (WMAL_INDRCT_RD_CMD1, 2 << 28 | 0x24),
            ]
    {
        return TestResult::Fail("PERIPHERY_PHY region differs from the WMAL indirect read");
    }
    let mem = find(4);
    if mem.len() != 48 + 12 + 8 || word(mem, 52) != 0x80_0000 || word(mem, 60) != 0x5a80_0000 {
        return TestResult::Fail("DEVICE_MEMORY region differs from iwl_dump_ini_dev_mem_iter");
    }
    let special = find(5);
    if special.len() != 52 + 12 + 8
        || word(special, 48) != 0x0004_0002
        || word(special, 52) != 8
        || word(special, 56) != 0x30_1004
    {
        return TestResult::Fail("SPECIAL_DEVICE_MEMORY region differs from Linux");
    }
    // PAGING: blocks after the CSS one, page_num from 1.
    let paging = find(8);
    if word(paging, 8) != 1
        || paging.len() != 48 + 12 + 8
        || word(paging, 52) != 1
        || paging[60] != 1
    {
        return TestResult::Fail("PAGING region differs from iwl_dump_ini_paging_iter");
    }
    // INTERNAL_BUFFER: monitor header (write pointer >> 2 from AX210).
    let smem = find(16);
    if smem.len() != 60 + 12 + 8
        || word(smem, 48) != 0x0002_3456 >> 2
        || word(smem, 52) != 7
        || word(smem, 64) != 0x40_0000
    {
        return TestResult::Fail("INTERNAL_BUFFER region differs from iwl_dump_ini_mon_smem_*");
    }
    let dram = find(17);
    if dram.len() != 60 + 12 + 8
        || dram[64..72] != 0x1_0000_0000u64.to_le_bytes()
        || dram[72] != 0xab
    {
        return TestResult::Fail("DRAM_BUFFER region differs from iwl_dump_ini_mon_dram_iter");
    }
    let csr = find(18);
    if word(csr, 52) != 0x200 || word(csr, 60) != 0xC000_0200 || word(csr, 64) != 0xC000_0204 {
        return TestResult::Fail("CSR region differs from iwl_dump_ini_csr_iter");
    }
    if word(find(19), 60) != 0x8086_0010 {
        return TestResult::Fail("PCI config region differs from iwl_dump_ini_config_iter");
    }
    let range = find(20);
    if range.len() != 48 + 12 + 8 || word(range, 52) != 0xA0_2100 || word(range, 64) != 0x10A0_2104
    {
        return TestResult::Fail("PERIPHERY_MAC_RANGE region differs from Linux");
    }
    TestResult::Pass
}

/// Time point and access rules: PHY regions only at FW_ASSERT, NIC-access
/// regions dropped without access, no file without a region.
fn smoke_iwl_fw_ini_dump_collection_rules() -> TestResult {
    let regions = [
        region(
            2,
            region::PERIPHERY_PHY,
            [4, 0, 0, 0],
            &[0x20],
            "prph_phy_lmac1",
        ),
        region(4, region::DEVICE_MEMORY, [4, 0, 0, 0], &[0x80_0000], "dccm"),
        region(18, region::CSR, [4, 0, 0, 0], &[0x200], "csr"),
        region(
            19,
            region::PCI_IOSF_CONFIG,
            [4, 0, 0, 0],
            &[0x200],
            "pci_config",
        ),
    ];
    let ini = ini_with(
        &regions,
        &[trigger(tp::FW_HW_ERROR, 0x000c_0014), trigger(13, 0)],
    );
    let trig = ini.active_triggers(tp::FW_HW_ERROR)[0].clone();
    let mut io = Fake::default();
    let Some(file) = file_gen(&ini, &trig, None, &facts(), &mut io) else {
        return TestResult::Fail("CSR region not collected without NIC access");
    };
    let list = entries(&file);
    // PHY (not FW_ASSERT), DEVICE_MEMORY (no NIC access) and the failing
    // PCI config read are all left out; CSR needs no NIC access.
    if list.len() != 2 || word(list[1].1, 4) != 18 || !io.writes.is_empty() {
        return TestResult::Fail("region collection rules differ from Linux");
    }
    if file_gen(
        &ini,
        ini.active_triggers(13).first().unwrap(),
        None,
        &facts(),
        &mut io,
    )
    .is_some()
    {
        return TestResult::Fail("a trigger without regions produced a dump");
    }
    let empty = ini_with(&[], &[trigger(tp::FW_ASSERT, 1)]);
    if file_gen(
        &empty,
        &empty.active_triggers(tp::FW_ASSERT)[0],
        None,
        &facts(),
        &mut io,
    )
    .is_some()
    {
        return TestResult::Fail("a dump with no collected region was produced");
    }
    if FwVersions::from_alive(&{
        let mut alive = vec![0u8; 144];
        alive[4..8].copy_from_slice(&89u32.to_le_bytes());
        alive[12] = 1;
        alive[13] = 3;
        alive[104..108].copy_from_slice(&7u32.to_le_bytes());
        alive
    }) != (FwVersions {
        ver_type: 3,
        ver_subtype: 1,
        lmac_major: 89,
        lmac_minor: 0,
        umac_major: 0,
        umac_minor: 7,
    }) {
        return TestResult::Fail("ALIVE versions differ from iwl_fwrt_update_fw_versions");
    }
    TestResult::Pass
}

kernel_test_in!(
    "drivers/wireless/iwlwifi/fw_dump",
    smoke_iwl_fw_ini_dump_file_layout
);
kernel_test_in!(
    "drivers/wireless/iwlwifi/fw_dump",
    smoke_iwl_fw_ini_dump_collection_rules
);
