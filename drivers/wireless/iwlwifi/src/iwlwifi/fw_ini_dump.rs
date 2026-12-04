// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Region-based firmware error dump (B28 part 3): Linux fw/dbg.c
//! `iwl_fw_error_ini_dump` -> `iwl_dump_ini_file_gen`.
//!
//! A fired ini trigger (debug_ini.rs) names regions by id; each region TLV
//! says what to read (`iwl_dump_ini_region_ops`). The file is Linux's:
//! `struct iwl_fw_ini_dump_file_hdr`, the `iwl_fw_ini_dump_info` TLV, then
//! one `iwl_fw_ini_error_dump_data` TLV per collected region with its
//! header and ranges (fw/error-dump.h), so Intel's parsers read it.
use super::debug_ini::{self, tp, Family, Ini};
use alloc::vec::Vec;

/// `IWL_FW_INI_ERROR_DUMP_BARKER`, `IWL_INI_DUMP_VER`,
/// `IWL_INI_DUMP_INFO_TYPE`.
pub(in crate::iwlwifi) const BARKER: u32 = 0x1478_9633;
const DUMP_VER: u32 = 1;
const DUMP_INFO_TYPE: u32 = 1 << 31;
const MAX_NAME: usize = 32;
const BUILD_TAG: usize = 64;

/// fw/error-dump.h sizes: `iwl_fw_ini_error_dump_data`,
/// `iwl_fw_ini_error_dump_header`, `iwl_fw_ini_error_dump_range`,
/// `iwl_fw_ini_err_table_dump`, `iwl_fw_ini_monitor_dump`,
/// `iwl_fw_ini_special_device_memory`, `iwl_fw_ini_dump_info`,
/// `iwl_fw_ini_dump_cfg_name`.
const DATA_HDR: usize = 8;
pub(in crate::iwlwifi) const HEADER: usize = 48;
pub(in crate::iwlwifi) const RANGE: usize = 12;
const ERR_TABLE: usize = 52;
const MONITOR: usize = 60;
const SPECIAL_MEM: usize = 52;
const INFO: usize = 148;
const CFG_NAME: usize = 72;

/// `enum iwl_fw_ini_region_type`.
mod region {
    pub const INTERNAL_BUFFER: u8 = 2;
    pub const DRAM_BUFFER: u8 = 3;
    pub const LMAC_ERROR_TABLE: u8 = 6;
    pub const UMAC_ERROR_TABLE: u8 = 7;
    pub const RSP_OR_NOTIF: u8 = 8;
    pub const DEVICE_MEMORY: u8 = 9;
    pub const PERIPHERY_MAC: u8 = 10;
    pub const PERIPHERY_PHY: u8 = 11;
    pub const PAGING: u8 = 13;
    pub const CSR: u8 = 14;
    pub const DRAM_IMR: u8 = 15;
    pub const PCI_IOSF_CONFIG: u8 = 16;
    pub const SPECIAL_DEVICE_MEMORY: u8 = 17;
    pub const DBGI_SRAM: u8 = 18;
    pub const PERIPHERY_MAC_RANGE: u8 = 19;
    pub const PERIPHERY_PHY_RANGE: u8 = 20;
    pub const PERIPHERY_SNPS_DPHYIP: u8 = 21;
    pub const NUM: u8 = 22;
}

/// `IWL_FW_INI_DEBUG_DUMP_POLICY_NO_LIMIT` (the verbose dump type).
const POLICY_NO_LIMIT: u32 = 1 << 0;

/// iwl-prph.h: PHY / DPHY indirect access and the monitor pointers.
const WMAL_INDRCT_RD_CMD1: u32 = 0xAD_FD44;
const WMAL_INDRCT_CMD1: u32 = 0xAD_FC14;
const WMAL_MRSPF_1: u32 = 0xAD_FC20;
const WMAL_MRSPF_STTS: u32 = 0xAD_FC24;
const WMAL_TIMEOUT_VAL: u32 = 0xA5A5_A5A2;
const WFPM_LMAC1_PS_CTL_RW: u32 = 0xA0_3380;
const WFPM_LMAC2_PS_CTL_RW: u32 = 0xA0_33C0;
const WFPM_PHYRF_STATE_ON: u32 = 5;
const HBUS_TIMEOUT: u32 = 0xA5A5_A5A1;
const WFPM_DPHY_OFF: u32 = 0xDF_10FF;
const DPHYIP_INDIRECT: u32 = 0xA2_D800;
const DBGI_SRAM_RDATA_LSB: u32 = 0xA2_E154;
const DBGI_SRAM_RDATA_MSB: u32 = 0xA2_E158;
/// `IWL_CFG_RF_TYPE_{JF2,JF1,HR2,HR1}`: no MRSPF status poll.
const RF_NO_STATUS: [u32; 4] = [0x105, 0x108, 0x10A, 0x10C];

/// `struct iwl_fw_mon_reg` (address, mask) of `mon_{dram,smem,dbgi}_regs`.
type MonReg = Option<(u32, u32)>;

fn mon_regs(family: Family, kind: u8) -> [MonReg; 3] {
    match (kind, family) {
        // LDBG_M2S_BUF_WPTR / LDBG_M2S_BUF_WRAP_CNT on every family.
        (region::INTERNAL_BUFFER, _) => [
            Some((0xA0_476C, 0x000F_FFFF)),
            Some((0xA0_4774, 0x000F_FFFF)),
            None,
        ],
        // MON_BUFF_WRPTR_VER2 / MON_BUFF_CYCLE_CNT_VER2 (22000).
        (region::DRAM_BUFFER, Family::Gen2) => [
            Some((0xA0_3C24, u32::MAX)),
            Some((0xA0_3C28, u32::MAX)),
            None,
        ],
        // DBGC_CUR_DBGBUF_STATUS (offset, index) / DBGC_DBGBUF_WRAP_AROUND.
        (region::DRAM_BUFFER, _) => [
            Some((0xD0_3C1C, 0x00FF_FFFF)),
            Some((0xD0_3C2C, u32::MAX)),
            Some((0xD0_3C1C, 0x0F00_0000)),
        ],
        // DBGI_SRAM_FIFO_POINTERS (Bz/Sc only).
        (region::DBGI_SRAM, Family::Bz) => [Some((0xA2_E148, 0x0FFF)), None, None],
        _ => [None, None, None],
    }
}

/// The device reads a dump needs, all inside one NIC-access grab
/// (`iwl_trans_*_no_grab`, `iwl_trans_read_prph`, `iwl_read32`).
pub(in crate::iwlwifi) trait DumpIo {
    fn grab_nic_access(&mut self) -> bool;
    fn release_nic_access(&mut self);
    /// `iwl_trans_read_mem_bytes_no_grab`: `out.len() / 4` dwords.
    fn read_mem(&mut self, address: u32, out: &mut [u8]);
    fn read_prph(&mut self, address: u32) -> u32;
    fn write_prph(&mut self, address: u32, value: u32);
    /// `iwl_read_umac_prph_no_grab`.
    fn read_umac_prph(&mut self, address: u32) -> u32;
    fn read32(&mut self, address: u32) -> u32;
    /// `iwl_trans_read_config32`; `None` on a config-space error.
    fn read_config32(&mut self, offset: u32) -> Option<u32>;
    fn udelay(&mut self, us: u32);
    /// `trans->dbg.fw_mon_ini[alloc_id]` fragments: bus address, bytes.
    fn monitor(&self, alloc_id: usize) -> Vec<(u64, u32)>;
    fn copy_monitor(&self, alloc_id: usize, index: usize, out: &mut [u8]);
    /// `trans->init_dram.paging` block sizes (index 0 is the CSS block).
    fn paging(&self) -> Vec<u32>;
    fn copy_paging(&self, index: usize, out: &mut [u8]);
}

/// `fwrt->dump.fw_ver` (`iwl_fwrt_update_fw_versions` from ALIVE).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(in crate::iwlwifi) struct FwVersions {
    pub ver_type: u32,
    pub ver_subtype: u32,
    pub lmac_major: u32,
    pub lmac_minor: u32,
    pub umac_major: u32,
    pub umac_minor: u32,
}

impl FwVersions {
    /// `struct iwl_alive_ntf` v6..v8: `lmac_data[0]` (`ver_major`,
    /// `ver_minor`, `ver_subtype`, `ver_type`) at 4, `umac_data` at 100.
    pub(in crate::iwlwifi) fn from_alive(alive: &[u8]) -> Self {
        Self {
            ver_type: u32::from(alive.get(13).copied().unwrap_or(0)),
            ver_subtype: u32::from(alive.get(12).copied().unwrap_or(0)),
            lmac_major: word(alive, 4),
            lmac_minor: word(alive, 8),
            umac_major: word(alive, 100),
            umac_minor: word(alive, 104),
        }
    }
}

/// What `iwl_dump_ini_info` reports about the device and image.
#[derive(Clone, Copy, Debug)]
pub(in crate::iwlwifi) struct Facts {
    pub family: Family,
    /// `CSR_HW_REV`, `trans->info.hw_rev_step`, `CSR_HW_RF_ID`.
    pub hw_rev: u32,
    pub hw_step: u32,
    pub hw_rf_id: u32,
    pub versions: FwVersions,
    /// `fw->human_readable`.
    pub build_tag: [u8; BUILD_TAG],
}

fn word(data: &[u8], at: usize) -> u32 {
    data.get(at..at + 4)
        .map_or(0, |b| u32::from_le_bytes(b.try_into().unwrap()))
}
fn put(data: &mut [u8], at: usize, value: u32) {
    data[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

/// One region TLV (`struct iwl_fw_ini_region_tlv`).
#[derive(Clone, Copy)]
struct Region<'a>(&'a [u8]);

impl Region<'_> {
    fn w(&self, at: usize) -> u32 {
        word(self.0, at)
    }
    fn kind(&self) -> u8 {
        self.0[12]
    }
    /// `addrs[]` length (`iwl_tlv_array_len`) and entry.
    fn addr_count(&self) -> usize {
        (self.0.len() - debug_ini::REGION_BYTES) / 4
    }
    fn addr(&self, index: usize) -> Option<u32> {
        (index < self.addr_count()).then(|| self.w(debug_ini::REGION_BYTES + index * 4))
    }
    /// `addrs[]` as `struct iwl_fw_ini_addr_size` pairs.
    fn pair_count(&self) -> usize {
        (self.0.len() - debug_ini::REGION_BYTES) / 8
    }
    fn pair(&self, index: usize) -> Option<(u32, u32)> {
        let at = debug_ini::REGION_BYTES + index * 8;
        (index < self.pair_count()).then(|| (self.w(at), self.w(at + 4)))
    }
    /// `dev_addr.size` / `dev_addr.offset` (also `dram_alloc_id`,
    /// `internal_buffer.alloc_id` and `err_table.version` at 48).
    fn size(&self) -> u32 {
        self.w(48)
    }
    fn offset(&self) -> u32 {
        self.w(52)
    }
}

/// A prepared region: its type, NIC-access need and range count.
struct Prep {
    nic: bool,
    ranges: u32,
    size: u32,
}

/// `get_num_of_ranges` / `get_size` of `iwl_dump_ini_region_ops`; `None`
/// for a type without ops (and TXF/RXF/DRAM_IMR, not collected here).
fn prepare(reg: Region<'_>, io: &impl DumpIo, fw_pkt: Option<&[u8]>) -> Option<Prep> {
    // Linux sizes in u32; a wrapped size fails its allocation there.
    let mem = |ranges: u32, size: u32, header: usize| {
        let total = if size == 0 || ranges == 0 {
            Some(0)
        } else {
            size.checked_add(RANGE as u32)
                .and_then(|r| r.checked_mul(ranges))
                .and_then(|r| r.checked_add(header as u32))
        };
        (ranges, total.unwrap_or(u32::MAX))
    };
    let addrs = || reg.addr_count() as u32;
    let (nic, (ranges, size)) = match reg.kind() {
        region::INTERNAL_BUFFER => {
            let size = reg.w(56);
            let total = if size == 0 {
                0
            } else {
                size.saturating_add((MONITOR + RANGE) as u32)
            };
            (true, (1, total))
        }
        region::DRAM_BUFFER => {
            let frags: Vec<u32> = io
                .monitor(reg.size() as usize)
                .into_iter()
                .map(|f| f.1)
                .take_while(|&s| s != 0)
                .collect();
            let mut total = frags.iter().fold(0u32, |sum, s| {
                sum.saturating_add(s.saturating_add(RANGE as u32))
            });
            if total != 0 {
                total = total.saturating_add(MONITOR as u32);
            }
            (true, (frags.len() as u32, total))
        }
        region::LMAC_ERROR_TABLE | region::UMAC_ERROR_TABLE => {
            let size = reg.w(56);
            let total = if size == 0 {
                0
            } else {
                size.saturating_add((ERR_TABLE + RANGE) as u32)
            };
            (true, (1, total))
        }
        region::RSP_OR_NOTIF => {
            let size = fw_pkt.map_or(0, |p| p.len().saturating_sub(4) as u32);
            let total = if size == 0 {
                0
            } else {
                size.saturating_add((HEADER + RANGE) as u32)
            };
            (false, (1, total))
        }
        region::DEVICE_MEMORY
        | region::PERIPHERY_MAC
        | region::PERIPHERY_PHY
        | region::PERIPHERY_SNPS_DPHYIP => (true, mem(addrs(), reg.size(), HEADER)),
        region::CSR | region::PCI_IOSF_CONFIG => (false, mem(addrs(), reg.size(), HEADER)),
        region::DBGI_SRAM => (true, mem(addrs(), reg.size(), MONITOR)),
        region::PERIPHERY_MAC_RANGE | region::PERIPHERY_PHY_RANGE => {
            let count = reg.pair_count();
            let total = if count == 0 {
                0
            } else {
                (0..count)
                    .filter_map(|i| reg.pair(i))
                    .try_fold(HEADER as u32, |sum, (_, size)| {
                        sum.checked_add(size)?.checked_add(RANGE as u32)
                    })
                    .unwrap_or(u32::MAX)
            };
            (true, (count as u32, total))
        }
        region::PAGING => {
            let paging = io.paging();
            let ranges = paging.len().saturating_sub(1) as u32;
            let total = paging.iter().skip(1).fold(HEADER as u32, |sum, s| {
                sum.saturating_add(s.saturating_add(RANGE as u32))
            });
            (false, (ranges, total))
        }
        region::SPECIAL_DEVICE_MEMORY => {
            let size = reg.w(56);
            let total = if size == 0 {
                0
            } else {
                size.saturating_add((SPECIAL_MEM + RANGE) as u32)
            };
            (true, (1, total))
        }
        _ => return None,
    };
    Some(Prep { nic, ranges, size })
}

fn mon_reg(io: &mut impl DumpIo, alloc_id: u32, reg: MonReg) -> u32 {
    // DBGCi headers sit 0x100 apart from DBGC1's.
    let offset = alloc_id.wrapping_sub(1).wrapping_mul(0x100);
    match reg {
        Some((address, mask)) if address != 0 && mask != 0 => {
            (io.read_prph(address.wrapping_add(offset)) & mask) >> mask.trailing_zeros()
        }
        _ => 0,
    }
}

/// `fill_mem_hdr`: the header past `iwl_fw_ini_error_dump_header`;
/// returns the header size.
fn fill_header(reg: Region<'_>, family: Family, io: &mut impl DumpIo, out: &mut [u8]) -> usize {
    put(out, 0, DUMP_VER);
    match reg.kind() {
        region::INTERNAL_BUFFER | region::DRAM_BUFFER | region::DBGI_SRAM => {
            let alloc_id = if reg.kind() == region::DBGI_SRAM {
                debug_ini::DBGC1 as u32
            } else {
                reg.size()
            };
            let [write, cycle, frag] = mon_regs(family, reg.kind());
            let mut write_ptr = mon_reg(io, alloc_id, write);
            if family != Family::Gen2 {
                write_ptr >>= 2;
            }
            put(out, HEADER, write_ptr);
            put(out, HEADER + 4, mon_reg(io, alloc_id, cycle));
            put(out, HEADER + 8, mon_reg(io, alloc_id, frag));
            MONITOR
        }
        region::LMAC_ERROR_TABLE | region::UMAC_ERROR_TABLE => {
            put(out, HEADER, reg.w(48));
            ERR_TABLE
        }
        region::SPECIAL_DEVICE_MEMORY => {
            out[HEADER..HEADER + 4].copy_from_slice(&reg.0[48..52]);
            SPECIAL_MEM
        }
        _ => HEADER,
    }
}

/// `iwl_dump_ini_prph_phy_iter_common`.
fn phy_range(
    family: Family,
    rf_type: u32,
    io: &mut impl DumpIo,
    out: &mut [u8],
    address: u32,
    size: u32,
    offset: u32,
) {
    let write = if family == Family::Gen2 {
        WMAL_INDRCT_CMD1
    } else {
        WMAL_INDRCT_RD_CMD1
    }
    .wrapping_add(offset);
    let read = WMAL_MRSPF_1.wrapping_add(offset);
    let state = io.read_umac_prph(if offset != 0 {
        WFPM_LMAC2_PS_CTL_RW
    } else {
        WFPM_LMAC1_PS_CTL_RW
    });
    for (i, at) in (0..size as usize / 4).map(|i| (i as u32 * 4, RANGE + i * 4)) {
        if state == HBUS_TIMEOUT || state & 0xF != WFPM_PHYRF_STATE_ON {
            put(out, at, WFPM_DPHY_OFF);
            continue;
        }
        // WMAL_INDRCT_CMD: burst read of the byte address.
        io.write_prph(write, (2 << 28) | (address.wrapping_add(i) & 0xF_FFFF));
        if !RF_NO_STATUS.contains(&rf_type) {
            io.udelay(2);
            let status = io.read_prph(WMAL_MRSPF_STTS);
            // Abort on a timeout or an empty FIFO1.
            if status == WMAL_TIMEOUT_VAL || status & (1 << 15) == 0 {
                break;
            }
        }
        put(out, at, io.read_prph(read));
    }
}

/// `fill_range` for range `index`; `Some(range bytes)` or a region error.
fn fill_range(
    reg: Region<'_>,
    facts: &Facts,
    io: &mut impl DumpIo,
    fw_pkt: Option<&[u8]>,
    index: usize,
    out: &mut [u8],
) -> Option<usize> {
    let rf_type = (facts.hw_rf_id & 0x0FFF_F000) >> 12;
    let (size, base): (u32, u32) = match reg.kind() {
        region::INTERNAL_BUFFER => {
            let (base, size) = (reg.w(52), reg.w(56));
            io.read_mem(base, out.get_mut(RANGE..RANGE + size as usize)?);
            (size, base)
        }
        region::DRAM_BUFFER => {
            let alloc_id = reg.size() as usize;
            let (address, size) = *io.monitor(alloc_id).get(index)?;
            out[4..12].copy_from_slice(&address.to_le_bytes());
            put(out, 0, size);
            io.copy_monitor(alloc_id, index, out.get_mut(RANGE..RANGE + size as usize)?);
            return Some(RANGE + size as usize);
        }
        region::LMAC_ERROR_TABLE | region::UMAC_ERROR_TABLE | region::SPECIAL_DEVICE_MEMORY => {
            let (base, size) = (reg.w(52).wrapping_add(reg.w(60)), reg.w(56));
            io.read_mem(base, out.get_mut(RANGE..RANGE + size as usize)?);
            (size, base)
        }
        region::RSP_OR_NOTIF => {
            let packet = fw_pkt?;
            // The iwl_cmd_header in the range union, then the payload.
            out[4..8].copy_from_slice(packet.get(..4)?);
            let payload = &packet[4..];
            put(out, 0, payload.len() as u32);
            out.get_mut(RANGE..RANGE + payload.len())?
                .copy_from_slice(payload);
            return Some(RANGE + payload.len());
        }
        region::DEVICE_MEMORY => {
            let base = reg.addr(index)?.wrapping_add(reg.offset());
            let size = reg.size();
            io.read_mem(base, out.get_mut(RANGE..RANGE + size as usize)?);
            (size, base)
        }
        region::PERIPHERY_MAC | region::CSR | region::PCI_IOSF_CONFIG => {
            let base = reg.addr(index)?.wrapping_add(reg.offset());
            let size = reg.size();
            out.get(RANGE..RANGE + size as usize)?;
            for i in 0..size / 4 {
                let address = base.wrapping_add(i * 4);
                let value = match reg.kind() {
                    region::PERIPHERY_MAC => io.read_prph(address),
                    region::CSR => io.read32(address),
                    _ => io.read_config32(address)?,
                };
                put(out, RANGE + i as usize * 4, value);
            }
            (size, base)
        }
        region::PERIPHERY_MAC_RANGE => {
            let (address, size) = reg.pair(index)?;
            let base = reg.w(48).wrapping_add(address);
            out.get(RANGE..RANGE + size as usize)?;
            for i in 0..size / 4 {
                let value = io.read_prph(base.wrapping_add(i * 4));
                put(out, RANGE + i as usize * 4, value);
            }
            (size, base)
        }
        region::PERIPHERY_PHY | region::PERIPHERY_PHY_RANGE => {
            let (address, size, offset) = if reg.kind() == region::PERIPHERY_PHY {
                (reg.addr(index)?, reg.size(), reg.offset())
            } else {
                let (address, size) = reg.pair(index)?;
                (address, size, reg.w(48))
            };
            out.get(RANGE..RANGE + size as usize)?;
            phy_range(facts.family, rf_type, io, out, address, size, offset);
            (size, address)
        }
        region::PERIPHERY_SNPS_DPHYIP => {
            let address = reg.addr(index)?;
            let (size, offset) = (reg.size(), reg.offset());
            out.get(RANGE..RANGE + size as usize)?;
            let indirect = DPHYIP_INDIRECT.wrapping_add(offset);
            let state = io.read_umac_prph(if offset != 0 {
                WFPM_LMAC2_PS_CTL_RW
            } else {
                WFPM_LMAC1_PS_CTL_RW
            });
            for i in 0..size / 4 {
                let at = RANGE + i as usize * 4;
                if state == HBUS_TIMEOUT || state & 0xF != WFPM_PHYRF_STATE_ON {
                    put(out, at, WFPM_DPHY_OFF);
                    continue;
                }
                io.write_prph(indirect, address.wrapping_add(i * 4));
                io.udelay(1);
                put(out, at, (io.read_prph(indirect) & 0xFF00_0000) >> 24);
            }
            (size, address)
        }
        region::DBGI_SRAM => {
            let size = reg.size();
            out.get(RANGE..RANGE + size as usize)?;
            for i in 0..size / 4 {
                let value = io.read_prph(if i % 2 == 1 {
                    DBGI_SRAM_RDATA_MSB
                } else {
                    DBGI_SRAM_RDATA_LSB
                });
                if super::fw_dump::hw_error_value(value) {
                    return None;
                }
                put(out, RANGE + i as usize * 4, value);
            }
            put(out, 0, size);
            return Some(RANGE + size as usize);
        }
        region::PAGING => {
            // Paged indices start at 1, past the CSS block.
            let size = *io.paging().get(index + 1)?;
            put(out, 4, index as u32 + 1);
            io.copy_paging(index + 1, out.get_mut(RANGE..RANGE + size as usize)?);
            put(out, 0, size);
            return Some(RANGE + size as usize);
        }
        _ => return None,
    };
    put(out, 0, size);
    put(out, 4, base);
    Some(RANGE + size as usize)
}

/// `iwl_dump_ini_info`: the first TLV of the file.
fn dump_info(ini: &Ini, trigger: &[u8], facts: &Facts) -> Vec<u8> {
    let names = ini.debug_info.len();
    let size = DATA_HDR + INFO + names * CFG_NAME;
    let mut out = alloc::vec![0u8; size];
    put(&mut out, 0, DUMP_INFO_TYPE);
    put(&mut out, 4, (size - DATA_HDR) as u32);
    let info = &mut out[DATA_HDR..];
    let cdb = (facts.hw_rf_id >> 28) & 1;
    let regions =
        u64::from_le_bytes(trigger[44..52].try_into().unwrap()) & !ini.unsupported_regions;
    let fields = [
        DUMP_VER,
        word(trigger, 8),
        word(trigger, 12),
        // external_ini_cfg: NARF loads no iwl-debug-yoyo.bin.
        0,
        facts.versions.ver_type,
        facts.versions.ver_subtype,
        facts.hw_step,
        ((facts.hw_rev & 0x000F_FFF0) >> 4) | (cdb << 13),
        facts.hw_rf_id & 0xF,
        (facts.hw_rf_id & 0xF0) >> 4,
        (facts.hw_rf_id & 0xF00) >> 8,
        (facts.hw_rf_id & 0x0FFF_F000) >> 12,
        facts.versions.lmac_major,
        facts.versions.lmac_minor,
        facts.versions.umac_major,
        facts.versions.umac_minor,
        ini.ini_dest,
    ];
    for (index, value) in fields.iter().enumerate() {
        put(info, index * 4, *value);
    }
    info[68..76].copy_from_slice(&regions.to_le_bytes());
    put(info, 76, BUILD_TAG as u32);
    info[80..80 + BUILD_TAG].copy_from_slice(&facts.build_tag);
    put(info, 144, names as u32);
    for (index, debug_info) in ini.debug_info.iter().enumerate() {
        let at = INFO + index * CFG_NAME;
        info[at..at + 4].copy_from_slice(&debug_info[8..12]);
        put(info, at + 4, 64);
        info[at + 8..at + CFG_NAME].copy_from_slice(&debug_info[12..76]);
    }
    out
}

/// `iwl_dump_ini_file_gen` for one fired trigger (`iwl_fw_ini_trigger_on`
/// without the consecutive-trigger window): the regions it names that
/// the image still supports, collected in id order under one NIC-access
/// grab. `None` when nothing was collected.
pub(in crate::iwlwifi) fn file_gen(
    ini: &Ini,
    trigger: &[u8],
    fw_pkt: Option<&[u8]>,
    facts: &Facts,
    io: &mut impl DumpIo,
) -> Option<Vec<u8>> {
    let point = word(trigger, 8);
    let raw_mask = u64::from_le_bytes(trigger.get(44..52)?.try_into().ok()?);
    if !ini.valid() || point == tp::INVALID || point >= tp::NUM || raw_mask == 0 {
        return None;
    }
    let mask = raw_mask & !ini.unsupported_regions;
    let mut regions = Vec::new();
    for (id, tlv) in ini.regions.iter().enumerate() {
        let Some(tlv) = tlv.as_deref() else {
            continue;
        };
        let reg = Region(tlv);
        if mask & (1 << id) == 0 || reg.kind() >= region::NUM {
            continue;
        }
        // PHY peripheries only on a firmware assert; DRAM_IMR is not
        // collected by NARF (no IMR-to-SRAM transfer).
        if matches!(
            reg.kind(),
            region::PERIPHERY_PHY | region::PERIPHERY_PHY_RANGE | region::PERIPHERY_SNPS_DPHYIP
        ) && point != tp::FW_ASSERT
            || reg.kind() == region::DRAM_IMR
        {
            continue;
        }
        // The verbose dump type needs the region's NO_LIMIT policy.
        if word(tlv, 0) >= 2 && (word(tlv, 8) >> 16) & POLICY_NO_LIMIT == 0 {
            continue;
        }
        let Some(prep) = prepare(reg, io, fw_pkt) else {
            continue;
        };
        if (prep.size as usize) < HEADER {
            continue;
        }
        regions.push((id, reg, prep));
    }
    let info = dump_info(ini, trigger, facts);
    let mut file = Vec::new();
    file.extend_from_slice(&BARKER.to_le_bytes());
    file.extend_from_slice(&[0; 4]);
    file.extend_from_slice(&info);
    let start = file.len();
    let nic = io.grab_nic_access();
    for (id, reg, prep) in regions {
        if prep.nic && !nic {
            continue;
        }
        let at = file.len();
        // vzalloc of the region's size; failure skips the region.
        if file.try_reserve(DATA_HDR + prep.size as usize).is_err() {
            continue;
        }
        file.resize(at + DATA_HDR + prep.size as usize, 0);
        let entry = &mut file[at..];
        entry[..4].copy_from_slice(&reg.0[12..16]);
        put(entry, 4, prep.size);
        let header = &mut entry[DATA_HDR..];
        put(header, 4, id as u32);
        put(header, 8, prep.ranges);
        put(header, 12, MAX_NAME as u32);
        header[16..HEADER].copy_from_slice(&reg.0[16..48]);
        let used = fill_header(reg, facts.family, io, header);
        let mut offset = used;
        let mut ok = used <= header.len();
        for index in 0..prep.ranges as usize {
            if !ok {
                break;
            }
            match fill_range(reg, facts, io, fw_pkt, index, &mut header[offset..]) {
                Some(size) if offset + size <= header.len() => offset += size,
                _ => ok = false,
            }
        }
        if !ok {
            file.truncate(at);
        }
    }
    if nic {
        io.release_nic_access();
    }
    if file.len() == start {
        return None;
    }
    let length = file.len() as u32;
    put(&mut file, 4, length);
    Some(file)
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "fw_ini_dump_tests.rs"]
mod tests;
