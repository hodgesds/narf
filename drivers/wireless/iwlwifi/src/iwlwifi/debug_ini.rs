// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Firmware debug ini TLVs (B28 part 2): Linux iwl-dbg-tlv.c.
//!
//! `iwl_dbg_tlv_alloc` keeps the image's `DEBUG_INFO`, `BUFFER_ALLOCATION`,
//! `HCMD`, `REGIONS`, `TRIGGERS` and `CONF_SET` TLVs (fw/api/dbg-tlv.h
//! layouts) whose domain is always-on or enabled, and
//! `_iwl_dbg_tlv_time_point` applies them: DRAM monitor fragments and the
//! active trigger lists at `EARLY`, `BUFFER_ALLOCATION` commands at
//! `AFTER_ALIVE`, host commands and register/memory configuration at each
//! time point. This module is the pure state; runtime_debug_ini.rs owns the
//! DMA fragments and the device writes.
use alloc::{vec, vec::Vec};

/// `IWL_UCODE_TLV_DEBUG_BASE`: `DEBUG_INFO` .. `CONF_SET` follow it.
pub(in crate::iwlwifi) const TLV_DEBUG_BASE: u32 = 0x100_0005;
pub(in crate::iwlwifi) const TLV_CONF_SET: u32 = TLV_DEBUG_BASE + 5;

/// iwl-dbg-tlv.h `ENABLE_INI` (`IWL_DBG_TLV_MAX_PRESET + 1`), the default
/// of iwlwifi's `enable_ini` module parameter on every family NARF claims.
pub(in crate::iwlwifi) const ENABLE_INI: u32 = 16;
/// `IWL_FW_INI_PRESET_DISABLE`, `IWL_FW_DBG_DOMAIN_POS`,
/// `IWL_FW_INI_DOMAIN_ALWAYS_ON`.
const PRESET_DISABLE: u32 = 0xff;
const DOMAIN_POS: u32 = 16;
const DOMAIN_ALWAYS_ON: u32 = 0;

/// `IWL_UCODE_TLV_CAPA_DBG_BUF_ALLOC_CMD_SUPP`, `..._DRAM_FRAG_SUPPORT`.
pub(in crate::iwlwifi) const CAPA_BUF_ALLOC_CMD: usize = 93;
pub(in crate::iwlwifi) const CAPA_DRAM_FRAG: usize = 104;
/// `WIDE_ID(DEBUG_GROUP, BUFFER_ALLOCATION)`.
pub(in crate::iwlwifi) const DEBUG_GROUP: u8 = 0xf;
pub(in crate::iwlwifi) const BUFFER_ALLOCATION: u8 = 0x8;

/// `enum iwl_fw_ini_time_point` (the ones NARF reaches).
pub(in crate::iwlwifi) mod tp {
    pub const INVALID: u32 = 0;
    pub const EARLY: u32 = 1;
    pub const AFTER_ALIVE: u32 = 2;
    pub const POST_INIT: u32 = 3;
    pub const FW_ASSERT: u32 = 4;
    pub const FW_HW_ERROR: u32 = 5;
    pub const PERIODIC: u32 = 10;
    pub const HOST_ALIVE_TIMEOUT: u32 = 13;
    pub const NUM: u32 = 32;
}

/// `enum iwl_fw_ini_allocation_id`, `enum iwl_fw_ini_buffer_location`.
pub(in crate::iwlwifi) const ALLOCATION_NUM: usize = 5;
pub(in crate::iwlwifi) const DBGC1: usize = 1;
const DBGC3: usize = 3;
pub(in crate::iwlwifi) mod location {
    pub const INVALID: u32 = 0;
    pub const SRAM: u32 = 1;
    pub const DRAM: u32 = 2;
    pub const NPK: u32 = 3;
    pub const NUM: u32 = 4;
}

/// `enum iwl_fw_ini_region_type` bounds and the types this module reads.
const REGION_INVALID: u8 = 0;
const REGION_INTERNAL_BUFFER: u8 = 2;
pub(in crate::iwlwifi) const REGION_DRAM_BUFFER: u8 = 3;
const REGION_NUM: u8 = 22;
/// `IWL_FW_INI_MAX_REGION_ID`, `IWL_FW_INI_REGION_ID_MASK`.
pub(in crate::iwlwifi) const MAX_REGION_ID: usize = 64;
const REGION_ID_MASK: u32 = 0xffff;

/// `enum iwl_fw_ini_config_set_type`.
mod config {
    pub const INVALID: u32 = 0;
    pub const PERIPHERY_MAC: u32 = 1;
    pub const DEVICE_MEMORY: u32 = 4;
    pub const CSR: u32 = 5;
    pub const DBGC_DRAM_ADDR: u32 = 6;
    pub const PERIPH_SCRATCH_HWM: u32 = 7;
    pub const MAX_NUM: u32 = 8;
}

/// `enum iwl_fw_ini_trigger_apply_policy`.
const MATCH_TIME_POINT: u32 = 1 << 0;
const MATCH_DATA: u32 = 1 << 1;
const OVERRIDE_REGIONS: u32 = 1 << 8;
const OVERRIDE_CFG: u32 = 1 << 9;
const OVERRIDE_DATA: u32 = 1 << 10;

/// Struct sizes (fw/api/dbg-tlv.h, `__packed`): `iwl_fw_ini_header`,
/// `..._debug_info_tlv`, `..._allocation_tlv`, `..._hcmd_tlv`,
/// `..._region_tlv`, `..._trigger_tlv`, `..._conf_set_tlv`.
const HEADER: usize = 8;
const DEBUG_INFO_BYTES: usize = 76;
const ALLOCATION_BYTES: usize = 28;
const HCMD_BYTES: usize = 20;
pub(in crate::iwlwifi) const REGION_BYTES: usize = 64;
pub(in crate::iwlwifi) const TRIGGER_BYTES: usize = 52;
const CONF_SET_BYTES: usize = 20;

/// `dbg_ver_table`: supported header versions per TLV type.
const VERSIONS: [(u32, u32); 6] = [(1, 1), (1, 1), (1, 1), (1, 3), (1, 1), (1, 1)];

/// `BUF_ALLOC_MAX_NUM_FRAGS`; `struct iwl_buf_alloc_cmd` (v2) and
/// `struct iwl_dram_info` sizes; the `DRAM_INFO_*_MAGIC_WORD`s.
pub(in crate::iwlwifi) const MAX_FRAGS: usize = 16;
pub(in crate::iwlwifi) const BUF_ALLOC_CMD_BYTES: usize = 12 + MAX_FRAGS * 12;
pub(in crate::iwlwifi) const DRAM_INFO_BYTES: usize =
    8 + (ALLOCATION_NUM - 1) * BUF_ALLOC_CMD_BYTES;
const DRAM_INFO_FIRST_MAGIC: u32 = 0x7654_3210;
const DRAM_INFO_SECOND_MAGIC: u32 = 0x89AB_CDEF;
const PAGE: u32 = 4096;

/// `IWL_PRPH_SCRATCH_EARLY_DEBUG_EN` and the destination bits.
pub(in crate::iwlwifi) const SCRATCH_EARLY_DEBUG_EN: u32 = 1 << 4;
pub(in crate::iwlwifi) const SCRATCH_EDBG_DEST_DRAM: u32 = 1 << 8;
pub(in crate::iwlwifi) const SCRATCH_EDBG_DEST_INTERNAL: u32 = 1 << 9;
pub(in crate::iwlwifi) const SCRATCH_EDBG_DEST_TB22DTF: u32 = 1 << 11;

fn word(data: &[u8], at: usize) -> u32 {
    data.get(at..at + 4)
        .map_or(0, |b| u32::from_le_bytes(b.try_into().unwrap()))
}
fn put(data: &mut [u8], at: usize, value: u32) {
    data[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

/// `enum iwl_ini_cfg_state`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(in crate::iwlwifi) enum CfgState {
    #[default]
    NotLoaded,
    Loaded,
    Corrupted,
}

/// The device family as `iwl_dbg_tlv_alloc_fragments` distinguishes it:
/// 22000 (AX200/AX201), AX210, Bz and later (Bz/Sc).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::iwlwifi) enum Family {
    Gen2,
    Ax210,
    Bz,
}

/// iwl-drv.c `iwl_drv_start`: `Some(trans->dbg.domains_bitmap)` when the
/// TLVs are allocated (`enable_ini` non-zero after validation).
pub(in crate::iwlwifi) fn ini_domains(enable_ini: u32) -> Option<u32> {
    // IWL_TRANS_FW_DBG_DOMAIN: IWL_FW_INI_DOMAIN_ALWAYS_ON.
    let mut bitmap = DOMAIN_ALWAYS_ON;
    let mut enable = enable_ini;
    if enable != ENABLE_INI {
        bitmap &= 0xffff;
        if enable != PRESET_DISABLE {
            if enable > ENABLE_INI {
                enable = 0;
            }
            bitmap = 1 << (DOMAIN_POS + enable);
        }
    }
    (enable != 0).then_some(bitmap)
}

/// `struct iwl_fw_ini_allocation_tlv` (`trans->dbg.fw_mon_cfg[]`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(in crate::iwlwifi) struct Allocation {
    pub location: u32,
    pub req_size: u32,
    pub max_frags: u32,
    pub min_size: u32,
}

/// `struct iwl_dbg_tlv_time_point_data`: TLV data (header-less) per list.
#[derive(Clone, Debug, Default)]
struct TimePoint {
    triggers: Vec<Vec<u8>>,
    hcmds: Vec<Vec<u8>>,
    active: Vec<Vec<u8>>,
    configs: Vec<Vec<u8>>,
}

/// `iwl_dbg_tlv_alloc_fragments`' geometry for one allocation id.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::iwlwifi) struct FragmentPlan {
    pub num_frags: u32,
    pub frag_pages: u32,
    pub remain_pages: u32,
    pub req_size: u32,
    pub min_size: u32,
}

/// One `CONF_SET` TLV's writes (`iwl_dbg_tlv_apply_config`), offsets
/// already added.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::iwlwifi) enum ConfigOp {
    /// `iwl_trans_write_prph` pairs under one NIC-access grab.
    Periphery(Vec<(u32, u32)>),
    /// `iwl_trans_write_mem32` pairs.
    Memory(Vec<(u32, u32)>),
    /// `iwl_write32` pairs.
    Csr(Vec<(u32, u32)>),
    /// `struct iwl_dbgc1_info` (four dwords) written to each address.
    DbgcDramAddr(Vec<u32>),
}

/// The Gen2 monitor destination (`iwl_pcie_apply_destination_ini`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::iwlwifi) enum Gen2Destination {
    None,
    /// `CSR_HW_IF_CONFIG_REG_BIT_MONITOR_SRAM`.
    Sram,
    /// `MON_BUFF_BASE_ADDR_VER2` / `MON_BUFF_END_ADDR_VER2` values.
    Dram {
        base: u32,
        end: u32,
    },
}

/// `trans->dbg`'s ini half for the image's internal TLVs.
#[derive(Clone, Debug)]
pub(in crate::iwlwifi) struct Ini {
    pub state: CfgState,
    /// `debug_info_tlv_list`: each `DEBUG_INFO` TLV's data.
    pub debug_info: Vec<Vec<u8>>,
    pub fw_mon_cfg: [Allocation; ALLOCATION_NUM],
    /// `active_regions[]`: each region TLV's data.
    pub regions: Vec<Option<Vec<u8>>>,
    /// `imr_data.sram_addr` / `sram_size` from an internal-buffer region.
    pub imr_sram: (u32, u32),
    time_points: Vec<TimePoint>,
    /// `trans->dbg.ini_dest`.
    pub ini_dest: u32,
    pub unsupported_regions: u64,
    /// `trans->dbg.ucode_preset` (`PERIPH_SCRATCH_HWM`).
    pub ucode_preset: u32,
    pub last_tp_resetfw: u32,
}

impl Default for Ini {
    fn default() -> Self {
        Self {
            state: CfgState::NotLoaded,
            debug_info: Vec::new(),
            fw_mon_cfg: [Allocation::default(); ALLOCATION_NUM],
            regions: vec![None; MAX_REGION_ID],
            imr_sram: (0, 0),
            time_points: vec![TimePoint::default(); tp::NUM as usize],
            ini_dest: location::INVALID,
            unsupported_regions: 0,
            ucode_preset: 0,
            last_tp_resetfw: 0,
        }
    }
}

impl Ini {
    /// The image's debug TLVs through `iwl_dbg_tlv_alloc` (internal
    /// config); `None` while `iwl_trans_dbg_ini_valid` stays false.
    pub(in crate::iwlwifi) fn load(tlvs: &[(u32, &[u8])], enable_ini: u32) -> Option<Self> {
        let domains = ini_domains(enable_ini)?;
        let mut ini = Self::default();
        for (tag, data) in tlvs {
            ini.alloc(*tag, data, domains);
        }
        ini.valid().then_some(ini)
    }

    /// `iwl_trans_dbg_ini_valid`: a corrupted config still counts.
    pub(in crate::iwlwifi) fn valid(&self) -> bool {
        self.state != CfgState::NotLoaded
    }

    /// `iwl_dbg_tlv_alloc`.
    pub(in crate::iwlwifi) fn alloc(&mut self, tag: u32, data: &[u8], domains: u32) {
        if data.len() < HEADER {
            return;
        }
        let version = word(data, 0);
        let domain = word(data, 4);
        if domain != DOMAIN_ALWAYS_ON && domain & domains == 0 {
            return;
        }
        let index = tag.wrapping_sub(TLV_DEBUG_BASE) as usize;
        let result = match VERSIONS.get(index) {
            Some(&(min, max)) if (min..=max).contains(&version) => match index {
                0 => self.alloc_debug_info(data),
                1 => self.alloc_buffer(data),
                2 => self.alloc_hcmd(data),
                3 => self.alloc_region(data),
                4 => self.alloc_trigger(data),
                _ => self.alloc_config(data),
            },
            _ => Err(()),
        };
        match result {
            Ok(()) if self.state == CfgState::NotLoaded => self.state = CfgState::Loaded,
            Ok(()) => {}
            Err(()) => self.state = CfgState::Corrupted,
        }
    }

    fn alloc_debug_info(&mut self, data: &[u8]) -> Result<(), ()> {
        // The configuration name must be NUL-terminated.
        if data.len() != DEBUG_INFO_BYTES || !data[12..].contains(&0) {
            return Err(());
        }
        self.debug_info.push(data.to_vec());
        Ok(())
    }

    fn alloc_buffer(&mut self, data: &[u8]) -> Result<(), ()> {
        if data.len() != ALLOCATION_BYTES {
            return Err(());
        }
        let alloc_id = word(data, 8) as usize;
        let cfg = Allocation {
            location: word(data, 12),
            req_size: word(data, 16),
            max_frags: word(data, 20),
            min_size: word(data, 24),
        };
        if cfg.location == location::INVALID
            || cfg.location >= location::NUM
            || alloc_id == 0
            || alloc_id >= ALLOCATION_NUM
            || (matches!(cfg.location, location::NPK | location::SRAM) && alloc_id != DBGC1)
            || (cfg.location == location::DRAM && cfg.req_size == 0)
        {
            return Err(());
        }
        self.fw_mon_cfg[alloc_id] = cfg;
        Ok(())
    }

    fn alloc_hcmd(&mut self, data: &[u8]) -> Result<(), ()> {
        let point = word(data, 8);
        // Host commands cannot go out before the firmware is up.
        if data.len() <= HCMD_BYTES
            || point == tp::INVALID
            || point >= tp::NUM
            || point == tp::EARLY
        {
            return Err(());
        }
        self.time_points[point as usize].hcmds.push(data.to_vec());
        Ok(())
    }

    fn alloc_region(&mut self, data: &[u8]) -> Result<(), ()> {
        if data.len() < REGION_BYTES {
            return Err(());
        }
        let mut id = word(data, 8);
        // From version 2 the upper half of the id is the dump policy.
        if word(data, 0) >= 2 {
            id &= REGION_ID_MASK;
        }
        let kind = data[12];
        if id as usize >= MAX_REGION_ID || kind == REGION_INVALID || kind >= REGION_NUM {
            return Err(());
        }
        if kind == REGION_INTERNAL_BUFFER {
            self.imr_sram = (word(data, 52), word(data, 56));
        }
        // A later region with the same id overrides ("Overriding region").
        self.regions[id as usize] = Some(data.to_vec());
        Ok(())
    }

    fn alloc_trigger(&mut self, data: &[u8]) -> Result<(), ()> {
        if data.len() < TRIGGER_BYTES {
            return Err(());
        }
        let point = word(data, 8);
        if point == tp::INVALID || point >= tp::NUM {
            return Err(());
        }
        self.last_tp_resetfw = 0xff;
        let mut trigger = data.to_vec();
        // Zero occurrences means unlimited.
        if word(&trigger, 24) == 0 {
            put(&mut trigger, 24, u32::MAX);
        }
        self.time_points[point as usize].triggers.push(trigger);
        Ok(())
    }

    fn alloc_config(&mut self, data: &[u8]) -> Result<(), ()> {
        let point = word(data, 8);
        let kind = word(data, 12);
        if data.len() < CONF_SET_BYTES
            || point == tp::INVALID
            || point >= tp::NUM
            || kind == config::INVALID
            || kind >= config::MAX_NUM
        {
            return Err(());
        }
        self.time_points[point as usize].configs.push(data.to_vec());
        Ok(())
    }

    fn point(&self, point: u32) -> Option<&TimePoint> {
        (point != tp::INVALID)
            .then(|| self.time_points.get(point as usize))
            .flatten()
    }

    /// The `active_trig_list` of a time point (`iwl_dbg_tlv_tp_trigger`).
    pub(in crate::iwlwifi) fn active_triggers(&self, point: u32) -> &[Vec<u8>] {
        self.point(point).map_or(&[], |p| &p.active)
    }
    pub(in crate::iwlwifi) fn active_triggers_mut(&mut self, point: u32) -> &mut [Vec<u8>] {
        if point == tp::INVALID {
            return &mut [];
        }
        self.time_points
            .get_mut(point as usize)
            .map_or(&mut [], |p| &mut p.active)
    }

    /// `iwl_dbg_tlv_gen_active_trig_list` for every time point.
    fn gen_active_triggers(&mut self) {
        for point in &mut self.time_points {
            for trigger in &point.triggers {
                add_active_trigger(&mut point.active, trigger);
            }
        }
    }

    /// `iwl_dbg_tlv_init_cfg`: the active trigger lists (first time), then
    /// `fragments(self, id)` (`iwl_dbg_tlv_alloc_fragments`) for each
    /// allocation id at the first configured location; regions of a DRAM
    /// buffer that failed are dropped, absent ids marked unsupported.
    pub(in crate::iwlwifi) fn init_cfg(&mut self, mut fragments: impl FnMut(&Self, usize) -> bool) {
        if self.ini_dest == location::INVALID {
            self.gen_active_triggers();
        } else if self.ini_dest != location::DRAM {
            // DRAM goes through the loop to clear its buffers on restart.
            return;
        }
        self.ini_dest = location::INVALID;
        let mut failed = 0u32;
        for id in 0..ALLOCATION_NUM {
            let dest = self.fw_mon_cfg[id].location;
            if dest == location::INVALID {
                failed |= 1 << id;
                continue;
            }
            if self.ini_dest == location::INVALID {
                self.ini_dest = dest;
            }
            if dest != self.ini_dest {
                continue;
            }
            if !fragments(self, id) {
                failed |= 1 << id;
            }
        }
        if failed == 0 {
            return;
        }
        for id in 0..MAX_REGION_ID {
            if failed == 0 {
                break;
            }
            let Some(region) = &self.regions[id] else {
                self.unsupported_regions |= 1 << id;
                continue;
            };
            let alloc = word(region, 48);
            if region[12] != REGION_DRAM_BUFFER || alloc >= 32 || failed & (1 << alloc) == 0 {
                continue;
            }
            failed &= !(1 << alloc);
            self.unsupported_regions |= 1 << id;
            self.regions[id] = None;
        }
    }

    /// `iwl_dbg_tlv_alloc_fragments`' checks and geometry; `Ok(None)` when
    /// the id is not a DRAM buffer.
    pub(in crate::iwlwifi) fn fragment_plan(
        &self,
        alloc_id: usize,
        family: Family,
    ) -> Result<Option<FragmentPlan>, ()> {
        let cfg = *self.fw_mon_cfg.get(alloc_id).ok_or(())?;
        if cfg.location != location::DRAM {
            return Ok(None);
        }
        if cfg.req_size == 0 {
            return Err(());
        }
        let mut num = cfg.max_frags;
        match family {
            Family::Gen2 if alloc_id != DBGC1 => return Err(()),
            Family::Gen2 => num = 1,
            Family::Ax210 if alloc_id > DBGC3 => return Err(()),
            _ => {}
        }
        if num == 0 {
            return Err(());
        }
        let remain_pages = cfg.req_size.div_ceil(PAGE);
        let num_frags = num.min(MAX_FRAGS as u32).min(remain_pages);
        Ok(Some(FragmentPlan {
            num_frags,
            frag_pages: remain_pages.div_ceil(num_frags),
            remain_pages,
            req_size: cfg.req_size,
            min_size: cfg.min_size,
        }))
    }

    /// The host commands of a time point: `(group, id, payload)`.
    pub(in crate::iwlwifi) fn hcmds(&self, point: u32) -> Vec<(u8, u8, &[u8])> {
        self.point(point).map_or_else(Vec::new, |p| {
            p.hcmds
                .iter()
                .map(|h| (h[17], h[16], &h[HCMD_BYTES..]))
                .collect()
        })
    }

    /// Whether a time point has anything for `_iwl_dbg_tlv_time_point`.
    pub(in crate::iwlwifi) fn has_work(&self, point: u32) -> bool {
        self.point(point)
            .is_some_and(|p| !p.hcmds.is_empty() || !p.active.is_empty() || !p.configs.is_empty())
    }

    /// `iwl_dbg_tlv_apply_config`: the writes of a time point's `CONF_SET`
    /// TLVs. `PERIPH_SCRATCH_HWM` sets `ucode_preset` here; the PHY/AUX
    /// periphery types are ignored as in Linux.
    pub(in crate::iwlwifi) fn configs(&mut self, point: u32) -> Vec<ConfigOp> {
        let Some(p) = self.point(point) else {
            return Vec::new();
        };
        let mut ops = Vec::new();
        let mut preset = None;
        for tlv in &p.configs {
            let offset = word(tlv, 16);
            let pairs: Vec<(u32, u32)> = tlv[CONF_SET_BYTES..]
                .chunks_exact(8)
                .map(|pair| (word(pair, 0).wrapping_add(offset), word(pair, 4)))
                .collect();
            match word(tlv, 12) {
                config::PERIPHERY_MAC => ops.push(ConfigOp::Periphery(pairs)),
                config::DEVICE_MEMORY => ops.push(ConfigOp::Memory(pairs)),
                config::CSR => ops.push(ConfigOp::Csr(pairs)),
                config::DBGC_DRAM_ADDR => {
                    ops.push(ConfigOp::DbgcDramAddr(pairs.iter().map(|p| p.0).collect()))
                }
                config::PERIPH_SCRATCH_HWM => {
                    if tlv.len() >= CONF_SET_BYTES + 8 {
                        preset = Some(word(tlv, CONF_SET_BYTES + 4));
                    }
                }
                _ => {}
            }
        }
        if let Some(preset) = preset {
            self.ucode_preset = preset;
        }
        ops
    }

    /// `iwl_dbg_tlv_apply_buffer`: the `BUFFER_ALLOCATION` commands of one
    /// allocation id (DBGC1's first fragment goes through the context).
    pub(in crate::iwlwifi) fn buffer_commands(
        &self,
        alloc_id: usize,
        frags: &[(u64, u32)],
    ) -> Vec<[u8; BUF_ALLOC_CMD_BYTES]> {
        if self.fw_mon_cfg.get(alloc_id).map(|c| c.location) != Some(location::DRAM) {
            return Vec::new();
        }
        let first = usize::from(alloc_id == DBGC1);
        frags
            .get(first..)
            .unwrap_or(&[])
            .chunks(MAX_FRAGS)
            .map(|chunk| buf_alloc_cmd(alloc_id as u32, chunk))
            .collect()
    }

    /// `iwl_dbg_tlv_update_drams`: the `struct iwl_dram_info` written into
    /// DBGC1's first fragment when the firmware takes fragment lists there.
    pub(in crate::iwlwifi) fn dram_info(&self, frags: &[Vec<(u64, u32)>]) -> [u8; DRAM_INFO_BYTES] {
        let mut out = [0; DRAM_INFO_BYTES];
        let mut any = false;
        for id in DBGC1..ALLOCATION_NUM {
            let location = self.fw_mon_cfg[id].location;
            if location != location::DRAM {
                continue;
            }
            let first = usize::from(id == DBGC1);
            let rest = frags.get(id).and_then(|f| f.get(first..)).unwrap_or(&[]);
            if rest.is_empty() {
                continue;
            }
            let at = 8 + (id - 1) * BUF_ALLOC_CMD_BYTES;
            let rest = &rest[..rest.len().min(MAX_FRAGS)];
            out[at..at + BUF_ALLOC_CMD_BYTES].copy_from_slice(&buf_alloc_cmd(id as u32, rest));
            any = true;
        }
        if any {
            put(&mut out, 0, DRAM_INFO_FIRST_MAGIC);
            put(&mut out, 4, DRAM_INFO_SECOND_MAGIC);
        }
        out
    }

    /// ctxt-info-v2.c `iwl_pcie_ctxt_info_dbg_enable` (ini half): the
    /// control-flag bits and `struct iwl_prph_scratch_hwm_cfg` for DBGC1.
    pub(in crate::iwlwifi) fn scratch_debug(&self, first: Option<(u64, u32)>) -> (u32, [u8; 16]) {
        let mut hwm = [0; 16];
        let flags = match self.fw_mon_cfg[DBGC1].location {
            location::SRAM => SCRATCH_EDBG_DEST_INTERNAL,
            location::NPK => SCRATCH_EDBG_DEST_TB22DTF,
            location::DRAM => match first {
                Some((address, size)) => {
                    hwm[..8].copy_from_slice(&address.to_le_bytes());
                    put(&mut hwm, 8, size);
                    put(&mut hwm, 12, self.ucode_preset);
                    SCRATCH_EDBG_DEST_DRAM
                }
                None => 0,
            },
            _ => 0,
        };
        let flags = if flags != 0 {
            flags | SCRATCH_EARLY_DEBUG_EN
        } else {
            0
        };
        (flags, hwm)
    }

    /// pcie/gen1_2/trans.c `iwl_pcie_apply_destination_ini`.
    pub(in crate::iwlwifi) fn gen2_destination(
        &self,
        first: Option<(u64, u32)>,
    ) -> Gen2Destination {
        match (self.fw_mon_cfg[DBGC1].location, first) {
            (location::SRAM, _) => Gen2Destination::Sram,
            (location::DRAM, Some((address, size))) => Gen2Destination::Dram {
                base: (address >> 8) as u32,
                end: ((address + u64::from(size) - 256) >> 8) as u32,
            },
            _ => Gen2Destination::None,
        }
    }
}

/// `iwl_dbg_tlv_alloc_fragments`' loop with `iwl_dbg_tlv_alloc_fragment`'s
/// halving retry: `alloc(bytes)` returns a buffer or `None`. A shortfall
/// below `min_size` frees everything (`Err`); otherwise the fragments
/// obtained so far are kept.
pub(in crate::iwlwifi) fn allocate_fragments<T>(
    plan: FragmentPlan,
    mut alloc: impl FnMut(u32) -> Option<T>,
) -> Result<Vec<(T, u32)>, ()> {
    let mut remain = plan.remain_pages;
    let mut out = Vec::new();
    for _ in 0..plan.num_frags {
        let mut pages = plan.frag_pages.min(remain);
        let mut block = None;
        // A single page is too small anyway (DIV_ROUND_UP never reaches 0).
        while pages > 1 {
            if let Some(buffer) = alloc(pages * PAGE) {
                block = Some(buffer);
                break;
            }
            pages = pages.div_ceil(2);
        }
        let Some(buffer) = block else {
            let allocated = plan.req_size.wrapping_sub(remain.wrapping_mul(PAGE));
            if allocated < plan.min_size {
                return Err(());
            }
            break;
        };
        out.push((buffer, pages * PAGE));
        remain -= pages;
    }
    Ok(out)
}

/// `struct iwl_buf_alloc_cmd` (`BUFFER_ALLOCATION_CMD_API_S_VER_2`).
pub(in crate::iwlwifi) fn buf_alloc_cmd(
    alloc_id: u32,
    frags: &[(u64, u32)],
) -> [u8; BUF_ALLOC_CMD_BYTES] {
    let mut out = [0; BUF_ALLOC_CMD_BYTES];
    let frags = &frags[..frags.len().min(MAX_FRAGS)];
    put(&mut out, 0, alloc_id);
    put(&mut out, 4, location::DRAM);
    put(&mut out, 8, frags.len() as u32);
    for (index, (address, size)) in frags.iter().enumerate() {
        let at = 12 + index * 12;
        out[at..at + 8].copy_from_slice(&address.to_le_bytes());
        put(&mut out, at + 8, *size);
    }
    out
}

/// `struct iwl_dbgc1_info` for `CONFIG_SET_TYPE_DBGC_DRAM_ADDR`.
pub(in crate::iwlwifi) fn dbgc1_info(address: u64, size: u32) -> [u32; 4] {
    [
        0,
        (address as u32).wrapping_add(0x400),
        (address >> 32) as u32,
        size.wrapping_sub(0x400),
    ]
}

/// `is_trig_data_contained`: every data dword of `new` occurs in `old`.
fn data_contained(new: &[u8], old: &[u8]) -> bool {
    let old: Vec<u32> = old[TRIGGER_BYTES..]
        .chunks_exact(4)
        .map(|d| word(d, 0))
        .collect();
    new[TRIGGER_BYTES..]
        .chunks_exact(4)
        .all(|d| old.contains(&word(d, 0)))
}

/// `iwl_dbg_tlv_add_active_trigger` / `iwl_dbg_tlv_override_trig_node`.
fn add_active_trigger(active: &mut Vec<Vec<u8>>, trigger: &[u8]) {
    let policy = word(trigger, 16);
    let mut matched = None;
    for (index, node) in active.iter().enumerate() {
        if policy & MATCH_TIME_POINT == 0 {
            break;
        }
        if policy & MATCH_DATA == 0 || data_contained(trigger, node) {
            matched = Some(index);
            break;
        }
    }
    let Some(index) = matched else {
        active.push(trigger.to_vec());
        return;
    };
    let node = &mut active[index];
    let data = &trigger[TRIGGER_BYTES..];
    if policy & OVERRIDE_DATA == 0 {
        node.extend_from_slice(data);
    } else {
        node.truncate(TRIGGER_BYTES);
        node.extend_from_slice(data);
    }
    // The first 11 dwords are configuration.
    if policy & OVERRIDE_CFG != 0 {
        node[..44].copy_from_slice(&trigger[..44]);
    }
    let regions = u64::from_le_bytes(trigger[44..52].try_into().unwrap());
    let old = u64::from_le_bytes(node[44..52].try_into().unwrap());
    let regions = if policy & OVERRIDE_REGIONS != 0 {
        regions
    } else {
        old | regions
    };
    node[44..52].copy_from_slice(&regions.to_le_bytes());
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "debug_ini_tests.rs"]
mod tests;
