// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
//! The transport's ini debug owner (debug_ini.rs): the parsed TLVs and the
//! DRAM monitor fragments (`trans->dbg.fw_mon_ini[]`), kept in
//! `Resources` so the fragments outlive any device DMA and survive a
//! restart, and Linux's `_iwl_dbg_tlv_time_point` actions on the device.
use super::super::debug_ini::{self, location, tp, ConfigOp, Family, Gen2Destination, Ini};
use super::*;
use alloc::{boxed::Box, vec::Vec};

/// `CSR_HW_IF_CONFIG_REG_BIT_MONITOR_SRAM`; `MON_BUFF_BASE_ADDR_VER2`,
/// `MON_BUFF_END_ADDR_VER2` (UMAC peripheral, no offset on 22000).
const MONITOR_SRAM: u32 = 0x80;
const MON_BUFF_BASE_ADDR_VER2: u32 = 0xa0_3c1c;
const MON_BUFF_END_ADDR_VER2: u32 = 0xa0_3c20;
/// `HBUS_TARG_MEM_WADDR`, `HBUS_TARG_MEM_WDAT`.
const HBUS_TARG_MEM_WADDR: u32 = 0x410;
const HBUS_TARG_MEM_WDAT: u32 = 0x418;
/// `struct iwl_prph_scratch_ctrl_cfg`: `control.control_flags` and
/// `hwm_cfg` offsets (pcie/iwl-context-info-v2.h).
const SCRATCH_CONTROL_FLAGS: usize = 8;
const SCRATCH_HWM_CFG: usize = 32;

pub(in crate::iwlwifi) struct DebugIni {
    pub(super) ini: Ini,
    frags: [Vec<DmaBuffer>; debug_ini::ALLOCATION_NUM],
}

impl core::fmt::Debug for DebugIni {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("IwlDebugIni")
            .field("state", &self.ini.state)
            .field("ini_dest", &self.ini.ini_dest)
            .finish_non_exhaustive()
    }
}

fn clear_dma(buffer: &DmaBuffer) {
    // SAFETY: the buffer is this owner's allocation of `len()` bytes; the
    // device is stopped or not yet given the monitor (EARLY time point).
    unsafe { core::ptr::write_bytes(buffer.as_mut_ptr(), 0, buffer.len()) };
}

impl DebugIni {
    /// `iwl_dbg_tlv_alloc` over the image's TLVs with the default
    /// `enable_ini`; `None` while no TLV was taken.
    #[inline(never)]
    fn load(api: &super::super::firmware_api::FirmwareApi<'_>) -> Option<Box<Self>> {
        let ini = Ini::load(&api.debug_tlvs, debug_ini::ENABLE_INI)?;
        Some(Box::new(Self {
            ini,
            frags: Default::default(),
        }))
    }

    pub(super) fn spans(&self, alloc_id: usize) -> Vec<(u64, u32)> {
        self.frags[alloc_id]
            .iter()
            .map(|b| (b.dma_addr().raw(), b.len() as u32))
            .collect()
    }

    fn first(&self, alloc_id: usize) -> Option<(u64, u32)> {
        self.frags[alloc_id]
            .first()
            .map(|b| (b.dma_addr().raw(), b.len() as u32))
    }

    /// `iwl_dbg_tlv_init_cfg` with `iwl_dbg_tlv_alloc_fragments`: existing
    /// fragments are cleared, a DRAM id without any is allocated.
    fn init_cfg(&mut self, family: Family) {
        let frags = &mut self.frags;
        self.ini.init_cfg(|ini, id| {
            if !frags[id].is_empty() {
                frags[id].iter().for_each(clear_dma);
                return true;
            }
            let plan = match ini.fragment_plan(id, family) {
                Ok(Some(plan)) => plan,
                Ok(None) => return true,
                Err(()) => return false,
            };
            match debug_ini::allocate_fragments(plan, |bytes| dma_alloc(bytes as usize).ok()) {
                Ok(list) => {
                    frags[id] = list.into_iter().map(|(buffer, _)| buffer).collect();
                    true
                }
                Err(()) => false,
            }
        });
    }
}

impl Hardware {
    fn debug_family(&self) -> Family {
        match self.format {
            rx_rfh::CompletionFormat::Qu => Family::Gen2,
            rx_rfh::CompletionFormat::Ax210 => Family::Ax210,
            rx_rfh::CompletionFormat::Bz => Family::Bz,
        }
    }

    /// `iwl_trans_write_prph` (no grab): the family's address mask.
    fn debug_write_prph(&mut self, address: u32, value: u32) {
        if self.format == rx_rfh::CompletionFormat::Qu {
            super::super::transport::prph_write(&mut self.mmio, address, value);
        } else {
            super::super::transport::prph_write_ax210(&mut self.mmio, address, value);
        }
    }

    /// `iwl_dbg_tlv_apply_config` for already-decoded writes.
    fn apply_debug_config(&mut self, ops: &[ConfigOp], dbgc1: Option<(u64, u32)>) {
        for op in ops {
            match op {
                ConfigOp::Periphery(pairs) => {
                    // "failed to get nic access, skipping MAC PERIPHERY config".
                    let Some(held) = self.grab_nic_access() else {
                        continue;
                    };
                    for &(address, value) in pairs {
                        self.debug_write_prph(address, value);
                    }
                    self.release_nic_access(held);
                }
                ConfigOp::Memory(pairs) => {
                    for &(address, value) in pairs {
                        self.debug_write_mem(address, &[value]);
                    }
                }
                ConfigOp::Csr(pairs) => {
                    for &(address, value) in pairs {
                        self.mmio.write(address, value);
                    }
                }
                ConfigOp::DbgcDramAddr(addresses) => {
                    let Some((address, size)) = dbgc1 else {
                        continue;
                    };
                    let info = debug_ini::dbgc1_info(address, size);
                    for &target in addresses {
                        if !self.debug_write_mem(target, &info) {
                            break;
                        }
                    }
                }
            }
        }
    }

    /// `iwl_trans_write_mem` (`HBUS_TARG_MEM_WADDR/WDAT` under NIC access).
    fn debug_write_mem(&mut self, address: u32, values: &[u32]) -> bool {
        let Some(held) = self.grab_nic_access() else {
            return false;
        };
        self.mmio.write(HBUS_TARG_MEM_WADDR, address);
        for &value in values {
            self.mmio.write(HBUS_TARG_MEM_WDAT, value);
        }
        self.release_nic_access(held);
        true
    }

    /// `IWL_FW_INI_TIME_POINT_EARLY` (iwl_m{vm,ld} before
    /// `iwl_trans_start_fw`) and the monitor destination the transport then
    /// gives the firmware: the Gen3 context-info scratch
    /// (`iwl_pcie_ctxt_info_dbg_enable`) or, on 22000, the DBGC registers
    /// before `CSR_CTXT_INFO_BA` (`iwl_pcie_apply_destination_ini`).
    /// Runs before the boot context is published, on every start.
    #[inline(never)]
    pub(super) fn debug_early(&mut self, parsed: &ParsedUcode<'_>) {
        #[cfg(any(test, feature = "kernel-test"))]
        if model::is_model(self) {
            return;
        }
        if self.resources.debug.is_none() {
            self.resources.debug = DebugIni::load(&parsed.api);
        }
        let family = self.debug_family();
        let frag_support = self.firmware_capa(debug_ini::CAPA_DRAM_FRAG);
        let Some(debug) = self.resources.debug.as_deref_mut() else {
            return;
        };
        debug.init_cfg(family);
        if let (true, Some(first)) = (frag_support, debug.frags[debug_ini::DBGC1].first()) {
            let spans: Vec<Vec<(u64, u32)>> = (0..debug_ini::ALLOCATION_NUM)
                .map(|id| debug.spans(id))
                .collect();
            write_dma(first, 0, &debug.ini.dram_info(&spans));
        }
        // The EARLY triggers' collection is B28 part 3 (no dump yet).
        let ops = debug.ini.configs(tp::EARLY);
        let dbgc1 = debug.first(debug_ini::DBGC1);
        let (flags, hwm) = debug.ini.scratch_debug(dbgc1);
        let destination = debug.ini.gen2_destination(dbgc1);
        self.apply_debug_config(&ops, dbgc1);
        if self.format == rx_rfh::CompletionFormat::Qu {
            match destination {
                Gen2Destination::Sram => {
                    let value = self.mmio.read(super::super::regs::CSR_HW_IF_CONFIG_REG);
                    self.mmio.write(
                        super::super::regs::CSR_HW_IF_CONFIG_REG,
                        value | MONITOR_SRAM,
                    );
                }
                Gen2Destination::Dram { base, end } => {
                    if let Some(held) = self.grab_nic_access() {
                        self.debug_write_prph(MON_BUFF_BASE_ADDR_VER2, base);
                        self.debug_write_prph(MON_BUFF_END_ADDR_VER2, end);
                        self.release_nic_access(held);
                    }
                }
                Gen2Destination::None => {}
            }
        } else if flags != 0 {
            if let Some(scratch) = self.resources.boot.scratch.as_ref() {
                let control = super::super::boot_context::SCRATCH_CONTROL_FLAGS | flags;
                write_dma(scratch, SCRATCH_CONTROL_FLAGS, &control.to_le_bytes());
                write_dma(scratch, SCRATCH_HWM_CFG, &hwm);
            }
        }
        dma_barrier();
    }

    /// `_iwl_dbg_tlv_time_point` for a time point the firmware is up for
    /// (`AFTER_ALIVE`, `POST_INIT`, `PERIODIC`): `BUFFER_ALLOCATION` for
    /// the DRAM fragments (`iwl_dbg_tlv_apply_buffers`, `AFTER_ALIVE`
    /// only, unless the firmware reads the fragment list from DBGC1), the
    /// TLV host commands, then the configuration writes (not at
    /// `PERIODIC`). Command failures are ignored as in Linux, except that a
    /// failed `BUFFER_ALLOCATION` ends that allocation id's commands.
    pub(in crate::iwlwifi) async fn debug_time_point(&mut self, point: u32) {
        let alloc_cmd = self.firmware_capa(debug_ini::CAPA_BUF_ALLOC_CMD)
            && !self.firmware_capa(debug_ini::CAPA_DRAM_FRAG);
        let Some(debug) = self.resources.debug.as_deref_mut() else {
            return;
        };
        let mut commands: Vec<(Option<usize>, u8, u8, Vec<u8>)> = Vec::new();
        if point == tp::AFTER_ALIVE && alloc_cmd {
            for id in 0..debug_ini::ALLOCATION_NUM {
                for command in debug.ini.buffer_commands(id, &debug.spans(id)) {
                    commands.push((
                        Some(id),
                        debug_ini::DEBUG_GROUP,
                        debug_ini::BUFFER_ALLOCATION,
                        command.to_vec(),
                    ));
                }
            }
        }
        for (group, id, payload) in debug.ini.hcmds(point) {
            commands.push((None, group, id, payload.to_vec()));
        }
        // Trigger collection (and PERIODIC's timers) is B28 part 3.
        let ops = if point == tp::PERIODIC {
            Vec::new()
        } else {
            debug.ini.configs(point)
        };
        let dbgc1 = debug.first(debug_ini::DBGC1);
        let mut failed = None;
        for (alloc_id, group, id, payload) in commands {
            if alloc_id.is_some() && alloc_id == failed {
                continue;
            }
            if self.command(group, id, &payload).await.is_err() && alloc_id.is_some() {
                failed = alloc_id;
            }
        }
        self.apply_debug_config(&ops, dbgc1);
    }

    /// Whether `debug_time_point` has anything to do (keeps the heap
    /// future off the boot path when it does not).
    pub(in crate::iwlwifi) fn debug_time_point_due(&self, point: u32) -> bool {
        self.resources.debug.as_deref().is_some_and(|debug| {
            debug.ini.has_work(point)
                || (point == tp::AFTER_ALIVE
                    && (debug_ini::DBGC1..debug_ini::ALLOCATION_NUM).any(|id| {
                        debug.ini.fw_mon_cfg[id].location == location::DRAM
                            && !debug.frags[id].is_empty()
                    }))
        })
    }

    /// `POST_INIT` then `PERIODIC`, after the op mode's init sequence
    /// (`iwl_mvm_mac_start` after `iwl_mvm_up`, mld `iwl_mld_start_fw`).
    pub(in crate::iwlwifi) async fn debug_post_init(&mut self) {
        for point in [tp::POST_INIT, tp::PERIODIC] {
            if self.debug_time_point_due(point) {
                crate::future_heap::build(|| self.debug_time_point(point)).await;
            }
        }
    }

    /// The configuration of the error time points (`iwl_fw_error_collect`:
    /// `FW_HW_ERROR` after `MSIX_HW_INT_CAUSES_REG_HW_ERR`, `FW_ASSERT`
    /// otherwise). Host commands are not sent: the transport is in error
    /// (`STATUS_FW_ERROR` fails them in Linux).
    pub(super) fn debug_error_time_point(&mut self, hw_error: bool) {
        #[cfg(any(test, feature = "kernel-test"))]
        if model::is_model(self) {
            return;
        }
        let point = if hw_error {
            tp::FW_HW_ERROR
        } else {
            tp::FW_ASSERT
        };
        let Some(debug) = self.resources.debug.as_deref_mut() else {
            return;
        };
        let ops = debug.ini.configs(point);
        let dbgc1 = debug.first(debug_ini::DBGC1);
        self.apply_debug_config(&ops, dbgc1);
    }
}
