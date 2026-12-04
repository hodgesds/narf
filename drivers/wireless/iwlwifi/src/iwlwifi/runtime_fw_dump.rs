// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! The transport's firmware error-log dump (fw_dump.rs): the error-table
//! addresses of the running image, and `iwl_fwrt_dump_error_logs` on a
//! firmware error, read from device SRAM and peripheral registers under
//! NIC access and written to the console. The addresses live in the boxed
//! platform owner (runtime_thermal.rs).
use super::super::fw_dump::{self, ErrorTables};
use super::*;
use alloc::{string::String, vec::Vec};

/// `CSR_GP_CNTRL` NIC-access bits (`_iwl_trans_pcie_grab_nic_access`):
/// `MAC_ACCESS_REQ` / poll `MAC_CLOCK_READY | GOING_TO_SLEEP` for
/// `MAC_CLOCK_READY`; Bz `BZ_MAC_ACCESS_REQ` / poll `MAC_STATUS`.
const MAC_ACCESS_REQ: u32 = 1 << 3;
const MAC_CLOCK_READY: u32 = 1 << 0;
const GOING_TO_SLEEP: u32 = 1 << 4;
const BZ_MAC_ACCESS_REQ: u32 = 1 << 21;
const BZ_MAC_STATUS: u32 = 1 << 20;
/// `HBUS_TARG_MEM_RADDR`, `HBUS_TARG_MEM_RDAT`.
const HBUS_TARG_MEM_RADDR: u32 = 0x40c;
const HBUS_TARG_MEM_RDAT: u32 = 0x41c;
/// The grab's register polls; Linux waits up to 15 ms.
const ACCESS_POLLS: u32 = 15_000;

impl Hardware {
    /// The image's error tables: the firmware file's TLVs, then ALIVE.
    pub(super) fn record_error_tables(
        &mut self,
        mut tables: ErrorTables,
        fw_version: Option<(u32, u32, u32)>,
        alive: &[u8],
    ) {
        let mvm = self.format != rx_rfh::CompletionFormat::Bz;
        tables.alive(alive, mvm);
        // iwl_fwrt_update_fw_versions for the ini dump info.
        if let Some(debug) = self.resources.debug.as_deref_mut() {
            debug.versions = super::super::fw_ini_dump::FwVersions::from_alive(alive);
        }
        let platform = self.thermal.get_or_insert_with(Default::default);
        platform.error_tables = tables;
        platform.fw_version = fw_version;
    }

    /// `_iwl_trans_pcie_grab_nic_access`; `Some(previous request bit)`.
    pub(super) fn grab_nic_access(&mut self) -> Option<bool> {
        let bz = self.format == rx_rfh::CompletionFormat::Bz;
        let (write, mask, poll) = if bz {
            (BZ_MAC_ACCESS_REQ, BZ_MAC_STATUS, BZ_MAC_STATUS)
        } else {
            (
                MAC_ACCESS_REQ,
                MAC_CLOCK_READY | GOING_TO_SLEEP,
                MAC_CLOCK_READY,
            )
        };
        let value = self.mmio.read(super::super::regs::CSR_GP_CNTRL);
        if value == u32::MAX {
            return None;
        }
        let held = value & write != 0;
        self.mmio
            .write(super::super::regs::CSR_GP_CNTRL, value | write);
        for _ in 0..ACCESS_POLLS {
            let value = self.mmio.read(super::super::regs::CSR_GP_CNTRL);
            if value != u32::MAX && value & mask == poll {
                return Some(held);
            }
        }
        self.release_nic_access(held);
        None
    }

    pub(super) fn release_nic_access(&mut self, held: bool) {
        if held {
            return;
        }
        let write = if self.format == rx_rfh::CompletionFormat::Bz {
            BZ_MAC_ACCESS_REQ
        } else {
            MAC_ACCESS_REQ
        };
        let value = self.mmio.read(super::super::regs::CSR_GP_CNTRL);
        self.mmio
            .write(super::super::regs::CSR_GP_CNTRL, value & !write);
    }

    /// `iwl_trans_read_mem` (auto-incrementing `HBUS_TARG_MEM_RDAT`) under
    /// NIC access.
    fn read_mem<const N: usize>(&mut self, base: u32) -> Option<[u32; N]> {
        let held = self.grab_nic_access()?;
        self.mmio.write(HBUS_TARG_MEM_RADDR, base);
        let mut out = [0; N];
        for value in &mut out {
            *value = self.mmio.read(HBUS_TARG_MEM_RDAT);
        }
        self.release_nic_access(held);
        Some(out)
    }

    /// `iwl_read_prph_no_grab`: a 20-bit address before AX210, 24-bit
    /// after; UMAC registers add `umac_prph_offset` (0x300000 from AX210).
    fn dump_prph(&mut self, address: u32, umac: bool) -> u32 {
        if self.format == rx_rfh::CompletionFormat::Qu {
            super::super::transport::prph_read(&mut self.mmio, address)
        } else {
            let address = address + if umac { 0x30_0000 } else { 0 };
            self.mmio.write(
                super::super::regs::HBUS_TARG_PRPH_RADDR,
                (address & 0x00ff_ffff) | (3 << 24),
            );
            core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
            self.mmio.read(super::super::regs::HBUS_TARG_PRPH_RDAT)
        }
    }

    /// `iwl_fwrt_dump_error_logs`: the LMAC, UMAC, TCM/RCM and IML/ROM
    /// error logs, the FSEQ registers and (Bz) the function scratch.
    pub(super) fn dump_error_logs(&mut self) {
        #[cfg(any(test, feature = "kernel-test"))]
        if model::is_model(self) {
            return;
        }
        let lines = self.error_log_lines();
        use core::fmt::Write;
        for line in lines {
            let _ = writeln!(narf_console::Writer, "iwlwifi: {line}");
        }
    }

    fn error_log_lines(&mut self) -> Vec<String> {
        let (tables, fw_version) = self
            .thermal
            .as_ref()
            .map_or((ErrorTables::default(), None), |p| {
                (p.error_tables, p.fw_version)
            });
        let mut out = Vec::new();
        // iwl_trans_device_enabled.
        if !self.armed {
            out.push("DEVICE_ENABLED bit is not set. Aborting dump.".into());
            return out;
        }
        for index in 0..2 {
            let base = tables.lmac[index];
            if index == 1 && base == 0 {
                break;
            }
            if base == 0 {
                out.push(alloc::format!(
                    "Not valid error log pointer 0x{base:08X} for RT uCode"
                ));
                continue;
            }
            let Some(first) = self.read_mem::<1>(base) else {
                continue;
            };
            if fw_dump::hw_error_value(first[0]) {
                // Linux resets the device first; NARF fails the
                // transport instead, so this table is not read.
                out.push("HW error, resetting before reading".into());
                continue;
            }
            if let Some(table) = self.read_mem::<{ fw_dump::LMAC_WORDS }>(base) {
                out.extend(fw_dump::lmac_lines(&table, fw_version));
            }
        }
        if tables.umac_dumped() {
            if let Some(table) = self.read_mem::<{ fw_dump::UMAC_WORDS }>(tables.umac) {
                out.extend(fw_dump::umac_lines(&table));
            }
        }
        // TCM1, RCM1, then the second ones.
        for (kind, index) in [("tcm", 0), ("rcm", 0), ("tcm", 1), ("rcm", 1)] {
            let base = if kind == "tcm" {
                tables.tcm(index)
            } else {
                tables.rcm(index)
            };
            if let Some(base) = base {
                if let Some(table) = self.read_mem::<{ fw_dump::XCM_WORDS }>(base) {
                    out.extend(fw_dump::xcm_lines(kind, index, &table));
                }
            }
        }
        // Each iwl_read_umac_prph takes NIC access itself.
        if let Some(held) = self.grab_nic_access() {
            let [error, data1, auth] = fw_dump::IML_REGS.map(|reg| self.dump_prph(reg, true));
            self.release_nic_access(held);
            out.extend(fw_dump::iml_lines(error, data1, auth));
        }
        if let Some(held) = self.grab_nic_access() {
            out.push("Fseq Registers:".into());
            for (address, name) in fw_dump::FSEQ_REGS {
                let value = self.dump_prph(address, false);
                out.push(alloc::format!("0x{value:08X} | {name}"));
            }
            self.release_nic_access(held);
        }
        if self.format == rx_rfh::CompletionFormat::Bz {
            let scratch = self.mmio.read(super::super::regs::CSR_FUNC_SCRATCH);
            out.push("Function Scratch status:".into());
            out.push(alloc::format!("0x{scratch:08X} | Func Scratch"));
        }
        out
    }
}
