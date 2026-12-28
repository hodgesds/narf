// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright(c) 2013 - 2018 Intel Corporation.
// Linux sources for portions of this file:
// - drivers/net/ethernet/intel/i40e/i40e_nvm.c (GPL-2.0)
// - drivers/net/ethernet/intel/i40e/i40e_common.c (GPL-2.0)
//   Derived work from Linux v7.4. Modified for NARF. See LICENSES.md.

//! Shadow RAM reads, and what they and the port registers say about
//! Wake-on-LAN of this PF. `i40e.ko` compiles this file too, with the
//! `Hardware` of `module_hw.rs`.

use super::*;
#[cfg(feature = "module")]
use crate::platform::{scheduler as narf_scheduler, time as narf_time};

/// `I40E_DEV_ID_KX_X722`.
pub const I40E_DEV_KX_X722: u16 = 0x37CE;
/// `I40E_DEV_ID_QSFP_X722`.
pub const I40E_DEV_QSFP_X722: u16 = 0x37CF;
/// `I40E_DEV_ID_SFP_X722`.
pub const I40E_DEV_SFP_X722: u16 = 0x37D0;
/// `I40E_DEV_ID_1G_BASE_T_X722`.
pub const I40E_DEV_1G_BASE_T_X722: u16 = 0x37D1;
/// `I40E_DEV_ID_10G_BASE_T_X722`.
pub const I40E_DEV_10G_BASE_T_X722: u16 = 0x37D2;
/// `I40E_DEV_ID_SFP_I_X722`.
pub const I40E_DEV_SFP_I_X722: u16 = 0x37D3;
/// `I40E_DEV_ID_SFP_X722_A`.
pub const I40E_DEV_SFP_X722_A: u16 = 0x0DDA;

/// `I40E_GLNVM_SRCTL`: one word of shadow RAM, by its address.
pub const REG_GLNVM_SRCTL: u64 = 0x000B_6110;
/// `I40E_GLNVM_SRCTL_ADDR_SHIFT`.
pub const SRCTL_ADDR_SHIFT: u32 = 14;
/// `I40E_GLNVM_SRCTL_START`.
pub const SRCTL_START: u32 = 1 << 30;
/// `I40E_GLNVM_SRCTL_DONE`.
pub const SRCTL_DONE: u32 = 1 << 31;
/// `I40E_GLNVM_SRDATA`: the word, in the upper half.
pub const REG_GLNVM_SRDATA: u64 = 0x000B_6114;
/// `I40E_SRRD_SRCTL_ATTEMPTS` of 5 us each.
const SRCTL_WAIT_MS: u64 = 500;

/// `I40E_PRTGEN_CNF`, the first of the four ports.
const REG_PRTGEN_CNF: u32 = 0x000B_8120;
/// `I40E_PRTGEN_CNF_PORT_DIS`.
const PRTGEN_CNF_PORT_DIS: u32 = 1 << 0;

/// `I40E_NVM_RESOURCE_ID`.
const NVM_RESOURCE_ID: u16 = 1;
/// `I40E_RESOURCE_READ`.
const RESOURCE_READ: u16 = 1;
/// `LIBIE_AQ_RC_EBUSY`: another PF owns the resource.
const AQ_RC_EBUSY: u16 = 12;
/// `I40E_AQ_NVM_LAST_CMD`.
const AQ_NVM_LAST_CMD: u8 = 0x01;
/// How long another owner may keep the NVM. Linux waits up to
/// `I40E_MAX_NVM_TIMEOUT`, 18 s; a probe here does not.
const NVM_ACQUIRE_MS: u64 = 2_000;

/// `I40E_SR_EMP_MODULE_PTR`, as a module, and `I40E_SR_OCP_CFG_WORD0` in it.
const SR_EMP_MODULE_PTR: u8 = 0x48;
const SR_OCP_CFG_WORD0: u16 = 0x2B;
/// `I40E_SR_OCP_ENABLED`.
const SR_OCP_ENABLED: u16 = 1 << 15;

/// `I40E_MAC_X722`.
const fn is_x722(did: u16) -> bool {
    matches!(
        did,
        I40E_DEV_KX_X722
            | I40E_DEV_QSFP_X722
            | I40E_DEV_SFP_X722
            | I40E_DEV_1G_BASE_T_X722
            | I40E_DEV_10G_BASE_T_X722
            | I40E_DEV_SFP_I_X722
            | I40E_DEV_SFP_X722_A
    )
}

impl Hardware {
    /// `I40E_HW_CAP_NVM_READ_REQUIRES_LOCK`.
    fn nvm_read_needs_lock(&self) -> bool {
        is_x722(self.device_id) || (self.fw.api_major, self.fw.api_minor) >= (1, 5)
    }

    /// Run `read` with the NVM owned by this PF (`i40e_acquire_nvm`,
    /// `i40e_release_nvm`).
    fn with_nvm<R>(&self, read: impl FnOnce() -> Result<R, I40eError>) -> Result<R, I40eError> {
        let mut params = [0u8; 16];
        params[0..2].copy_from_slice(&NVM_RESOURCE_ID.to_le_bytes());
        params[2..4].copy_from_slice(&RESOURCE_READ.to_le_bytes());
        let deadline = narf_time::Deadline::after_ms(NVM_ACQUIRE_MS);
        loop {
            let (_, wb) = self.aq_exchange(AqOpcode::RequestResource, params, None, 0)?;
            if wb.retval == 0 {
                break;
            }
            // The owner's time that is left: none of it means a refusal.
            let left = u32::from_le_bytes([wb.params[4], wb.params[5], wb.params[6], wb.params[7]]);
            if wb.retval != AQ_RC_EBUSY || left == 0 || deadline.expired() {
                return Err(I40eError::from_retval(wb.retval));
            }
            let _ =
                narf_scheduler::responsive_spin_until(|| false, narf_time::Deadline::after_ms(10));
        }
        let result = read();
        params[2..4].fill(0);
        let _ = self.aq_send(AqOpcode::ReleaseResource, params, None, 0);
        result
    }

    /// One word of `module` (0: the flat shadow RAM) at word `offset`
    /// (`i40e_aq_read_nvm`).
    fn aq_read_nvm_word(&self, module: u8, offset: u16) -> Result<u16, I40eError> {
        let mut params = [0u8; 16];
        params[0] = AQ_NVM_LAST_CMD;
        params[1] = module;
        params[2..4].copy_from_slice(&2u16.to_le_bytes());
        params[4..8].copy_from_slice(&(u32::from(offset) * 2).to_le_bytes());
        let (bytes, _) = self.aq_send(AqOpcode::NvmRead, params, None, 2)?;
        match bytes.as_slice() {
            [lo, hi, ..] => Ok(u16::from_le_bytes([*lo, *hi])),
            _ => Err(I40eError::AdminQueueConfig),
        }
    }

    /// `i40e_read_nvm_word_srctl`.
    fn srctl_read_word(&self, offset: u16) -> Result<u16, I40eError> {
        let done = || {
            narf_scheduler::responsive_spin_until(
                // SAFETY: `self.csr` is this PF's mapped CSR window.
                || unsafe { self.csr.read32(REG_GLNVM_SRCTL) } & SRCTL_DONE != 0,
                narf_time::Deadline::after_ms(SRCTL_WAIT_MS),
            )
        };
        if !done() {
            return Err(I40eError::AdminQueueTimeout);
        }
        // SAFETY: as above.
        unsafe {
            self.csr.write32(
                REG_GLNVM_SRCTL,
                (u32::from(offset) << SRCTL_ADDR_SHIFT) | SRCTL_START,
            );
        }
        if !done() {
            return Err(I40eError::AdminQueueTimeout);
        }
        // SAFETY: as above.
        Ok((unsafe { self.csr.read32(REG_GLNVM_SRDATA) } >> 16) as u16)
    }

    /// `i40e_read_nvm_word`.
    pub fn read_nvm_word(&self, offset: u16) -> Result<u16, I40eError> {
        let read = || {
            if is_x722(self.device_id) {
                self.aq_read_nvm_word(0, offset)
            } else {
                self.srctl_read_word(offset)
            }
        };
        if self.nvm_read_needs_lock() {
            self.with_nvm(read)
        } else {
            read()
        }
    }

    /// `i40e_aq_debug_read_register`: the register at its own address, not at
    /// the one of this PF's port.
    fn aq_debug_read_register(&self, address: u32) -> Result<u32, I40eError> {
        let mut params = [0u8; 16];
        params[4..8].copy_from_slice(&address.to_le_bytes());
        let (_, wb) = self.aq_send(AqOpcode::DebugReadReg, params, None, 0)?;
        let low = &wb.params[12..16];
        Ok(u32::from_le_bytes([low[0], low[1], low[2], low[3]]))
    }

    /// `hw->num_ports`, as `i40e_parse_discover_capabilities` counts them.
    fn num_ports(&self) -> u8 {
        // A read that fails leaves the port counted.
        let enabled = |port: u32| {
            self.aq_debug_read_register(REG_PRTGEN_CNF + 4 * port)
                .unwrap_or(0)
                & PRTGEN_CNF_PORT_DIS
                == 0
        };
        let ports = (0..4).filter(|port| enabled(*port)).count() as u8;
        // An OCP card whose mezzanine is out has its ports disabled, and four
        // PFs all the same.
        let ocp = is_x722(self.device_id)
            && self
                .with_nvm(|| self.aq_read_nvm_word(SR_EMP_MODULE_PTR, SR_OCP_CFG_WORD0))
                .is_ok_and(|word| word & SR_OCP_ENABLED != 0);
        if ocp {
            4
        } else {
            ports
        }
    }

    /// What `i40e_get_wol` and `i40e_probe` go by. A word that cannot be read
    /// leaves Wake-on-LAN out.
    pub fn wol_board(&self) -> wol::WolBoard {
        let Ok(nvm_word) = self.read_nvm_word(wol::NVM_WAKE_ON_LAN_WORD) else {
            return wol::WolBoard::default();
        };
        let ports = self.num_ports();
        wol::WolBoard {
            // `partition_id` is `pf_id / num_ports + 1`.
            partition_id_one: self.pf_id < ports,
            nvm_word,
            mc_magic_wake: is_x722(self.device_id),
        }
    }
}
