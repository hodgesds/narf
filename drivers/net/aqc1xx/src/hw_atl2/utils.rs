// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

//! Antigua (`hw_atl2`) utilities — Linux `hw_atl2/hw_atl2_utils.c`
//! (all of it): the MIF boot handshake (`hw_atl2_utils_soft_reset`,
//! `hw_atl2_mcp_boot_complete`), firmware-ops selection
//! (`hw_atl2_utils_initfw`) and the register dump
//! (`hw_atl2_utils_hw_get_regs`).

#![allow(dead_code)]

// The kernel services, through the OS facade (`crate::os`).
use crate::os::{narf_scheduler, narf_time};

use crate::hw::{AqHw, AqHwCaps, AqResult, FwOps, NicError, RegIo, ATL_HW_CHIP_ANTIGUA};
use crate::hw_atl::utils::hw_atl_utils_ver_match;
use crate::hw_atl2::fw::{hw_atl2_utils_get_fw_version, AQ_A2_FW_OPS};
use crate::hw_atl2::llh as llh2;

/// MIF boot register (`HW_ATL2_MIF_BOOT_REG_ADR`).
pub(crate) const REG_MIF_BOOT: u64 = 0x3040;
/// MIF host-request interrupt status (`HW_ATL2_MCP_HOST_REQ_INT_ADR`).
pub(crate) const REG_MIF_HOST_REQ_INT: u64 = 0x0F00;
/// MIF host-request interrupt clear (`HW_ATL2_MCP_HOST_REQ_INT_CLR_ADR`).
pub(crate) const REG_MIF_HOST_REQ_INT_CLR: u64 = 0x0F08;

/// `HW_ATL2_FW_VER_1X`.
pub(crate) const HW_ATL2_FW_VER_1X: u32 = 0x0100_0000;

// Boot register bits (`hw_atl2_utils.c`).
pub(crate) const AQ_A2_FW_BOOT_REQ_REBOOT: u32 = 1 << 0;
pub(crate) const AQ_A2_BOOT_STARTED: u32 = 1 << 24;
pub(crate) const AQ_A2_CRASH_INIT: u32 = 1 << 27;
pub(crate) const AQ_A2_BOOT_CODE_FAILED: u32 = 1 << 28;
pub(crate) const AQ_A2_FW_INIT_FAILED: u32 = 1 << 29;
pub(crate) const AQ_A2_FW_INIT_COMP_SUCCESS: u32 = 1 << 31;
pub(crate) const AQ_A2_FW_BOOT_FAILED_MASK: u32 =
    AQ_A2_CRASH_INIT | AQ_A2_BOOT_CODE_FAILED | AQ_A2_FW_INIT_FAILED;
pub(crate) const AQ_A2_FW_BOOT_COMPLETE_MASK: u32 =
    AQ_A2_FW_BOOT_FAILED_MASK | AQ_A2_FW_INIT_COMP_SUCCESS;
/// `HW_ATL2_MCP_HOST_REQ_INT_READY`.
pub(crate) const HW_ATL2_MCP_HOST_REQ_INT_READY: u32 = 1 << 0;

/// The `hw_atl2_utils_soft_reset` boot handshake: clear host-req-int,
/// request REBOOT, wait for BOOT_STARTED (200 ms), wait for boot
/// complete or a host-boot request (2 s), then fail on the failure
/// bits or on a host-boot request ("No FW detected").
pub(crate) fn soft_reset_regs(regs: &dyn RegIo) -> AqResult {
    llh2::mif_host_req_int_clr(regs, 0x01);
    llh2::mif_mcp_boot_reg_set(regs, AQ_A2_FW_BOOT_REQ_REBOOT);
    let started = narf_scheduler::responsive_spin_until(
        || {
            let s = llh2::mif_mcp_boot_reg_get(regs);
            s != 0xFFFF_FFFF && s & AQ_A2_BOOT_STARTED != 0
        },
        narf_time::Deadline::after_ms(200),
    );
    if !started {
        // "Boot code hanged".
        return Err(NicError::FwTimeout);
    }
    let done = narf_scheduler::responsive_spin_until(
        || {
            llh2::mif_mcp_boot_reg_get(regs) & AQ_A2_FW_BOOT_COMPLETE_MASK != 0
                || llh2::mif_host_req_int_get(regs) & HW_ATL2_MCP_HOST_REQ_INT_READY != 0
        },
        narf_time::Deadline::after_ms(2000),
    );
    if !done {
        // "FW Restart timed out".
        return Err(NicError::FwTimeout);
    }
    if llh2::mif_mcp_boot_reg_get(regs) & AQ_A2_FW_BOOT_FAILED_MASK != 0 {
        // "FW Restart failed".
        return Err(NicError::FwFailed);
    }
    if llh2::mif_host_req_int_get(regs) & HW_ATL2_MCP_HOST_REQ_INT_READY != 0 {
        // "No FW detected. Dynamic FW load not implemented" (-EIO).
        return Err(NicError::Io);
    }
    Ok(())
}

/// `hw_atl2_utils_soft_reset`: the boot handshake, then (once firmware
/// ops are bound) `fw_ops->init` again.
pub fn hw_atl2_utils_soft_reset(hw: &mut AqHw) -> AqResult {
    soft_reset_regs(hw)?;
    if let Some(fw) = hw.fw_ops {
        fw.init(hw)?;
    }
    Ok(())
}

/// `hw_atl2_utils_initfw`: firmware version (a 1.x mismatch is logged
/// and ignored), `aq_a2_fw_ops`, `init`, then `ATL_HW_CHIP_ANTIGUA`.
pub fn hw_atl2_utils_initfw(hw: &mut AqHw) -> AqResult<&'static dyn FwOps> {
    hw.fw_ver_actual = hw_atl2_utils_get_fw_version(hw);
    // Linux: "Bad FW version detected: %x, but continue" when
    // !hw_atl_utils_ver_match(HW_ATL2_FW_VER_1X, ...).
    let _ = hw_atl_utils_ver_match(HW_ATL2_FW_VER_1X, hw.fw_ver_actual);
    let fw: &'static dyn FwOps = &AQ_A2_FW_OPS;
    hw.fw_ops = Some(fw);
    let err = fw.init(hw);
    hw.chip_features |= ATL_HW_CHIP_ANTIGUA;
    err.map(|()| fw)
}

/// `hw_atl2_utils_hw_mac_regs[]`.
pub(crate) const HW_ATL2_UTILS_HW_MAC_REGS: [u32; 72] = [
    0x0000_5580,
    0x0000_5590,
    0x0000_55B0,
    0x0000_55B4,
    0x0000_55C0,
    0x0000_5B00,
    0x0000_5B04,
    0x0000_5B08,
    0x0000_5B0C,
    0x0000_5B10,
    0x0000_5B14,
    0x0000_5B18,
    0x0000_5B1C,
    0x0000_5B20,
    0x0000_5B24,
    0x0000_5B28,
    0x0000_5B2C,
    0x0000_5B30,
    0x0000_5B34,
    0x0000_5B38,
    0x0000_5B3C,
    0x0000_5B40,
    0x0000_5B44,
    0x0000_5B48,
    0x0000_5B4C,
    0x0000_5B50,
    0x0000_5B54,
    0x0000_5B58,
    0x0000_5B5C,
    0x0000_5B60,
    0x0000_5B64,
    0x0000_5B68,
    0x0000_5B6C,
    0x0000_5B70,
    0x0000_5B74,
    0x0000_5B78,
    0x0000_5B7C,
    0x0000_7C00,
    0x0000_7C04,
    0x0000_7C08,
    0x0000_7C0C,
    0x0000_7C10,
    0x0000_7C14,
    0x0000_7C18,
    0x0000_7C1C,
    0x0000_7C20,
    0x0000_7C40,
    0x0000_7C44,
    0x0000_7C48,
    0x0000_7C4C,
    0x0000_7C50,
    0x0000_7C54,
    0x0000_7C58,
    0x0000_7C5C,
    0x0000_7C60,
    0x0000_7C80,
    0x0000_7C84,
    0x0000_7C88,
    0x0000_7C8C,
    0x0000_7C90,
    0x0000_7C94,
    0x0000_7C98,
    0x0000_7C9C,
    0x0000_7CA0,
    0x0000_7CC0,
    0x0000_7CC4,
    0x0000_7CC8,
    0x0000_7CCC,
    0x0000_7CD0,
    0x0000_7CD4,
    0x0000_7CD8,
    0x0000_7CDC,
];

/// `hw_atl2_utils_hw_get_regs`: `min(mac_regs_count, 72)` registers.
pub fn hw_atl2_utils_hw_get_regs(hw: &mut AqHw, caps: &AqHwCaps, regs: &mut [u32]) -> AqResult {
    let n = core::cmp::min(
        caps.mac_regs_count as usize,
        HW_ATL2_UTILS_HW_MAC_REGS.len(),
    )
    .min(regs.len());
    for (i, slot) in regs.iter_mut().enumerate().take(n) {
        *slot = hw.read32(u64::from(HW_ATL2_UTILS_HW_MAC_REGS[i]));
    }
    Ok(())
}
