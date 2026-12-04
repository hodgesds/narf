// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

//! Atlantic (`hw_atl`) firmware utilities — Linux
//! `hw_atl/hw_atl_utils.c`: FLB/RBL soft reset, MIF download and the
//! B0/B1 mailbox upload (`hw_atl_utils_fw_{downld,upload}_dwords`,
//! `hw_atl_write_fw{cfg,settings}_dwords`), chip features,
//! firmware-version match + FW ops selection (`hw_atl_utils_initfw`),
//! the RPC channel (`hw_atl_utils_fw_rpc_{call,wait,init}`), the MPI
//! state machine, mailbox statistics (`hw_atl_utils_mpi_read_{mbox,
//! stats}` + `hw_atl_utils_update_stats`), the register dump, and the
//! FW 1.x ops table (`aq_fw_1x_ops`: UCP mailbox discovery, efuse MAC,
//! WoL magic packet through the RPC + `MPI_POWER`).

#![allow(dead_code)]

use core::sync::atomic::{AtomicU32, Ordering};

// The kernel services, through the OS facade (`crate::os`).
use crate::os::{narf_scheduler, narf_time};

use crate::hw::{
    AqHw, AqHwCaps, AqResult, AqStats, FwOp, FwOps, FwState, NicError, RegIo, ATL_HW_CHIP_ATLANTIC,
    ATL_HW_CHIP_MIPS, ATL_HW_CHIP_MPI_AQ, ATL_HW_CHIP_REVISION_A0, ATL_HW_CHIP_REVISION_B0,
    ATL_HW_CHIP_REVISION_B1, ATL_HW_CHIP_RPF2, ATL_HW_CHIP_TPO2, WAKE_MAGIC,
};
use crate::hw_atl::utils_defs::{
    aq_hw_atl_utils_fw_rpc_tid_s, drv_msg_enable_wakeup, drv_msg_wol_add, drv_msg_wol_remove,
    hw_atl_utils_fw_rpc, hw_atl_utils_hw_mac_regs, hw_atl_utils_mbox, hw_atl_utils_mbox_header,
    HAL_ATLANTIC_UTILS_FW_MSG_ENABLE_WAKEUP, HAL_ATLANTIC_UTILS_FW_MSG_WOL_ADD,
    HAL_ATLANTIC_UTILS_FW_MSG_WOL_DEL, HAL_ATLANTIC_UTILS_FW_MSG_WOL_MAG_PKT,
    HAL_ATLANTIC_UTILS_FW_MSG_WOL_PATTERN, HAL_ATLANTIC_UTILS_FW_MSG_WOL_PRIOR, MCP_AREA_CONFIG,
    MCP_AREA_SETTINGS,
};
use crate::hw_atl::{llh, llh_internal};

// ── Registers (`hw_atl_utils.c` / `hw_atl_llh_internal.h`) ──────────

/// Firmware version word (`HW_ATL_MPI_FW_VERSION`).
pub(crate) const REG_MPI_FW_VERSION: u64 = 0x0018;
/// MIF ID / chip revision (`HW_ATL_GLB_MIF_ID_ADR`).
pub(crate) const REG_MIF_ID: u64 = 0x001C;
/// Global soft reset (bit 15) + register-reset-disable (bit 14)
/// (`HW_ATL_GLB_SOFT_RES_ADR` / `HW_ATL_GLB_REG_RES_DIS_ADR`).
pub(crate) const REG_GLB_SOFT_RES: u64 = 0x0000;
/// MIF command (`HW_ATL_MIF_CMD`).
pub(crate) const REG_MIF_CMD: u64 = 0x0200;
/// MIF address (`HW_ATL_MIF_ADDR`).
pub(crate) const REG_MIF_ADDR: u64 = 0x0208;
/// MIF value (`HW_ATL_MIF_VAL`).
pub(crate) const REG_MIF_VAL: u64 = 0x020C;
/// MIF reset timeout, ms (`HW_ATL_MIF_RESET_TIMEOUT_ADR`).
pub(crate) const REG_MIF_RESET_TIMEOUT: u64 = 0x0348;
/// MPI RPC address (`HW_ATL_MPI_RPC_ADDR` / `HW_ATL_FW2X_MPI_RPC_ADDR`).
pub(crate) const REG_MPI_RPC_ADDR: u64 = 0x0334;
/// RPC control: driver-posted tid / len (`HW_ATL_RPC_CONTROL_ADR`).
pub(crate) const REG_RPC_CONTROL: u64 = 0x0338;
/// RPC state: firmware-echoed tid / len (`HW_ATL_RPC_STATE_ADR`).
pub(crate) const REG_RPC_STATE: u64 = 0x033C;
/// B1 mailbox upload data (`hw_atl_utils_write_b1_mbox`, `0x328`).
pub(crate) const REG_MBOX_DATA_B1: u64 = 0x0328;
/// B1 mailbox upload area/offset = scratchpad 12 (`0x32C`).
pub(crate) const REG_MBOX_CTRL_B1: u64 = 0x032C;
/// MPI control (`HW_ATL_MPI_CONTROL_ADR` / `HW_ATL_FW2X_MPI_CONTROL_ADDR`).
pub(crate) const REG_MPI_CONTROL: u64 = 0x0368;
/// MPI state (`HW_ATL_MPI_STATE_ADR` / `HW_ATL_FW2X_MPI_CONTROL2_ADDR`).
pub(crate) const REG_MPI_STATE: u64 = 0x036C;
/// UCP scratch (`HW_ATL_UCP_0X370_REG`) / FW2x MPI state.
pub(crate) const REG_UCP_0X370: u64 = 0x0370;
/// FW1x efuse address register (`0x374`).
pub(crate) const REG_EFUSE_ADDR_1X: u64 = 0x0374;
/// FW2x efuse address register (`HW_ATL_FW2X_MPI_EFUSE_ADDR`).
pub(crate) const REG_EFUSE_ADDR_2X: u64 = 0x0364;
/// FW2x mailbox address (`HW_ATL_FW2X_MPI_MBOX_ADDR`).
pub(crate) const REG_FW2X_MBOX_ADDR: u64 = 0x0360;
/// MPI daisy-chain status (`HW_ATL_MPI_DAISY_CHAIN_STATUS`).
pub(crate) const REG_MPI_DAISY_CHAIN_STATUS: u64 = 0x0704;
/// MPI boot exit code / RBL status (`HW_ATL_MPI_BOOT_EXIT_CODE`).
pub(crate) const REG_MPI_BOOT_EXIT_CODE: u64 = 0x0388;
/// MAC/PHY control (`HW_ATL_MAC_PHY_CONTROL`).
pub(crate) const REG_MAC_PHY_CONTROL: u64 = 0x4000;
/// MCP up-force-interrupt (`HW_ATL_MCP_UP_FORCE_INTERRUPT_ADR`).
pub(crate) const REG_MCP_UP_FORCE_INT: u64 = 0x0404;
/// SPI control (`0x53C`).
pub(crate) const REG_SPI_CTL: u64 = 0x053C;
/// Kickstart scratch (`0x32a8`).
pub(crate) const REG_KICKSTART_SCRATCH: u64 = 0x32A8;
/// Kickstart control (`0x520`).
pub(crate) const REG_KICKSTART_CTL: u64 = 0x0520;
/// Global CPU semaphore base (`HW_ATL_GLB_CPU_SEM_ADR(sem)`).
pub(crate) const REG_GLB_CPU_SEM_BASE: u64 = 0x03A0;
/// Global CPU scratchpad base (`HW_ATL_GLB_CPU_SCRATCH_SCP_ADR(n)`).
pub(crate) const REG_GLB_CPU_SCRATCH_BASE: u64 = 0x0300;
/// PCI register-reset-disable (`HW_ATL_PCI_REG_RES_DSBL_ADR`).
pub(crate) const REG_PCI_REG_RES_DSBL: u64 = 0x1000;
/// RX register-reset-disable (`HW_ATL_RX_REG_RES_DSBL_ADR`).
pub(crate) const REG_RX_REG_RES_DSBL: u64 = 0x5000;
/// TX register-reset-disable (`HW_ATL_TX_REG_RES_DSBL_ADR`).
pub(crate) const REG_TX_REG_RES_DSBL: u64 = 0x7000;
/// ITR register-reset-disable + ITR reset (`HW_ATL_ITR_RES_ADR`, `0x2300`).
pub(crate) const REG_ITR_RES: u64 = 0x2300;
/// Scratchpad 25 — the FW1x mailbox address (`hw_atl_scrpad25_get`
/// reads scratchpad index `0x18`, `0x360`).
pub(crate) const REG_SCRPAD_MBOX_ADDR: u64 = 0x0360;

/// `HW_ATL_GLB_CPU_SEM_ADR(sem)`.
pub(crate) const fn reg_glb_cpu_sem(sem: u64) -> u64 {
    REG_GLB_CPU_SEM_BASE + sem * 4
}
/// `HW_ATL_GLB_CPU_SCRATCH_SCP_ADR(n)`. Naming trap: Linux's
/// `hw_atl_scrpad25_get` / `hw_atl_scrpad12_get` are 1-based names —
/// they read indices `0x18` (`0x360`) and `0xB` (`0x32C`).
pub(crate) const fn reg_glb_cpu_scratch(n: u64) -> u64 {
    REG_GLB_CPU_SCRATCH_BASE + n * 4
}

// Bitfields.
pub(crate) const GLB_SOFT_RES: u32 = 1 << 15;
pub(crate) const GLB_REG_RES_DIS: u32 = 1 << 14;
pub(crate) const REG_RES_DSBL: u32 = 1 << 29;
pub(crate) const ITR_RES: u32 = 1 << 31;
pub(crate) const SPI_RESET: u32 = 1 << 4;
pub(crate) const MAC_PHY_MPI_RESET_BIT: u32 = 1 << 29;
pub(crate) const RBL_STATUS_NO_FW: u32 = 0xF1A7;
pub(crate) const RBL_STATUS_MARKER: u32 = 0xDEAD;
pub(crate) const FLB_NOT_STARTED: u32 = 0x0600_0000;
pub(crate) const FLB_DAISY_READY: u32 = 1 << 4;
pub(crate) const MIF_CMD_START: u32 = 0x0000_8000;
pub(crate) const MIF_CMD_BUSY: u32 = 1 << 8;
/// CPU semaphores (`HW_ATL_FW_SM_RAM`, `_RESET1`, `_RESET2`).
pub(crate) const FW_SEM_RAM: u64 = 2;
pub(crate) const FW_SEM_RESET1: u64 = 3;
pub(crate) const FW_SEM_RESET2: u64 = 4;

/// `HW_ATL_MPI_STATE_MSK` / `HW_ATL_MPI_SPEED_MSK` / `_SHIFT` /
/// `HW_ATL_MPI_DIRTY_WAKE_MSK`.
pub(crate) const MPI_STATE_MSK: u32 = 0x00FF;
pub(crate) const MPI_SPEED_MSK: u32 = 0x00FF_0000;
pub(crate) const MPI_SPEED_SHIFT: u32 = 16;
pub(crate) const MPI_DIRTY_WAKE: u32 = 1 << 25;

/// `HW_ATL_FW_VER_*`.
pub(crate) const HW_ATL_FW_VER_1X: u32 = 0x0105_0006;
pub(crate) const HW_ATL_FW_VER_2X: u32 = 0x0200_0000;
pub(crate) const HW_ATL_FW_VER_3X: u32 = 0x0300_0000;
pub(crate) const HW_ATL_FW_VER_4X: u32 = 0x0400_0000;

/// `HAL_ATLANTIC_RATE_*` (FW1x speed codes).
pub(crate) const HAL_RATE_10G: u32 = 1 << 0;
pub(crate) const HAL_RATE_5G: u32 = 1 << 1;
pub(crate) const HAL_RATE_5GSR: u32 = 1 << 2;
pub(crate) const HAL_RATE_2G5: u32 = 1 << 3;
pub(crate) const HAL_RATE_1G: u32 = 1 << 4;
pub(crate) const HAL_RATE_100M: u32 = 1 << 5;

// ── Pure decodes ────────────────────────────────────────────────────

/// `hw_atl_utils_ver_match`: same major byte and actual minor/build
/// at least the expected one.
pub const fn hw_atl_utils_ver_match(ver_expected: u32, ver_actual: u32) -> bool {
    if (ver_expected ^ ver_actual) & 0xFF00_0000 != 0 {
        return false;
    }
    (ver_expected & 0x00FF_FFFF) <= (ver_actual & 0x00FF_FFFF)
}

/// `hw_atl_utils_hw_chip_features_init`: `ATL_HW_CHIP_*` bits from the
/// MIF ID revision nibble (1 → A0, 2 → B0, 0xA → B1).
pub const fn hw_atl_utils_hw_chip_features(mif_id: u32) -> u32 {
    let mif_rev = mif_id & 0xFF;
    let mut f = ATL_HW_CHIP_ATLANTIC;
    match mif_rev & 0xF {
        1 => f |= ATL_HW_CHIP_REVISION_A0 | ATL_HW_CHIP_MPI_AQ | ATL_HW_CHIP_MIPS,
        2 => {
            f |= ATL_HW_CHIP_REVISION_B0
                | ATL_HW_CHIP_MPI_AQ
                | ATL_HW_CHIP_MIPS
                | ATL_HW_CHIP_TPO2
                | ATL_HW_CHIP_RPF2
        }
        0xA => {
            f |= ATL_HW_CHIP_REVISION_B1
                | ATL_HW_CHIP_MPI_AQ
                | ATL_HW_CHIP_MIPS
                | ATL_HW_CHIP_TPO2
                | ATL_HW_CHIP_RPF2
        }
        _ => {}
    }
    f
}

/// `hw_atl_utils_initfw`'s ops choice for a firmware version: 1.x →
/// `aq_fw_1x_ops`, 2.x/3.x/4.x → `aq_fw_2x_ops`, else `None`
/// ("Bad FW version detected", `-EOPNOTSUPP`).
pub fn fw_ops_for_version(ver: u32) -> Option<&'static dyn FwOps> {
    if hw_atl_utils_ver_match(HW_ATL_FW_VER_1X, ver) {
        Some(&AQ_FW_1X_OPS)
    } else if hw_atl_utils_ver_match(HW_ATL_FW_VER_2X, ver)
        || hw_atl_utils_ver_match(HW_ATL_FW_VER_3X, ver)
        || hw_atl_utils_ver_match(HW_ATL_FW_VER_4X, ver)
    {
        Some(&crate::hw_atl::fw2x::AQ_FW_2X_OPS)
    } else {
        None
    }
}

/// FW1x speed code → Mbit/s, `hw_atl_utils_mpi_get_link_status`
/// (`None` for a code Linux answers with `-EBUSY`).
pub const fn hal_rate_to_mbps(speed: u32) -> Option<u32> {
    match speed {
        0 => Some(0),
        HAL_RATE_10G => Some(10000),
        HAL_RATE_5G | HAL_RATE_5GSR => Some(5000),
        HAL_RATE_2G5 => Some(2500),
        HAL_RATE_1G => Some(1000),
        HAL_RATE_100M => Some(100),
        _ => None,
    }
}

/// Decode the two efuse MAC dwords (`__swab32` each, then
/// `ether_addr_copy` in memory order).
pub const fn decode_mac_efuse(dwords: &[u32; 2]) -> [u8; 6] {
    let b0 = dwords[0].swap_bytes().to_le_bytes();
    let b1 = dwords[1].swap_bytes().to_le_bytes();
    [b0[0], b0[1], b0[2], b0[3], b1[0], b1[1]]
}

/// Fallback MAC `30:0E:E3:00:XX:XX` from the low 16 bits of UCP
/// `0x370` (`hw_atl_utils_get_mac_permanent`).
pub const fn fallback_mac(ucp370: u32) -> [u8; 6] {
    [
        0x30,
        0x0E,
        0xE3,
        0x00,
        ((ucp370 >> 8) & 0xFF) as u8,
        (ucp370 & 0xFF) as u8,
    ]
}

/// Whether the efuse MAC needs the fallback (multicast, or the first
/// three bytes zero).
pub const fn mac_needs_fallback(mac: [u8; 6]) -> bool {
    (mac[0] & 0x01) != 0 || (mac[0] | mac[1] | mac[2]) == 0
}

// ── Helpers ─────────────────────────────────────────────────────────

/// Fixed sync delay (`mdelay` / `msleep` inside the reset sequences):
/// `responsive_spin_until` against an always-false condition pumps the
/// sleep pumps while the deadline runs out.
pub(crate) fn sleep_ms(ms: u64) {
    let _ = narf_scheduler::responsive_spin_until(|| false, narf_time::Deadline::after_ms(ms));
}

/// The NARF analogue of `get_random_bytes` in `hw_atl_utils_init_ucp`
/// / `hw_atl_utils_get_mac_permanent`: `0x02020202 | (0xFEFEFEFE & rnd)`.
static UCP_SEED_CTR: AtomicU32 = AtomicU32::new(0xA5A5_5A5A);

fn ucp_seed() -> u32 {
    let ctr = UCP_SEED_CTR.fetch_add(0x9E37_79B9, Ordering::Relaxed);
    let t = narf_time::now_cycles() as u32;
    let rnd = (t ^ ctr).wrapping_mul(0x9E37_79B9).rotate_left(13) ^ (t >> 16);
    0x0202_0202 | (0xFEFE_FEFE & rnd)
}

/// Seed UCP `0x370` when it reads zero.
fn seed_ucp_0x370(regs: &dyn RegIo) {
    if regs.read32(REG_UCP_0X370) == 0 {
        regs.write32(REG_UCP_0X370, ucp_seed());
    }
}

// ── Polling ─────────────────────────────────────────────────────────

/// `readx_poll_timeout_atomic(op, args, val, cond, delay_us, timeout_us)`
/// / `readx_poll_timeout`: read `op` until `cond(val)` holds or
/// `timeout_us` passes (one last read after the deadline, as Linux).
/// `Ok(val)` on success, `Err(val)` (the last value, `-ETIMEDOUT`) on
/// timeout. The delay between reads is a spin with the sleep pumps
/// running (`responsive_spin_until`).
pub(crate) fn readx_poll_timeout<F, C>(mut op: F, cond: C, timeout_us: u64) -> Result<u32, u32>
where
    F: FnMut() -> u32,
    C: Fn(u32) -> bool,
{
    let mut val = 0u32;
    let ok = narf_scheduler::responsive_spin_until(
        || {
            val = op();
            cond(val)
        },
        narf_time::Deadline::after_us(timeout_us),
    );
    if ok {
        Ok(val)
    } else {
        Err(val)
    }
}

// ── MIF download / mailbox upload ───────────────────────────────────

/// `hw_atl_utils_fw_downld_dwords`: take the RAM semaphore (10 ms; on
/// timeout force it, `-ETIME` when it still is not ours — and, as
/// Linux, a forced semaphore still returns the poll's `-ETIMEDOUT`
/// without downloading), write the start address, then per dword start
/// the command, wait (B1: `MIF_ADDR` moves; A0/B0: `MIF_CMD` busy
/// clears, 1 ms) and read `MIF_VAL` — the value is stored even when the
/// wait timed out, and the loop stops at the first timeout; release the
/// semaphore.
pub(crate) fn hw_atl_utils_fw_downld_dwords(
    regs: &dyn RegIo,
    mut addr: u32,
    out: &mut [u32],
    is_b1: bool,
) -> AqResult {
    let mut err: AqResult = Ok(());
    if readx_poll_timeout(|| llh::sem_ram_get(regs), |v| v == 1, 10_000).is_err() {
        llh::reg_glb_cpu_sem_set(regs, 1, llh_internal::FW_SM_RAM);
        if llh::sem_ram_get(regs) == 0 {
            return Err(NicError::Time);
        }
        err = Err(NicError::FwTimeout);
    }

    if err.is_ok() {
        regs.write32(REG_MIF_ADDR, addr);
        for w in out.iter_mut() {
            regs.write32(REG_MIF_CMD, MIF_CMD_START);
            let done = if is_b1 {
                readx_poll_timeout(|| regs.read32(REG_MIF_ADDR), |v| v != addr, 1000)
            } else {
                readx_poll_timeout(|| regs.read32(REG_MIF_CMD), |v| v & MIF_CMD_BUSY == 0, 1000)
            };
            *w = regs.read32(REG_MIF_VAL);
            addr = addr.wrapping_add(4);
            if done.is_err() {
                err = Err(NicError::FwTimeout);
                break;
            }
        }
    }

    llh::reg_glb_cpu_sem_set(regs, 1, llh_internal::FW_SM_RAM);
    err
}

/// `hw_atl_utils_write_b1_mbox`: per dword, the value to `0x328`, the
/// area tag and byte offset (from the RPC or settings base) to `0x32C`,
/// raise the MCP interrupt, and wait (10 ms) for the firmware to clear
/// the area tag in scratchpad 12.
fn hw_atl_utils_write_b1_mbox(hw: &AqHw, addr: u32, p: &[u32], area: u32) -> AqResult {
    let mut offset = addr;
    match area {
        MCP_AREA_CONFIG => offset = offset.wrapping_sub(hw.rpc_addr),
        MCP_AREA_SETTINGS => offset = offset.wrapping_sub(hw.settings_addr),
        _ => {}
    }
    offset /= 4;
    for v in p {
        hw.write32(REG_MBOX_DATA_B1, *v);
        hw.write32(REG_MBOX_CTRL_B1, area | (0xFFFF & offset.wrapping_mul(4)));
        llh::mcp_up_force_intr_set(hw, 1);
        if readx_poll_timeout(
            || llh::scrpad12_get(hw),
            |val| val & 0xF000_0000 != area,
            10_000,
        )
        .is_err()
        {
            return Err(NicError::FwTimeout);
        }
        offset = offset.wrapping_add(1);
    }
    Ok(())
}

/// `hw_atl_utils_write_b0_mbox`: the start address to `MIF_ADDR`, then
/// per dword the value to `MIF_VAL`, `0xC000` to `MIF_CMD`, and wait
/// (10 ms) for the busy bit.
fn hw_atl_utils_write_b0_mbox(hw: &AqHw, addr: u32, p: &[u32]) -> AqResult {
    hw.write32(REG_MIF_ADDR, addr);
    for v in p {
        hw.write32(REG_MIF_VAL, *v);
        hw.write32(REG_MIF_CMD, 0xC000);
        if readx_poll_timeout(
            || hw.read32(REG_MIF_CMD),
            |val| val & MIF_CMD_BUSY == 0,
            10_000,
        )
        .is_err()
        {
            return Err(NicError::FwTimeout);
        }
    }
    Ok(())
}

/// `hw_atl_utils_fw_upload_dwords`: take the RAM semaphore (100 ms, no
/// forcing), write through the B1 mailbox or the B0 MIF path, release
/// the semaphore, then `aq_hw_err_from_flags`.
pub(crate) fn hw_atl_utils_fw_upload_dwords(
    hw: &AqHw,
    addr: u32,
    p: &[u32],
    area: u32,
) -> AqResult {
    if readx_poll_timeout(|| llh::sem_ram_get(hw), |v| v == 1, 100_000).is_err() {
        return Err(NicError::FwTimeout);
    }
    let err = if is_b1(hw) {
        hw_atl_utils_write_b1_mbox(hw, addr, p, area)
    } else {
        hw_atl_utils_write_b0_mbox(hw, addr, p)
    };
    llh::reg_glb_cpu_sem_set(hw, 1, llh_internal::FW_SM_RAM);
    err?;
    hw.err_from_flags()
}

/// `hw_atl_write_fwcfg_dwords`: upload to the RPC (config) area.
pub(crate) fn hw_atl_write_fwcfg_dwords(hw: &AqHw, p: &[u32]) -> AqResult {
    hw_atl_utils_fw_upload_dwords(hw, hw.rpc_addr, p, MCP_AREA_CONFIG)
}

/// `hw_atl_write_fwsettings_dwords`: upload at `offset` bytes into the
/// firmware settings area.
pub(crate) fn hw_atl_write_fwsettings_dwords(hw: &AqHw, offset: u32, p: &[u32]) -> AqResult {
    hw_atl_utils_fw_upload_dwords(
        hw,
        hw.settings_addr.wrapping_add(offset),
        p,
        MCP_AREA_SETTINGS,
    )
}

/// `hw_atl_utils_mpi_read_mbox`: the mailbox header (version,
/// transaction id, error). Like Linux's callers, a failed download
/// leaves whatever was read (zeros here, where Linux has stack
/// contents).
pub(crate) fn hw_atl_utils_mpi_read_mbox(
    regs: &dyn RegIo,
    mbox_addr: u32,
    is_b1: bool,
) -> (hw_atl_utils_mbox_header, AqResult) {
    let mut w = [0u32; hw_atl_utils_mbox_header::DWORDS];
    let r = hw_atl_utils_fw_downld_dwords(regs, mbox_addr, &mut w, is_b1);
    (hw_atl_utils_mbox_header::from_words(&w), r)
}

/// `hw_atl_utils_get_mpi_mbox_tid`: the header's transaction id (the
/// download result is ignored, as Linux does).
pub(crate) fn read_mbox_tid(regs: &dyn RegIo, mbox_addr: u32, is_b1: bool) -> u32 {
    hw_atl_utils_mpi_read_mbox(regs, mbox_addr, is_b1)
        .0
        .transaction_id
}

// ── MPI (FW 1.x) ────────────────────────────────────────────────────

/// `hw_atl_utils_mpi_set_speed`.
pub(crate) fn mpi_set_speed_1x(regs: &dyn RegIo, speed: u32) {
    let mut val = regs.read32(REG_MPI_CONTROL);
    val &= !MPI_SPEED_MSK;
    val |= (speed << MPI_SPEED_SHIFT) & MPI_SPEED_MSK;
    regs.write32(REG_MPI_CONTROL, val);
}

/// `hw_atl_utils_mpi_set_state`: read `MPI_CONTROL`; `MPI_RESET` first
/// waits (100 ms) for the mailbox transaction id to move (a timeout
/// returns without writing); DEINIT/POWER raise dirty-wake, other
/// states clear it; then the state field.
pub(crate) fn mpi_set_state_1x(
    regs: &dyn RegIo,
    state: FwState,
    mbox_addr: u32,
    is_b1: bool,
) -> AqResult {
    let mut val = regs.read32(REG_MPI_CONTROL);
    if state == FwState::Reset {
        let transaction_id = read_mbox_tid(regs, mbox_addr, is_b1);
        if readx_poll_timeout(
            || read_mbox_tid(regs, mbox_addr, is_b1),
            |t| t != transaction_id,
            100_000,
        )
        .is_err()
        {
            return Err(NicError::FwTimeout);
        }
    }
    if state == FwState::Deinit || state == FwState::Power {
        val |= MPI_DIRTY_WAKE;
    } else {
        val &= !MPI_DIRTY_WAKE;
    }
    val = (val & !MPI_STATE_MSK) | (state.value() & MPI_STATE_MSK);
    regs.write32(REG_MPI_CONTROL, val);
    Ok(())
}

/// `hw_atl_utils_mbps_2_speed_index`.
pub const fn hw_atl_utils_mbps_2_speed_index(mbps: u32) -> u32 {
    match mbps {
        100 => 5,
        1000 => 4,
        2500 => 3,
        5000 => 1,
        10000 => 0,
        _ => 0,
    }
}

// ── Soft reset ──────────────────────────────────────────────────────

/// `hw_atl_utils_soft_reset` register sequence. Returns
/// `(fw_version, rbl_enabled)` — the version read on entry and whether
/// the RBL path ran.
pub(crate) fn soft_reset_regs(regs: &dyn RegIo) -> AqResult<(u32, bool)> {
    let version = regs.read32(REG_MPI_FW_VERSION);
    let mut boot_exit_code = 0;
    let mut started = false;
    for _ in 0..1000 {
        let flb_status = regs.read32(REG_MPI_DAISY_CHAIN_STATUS);
        boot_exit_code = regs.read32(REG_MPI_BOOT_EXIT_CODE);
        if flb_status != FLB_NOT_STARTED || boot_exit_code != 0 {
            started = true;
            break;
        }
    }
    if !started {
        // "Neither RBL nor FLB firmware started".
        return Err(NicError::NotSupported);
    }
    let rbl_enabled = boot_exit_code != 0;

    if hw_atl_utils_ver_match(HW_ATL_FW_VER_1X, version) {
        // FW 1.x may boot in an invalid POWER state (WOL); force it
        // back to DEINIT.
        let _ = mpi_set_state_1x(regs, FwState::Deinit, 0, false);
        let deinit = narf_scheduler::responsive_spin_until(
            || regs.read32(REG_MPI_STATE) & MPI_STATE_MSK == FwState::Deinit.value(),
            narf_time::Deadline::after_ms(10),
        );
        if !deinit {
            return Err(NicError::FwTimeout);
        }
    } else if hw_atl_utils_ver_match(HW_ATL_FW_VER_4X, version) {
        // FW 4.x: acquire both reset semaphores first (timeouts are
        // logged, not fatal).
        let mut sem_timeout = u64::from(regs.read32(REG_MIF_RESET_TIMEOUT));
        if sem_timeout > 3000 {
            sem_timeout = 3000;
        }
        let sem_timeout_us = sem_timeout * 1000;
        if sem_timeout_us != 0 {
            let _ = narf_scheduler::responsive_spin_until(
                || regs.read32(reg_glb_cpu_sem(FW_SEM_RESET1)) == 1,
                narf_time::Deadline::after_us(sem_timeout_us),
            );
            let _ = narf_scheduler::responsive_spin_until(
                || regs.read32(reg_glb_cpu_sem(FW_SEM_RESET2)) == 1,
                narf_time::Deadline::after_us(sem_timeout_us),
            );
        }
    }

    if rbl_enabled {
        soft_reset_rbl(regs)?;
    } else {
        soft_reset_flb(regs)?;
    }
    Ok((version, rbl_enabled))
}

/// `hw_atl_utils_soft_reset_flb`.
fn soft_reset_flb(regs: &dyn RegIo) -> AqResult {
    regs.write32(REG_MCP_UP_FORCE_INT, 0x40E1);
    sleep_ms(50);

    // Cleanup SPI.
    let val = regs.read32(REG_SPI_CTL);
    regs.write32(REG_SPI_CTL, val | SPI_RESET);

    let gsr = regs.read32(REG_GLB_SOFT_RES);
    regs.write32(REG_GLB_SOFT_RES, (gsr & !GLB_REG_RES_DIS) | GLB_SOFT_RES);

    // Kickstart MAC.
    regs.write32(REG_MCP_UP_FORCE_INT, 0x80E0);
    regs.write32(REG_KICKSTART_SCRATCH, 0x0);
    regs.write32(REG_KICKSTART_CTL, 0x1);

    // Reset SPI again because of a possible interrupted burst.
    let val = regs.read32(REG_SPI_CTL);
    regs.write32(REG_SPI_CTL, val | SPI_RESET);
    sleep_ms(10);
    regs.write32(REG_SPI_CTL, val & !SPI_RESET);

    regs.write32(REG_MCP_UP_FORCE_INT, 0x180E0);

    let daisy_ready = narf_scheduler::responsive_spin_until(
        || regs.read32(REG_MPI_DAISY_CHAIN_STATUS) & FLB_DAISY_READY != 0,
        narf_time::Deadline::after_ms(10_000),
    );
    if !daisy_ready {
        // "MAC kickstart failed".
        return Err(NicError::Io);
    }

    // FW reset.
    regs.write32(REG_MCP_UP_FORCE_INT, 0x80E0);
    sleep_ms(50);
    regs.write32(reg_glb_cpu_sem(0), 0x1);

    // Kickstart PHY — skipped in Linux too.

    // Global software reset.
    llh::rx_rx_reg_res_dis_set(regs, 0);
    llh::tx_tx_reg_res_dis_set(regs, 0);
    crate::hw::write_reg_bit(
        regs,
        REG_MAC_PHY_CONTROL as u32,
        MAC_PHY_MPI_RESET_BIT,
        29,
        0,
    );
    let gsr = regs.read32(REG_GLB_SOFT_RES);
    regs.write32(REG_GLB_SOFT_RES, (gsr & !GLB_REG_RES_DIS) | GLB_SOFT_RES);

    let fw_up = narf_scheduler::responsive_spin_until(
        || regs.read32(REG_MPI_FW_VERSION) != 0,
        narf_time::Deadline::after_ms(10_000),
    );
    if !fw_up {
        // "FW kickstart failed".
        return Err(NicError::Io);
    }
    // Old FW requires a fixed delay after init.
    sleep_ms(15);
    Ok(())
}

/// `hw_atl_utils_soft_reset_rbl` (`FORCE_FLASHLESS` is 0 in Linux).
fn soft_reset_rbl(regs: &dyn RegIo) -> AqResult {
    regs.write32(REG_MCP_UP_FORCE_INT, 0x40E1);
    regs.write32(reg_glb_cpu_sem(0), 0x1);
    regs.write32(REG_KICKSTART_SCRATCH, 0x0);

    // Alter RBL status.
    regs.write32(REG_MPI_BOOT_EXIT_CODE, RBL_STATUS_MARKER);

    // Cleanup SPI.
    let val = regs.read32(REG_SPI_CTL);
    regs.write32(REG_SPI_CTL, val | SPI_RESET);

    // Global software reset.
    llh::rx_rx_reg_res_dis_set(regs, 0);
    llh::tx_tx_reg_res_dis_set(regs, 0);
    crate::hw::write_reg_bit(
        regs,
        REG_MAC_PHY_CONTROL as u32,
        MAC_PHY_MPI_RESET_BIT,
        29,
        0,
    );
    let gsr = regs.read32(REG_GLB_SOFT_RES);
    regs.write32(REG_GLB_SOFT_RES, (gsr & 0xFFFF_BFFF) | GLB_SOFT_RES);

    regs.write32(REG_MCP_UP_FORCE_INT, 0x40E0);

    // Wait for RBL boot.
    let mut rbl_status = 0u32;
    let booted = narf_scheduler::responsive_spin_until(
        || {
            rbl_status = regs.read32(REG_MPI_BOOT_EXIT_CODE) & 0xFFFF;
            rbl_status != 0 && rbl_status != RBL_STATUS_MARKER
        },
        narf_time::Deadline::after_ms(10_000),
    );
    if !booted || rbl_status == 0 || rbl_status == RBL_STATUS_MARKER {
        // "RBL Restart failed".
        return Err(NicError::Io);
    }
    if rbl_status == RBL_STATUS_NO_FW {
        // "No FW detected. Dynamic FW load not implemented".
        return Err(NicError::NoFirmware);
    }

    let fw_up = narf_scheduler::responsive_spin_until(
        || regs.read32(REG_MPI_FW_VERSION) != 0,
        narf_time::Deadline::after_ms(10_000),
    );
    if !fw_up {
        // "FW kickstart failed".
        return Err(NicError::Io);
    }
    // Old FW requires a fixed delay after init.
    sleep_ms(15);
    Ok(())
}

// ── HwOps entry points shared by A0 / B0 ────────────────────────────

/// `hw_atl_utils_soft_reset` (`hw_soft_reset` of A0/B0/B1).
pub fn hw_atl_utils_soft_reset(hw: &mut AqHw) -> AqResult {
    let (_, rbl) = soft_reset_regs(hw)?;
    hw.rbl_enabled = rbl;
    Ok(())
}

/// `hw_atl_utils_initfw` (`hw_prepare` of A0/B0/B1): chip features
/// from the MIF ID, firmware version, ops choice, `fw_ops->init`.
pub fn hw_atl_utils_initfw(hw: &mut AqHw) -> AqResult<&'static dyn FwOps> {
    hw.chip_features = hw_atl_utils_hw_chip_features(llh::reg_glb_mif_id_get(hw));
    hw.fw_ver_actual = hw_atl_utils_get_fw_version(hw);
    let Some(fw) = fw_ops_for_version(hw.fw_ver_actual) else {
        // "Bad FW version detected".
        return Err(NicError::NotSupported);
    };
    hw.fw_ops = Some(fw);
    fw.init(hw)?;
    Ok(fw)
}

/// `hw_atl_utils_get_fw_version`.
pub fn hw_atl_utils_get_fw_version(hw: &AqHw) -> u32 {
    hw.read32(REG_MPI_FW_VERSION)
}

/// `hw_atl_utils_get_hw_stats`: `&self->curr_stats`.
pub fn hw_atl_utils_get_hw_stats(hw: &AqHw) -> AqStats {
    hw.curr_stats
}

/// `hw_atl_utils_hw_get_regs`: `caps.mac_regs_count` registers of
/// `hw_atl_utils_hw_mac_regs[]` (bounded by the table and the buffer,
/// where Linux trusts the caps).
pub fn hw_atl_utils_hw_get_regs(hw: &mut AqHw, caps: &AqHwCaps, regs: &mut [u32]) -> AqResult {
    let n = (caps.mac_regs_count as usize)
        .min(hw_atl_utils_hw_mac_regs.len())
        .min(regs.len());
    for (slot, addr) in regs.iter_mut().zip(hw_atl_utils_hw_mac_regs.iter()).take(n) {
        *slot = hw.read32(u64::from(*addr));
    }
    Ok(())
}

/// Whether the MIF download runs the B1 completion test.
pub(crate) fn is_b1(hw: &AqHw) -> bool {
    hw.is_chip_feature(ATL_HW_CHIP_REVISION_B1)
}

// ── aq_fw_1x_ops ────────────────────────────────────────────────────

/// `aq_fw_1x_ops`.
#[derive(Debug)]
pub struct AqFw1xOps;

/// `aq_fw_1x_ops`.
pub static AQ_FW_1X_OPS: AqFw1xOps = AqFw1xOps;

/// `hw_atl_utils_init_ucp`: seed UCP `0x370`, clear scratchpad 25,
/// poll the mailbox address (10 ms) and the RPC address (100 ms); like
/// Linux, only the RPC poll's outcome is returned.
pub(crate) fn hw_atl_utils_init_ucp(hw: &mut AqHw) -> AqResult {
    seed_ucp_0x370(hw);
    llh::reg_glb_cpu_scratch_scp_set(hw, 0x0, 25);
    let _ = narf_scheduler::responsive_spin_until(
        || hw.read32(REG_SCRPAD_MBOX_ADDR) != 0,
        narf_time::Deadline::after_ms(10),
    );
    hw.mbox_addr = hw.read32(REG_SCRPAD_MBOX_ADDR);
    let rpc_ok = narf_scheduler::responsive_spin_until(
        || hw.read32(REG_MPI_RPC_ADDR) != 0,
        narf_time::Deadline::after_ms(100),
    );
    hw.rpc_addr = hw.read32(REG_MPI_RPC_ADDR);
    if rpc_ok {
        Ok(())
    } else {
        Err(NicError::FwTimeout)
    }
}

/// `hw_atl_utils_fw_rpc_call`: upload `rpc_size` bytes of `hw.rpc` to
/// the RPC area, then post `tid = ++rpc_tid`, `len = rpc_size` to the
/// RPC control register. `-1` without `ATL_HW_CHIP_MIPS`.
pub(crate) fn hw_atl_utils_fw_rpc_call(hw: &mut AqHw, rpc_size: u32) -> AqResult {
    if !hw.is_chip_feature(ATL_HW_CHIP_MIPS) {
        return Err(NicError::Perm);
    }
    let dwords = (rpc_size as usize)
        .div_ceil(4)
        .min(hw_atl_utils_fw_rpc::DWORDS);
    let words = hw.rpc.0;
    hw_atl_write_fwcfg_dwords(hw, &words[..dwords])?;
    hw.rpc_tid = hw.rpc_tid.wrapping_add(1);
    let mut sw = aq_hw_atl_utils_fw_rpc_tid_s::ZERO;
    sw.set(aq_hw_atl_utils_fw_rpc_tid_s::TID, 0xFFFF & hw.rpc_tid);
    sw.set(aq_hw_atl_utils_fw_rpc_tid_s::LEN, rpc_size & 0xFFFF);
    hw.write32(REG_RPC_CONTROL, sw.get(aq_hw_atl_utils_fw_rpc_tid_s::VAL));
    Ok(())
}

/// `hw_atl_utils_fw_rpc_wait(self, rpc)`: read the posted tid/len, wait
/// (100 ms) for the firmware's RPC state to echo the tid; a firmware
/// `len` of `0xFFFF` asks for the request again (`fw_rpc_call` with the
/// posted length, `-EINVAL` when it exceeds `sizeof(rpc)`). With
/// `want_rpc` (Linux's non-NULL `rpc`), download the firmware's `len`
/// bytes of response into `hw.rpc` (`-EINVAL` past `sizeof(rpc)`).
pub(crate) fn hw_atl_utils_fw_rpc_wait(hw: &mut AqHw, want_rpc: bool) -> AqResult {
    use aq_hw_atl_utils_fw_rpc_tid_s as tid_s;
    let mut fw;
    loop {
        let sw = tid_s([hw.read32(REG_RPC_CONTROL)]);
        let sw_tid = sw.get(tid_s::TID);
        hw.rpc_tid = sw_tid;
        let fw_val = readx_poll_timeout(
            || hw.read32(REG_RPC_STATE),
            |v| tid_s([v]).get(tid_s::TID) == sw_tid,
            100_000,
        )
        .map_err(|_| NicError::FwTimeout)?;
        fw = tid_s([fw_val]);
        hw.err_from_flags()?;
        if fw.get(tid_s::LEN) == 0xFFFF {
            let sw_len = sw.get(tid_s::LEN);
            if sw_len as usize > hw_atl_utils_fw_rpc::SIZE {
                // "Invalid sw len".
                return Err(NicError::Invalid);
            }
            hw_atl_utils_fw_rpc_call(hw, sw_len)?;
        }
        if sw_tid == fw.get(tid_s::TID) && fw.get(tid_s::LEN) != 0xFFFF {
            break;
        }
    }
    if want_rpc {
        let fw_len = fw.get(tid_s::LEN);
        if fw_len != 0 {
            if fw_len as usize > hw_atl_utils_fw_rpc::SIZE {
                // "Invalid fw len".
                return Err(NicError::Invalid);
            }
            let dwords = (fw_len as usize).div_ceil(4);
            let mut buf = hw.rpc.0;
            let (rpc_addr, b1) = (hw.rpc_addr, is_b1(hw));
            let r = hw_atl_utils_fw_downld_dwords(hw, rpc_addr, &mut buf[..dwords], b1);
            hw.rpc.0[..dwords].copy_from_slice(&buf[..dwords]);
            r?;
        }
    }
    Ok(())
}

/// `hw_atl_utils_fw_rpc_init` (`#define … hw_atl_utils_fw_rpc_wait(_H_,
/// NULL)`).
pub(crate) fn hw_atl_utils_fw_rpc_init(hw: &mut AqHw) -> AqResult {
    hw_atl_utils_fw_rpc_wait(hw, false)
}

/// `hw_atl_utils_mpi_read_stats(self, pmbox)`: download the whole
/// mailbox (a failure leaves the zeroed image, where Linux keeps stack
/// contents) and return it with its statistics fixed up; A0 synthesises
/// the unicast octets (`uprc * mtu`, 32-bit) and takes `dpc` from the
/// driver counter, later chips read the RX DMA drop counter. (`aq_ptp_init`
/// reads the mailbox's `info`, `hw_atl_utils_update_stats` its `stats`.)
pub(crate) fn hw_atl_utils_mpi_read_stats(hw: &AqHw) -> hw_atl_utils_mbox {
    let mut w = alloc::vec![0u32; hw_atl_utils_mbox::DWORDS];
    let r = hw_atl_utils_fw_downld_dwords(hw, hw.mbox_addr, &mut w, is_b1(hw));
    let mut mbox = hw_atl_utils_mbox::from_words(&w);
    let mut stats = mbox.stats;
    if r.is_ok() {
        if hw.is_chip_feature(ATL_HW_CHIP_REVISION_A0) {
            let mtu = hw.cfg.mtu;
            stats.ubrc = stats.uprc.wrapping_mul(mtu);
            stats.ubtc = stats.uptc.wrapping_mul(mtu);
            stats.dpc = hw.dpc.load(Ordering::Relaxed);
        } else {
            stats.dpc = llh::rpb_rx_dma_drop_pkt_cnt_get(hw);
        }
    }
    mbox.stats = stats;
    mbox
}

/// `hw_atl_utils_update_stats`: when the link is up, accumulate the
/// mailbox counters' 32-bit deltas against `last_stats` (`AQ_SDELTA`;
/// the 32-bit difference widened to `s64` is never negative, so the
/// corruption check cannot fire for these `u32` counters, as in Linux);
/// always refresh the DMA counters and keep the mailbox image as
/// `last_stats`.
pub fn hw_atl_utils_update_stats(hw: &mut AqHw) -> AqResult {
    let mbox = hw_atl_utils_mpi_read_stats(hw).stats;
    let last = hw.last_stats;
    let mut cs = hw.curr_stats;
    if hw.aq_link_status.mbps != 0 {
        // The AQ_SDELTA field list, in Linux order.
        let d = |n: u32, l: u32| u64::from(n.wrapping_sub(l));
        cs.uprc += d(mbox.uprc, last.uprc);
        cs.mprc += d(mbox.mprc, last.mprc);
        cs.bprc += d(mbox.bprc, last.bprc);
        cs.erpt += d(mbox.erpt, last.erpt);
        cs.uptc += d(mbox.uptc, last.uptc);
        cs.mptc += d(mbox.mptc, last.mptc);
        cs.bptc += d(mbox.bptc, last.bptc);
        cs.erpr += d(mbox.erpr, last.erpr);
        cs.ubrc += d(mbox.ubrc, last.ubrc);
        cs.ubtc += d(mbox.ubtc, last.ubtc);
        cs.mbrc += d(mbox.mbrc, last.mbrc);
        cs.mbtc += d(mbox.mbtc, last.mbtc);
        cs.bbrc += d(mbox.bbrc, last.bbrc);
        cs.bbtc += d(mbox.bbtc, last.bbtc);
        cs.dpc += d(mbox.dpc, last.dpc);
        hw.curr_stats = cs;
    }
    hw.curr_stats.dma_pkt_rc = llh::stats_rx_dma_good_pkt_counter_get(hw);
    hw.curr_stats.dma_pkt_tc = llh::stats_tx_dma_good_pkt_counter_get(hw);
    hw.curr_stats.dma_oct_rc = llh::stats_rx_dma_good_octet_counter_get(hw);
    hw.curr_stats.dma_oct_tc = llh::stats_tx_dma_good_octet_counter_get(hw);
    hw.last_stats = mbox;
    Ok(())
}

/// `aq_fw1x_set_wake_magic`: wait for the RPC channel (with response),
/// clear the RPC image, then either `WOL_ADD` (priority, magic-packet
/// pattern 1 for `mac`, 26 bytes) or `WOL_DEL` (8 bytes; Linux writes
/// the pattern id into `msg_wol_add`, outside the posted length), and
/// call.
pub(crate) fn aq_fw1x_set_wake_magic(hw: &mut AqHw, wol_enabled: bool, mac: &[u8; 6]) -> AqResult {
    use hw_atl_utils_fw_rpc as rpc;
    hw_atl_utils_fw_rpc_wait(hw, true)?;
    *hw.rpc = rpc::ZERO;
    let rpc_size;
    if wol_enabled {
        // offsetof(msg_wol_add) + sizeof(msg_wol_add).
        rpc_size = 4 + drv_msg_wol_add::SIZE as u32;
        hw.rpc.set(rpc::MSG_ID, HAL_ATLANTIC_UTILS_FW_MSG_WOL_ADD);
        hw.rpc.set(
            rpc::MSG_WOL_ADD_PRIORITY,
            HAL_ATLANTIC_UTILS_FW_MSG_WOL_PRIOR,
        );
        hw.rpc.set(
            rpc::MSG_WOL_ADD_PATTERN_ID,
            HAL_ATLANTIC_UTILS_FW_MSG_WOL_PATTERN,
        );
        hw.rpc.set(
            rpc::MSG_WOL_ADD_PACKET_TYPE,
            HAL_ATLANTIC_UTILS_FW_MSG_WOL_MAG_PKT,
        );
        for (i, b) in mac.iter().enumerate() {
            let f = rpc::MSG_WOL_ADD_MAGIC_PACKET_PATTERN_MAC_ADDR
                .offset_bits(i as u32 * rpc::MSG_WOL_ADD_MAGIC_PACKET_PATTERN_MAC_ADDR_STRIDE);
            hw.rpc.set(f, u32::from(*b));
        }
    } else {
        // sizeof(msg_wol_remove) + offsetof(msg_wol_remove).
        rpc_size = drv_msg_wol_remove::SIZE as u32 + 4;
        hw.rpc.set(rpc::MSG_ID, HAL_ATLANTIC_UTILS_FW_MSG_WOL_DEL);
        hw.rpc.set(
            rpc::MSG_WOL_ADD_PATTERN_ID,
            HAL_ATLANTIC_UTILS_FW_MSG_WOL_PATTERN,
        );
    }
    hw_atl_utils_fw_rpc_call(hw, rpc_size)
}

/// `aq_fw1x_set_power`: with `WAKE_MAGIC`, add the magic-packet pattern,
/// then (after another RPC wait) `ENABLE_WAKEUP` with pattern mask 2
/// (12 bytes; only those are cleared first); then speed 0 and
/// `MPI_POWER`.
pub(crate) fn aq_fw1x_set_power(hw: &mut AqHw, _power_state: u32, mac: &[u8; 6]) -> AqResult {
    use hw_atl_utils_fw_rpc as rpc;
    if hw.cfg.wol & WAKE_MAGIC != 0 {
        aq_fw1x_set_wake_magic(hw, true, mac)?;
        // sizeof(msg_id) + sizeof(msg_enable_wakeup).
        let rpc_size = 4 + drv_msg_enable_wakeup::SIZE as u32;
        hw_atl_utils_fw_rpc_wait(hw, true)?;
        for w in hw.rpc.0.iter_mut().take(rpc_size as usize / 4) {
            *w = 0;
        }
        hw.rpc
            .set(rpc::MSG_ID, HAL_ATLANTIC_UTILS_FW_MSG_ENABLE_WAKEUP);
        hw.rpc.set(rpc::MSG_ENABLE_WAKEUP_PATTERN_MASK, 0x0000_0002);
        hw_atl_utils_fw_rpc_call(hw, rpc_size)?;
    }
    mpi_set_speed_1x(hw, 0);
    let (mbox, b1) = (hw.mbox_addr, is_b1(hw));
    let _ = mpi_set_state_1x(hw, FwState::Power, mbox, b1);
    Ok(())
}

/// `hw_atl_utils_get_mac_permanent`: seed UCP `0x370`, download the
/// two efuse dwords at `efuse + 160` (a failure zeroes them), byte-swap;
/// a multicast or zero-OUI MAC falls back to `30:0E:E3:00:XX:XX`.
pub(crate) fn hw_atl_utils_get_mac_permanent(hw: &mut AqHw) -> AqResult<[u8; 6]> {
    seed_ucp_0x370(hw);
    let efuse_addr = hw.read32(REG_EFUSE_ADDR_1X);
    let mut dwords = [0u32; 2];
    if hw_atl_utils_fw_downld_dwords(hw, efuse_addr.wrapping_add(40 * 4), &mut dwords, is_b1(hw))
        .is_err()
    {
        dwords = [0, 0];
    }
    let mac = decode_mac_efuse(&dwords);
    if mac_needs_fallback(mac) {
        Ok(fallback_mac(hw.read32(REG_UCP_0X370)))
    } else {
        Ok(mac)
    }
}

impl FwOps for AqFw1xOps {
    fn name(&self) -> &'static str {
        "aq_fw_1x_ops"
    }

    fn supports(&self, op: FwOp) -> bool {
        use FwOp::*;
        matches!(
            op,
            Init | Deinit
                | GetMacPermanent
                | SetLinkSpeed
                | SetState
                | UpdateLinkStatus
                | UpdateStats
                | SetPower
        )
    }

    /// `hw_atl_utils_mpi_create`: `init_ucp` then `fw_rpc_init`.
    fn init(&self, hw: &mut AqHw) -> AqResult {
        hw_atl_utils_init_ucp(hw)?;
        hw_atl_utils_fw_rpc_init(hw)
    }

    /// `hw_atl_fw1x_deinit`: speed 0, then `MPI_DEINIT`.
    fn deinit(&self, hw: &mut AqHw) -> AqResult {
        mpi_set_speed_1x(hw, 0);
        let (mbox, b1) = (hw.mbox_addr, is_b1(hw));
        let _ = mpi_set_state_1x(hw, FwState::Deinit, mbox, b1);
        Ok(())
    }

    fn get_mac_permanent(&self, hw: &mut AqHw) -> AqResult<[u8; 6]> {
        hw_atl_utils_get_mac_permanent(hw)
    }

    /// `hw_atl_utils_mpi_set_speed`.
    fn set_link_speed(&self, hw: &mut AqHw, speed: u32) -> AqResult {
        mpi_set_speed_1x(hw, speed);
        Ok(())
    }

    /// `hw_atl_utils_mpi_set_state`.
    fn set_state(&self, hw: &mut AqHw, state: FwState) -> AqResult {
        let (mbox, b1) = (hw.mbox_addr, is_b1(hw));
        mpi_set_state_1x(hw, state, mbox, b1)
    }

    /// `hw_atl_utils_mpi_get_link_status`: speed = state >> 16; an
    /// unknown code is `-EBUSY` with the status left as it was.
    fn update_link_status(&self, hw: &mut AqHw) -> AqResult {
        let speed = hw.read32(REG_MPI_STATE) >> MPI_SPEED_SHIFT;
        let Some(mbps) = hal_rate_to_mbps(speed) else {
            return Err(NicError::Busy);
        };
        hw.aq_link_status.mbps = mbps;
        hw.aq_link_status.full_duplex = true;
        Ok(())
    }

    /// `hw_atl_utils_update_stats`.
    fn update_stats(&self, hw: &mut AqHw) -> AqResult {
        hw_atl_utils_update_stats(hw)
    }

    /// `aq_fw1x_set_power`.
    fn set_power(&self, hw: &mut AqHw, power_state: u32, mac: &[u8; 6]) -> AqResult {
        aq_fw1x_set_power(hw, power_state, mac)
    }
}
