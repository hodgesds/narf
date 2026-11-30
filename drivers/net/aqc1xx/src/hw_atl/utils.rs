//! Atlantic (`hw_atl`) firmware utilities — Linux
//! `hw_atl/hw_atl_utils.c`: FLB/RBL soft reset, MIF download, chip
//! features, firmware-version match + FW ops selection
//! (`hw_atl_utils_initfw`), and the FW 1.x ops table (`aq_fw_1x_ops`:
//! MPI register interface, UCP mailbox discovery, efuse MAC).
//!
//! Owner in wave 1: lane fw (RPC channel `hw_atl_utils_fw_rpc_*`,
//! mailbox/statistics `hw_atl_utils_mpi_read_{mbox,stats}` +
//! `hw_atl_utils_update_stats`, FW1x power/WoL, `hw_get_regs`).

#![allow(dead_code)]

use core::sync::atomic::{AtomicU32, Ordering};

use crate::hw::{
    AqHw, AqHwCaps, AqResult, AqStats, FwOp, FwOps, FwState, NicError, RegIo, ATL_HW_CHIP_ATLANTIC,
    ATL_HW_CHIP_MIPS, ATL_HW_CHIP_MPI_AQ, ATL_HW_CHIP_REVISION_A0, ATL_HW_CHIP_REVISION_B0,
    ATL_HW_CHIP_REVISION_B1, ATL_HW_CHIP_RPF2, ATL_HW_CHIP_TPO2,
};
use crate::hw_atl::llh;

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

// ── MIF download ────────────────────────────────────────────────────

/// `hw_atl_utils_fw_downld_dwords`: take the RAM semaphore (10 ms,
/// then force it), write the start address, then per dword start the
/// command and wait (B1: `MIF_ADDR` moves; A0/B0: `MIF_CMD` busy
/// clears), read `MIF_VAL`; release the semaphore.
pub(crate) fn hw_atl_utils_fw_downld_dwords(
    regs: &dyn RegIo,
    mut addr: u32,
    out: &mut [u32],
    is_b1: bool,
) -> AqResult {
    let sem = FW_SEM_RAM as u32;
    let acquired = narf_scheduler::responsive_spin_until(
        || llh::reg_glb_cpu_sem_get(regs, sem) == 1,
        narf_time::Deadline::after_ms(10),
    );
    if !acquired {
        llh::reg_glb_cpu_sem_set(regs, 1, sem);
        if llh::reg_glb_cpu_sem_get(regs, sem) != 1 {
            return Err(NicError::FwTimeout);
        }
    }
    regs.write32(REG_MIF_ADDR, addr);
    for w in out.iter_mut() {
        regs.write32(REG_MIF_CMD, MIF_CMD_START);
        let done = if is_b1 {
            narf_scheduler::responsive_spin_until(
                || regs.read32(REG_MIF_ADDR) != addr,
                narf_time::Deadline::after_ms(1),
            )
        } else {
            narf_scheduler::responsive_spin_until(
                || regs.read32(REG_MIF_CMD) & MIF_CMD_BUSY == 0,
                narf_time::Deadline::after_ms(1),
            )
        };
        if !done {
            llh::reg_glb_cpu_sem_set(regs, 1, sem);
            return Err(NicError::FwTimeout);
        }
        *w = regs.read32(REG_MIF_VAL);
        addr = addr.wrapping_add(4);
    }
    llh::reg_glb_cpu_sem_set(regs, 1, sem);
    Ok(())
}

/// The mailbox header's transaction id (`hw_atl_utils_mpi_read_mbox`
/// header: version, transaction_id, error).
pub(crate) fn read_mbox_tid(regs: &dyn RegIo, mbox_addr: u32, is_b1: bool) -> AqResult<u32> {
    let mut header = [0u32; 3];
    hw_atl_utils_fw_downld_dwords(regs, mbox_addr, &mut header, is_b1)?;
    Ok(header[1])
}

// ── MPI (FW 1.x) ────────────────────────────────────────────────────

/// `hw_atl_utils_mpi_set_speed`.
pub(crate) fn mpi_set_speed_1x(regs: &dyn RegIo, speed: u32) {
    let mut val = regs.read32(REG_MPI_CONTROL);
    val &= !MPI_SPEED_MSK;
    val |= (speed << MPI_SPEED_SHIFT) & MPI_SPEED_MSK;
    regs.write32(REG_MPI_CONTROL, val);
}

/// `hw_atl_utils_mpi_set_state`: `MPI_RESET` first waits (100 ms) for
/// the mailbox transaction id to move; DEINIT/POWER raise dirty-wake,
/// other states clear it; then the state field.
pub(crate) fn mpi_set_state_1x(
    regs: &dyn RegIo,
    state: FwState,
    mbox_addr: u32,
    is_b1: bool,
) -> AqResult {
    if state == FwState::Reset {
        let tid = read_mbox_tid(regs, mbox_addr, is_b1)?;
        let changed = narf_scheduler::responsive_spin_until(
            || {
                read_mbox_tid(regs, mbox_addr, is_b1)
                    .map(|t| t != tid)
                    .unwrap_or(false)
            },
            narf_time::Deadline::after_ms(100),
        );
        if !changed {
            return Err(NicError::FwTimeout);
        }
    }
    let mut val = regs.read32(REG_MPI_CONTROL);
    if state == FwState::Deinit || state == FwState::Power {
        val |= MPI_DIRTY_WAKE;
    } else {
        val &= !MPI_DIRTY_WAKE;
    }
    val = (val & !MPI_STATE_MSK) | (state.value() & MPI_STATE_MSK);
    regs.write32(REG_MPI_CONTROL, val);
    Ok(())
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

/// `hw_atl_utils_mbps_2_speed_index`: the row of the interrupt-moderation
/// timer tables for a link speed (10G 0, 5G 1, 2.5G 3, 1G 4, 100M 5;
/// anything else 0).
// PORT(fw): stub added by data (the whole Linux body; the moderation ops
// in b0/irq.rs, hw_atl2/hw/irq.rs and a0.rs call it).
pub fn hw_atl_utils_mbps_2_speed_index(mbps: u32) -> u32 {
    match mbps {
        100 => 5,
        1000 => 4,
        2500 => 3,
        5000 => 1,
        10000 => 0,
        _ => 0,
    }
}

/// `hw_atl_utils_get_hw_stats`: `&self->curr_stats`.
pub fn hw_atl_utils_get_hw_stats(hw: &AqHw) -> AqStats {
    hw.curr_stats
}

/// `hw_atl_utils_hw_get_regs` (`hw_atl_utils_hw_mac_regs[]`).
// PORT(fw): the 88-entry hw_atl_utils_hw_mac_regs list.
pub fn hw_atl_utils_hw_get_regs(_hw: &mut AqHw, _caps: &AqHwCaps, _regs: &mut [u32]) -> AqResult {
    Err(NicError::NotSupported)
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

/// `hw_atl_utils_mpi_read_stats`: download the whole mailbox image at
/// `mbox_addr` into `pmbox`; then A0 synthesises the byte counters from
/// the packet counters and the MTU and takes `dpc` from the software
/// counter, everything else reads `dpc` from the RX DMA drop counter.
/// A failed download leaves `pmbox` as it was (Linux returns void).
// PORT(fw): stub added by ptp (`aq_ptp_init` reads `caps_ex`, the GPIO
// pins and the PTP offsets through it).
pub(crate) fn hw_atl_utils_mpi_read_stats(
    hw: &mut AqHw,
    pmbox: &mut crate::hw_atl::utils_defs::hw_atl_utils_mbox,
) {
    use crate::hw_atl::utils_defs::hw_atl_utils_mbox;
    let mut words = [0u32; hw_atl_utils_mbox::DWORDS];
    let mbox_addr = hw.mbox_addr;
    if hw_atl_utils_fw_downld_dwords(hw, mbox_addr, &mut words, is_b1(hw)).is_err() {
        return;
    }
    *pmbox = hw_atl_utils_mbox::from_words(&words);
    if hw.is_chip_feature(ATL_HW_CHIP_REVISION_A0) {
        let mtu = hw.cfg.mtu;
        let (uprc, uptc) = (pmbox.stats.uprc, pmbox.stats.uptc);
        pmbox.stats.ubrc = uprc.wrapping_mul(mtu);
        pmbox.stats.ubtc = uptc.wrapping_mul(mtu);
        pmbox.stats.dpc = hw.dpc.load(Ordering::Relaxed);
    } else {
        pmbox.stats.dpc = llh::rpb_rx_dma_drop_pkt_cnt_get(hw);
    }
}

/// `hw_atl_utils_fw_rpc_init`.
// PORT(fw): RPC tid handshake (hw_atl_utils_fw_rpc_call/_wait).
pub(crate) fn hw_atl_utils_fw_rpc_init(_hw: &mut AqHw) -> AqResult {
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
    // PORT(fw): mailbox stats download + AQ_SDELTA accumulation into curr_stats.
    fn update_stats(&self, _hw: &mut AqHw) -> AqResult {
        Ok(())
    }

    /// `aq_fw1x_set_power`.
    // PORT(fw): WoL magic-packet RPC (aq_fw1x_set_wake_magic) + MPI_POWER.
    fn set_power(&self, _hw: &mut AqHw, _power_state: u32, _mac: &[u8; 6]) -> AqResult {
        Err(NicError::NotSupported)
    }
}
