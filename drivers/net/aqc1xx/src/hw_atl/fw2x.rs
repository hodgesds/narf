//! FW 2.x / 3.x / 4.x ops — Linux `hw_atl/hw_atl_utils_fw2x.c`
//! (`aq_fw_2x_ops`).
//!
//! Owner in wave 1: lane fw (statistics, power/WoL, EEE, flow control
//! request, LED, loopback, downshift, media detect, PTP enable/adjust,
//! link capabilities, temperature, module EEPROM, FW requests) and lane
//! macsec (`send_macsec_req`).

#![allow(dead_code)]

use crate::hw::{
    AqHw, AqResult, FwOp, FwOps, FwState, NicError, RegIo, AQ_NIC_FC_FULL, AQ_NIC_FC_RX,
    AQ_NIC_FC_TX, AQ_NIC_RATE_100M, AQ_NIC_RATE_10G, AQ_NIC_RATE_1G, AQ_NIC_RATE_2G5,
    AQ_NIC_RATE_5G, AQ_NIC_RATE_EEE_10G, AQ_NIC_RATE_EEE_1G, AQ_NIC_RATE_EEE_2G5,
    AQ_NIC_RATE_EEE_5G,
};
use crate::hw_atl::utils::{
    decode_mac_efuse, hw_atl_utils_fw_downld_dwords, is_b1, REG_EFUSE_ADDR_2X, REG_FW2X_MBOX_ADDR,
    REG_MPI_RPC_ADDR,
};

/// `HW_ATL_FW2X_MPI_CONTROL_ADDR`.
pub(crate) const REG_FW2X_MPI_CONTROL: u64 = 0x0368;
/// `HW_ATL_FW2X_MPI_CONTROL2_ADDR`.
pub(crate) const REG_FW2X_MPI_CONTROL2: u64 = 0x036C;
/// `HW_ATL_FW2X_MPI_STATE_ADDR`.
pub(crate) const REG_FW2X_MPI_STATE: u64 = 0x0370;
/// `HW_ATL_FW2X_MPI_STATE2_ADDR`.
pub(crate) const REG_FW2X_MPI_STATE2: u64 = 0x0374;

/// `enum hw_atl_fw2x_rate` (MPI control `0x368` / state `0x370`).
pub(crate) const FW2X_RATE_100M: u32 = 0x20;
pub(crate) const FW2X_RATE_1G: u32 = 0x100;
pub(crate) const FW2X_RATE_2G5: u32 = 0x200;
pub(crate) const FW2X_RATE_5G: u32 = 0x400;
pub(crate) const FW2X_RATE_10G: u32 = 0x800;

/// `CAPS_HI_PAUSE` / `CAPS_HI_ASYMMETRIC_PAUSE` (state2 `0x374`).
pub(crate) const HW_ATL_FW2X_CAP_PAUSE: u32 = 1 << 3;
pub(crate) const HW_ATL_FW2X_CAP_ASYM_PAUSE: u32 = 1 << 4;
/// `CTRL_PAUSE` / `CTRL_ASYMMETRIC_PAUSE` (control2 `0x36C`).
pub(crate) const HW_ATL_FW2X_CTRL_PAUSE: u32 = 1 << 3;
pub(crate) const HW_ATL_FW2X_CTRL_ASYMMETRIC_PAUSE: u32 = 1 << 4;
/// `CAPS_HI_LINK_DROP`.
pub(crate) const CAPS_HI_LINK_DROP: u32 = 22;
/// `HW_ATL_FW2X_CAP_EEE_*_MASK` (`CAPS_HI_*_EEE` bit positions).
pub(crate) const HW_ATL_FW2X_CAP_EEE_1G_MASK: u32 = 1 << 8;
pub(crate) const HW_ATL_FW2X_CAP_EEE_2G5_MASK: u32 = 1 << 9;
pub(crate) const HW_ATL_FW2X_CAP_EEE_5G_MASK: u32 = 1 << 10;
pub(crate) const HW_ATL_FW2X_CAP_EEE_10G_MASK: u32 = 1 << 11;

/// `link_speed_mask_2fw2x_ratemask`.
pub const fn fw2x_rate_mask(speed: u32) -> u32 {
    let mut rate = 0;
    if speed & AQ_NIC_RATE_10G != 0 {
        rate |= FW2X_RATE_10G;
    }
    if speed & AQ_NIC_RATE_5G != 0 {
        rate |= FW2X_RATE_5G;
    }
    if speed & AQ_NIC_RATE_2G5 != 0 {
        rate |= FW2X_RATE_2G5;
    }
    if speed & AQ_NIC_RATE_1G != 0 {
        rate |= FW2X_RATE_1G;
    }
    if speed & AQ_NIC_RATE_100M != 0 {
        rate |= FW2X_RATE_100M;
    }
    rate
}

/// `eee_mask_to_fw2x`.
pub const fn eee_mask_to_fw2x(speed: u32) -> u32 {
    let mut rate = 0;
    if speed & AQ_NIC_RATE_EEE_10G != 0 {
        rate |= HW_ATL_FW2X_CAP_EEE_10G_MASK;
    }
    if speed & AQ_NIC_RATE_EEE_5G != 0 {
        rate |= HW_ATL_FW2X_CAP_EEE_5G_MASK;
    }
    if speed & AQ_NIC_RATE_EEE_2G5 != 0 {
        rate |= HW_ATL_FW2X_CAP_EEE_2G5_MASK;
    }
    if speed & AQ_NIC_RATE_EEE_1G != 0 {
        rate |= HW_ATL_FW2X_CAP_EEE_1G_MASK;
    }
    rate
}

/// `aq_fw2x_update_link_status`'s speed decode: highest rate wins.
pub const fn fw2x_state_to_mbps(mpi_state: u32) -> u32 {
    let speed =
        mpi_state & (FW2X_RATE_100M | FW2X_RATE_1G | FW2X_RATE_2G5 | FW2X_RATE_5G | FW2X_RATE_10G);
    if speed == 0 {
        0
    } else if speed & FW2X_RATE_10G != 0 {
        10000
    } else if speed & FW2X_RATE_5G != 0 {
        5000
    } else if speed & FW2X_RATE_2G5 != 0 {
        2500
    } else if speed & FW2X_RATE_1G != 0 {
        1000
    } else {
        100
    }
}

/// `aq_fw2x_upd_eee_rate_bits`.
fn upd_eee_rate_bits(mpi_opts: &mut u32, eee_speeds: u32) {
    *mpi_opts &= !(HW_ATL_FW2X_CAP_EEE_1G_MASK
        | HW_ATL_FW2X_CAP_EEE_2G5_MASK
        | HW_ATL_FW2X_CAP_EEE_5G_MASK
        | HW_ATL_FW2X_CAP_EEE_10G_MASK);
    *mpi_opts |= eee_mask_to_fw2x(eee_speeds);
}

/// `aq_fw2x_upd_flow_control_bits`: FULL and RX both request pause +
/// asymmetric pause; TX requests asymmetric pause only.
fn upd_flow_control_bits(mpi_state: &mut u32, fc: u32) {
    *mpi_state &= !(HW_ATL_FW2X_CTRL_PAUSE | HW_ATL_FW2X_CTRL_ASYMMETRIC_PAUSE);
    match fc {
        AQ_NIC_FC_FULL | AQ_NIC_FC_RX => {
            *mpi_state |= HW_ATL_FW2X_CTRL_PAUSE | HW_ATL_FW2X_CTRL_ASYMMETRIC_PAUSE
        }
        AQ_NIC_FC_TX => *mpi_state |= HW_ATL_FW2X_CTRL_ASYMMETRIC_PAUSE,
        _ => {}
    }
}

/// `aq_fw2x_set_link_speed`.
pub(crate) fn fw2x_set_link_speed(regs: &dyn RegIo, speed: u32) {
    regs.write32(REG_FW2X_MPI_CONTROL, fw2x_rate_mask(speed));
}

/// `aq_fw2x_set_state`.
pub(crate) fn fw2x_set_state(regs: &dyn RegIo, state: FwState, eee_speeds: u32, fc_req: u32) {
    let mut mpi_state = regs.read32(REG_FW2X_MPI_CONTROL2);
    match state {
        FwState::Init => {
            mpi_state &= !(1 << CAPS_HI_LINK_DROP);
            upd_eee_rate_bits(&mut mpi_state, eee_speeds);
            upd_flow_control_bits(&mut mpi_state, fc_req);
        }
        FwState::Deinit => mpi_state |= 1 << CAPS_HI_LINK_DROP,
        FwState::Reset | FwState::Power => {}
    }
    regs.write32(REG_FW2X_MPI_CONTROL2, mpi_state);
}

/// `aq_fw_2x_ops`.
#[derive(Debug)]
pub struct AqFw2xOps;

/// `aq_fw_2x_ops`.
pub static AQ_FW_2X_OPS: AqFw2xOps = AqFw2xOps;

impl FwOps for AqFw2xOps {
    fn name(&self) -> &'static str {
        "aq_fw_2x_ops"
    }

    fn supports(&self, op: FwOp) -> bool {
        // Every member but `reset` and `get_mac_temp` is set.
        !matches!(op, FwOp::Reset | FwOp::GetMacTemp)
    }

    /// `aq_fw2x_init`: mailbox (10 ms) and RPC (100 ms) address polls,
    /// then the settings address; like Linux only the last step's
    /// result is returned.
    fn init(&self, hw: &mut AqHw) -> AqResult {
        let _ = narf_scheduler::responsive_spin_until(
            || hw.read32(REG_FW2X_MBOX_ADDR) != 0,
            narf_time::Deadline::after_ms(10),
        );
        hw.mbox_addr = hw.read32(REG_FW2X_MBOX_ADDR);
        let _ = narf_scheduler::responsive_spin_until(
            || hw.read32(REG_MPI_RPC_ADDR) != 0,
            narf_time::Deadline::after_ms(100),
        );
        hw.rpc_addr = hw.read32(REG_MPI_RPC_ADDR);
        aq_fw2x_settings_get(hw)
    }

    /// `aq_fw2x_deinit`: speed 0, then `MPI_DEINIT`.
    fn deinit(&self, hw: &mut AqHw) -> AqResult {
        self.set_link_speed(hw, 0)?;
        self.set_state(hw, FwState::Deinit)
    }

    /// `aq_fw2x_get_mac_permanent`: efuse address from `0x364`; when
    /// nonzero, two dwords at `efuse + 160`, byte-swapped (a download
    /// failure is returned); otherwise all-zero.
    fn get_mac_permanent(&self, hw: &mut AqHw) -> AqResult<[u8; 6]> {
        let efuse_addr = hw.read32(REG_EFUSE_ADDR_2X);
        let mut dwords = [0u32; 2];
        if efuse_addr != 0 {
            hw_atl_utils_fw_downld_dwords(
                hw,
                efuse_addr.wrapping_add(40 * 4),
                &mut dwords,
                is_b1(hw),
            )?;
            return Ok(decode_mac_efuse(&dwords));
        }
        Ok([0; 6])
    }

    fn set_link_speed(&self, hw: &mut AqHw, speed: u32) -> AqResult {
        fw2x_set_link_speed(hw, speed);
        Ok(())
    }

    fn set_state(&self, hw: &mut AqHw, state: FwState) -> AqResult {
        let (eee, fc) = (hw.cfg.eee_speeds, hw.cfg.fc.req);
        fw2x_set_state(hw, state, eee, fc);
        Ok(())
    }

    fn update_link_status(&self, hw: &mut AqHw) -> AqResult {
        let mpi_state = hw.read32(REG_FW2X_MPI_STATE);
        hw.aq_link_status.mbps = fw2x_state_to_mbps(mpi_state);
        hw.aq_link_status.full_duplex = true;
        Ok(())
    }

    /// `aq_fw2x_get_flow_control`: state2 pause → RX, asym → TX.
    fn get_flow_control(&self, hw: &mut AqHw) -> AqResult<u32> {
        let mpi_state = hw.read32(REG_FW2X_MPI_STATE2);
        let mut fcmode = 0;
        if mpi_state & HW_ATL_FW2X_CAP_PAUSE != 0 {
            fcmode |= AQ_NIC_FC_RX;
        }
        if mpi_state & HW_ATL_FW2X_CAP_ASYM_PAUSE != 0 {
            fcmode |= AQ_NIC_FC_TX;
        }
        Ok(fcmode)
    }

    /// `aq_fw2x_update_stats`.
    // PORT(fw): HW_ATL_FW2X_CAP_STATISTICS toggle + wait, mailbox stats.
    fn update_stats(&self, _hw: &mut AqHw) -> AqResult {
        Ok(())
    }

    // PORT(fw): aq_fw2x_renegotiate, aq_fw2x_get_phy_temp, aq_fw2x_set_power
    // (+ aq_fw2x_set_wol / sleep proxy), aq_fw2x_set_eee_rate,
    // aq_fw2x_get_eee_rate, aq_fw2x_set_flow_control,
    // aq_fw2x_send_fw_request, aq_fw3x_enable_ptp, aq_fw2x_led_control,
    // aq_fw2x_set_phyloopback, aq_fw2x_set_downshift,
    // aq_fw2x_set_media_detect, aq_fw3x_adjust_ptp,
    // aq_fw2x_get_link_capabilities, aq_fw2x_read_module_eeprom.
    // PORT(macsec): aq_fw2x_send_macsec_req.
    // They keep the trait's `-EOPNOTSUPP` bodies until then.
}

/// `aq_fw2x_settings_get`.
// PORT(fw): settings address via the FW request interface.
fn aq_fw2x_settings_get(_hw: &mut AqHw) -> AqResult {
    Ok(())
}

/// `HW_ATL_FW_VER_LED` / `HW_ATL_FW_VER_MEDIA_CONTROL` (version gates
/// lane fw needs).
pub(crate) const HW_ATL_FW_VER_LED: u32 = 0x0301_0026;
pub(crate) const HW_ATL_FW_VER_MEDIA_CONTROL: u32 = 0x0301_005A;

/// `NicError` users of this file want `-EOPNOTSUPP` for unset ops.
pub(crate) const NOT_SUPPORTED: NicError = NicError::NotSupported;
