// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

//! FW 2.x / 3.x / 4.x ops — Linux `hw_atl/hw_atl_utils_fw2x.c`
//! (`aq_fw_2x_ops`).
//!
//! The firmware is driven through the MPI control words (`0x368`
//! rates / `0x36C` options, echoed in `0x370` / `0x374`), the mailbox
//! (`hw_atl_utils_mbox` downloads: capabilities, PHY temperature,
//! settings address), the RPC area (WoL / sleep-proxy offload, FW
//! requests, SMBus reads) and the firmware settings area (downshift,
//! media detect). Every op of the Linux table is here; the MACsec RPC
//! body (`aq_fw2x_send_macsec_req`) is lane macsec's.

#![allow(dead_code)]

// The kernel services, through the OS facade (`crate::os`).
use crate::os::{narf_scheduler, narf_time};

use crate::hw::{
    AqHw, AqResult, FwOp, FwOps, FwState, NicError, RegIo, AQ_HW_LOOPBACK_PHYEXT_SYS,
    AQ_HW_LOOPBACK_PHYINT_SYS, AQ_NIC_FC_FULL, AQ_NIC_FC_RX, AQ_NIC_FC_TX, AQ_NIC_RATE_100M,
    AQ_NIC_RATE_10G, AQ_NIC_RATE_1G, AQ_NIC_RATE_2G5, AQ_NIC_RATE_5G, AQ_NIC_RATE_EEE_10G,
    AQ_NIC_RATE_EEE_1G, AQ_NIC_RATE_EEE_2G5, AQ_NIC_RATE_EEE_5G, WAKE_MAGIC, WAKE_PHY,
};
use crate::hw_atl::utils::{
    decode_mac_efuse, hw_atl_utils_fw_downld_dwords, hw_atl_utils_fw_rpc_call,
    hw_atl_utils_fw_rpc_wait, hw_atl_utils_update_stats, hw_atl_write_fwcfg_dwords,
    hw_atl_write_fwsettings_dwords, is_b1, readx_poll_timeout, REG_EFUSE_ADDR_2X,
    REG_FW2X_MBOX_ADDR, REG_MPI_RPC_ADDR,
};
use crate::hw_atl::utils_defs::{
    hw_atl_stats_s, hw_atl_utils_fw_rpc, hw_atl_utils_mbox_header, offload_info, smbus_request,
    CAPS_EX_PHY_PTP_EN, CAPS_EX_PTP_GPIO_EN, CAPS_HI_FW_REQUEST, CAPS_HI_STATISTICS,
    CAPS_LO_SMBUS_READ, CTRL_FORCE_RECONNECT, HW_ATL_FW2X_CTRL_DOWNSHIFT,
    HW_ATL_FW2X_CTRL_EXT_LOOPBACK, HW_ATL_FW2X_CTRL_INT_LOOPBACK, HW_ATL_FW2X_CTRL_LINK_DROP,
    HW_ATL_FW2X_CTRL_SLEEP_PROXY, HW_ATL_FW2X_CTRL_TEMPERATURE, HW_ATL_FW2X_CTRL_WAKE_ON_LINK,
    HW_ATL_FW2X_CTRL_WOL, HW_ATL_FW2X_MPI_LED_ADDR, HW_ATL_FW3X_EXT_CONTROL_ADDR,
    HW_ATL_FW3X_EXT_STATE_ADDR, HW_ATL_FW3X_PTP_ADJ_LSW_ADDR, HW_ATL_FW3X_PTP_ADJ_MSW_ADDR,
};

pub(crate) use crate::hw_atl::utils_defs::{HW_ATL_FW_VER_LED, HW_ATL_FW_VER_MEDIA_CONTROL};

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

// `offsetof(struct hw_atl_utils_mbox, info.*)`: the mailbox is the
// 12-byte header, the 60-byte `hw_atl_stats_s`, then `hw_atl_info`
// (`phy_temperature` at +8, `caps_lo` +60, `caps_hi` +64,
// `setting_address` +196).
/// `offsetof(struct hw_atl_utils_mbox, info)`.
pub(crate) const MBOX_INFO: u32 = (hw_atl_utils_mbox_header::SIZE + hw_atl_stats_s::SIZE) as u32;
/// `offsetof(struct hw_atl_utils_mbox, info.phy_temperature)`.
pub(crate) const MBOX_INFO_PHY_TEMPERATURE: u32 = MBOX_INFO + 8;
/// `offsetof(struct hw_atl_utils_mbox, info.caps_lo)`.
pub(crate) const MBOX_INFO_CAPS_LO: u32 = MBOX_INFO + 60;
/// `offsetof(struct hw_atl_utils_mbox, info.caps_hi)`.
pub(crate) const MBOX_INFO_CAPS_HI: u32 = MBOX_INFO + 64;
/// `offsetof(struct hw_atl_utils_mbox, info.setting_address)`.
pub(crate) const MBOX_INFO_SETTING_ADDRESS: u32 = MBOX_INFO + 196;
/// `offsetof(struct hw_atl_utils_settings, downshift_retry_count)`.
pub(crate) const SETTINGS_DOWNSHIFT_RETRY_COUNT: u32 = 4;
/// `offsetof(struct hw_atl_utils_settings, media_detect)`.
pub(crate) const SETTINGS_MEDIA_DETECT: u32 = 152;

// ── Pure decodes ────────────────────────────────────────────────────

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

/// `fw2x_to_eee_mask`: `CAPS_HI_*_EEE` bits → `AQ_NIC_RATE_EEE_*`.
pub const fn fw2x_to_eee_mask(speed: u32) -> u32 {
    let mut rate = 0;
    if speed & HW_ATL_FW2X_CAP_EEE_10G_MASK != 0 {
        rate |= AQ_NIC_RATE_EEE_10G;
    }
    if speed & HW_ATL_FW2X_CAP_EEE_5G_MASK != 0 {
        rate |= AQ_NIC_RATE_EEE_5G;
    }
    if speed & HW_ATL_FW2X_CAP_EEE_2G5_MASK != 0 {
        rate |= AQ_NIC_RATE_EEE_2G5;
    }
    if speed & HW_ATL_FW2X_CAP_EEE_1G_MASK != 0 {
        rate |= AQ_NIC_RATE_EEE_1G;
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
pub(crate) fn upd_eee_rate_bits(mpi_opts: &mut u32, eee_speeds: u32) {
    *mpi_opts &= !(HW_ATL_FW2X_CAP_EEE_1G_MASK
        | HW_ATL_FW2X_CAP_EEE_2G5_MASK
        | HW_ATL_FW2X_CAP_EEE_5G_MASK
        | HW_ATL_FW2X_CAP_EEE_10G_MASK);
    *mpi_opts |= eee_mask_to_fw2x(eee_speeds);
}

/// `aq_fw2x_upd_flow_control_bits`: FULL and RX both request pause +
/// asymmetric pause; TX requests asymmetric pause only.
pub(crate) fn upd_flow_control_bits(mpi_state: &mut u32, fc: u32) {
    *mpi_state &= !(HW_ATL_FW2X_CTRL_PAUSE | HW_ATL_FW2X_CTRL_ASYMMETRIC_PAUSE);
    match fc {
        AQ_NIC_FC_FULL | AQ_NIC_FC_RX => {
            *mpi_state |= HW_ATL_FW2X_CTRL_PAUSE | HW_ATL_FW2X_CTRL_ASYMMETRIC_PAUSE
        }
        AQ_NIC_FC_TX => *mpi_state |= HW_ATL_FW2X_CTRL_ASYMMETRIC_PAUSE,
        _ => {}
    }
}

/// `aq_fw2x_get_phy_temp`'s conversion: the low 16 bits are a signed
/// 1/256 °C value, scaled to millidegrees with C integer division.
pub const fn fw2x_phy_temp_millideg(temp_res: u32) -> i32 {
    (temp_res & 0xFFFF) as u16 as i16 as i32 * 1000 / 256
}

/// Little-endian dwords of a byte image (the C casts to `u32 *`),
/// zero-padded to whole dwords.
pub(crate) fn bytes_to_dwords(bytes: &[u8]) -> alloc::vec::Vec<u32> {
    bytes
        .chunks(4)
        .map(|c| {
            let mut b = [0u8; 4];
            b[..c.len()].copy_from_slice(c);
            u32::from_le_bytes(b)
        })
        .collect()
}

// ── Register helpers ────────────────────────────────────────────────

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

/// `aq_fw2x_state_get`.
fn aq_fw2x_state_get(regs: &dyn RegIo) -> u32 {
    regs.read32(REG_FW2X_MPI_STATE)
}

/// `aq_fw2x_state2_get`.
fn aq_fw2x_state2_get(regs: &dyn RegIo) -> u32 {
    regs.read32(REG_FW2X_MPI_STATE2)
}

/// Toggle the control2 bit `bit` and wait (`timeout_us`) for the
/// firmware to toggle the same bit in state2 — the
/// `aq_fw2x_update_stats` / `aq_fw2x_send_fw_request` handshake.
fn toggle_ctrl2_and_wait(regs: &dyn RegIo, bit: u32, timeout_us: u64) -> AqResult {
    let mpi_opts = regs.read32(REG_FW2X_MPI_CONTROL2);
    let orig = mpi_opts & bit;
    regs.write32(REG_FW2X_MPI_CONTROL2, mpi_opts ^ bit);
    readx_poll_timeout(|| aq_fw2x_state2_get(regs), |v| orig != v & bit, timeout_us)
        .map(|_| ())
        .map_err(|_| NicError::FwTimeout)
}

/// One mailbox dword at `offset` bytes from the mailbox base.
fn mbox_dword(hw: &AqHw, offset: u32) -> AqResult<u32> {
    let mut v = [0u32; 1];
    hw_atl_utils_fw_downld_dwords(hw, hw.mbox_addr.wrapping_add(offset), &mut v, is_b1(hw))?;
    Ok(v[0])
}

// ── aq_fw_2x_ops bodies ─────────────────────────────────────────────

/// `aq_fw2x_settings_get`: the firmware settings address from the
/// mailbox's `info.setting_address`.
pub(crate) fn aq_fw2x_settings_get(hw: &mut AqHw) -> AqResult {
    // Linux downloads straight into `self->settings_addr`, so a timed-out
    // step still lands what MIF_VAL held.
    let mut w = [hw.settings_addr];
    let offset = hw.mbox_addr.wrapping_add(MBOX_INFO_SETTING_ADDRESS);
    let r = hw_atl_utils_fw_downld_dwords(hw, offset, &mut w, is_b1(hw));
    hw.settings_addr = w[0];
    r
}

/// `aq_fw2x_update_stats`: toggle `CAPS_HI_STATISTICS`, wait (10 ms)
/// for the firmware's echo, then `hw_atl_utils_update_stats`.
pub(crate) fn aq_fw2x_update_stats(hw: &mut AqHw) -> AqResult {
    toggle_ctrl2_and_wait(hw, 1 << CAPS_HI_STATISTICS, 10_000)?;
    hw_atl_utils_update_stats(hw)
}

/// `aq_fw2x_get_phy_temp`: toggle `CTRL_TEMPERATURE` and wait (10 ms;
/// the result is overwritten, as in Linux), then download
/// `info.phy_temperature` (1/256 °C) and convert to millidegrees.
pub(crate) fn aq_fw2x_get_phy_temp(hw: &mut AqHw) -> AqResult<i32> {
    let mpi_opts = hw.read32(REG_FW2X_MPI_CONTROL2);
    let temp_val = mpi_opts & HW_ATL_FW2X_CTRL_TEMPERATURE;
    let phy_temp_offset = hw.mbox_addr.wrapping_add(MBOX_INFO_PHY_TEMPERATURE);
    hw.write32(
        REG_FW2X_MPI_CONTROL2,
        mpi_opts ^ HW_ATL_FW2X_CTRL_TEMPERATURE,
    );
    let _ = readx_poll_timeout(
        || aq_fw2x_state2_get(hw),
        |v| temp_val != v & HW_ATL_FW2X_CTRL_TEMPERATURE,
        10_000,
    );
    let mut temp_res = [0u32; 1];
    hw_atl_utils_fw_downld_dwords(hw, phy_temp_offset, &mut temp_res, is_b1(hw))?;
    Ok(fw2x_phy_temp_millideg(temp_res[0]))
}

/// `aq_fw2x_set_wol`: `WAKE_PHY` raises `CTRL_LINK_DROP` (the whole
/// control2 word) and waits up to 100 ms for the echo (ignored), then
/// arms wake-on-link; `WAKE_MAGIC` arms sleep proxy + WoL and posts an
/// RPC with the zeroed `fw2x_offloads` (`offload_info`) carrying the
/// MAC and its length; finally control2 = the wake bits.
pub(crate) fn aq_fw2x_set_wol(hw: &mut AqHw, mac: &[u8; 6]) -> AqResult {
    use hw_atl_utils_fw_rpc as rpc;
    let mut wol_bits = 0u32;
    if hw.cfg.wol & WAKE_PHY != 0 {
        hw.write32(REG_FW2X_MPI_CONTROL2, HW_ATL_FW2X_CTRL_LINK_DROP);
        let _ = readx_poll_timeout(
            || aq_fw2x_state2_get(hw),
            |v| v & HW_ATL_FW2X_CTRL_LINK_DROP != 0,
            100_000,
        );
        wol_bits |= HW_ATL_FW2X_CTRL_WAKE_ON_LINK;
    }
    if hw.cfg.wol & WAKE_MAGIC != 0 {
        wol_bits |= HW_ATL_FW2X_CTRL_SLEEP_PROXY | HW_ATL_FW2X_CTRL_WOL;
        hw_atl_utils_fw_rpc_wait(hw, true)?;
        // sizeof(*info) + offsetof(struct hw_atl_utils_fw_rpc, fw2x_offloads).
        let rpc_size = (offload_info::SIZE + 4) as u32;
        for w in hw.rpc.0.iter_mut().take(rpc_size as usize / 4) {
            *w = 0;
        }
        let mut info = offload_info::ZERO;
        info.mac_addr = *mac;
        info.len = offload_info::SIZE as u32;
        hw.rpc.set_fw2x_offloads(&info);
        debug_assert_eq!(
            hw.rpc.get(rpc::FW2X_OFFLOADS_LEN),
            offload_info::SIZE as u32
        );
        hw_atl_utils_fw_rpc_call(hw, rpc_size)?;
    }
    hw.write32(REG_FW2X_MPI_CONTROL2, wol_bits);
    Ok(())
}

/// `aq_fw2x_set_power`: only `aq_fw2x_set_wol` when WoL is configured.
pub(crate) fn aq_fw2x_set_power(hw: &mut AqHw, _power_state: u32, mac: &[u8; 6]) -> AqResult {
    if hw.cfg.wol != 0 {
        return aq_fw2x_set_wol(hw, mac);
    }
    Ok(())
}

/// `aq_fw2x_send_fw_request`: upload the request (`ceil(size / 4)`
/// dwords) to the RPC area, toggle `CAPS_HI_FW_REQUEST`, wait (10 ms)
/// for the echo.
pub(crate) fn aq_fw2x_send_fw_request(hw: &mut AqHw, fw_req: &[u8]) -> AqResult {
    let words = bytes_to_dwords(fw_req);
    hw_atl_write_fwcfg_dwords(hw, &words)?;
    toggle_ctrl2_and_wait(hw, 1 << CAPS_HI_FW_REQUEST, 10_000)
}

/// `aq_fw3x_enable_ptp`: the ext-state word with the PHY PTP + PTP GPIO
/// features set or cleared, written to ext-control.
pub(crate) fn aq_fw3x_enable_ptp(hw: &mut AqHw, enable: bool) {
    let mut ptp_opts = hw.read32(u64::from(HW_ATL_FW3X_EXT_STATE_ADDR));
    let all_ptp_features = (1 << CAPS_EX_PHY_PTP_EN) | (1 << CAPS_EX_PTP_GPIO_EN);
    if enable {
        ptp_opts |= all_ptp_features;
    } else {
        ptp_opts &= !all_ptp_features;
    }
    hw.write32(u64::from(HW_ATL_FW3X_EXT_CONTROL_ADDR), ptp_opts);
}

/// `aq_fw3x_adjust_ptp`: the 64-bit adjustment, low then high word.
pub(crate) fn aq_fw3x_adjust_ptp(hw: &mut AqHw, adj: u64) {
    hw.write32(u64::from(HW_ATL_FW3X_PTP_ADJ_LSW_ADDR), adj as u32);
    hw.write32(u64::from(HW_ATL_FW3X_PTP_ADJ_MSW_ADDR), (adj >> 32) as u32);
}

/// `aq_fw2x_led_control`: `-EOPNOTSUPP` below `HW_ATL_FW_VER_LED`,
/// else the mode word to the LED register.
pub(crate) fn aq_fw2x_led_control(hw: &mut AqHw, mode: u32) -> AqResult {
    if hw.fw_ver_actual < HW_ATL_FW_VER_LED {
        return Err(NicError::NotSupported);
    }
    hw.write32(u64::from(HW_ATL_FW2X_MPI_LED_ADDR), mode);
    Ok(())
}

/// `aq_fw2x_set_eee_rate`.
pub(crate) fn aq_fw2x_set_eee_rate(hw: &mut AqHw, speed: u32) -> AqResult {
    let mut mpi_opts = hw.read32(REG_FW2X_MPI_CONTROL2);
    upd_eee_rate_bits(&mut mpi_opts, speed);
    hw.write32(REG_FW2X_MPI_CONTROL2, mpi_opts);
    Ok(())
}

/// `aq_fw2x_get_eee_rate`: supported rates from the mailbox `caps_hi`,
/// the active ones from state2. Returns `(rate, supported_rates)`.
pub(crate) fn aq_fw2x_get_eee_rate(hw: &mut AqHw) -> AqResult<(u32, u32)> {
    let caps_hi = mbox_dword(hw, MBOX_INFO_CAPS_HI)?;
    let supported_rates = fw2x_to_eee_mask(caps_hi);
    let mpi_state = aq_fw2x_state2_get(hw);
    Ok((fw2x_to_eee_mask(mpi_state), supported_rates))
}

/// `aq_fw2x_renegotiate`: raise `CTRL_FORCE_RECONNECT`.
pub(crate) fn aq_fw2x_renegotiate(hw: &mut AqHw) -> AqResult {
    let mpi_opts = hw.read32(REG_FW2X_MPI_CONTROL2) | (1 << CTRL_FORCE_RECONNECT);
    hw.write32(REG_FW2X_MPI_CONTROL2, mpi_opts);
    Ok(())
}

/// `aq_fw2x_set_flow_control`: the requested FC bits into control2.
pub(crate) fn aq_fw2x_set_flow_control(hw: &mut AqHw) -> AqResult {
    let mut mpi_state = hw.read32(REG_FW2X_MPI_CONTROL2);
    upd_flow_control_bits(&mut mpi_state, hw.cfg.fc.req);
    hw.write32(REG_FW2X_MPI_CONTROL2, mpi_state);
    Ok(())
}

/// `aq_fw2x_get_flow_control`: state2 pause → RX, asym → TX.
pub(crate) fn aq_fw2x_get_flow_control(hw: &mut AqHw) -> AqResult<u32> {
    let mpi_state = aq_fw2x_state2_get(hw);
    let mut fcmode = 0;
    if mpi_state & HW_ATL_FW2X_CAP_PAUSE != 0 {
        fcmode |= AQ_NIC_FC_RX;
    }
    if mpi_state & HW_ATL_FW2X_CAP_ASYM_PAUSE != 0 {
        fcmode |= AQ_NIC_FC_TX;
    }
    Ok(fcmode)
}

/// `aq_fw2x_set_phyloopback`: internal / external PHY loopback bits in
/// control2; any other mode is `-EINVAL`.
pub(crate) fn aq_fw2x_set_phyloopback(hw: &mut AqHw, mode: u32, enable: bool) -> AqResult {
    let bit = match mode {
        AQ_HW_LOOPBACK_PHYINT_SYS => HW_ATL_FW2X_CTRL_INT_LOOPBACK,
        AQ_HW_LOOPBACK_PHYEXT_SYS => HW_ATL_FW2X_CTRL_EXT_LOOPBACK,
        _ => return Err(NicError::Invalid),
    };
    let mut mpi_opts = hw.read32(REG_FW2X_MPI_CONTROL2);
    if enable {
        mpi_opts |= bit;
    } else {
        mpi_opts &= !bit;
    }
    hw.write32(REG_FW2X_MPI_CONTROL2, mpi_opts);
    Ok(())
}

/// `aq_fw2x_set_downshift`: the retry count to the settings area, then
/// `CTRL_DOWNSHIFT` set iff it is nonzero.
pub(crate) fn aq_fw2x_set_downshift(hw: &mut AqHw, counter: u32) -> AqResult {
    hw_atl_write_fwsettings_dwords(hw, SETTINGS_DOWNSHIFT_RETRY_COUNT, &[counter])?;
    let mut mpi_opts = hw.read32(REG_FW2X_MPI_CONTROL2);
    if counter != 0 {
        mpi_opts |= HW_ATL_FW2X_CTRL_DOWNSHIFT;
    } else {
        mpi_opts &= !HW_ATL_FW2X_CTRL_DOWNSHIFT;
    }
    hw.write32(REG_FW2X_MPI_CONTROL2, mpi_opts);
    Ok(())
}

/// `aq_fw2x_set_media_detect`: `-EOPNOTSUPP` below
/// `HW_ATL_FW_VER_MEDIA_CONTROL`, else 0/1 to the settings area.
pub(crate) fn aq_fw2x_set_media_detect(hw: &mut AqHw, on: bool) -> AqResult {
    if hw.fw_ver_actual < HW_ATL_FW_VER_MEDIA_CONTROL {
        return Err(NicError::NotSupported);
    }
    hw_atl_write_fwsettings_dwords(hw, SETTINGS_MEDIA_DETECT, &[u32::from(on)])
}

/// `aq_fw2x_get_link_capabilities`: the mailbox `caps_lo` (0 when the
/// download fails).
pub(crate) fn aq_fw2x_get_link_capabilities(hw: &mut AqHw) -> u32 {
    mbox_dword(hw, MBOX_INFO_CAPS_LO).unwrap_or(0)
}

/// `aq_fw2x_send_macsec_req(hw, req, response)`: `-EOPNOTSUPP` without
/// `CAPS_LO_MACSEC`; the request dwords into the firmware config area,
/// toggle `CAPS_LO_MACSEC` in MPI control `0x368`, wait (10 ms) for the
/// state word (`-EIO` on timeout), then the response from `rpc + 4`.
///
/// Like Linux, the wait compares the whole toggled control word with the
/// state's MACsec bit alone, so it ends at the first read in practice.
pub(crate) fn aq_fw2x_send_macsec_req(hw: &mut AqHw, req: &[u8], response: &mut [u8]) -> AqResult {
    if req.is_empty() || response.is_empty() {
        return Err(NicError::Invalid);
    }

    let caps_lo = aq_fw2x_get_link_capabilities(hw);
    if caps_lo & (1 << crate::hw_atl::utils_defs::CAPS_LO_MACSEC) == 0 {
        return Err(NicError::NotSupported);
    }

    // Write macsec request to cfg memory
    let dword_cnt = req.len().div_ceil(4);
    let mut words = alloc::vec![0u32; dword_cnt];
    for (i, b) in req.iter().enumerate() {
        words[i / 4] |= u32::from(*b) << ((i % 4) * 8);
    }
    hw_atl_write_fwcfg_dwords(hw, &words)?;

    // Toggle 0x368.CAPS_LO_MACSEC bit
    let mut low_req = hw.read32(REG_FW2X_MPI_CONTROL);
    low_req ^= crate::hw_atl::utils_defs::HW_ATL_FW2X_CAP_MACSEC;
    hw.write32(REG_FW2X_MPI_CONTROL, low_req);

    // Wait FW to report back
    readx_poll_timeout(
        || aq_fw2x_state_get(hw),
        |low_status| low_req != (low_status & (1 << crate::hw_atl::utils_defs::CAPS_LO_MACSEC)),
        10_000,
    )
    .map_err(|_| NicError::Io)?;

    // Read status of write operation
    let offset = hw.rpc_addr.wrapping_add(4);
    let mut resp = alloc::vec![0u32; response.len() / 4];
    let b1 = is_b1(hw);
    let r = hw_atl_utils_fw_downld_dwords(hw, offset, &mut resp, b1);
    for (i, w) in resp.iter().enumerate() {
        response[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    r
}

/// `aq_fw2x_read_module_eeprom`: `-EOPNOTSUPP` without
/// `CAPS_LO_SMBUS_READ`; upload the `smbus_request`, toggle
/// `CAPS_LO_SMBUS_READ` in control and wait (100 ms) for state to echo
/// it; the result word at `rpc + 4` must be 0 (`-EIO`); the data
/// follows at `rpc + 8` (whole dwords, then the trailing bytes).
pub(crate) fn aq_fw2x_read_module_eeprom(
    hw: &mut AqHw,
    dev_addr: u8,
    reg_start_addr: u8,
    data: &mut [u8],
) -> AqResult {
    let len = data.len() as u32;
    let res_bytes_remain_cnt = len % 4;
    let res_dword_cnt = len / 4;

    let caps_lo = aq_fw2x_get_link_capabilities(hw);
    if caps_lo & (1 << CAPS_LO_SMBUS_READ) == 0 {
        return Err(NicError::NotSupported);
    }

    let request = smbus_request {
        msg_id: 0,
        device_id: u32::from(dev_addr),
        address: u32::from(reg_start_addr),
        length: len,
    };
    hw_atl_write_fwcfg_dwords(hw, &request.words())?;

    let mut low_req = hw.read32(REG_FW2X_MPI_CONTROL);
    let orig_low_status = low_req & (1 << CAPS_LO_SMBUS_READ);
    low_req ^= 1 << CAPS_LO_SMBUS_READ;
    hw.write32(REG_FW2X_MPI_CONTROL, low_req);
    readx_poll_timeout(
        || aq_fw2x_state_get(hw),
        |v| orig_low_status != v & (1 << CAPS_LO_SMBUS_READ),
        100_000,
    )
    .map_err(|_| NicError::FwTimeout)?;

    let b1 = is_b1(hw);
    let mut result = [0u32; 1];
    hw_atl_utils_fw_downld_dwords(hw, hw.rpc_addr.wrapping_add(4), &mut result, b1)?;
    if result[0] != 0 {
        return Err(NicError::Io);
    }

    if res_dword_cnt != 0 {
        let mut words = alloc::vec![0u32; res_dword_cnt as usize];
        let r = hw_atl_utils_fw_downld_dwords(hw, hw.rpc_addr.wrapping_add(8), &mut words, b1);
        for (i, w) in words.iter().enumerate() {
            data[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        r?;
    }

    if res_bytes_remain_cnt != 0 {
        let mut bytes_remain_val = [0u32; 1];
        let offset = hw.rpc_addr.wrapping_add(8 + res_dword_cnt * 4);
        hw_atl_utils_fw_downld_dwords(hw, offset, &mut bytes_remain_val, b1)?;
        let n = res_bytes_remain_cnt as usize;
        let at = data.len() - n;
        data[at..].copy_from_slice(&bytes_remain_val[0].to_le_bytes()[..n]);
    }
    Ok(())
}

// ── aq_fw_2x_ops ────────────────────────────────────────────────────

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

    /// `aq_fw2x_renegotiate`.
    fn renegotiate(&self, hw: &mut AqHw) -> AqResult {
        aq_fw2x_renegotiate(hw)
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

    /// `aq_fw2x_set_link_speed`.
    fn set_link_speed(&self, hw: &mut AqHw, speed: u32) -> AqResult {
        fw2x_set_link_speed(hw, speed);
        Ok(())
    }

    /// `aq_fw2x_set_state`.
    fn set_state(&self, hw: &mut AqHw, state: FwState) -> AqResult {
        let (eee, fc) = (hw.cfg.eee_speeds, hw.cfg.fc.req);
        fw2x_set_state(hw, state, eee, fc);
        Ok(())
    }

    /// `aq_fw2x_update_link_status`.
    fn update_link_status(&self, hw: &mut AqHw) -> AqResult {
        let mpi_state = hw.read32(REG_FW2X_MPI_STATE);
        hw.aq_link_status.mbps = fw2x_state_to_mbps(mpi_state);
        hw.aq_link_status.full_duplex = true;
        Ok(())
    }

    /// `aq_fw2x_update_stats`.
    fn update_stats(&self, hw: &mut AqHw) -> AqResult {
        aq_fw2x_update_stats(hw)
    }

    /// `aq_fw2x_get_phy_temp`.
    fn get_phy_temp(&self, hw: &mut AqHw) -> AqResult<i32> {
        aq_fw2x_get_phy_temp(hw)
    }

    /// `aq_fw2x_get_flow_control`.
    fn get_flow_control(&self, hw: &mut AqHw) -> AqResult<u32> {
        aq_fw2x_get_flow_control(hw)
    }

    /// `aq_fw2x_set_flow_control`.
    fn set_flow_control(&self, hw: &mut AqHw) -> AqResult {
        aq_fw2x_set_flow_control(hw)
    }

    /// `aq_fw2x_led_control`.
    fn led_control(&self, hw: &mut AqHw, mode: u32) -> AqResult {
        aq_fw2x_led_control(hw, mode)
    }

    /// `aq_fw2x_set_phyloopback`.
    fn set_phyloopback(&self, hw: &mut AqHw, mode: u32, enable: bool) -> AqResult {
        aq_fw2x_set_phyloopback(hw, mode, enable)
    }

    /// `aq_fw2x_set_power`.
    fn set_power(&self, hw: &mut AqHw, power_state: u32, mac: &[u8; 6]) -> AqResult {
        aq_fw2x_set_power(hw, power_state, mac)
    }

    /// `aq_fw2x_send_fw_request`.
    fn send_fw_request(&self, hw: &mut AqHw, fw_req: &[u8]) -> AqResult {
        aq_fw2x_send_fw_request(hw, fw_req)
    }

    /// `aq_fw3x_enable_ptp`.
    fn enable_ptp(&self, hw: &mut AqHw, enable: bool) {
        aq_fw3x_enable_ptp(hw, enable)
    }

    /// `aq_fw3x_adjust_ptp`.
    fn adjust_ptp(&self, hw: &mut AqHw, adj: u64) {
        aq_fw3x_adjust_ptp(hw, adj)
    }

    /// `aq_fw2x_set_eee_rate`.
    fn set_eee_rate(&self, hw: &mut AqHw, speed: u32) -> AqResult {
        aq_fw2x_set_eee_rate(hw, speed)
    }

    /// `aq_fw2x_get_eee_rate`.
    fn get_eee_rate(&self, hw: &mut AqHw) -> AqResult<(u32, u32)> {
        aq_fw2x_get_eee_rate(hw)
    }

    /// `aq_fw2x_set_downshift`.
    fn set_downshift(&self, hw: &mut AqHw, counter: u32) -> AqResult {
        aq_fw2x_set_downshift(hw, counter)
    }

    /// `aq_fw2x_set_media_detect`.
    fn set_media_detect(&self, hw: &mut AqHw, enable: bool) -> AqResult {
        aq_fw2x_set_media_detect(hw, enable)
    }

    /// `aq_fw2x_get_link_capabilities`.
    fn get_link_capabilities(&self, hw: &mut AqHw) -> u32 {
        aq_fw2x_get_link_capabilities(hw)
    }

    /// `aq_fw2x_send_macsec_req`.
    fn send_macsec_req(&self, hw: &mut AqHw, msg: &[u8], resp: &mut [u8]) -> AqResult {
        aq_fw2x_send_macsec_req(hw, msg, resp)
    }

    /// `aq_fw2x_read_module_eeprom`.
    fn read_module_eeprom(
        &self,
        hw: &mut AqHw,
        dev_addr: u8,
        reg_start_addr: u8,
        data: &mut [u8],
    ) -> AqResult {
        aq_fw2x_read_module_eeprom(hw, dev_addr, reg_start_addr, data)
    }
}

/// `NicError` users of this file want `-EOPNOTSUPP` for unset ops.
pub(crate) const NOT_SUPPORTED: NicError = NicError::NotSupported;
