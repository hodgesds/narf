// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

//! B0 loopback, MAC temperature and SFP module EEPROM — Linux
//! `hw_atl_b0_set_loopback`, `hw_atl_b0_ts_ready_and_latch_high_get`,
//! `hw_atl_b0_get_mac_temp`, `hw_atl_b0_read_module_eeprom` and the
//! `hw_atl_b0_smb0_*` SMBus0 helpers (`hw_atl/hw_atl_b0.c`).
//!
//! `hw_atl2_ops` reuses `hw_atl_b0_set_loopback`; Linux gives A2 no
//! `hw_get_mac_temp` / `hw_read_module_eeprom` (its MAC temperature is
//! the firmware's `aq_a2_fw_get_mac_temp`).

#![allow(dead_code)]

use crate::hw::{
    AqHw, AqResult, NicError, AQ_HW_LOOPBACK_DMA_NET, AQ_HW_LOOPBACK_DMA_SYS,
    AQ_HW_LOOPBACK_PKT_SYS,
};
use crate::hw_atl::b0_internal::{
    REPEAT_NACK_TRANSMIT, REPEAT_TRANSMIT, START_READ_TRANSMIT, START_TRANSMIT, STOP_TRANSMIT,
};
use crate::hw_atl::llh;
use crate::hw_atl::utils::readx_poll_timeout;

/// `hw_atl_b0_set_loopback`: DMA system loopback (TPB + RPB), packet
/// system loopback (TPO → RPF), or DMA network loopback (VLAN + L2
/// promiscuous, TX clock gating off, TPB + RPB network loopback);
/// any other mode is `-EINVAL`.
pub fn hw_atl_b0_set_loopback(hw: &mut AqHw, mode: u32, enable: bool) -> AqResult {
    let en = u32::from(enable);
    match mode {
        AQ_HW_LOOPBACK_DMA_SYS => {
            llh::tpb_tx_dma_sys_lbk_en_set(hw, en);
            llh::rpb_dma_sys_lbk_set(hw, en);
        }
        AQ_HW_LOOPBACK_PKT_SYS => {
            llh::tpo_tx_pkt_sys_lbk_en_set(hw, en);
            llh::rpf_tpo_to_rpf_sys_lbk_set(hw, en);
        }
        AQ_HW_LOOPBACK_DMA_NET => {
            llh::rpf_vlan_prom_mode_en_set(hw, en);
            llh::rpfl2promiscuous_mode_en_set(hw, en);
            llh::tpb_tx_tx_clk_gate_en_set(hw, u32::from(!enable));
            llh::tpb_tx_dma_net_lbk_en_set(hw, en);
            llh::rpb_dma_net_lbk_set(hw, en);
        }
        _ => return Err(NicError::Invalid),
    }
    Ok(())
}

/// `hw_atl_b0_ts_ready_and_latch_high_get`.
fn hw_atl_b0_ts_ready_and_latch_high_get(hw: &AqHw) -> u32 {
    u32::from(llh::ts_ready_get(hw) != 0 && llh::ts_ready_latch_high_get(hw) != 0)
}

/// The AFE temperature-sensor code → millidegrees conversion of
/// `hw_atl_b0_get_mac_temp` (`ts * ts * 16 / 100000 + 60 * ts -
/// 83410`), in Linux's 32-bit unsigned arithmetic.
pub const fn hw_atl_b0_ts_to_millideg(ts: u32) -> u32 {
    (ts.wrapping_mul(ts).wrapping_mul(16) / 100_000)
        .wrapping_add(60u32.wrapping_mul(ts))
        .wrapping_sub(83_410)
}

/// `hw_atl_b0_get_mac_temp`: power the AFE sensor up (and reset it)
/// when it was off, wait (500 ms) for ready + latch-high (a timeout
/// returns with the sensor left on, as in Linux), convert the code,
/// then power it back down if it was off.
pub fn hw_atl_b0_get_mac_temp(hw: &mut AqHw) -> AqResult<u32> {
    let ts_disabled = llh::ts_power_down_get(hw) == 1;
    if ts_disabled {
        // Set AFE Temperature Sensor to on (off by default).
        llh::ts_power_down_set(hw, 0);
        // Reset internal capacitors, biasing, and counters.
        llh::ts_reset_set(hw, 1);
        llh::ts_reset_set(hw, 0);
    }
    readx_poll_timeout(
        || hw_atl_b0_ts_ready_and_latch_high_get(hw),
        |v| v == 1,
        500_000,
    )
    .map_err(|_| NicError::FwTimeout)?;
    let ts = llh::ts_data_get(hw);
    let temp = hw_atl_b0_ts_to_millideg(ts);
    if ts_disabled {
        // Set AFE Temperature Sensor back to off.
        llh::ts_power_down_set(hw, 1);
    }
    Ok(temp)
}

/// `hw_atl_b0_smb0_wait_result`: byte transfer complete (10 ms), then
/// the acknowledge bit must equal `expect_ack` (`-EIO`).
fn hw_atl_b0_smb0_wait_result(hw: &AqHw, expect_ack: bool) -> AqResult {
    readx_poll_timeout(
        || llh::smb0_byte_transfer_complete_get(hw),
        |v| v == 1,
        10_000,
    )
    .map_err(|_| NicError::FwTimeout)?;
    if llh::smb0_receive_acknowledged_get(hw) != u32::from(expect_ack) {
        return Err(NicError::Io);
    }
    Ok(())
}

/// `hw_atl_b0_smb0_start_write`: a write to the 7-bit `addr`.
fn hw_atl_b0_smb0_start_write(hw: &AqHw, addr: u32) -> AqResult {
    llh::smb0_tx_data_set(hw, addr << 1);
    llh::smb0_provisioning2_set(hw, START_TRANSMIT);
    hw_atl_b0_smb0_wait_result(hw, false)
}

/// `hw_atl_b0_smb0_write_byte`: one byte of an ongoing write.
fn hw_atl_b0_smb0_write_byte(hw: &AqHw, data: u32) -> AqResult {
    llh::smb0_tx_data_set(hw, data);
    llh::smb0_provisioning2_set(hw, REPEAT_TRANSMIT);
    hw_atl_b0_smb0_wait_result(hw, false)
}

/// `hw_atl_b0_smb0_start_read`: a read from the 7-bit `addr`; the
/// repeated start must be detected (`-EIO`).
fn hw_atl_b0_smb0_start_read(hw: &AqHw, addr: u32) -> AqResult {
    llh::smb0_tx_data_set(hw, (addr << 1) | 1);
    llh::smb0_provisioning2_set(hw, START_READ_TRANSMIT);
    hw_atl_b0_smb0_wait_result(hw, false)?;
    if llh::smb0_repeated_start_detect_get(hw) == 0 {
        return Err(NicError::Io);
    }
    Ok(())
}

/// `hw_atl_b0_smb0_read_byte`: one byte of an ongoing read (ACKed).
fn hw_atl_b0_smb0_read_byte(hw: &AqHw) -> AqResult<u32> {
    llh::smb0_provisioning2_set(hw, REPEAT_TRANSMIT);
    hw_atl_b0_smb0_wait_result(hw, false)?;
    Ok(llh::smb0_rx_data_get(hw))
}

/// `hw_atl_b0_smb0_read_byte_nack`: the last byte (NACKed).
fn hw_atl_b0_smb0_read_byte_nack(hw: &AqHw) -> AqResult<u32> {
    llh::smb0_provisioning2_set(hw, REPEAT_NACK_TRANSMIT);
    hw_atl_b0_smb0_wait_result(hw, true)?;
    Ok(llh::smb0_rx_data_get(hw))
}

/// `hw_atl_b0_smb0_stop`.
fn hw_atl_b0_smb0_stop(hw: &AqHw) {
    llh::smb0_provisioning2_set(hw, STOP_TRANSMIT);
}

/// The transfer of `hw_atl_b0_read_module_eeprom` between the idle
/// wait and the stop.
fn hw_atl_b0_smb0_transfer(
    hw: &AqHw,
    dev_addr: u8,
    reg_start_addr: u8,
    data: &mut [u8],
) -> AqResult {
    hw_atl_b0_smb0_start_write(hw, u32::from(dev_addr))?;
    hw_atl_b0_smb0_write_byte(hw, u32::from(reg_start_addr))?;
    hw_atl_b0_smb0_start_read(hw, u32::from(dev_addr))?;
    let last = data.len().saturating_sub(1);
    for slot in data.iter_mut().take(last) {
        *slot = hw_atl_b0_smb0_read_byte(hw)? as u8;
    }
    let b = hw_atl_b0_smb0_read_byte_nack(hw)?;
    // Linux stores the final byte at `data[len - 1]` (`data[0]` for a
    // zero length, which its callers never ask for).
    if let Some(slot) = data.get_mut(last) {
        *slot = b as u8;
    }
    Ok(())
}

/// `hw_atl_b0_read_module_eeprom`: wait (10 ms) for SMBus0 to be idle
/// (a timeout returns without a stop), write the register address to
/// `dev_addr`, restart as a read, read `len - 1` ACKed bytes and a
/// final NACKed one; every later failure still sends the stop.
pub fn hw_atl_b0_read_module_eeprom(
    hw: &mut AqHw,
    dev_addr: u8,
    reg_start_addr: u8,
    data: &mut [u8],
) -> AqResult {
    readx_poll_timeout(|| llh::smb0_bus_busy_get(hw), |v| v == 0, 10_000)
        .map_err(|_| NicError::FwTimeout)?;
    let err = hw_atl_b0_smb0_transfer(hw, dev_addr, reg_start_addr, data);
    hw_atl_b0_smb0_stop(hw);
    err
}
