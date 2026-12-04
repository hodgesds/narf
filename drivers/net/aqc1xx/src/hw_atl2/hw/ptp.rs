// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

//! Antigua (AQC113 family) PTP ops — Linux `hw_atl2/hw_atl2.c`:
//! `hw_atl2_enable_ptp`, `aq_get_ptp_ts`, `hw_atl2_hw_ring_tx_ptp_get_ts`,
//! `hw_atl2_hw_rx_extract_ts`, `hw_atl2_adj_sys_clock`,
//! `hw_atl2_adj_clock_freq`, `hw_atl2_hw_{tx,rx}_ptp_ring_init`,
//! `hw_atl2_hw_get_clk_sel`, `hw_atl2_gpio_pulse`.
//!
//! Antigua has two MAC time-stamp generators (TSG clock 0 / 1);
//! `aq_hw_s.clk_select` (−1 until `enable_ptp`) picks the one PTP runs
//! on. TX timestamps are written back into the TX descriptor (DD +
//! TS_VALID), RX timestamps are an 8-byte little-endian trailer. Linux
//! `hw_atl2_ops` sets no `hw_set_sys_clock`, `hw_ts_to_sys_clock`,
//! `hw_extts_gpio_enable`, `hw_get_sync_ts`, `extract_hwts` or HWTS ring
//! ops, so those keep the trait's NULL-op refusal. `hw_atl2_tc_ptp_set`
//! (the PTP TC buffers) is part of the QoS init in `hw/tc.rs`.

#![allow(dead_code)]

use crate::hw::{
    AqHw, AqResult, NicError, AQ2_HW_PTP_COUNTER_HZ, AQ_FRAC_PER_NS, ATL_TSG_CLOCK_SEL_0,
    ATL_TSG_CLOCK_SEL_1,
};
use crate::hw_atl2::internal::HW_ATL2_RX_TS_SIZE;
use crate::hw_atl2::llh as llh2;
use crate::hw_atl2::llh_internal::{
    GPIO_PIN_SPEC_MODE_GPIO, GPIO_PIN_SPEC_MODE_TSG0_EVENT_OUTPUT,
    GPIO_PIN_SPEC_MODE_TSG1_EVENT_OUTPUT,
};
use crate::hw_atl2::utils_defs::{HW_ATL2_TXTS_DD, HW_ATL2_TXTS_TS_VALID};
use crate::ring::AqRing;

/// `NSEC_PER_SEC`.
const NSEC_PER_SEC: u64 = 1_000_000_000;

/// `hw_atl2_enable_ptp(param, enable)`: select TSG clock `param`, reset
/// it, gate both clocks (the other one first), load the nominal
/// increment when enabling, and turn the PTP TC's highest-priority
/// scheduling on or off.
pub fn hw_atl2_enable_ptp(hw: &mut AqHw, param: u32, enable: bool) {
    let sel = param as i8;
    let en = u32::from(enable);

    hw.clk_select = sel;
    // Enable tsg counter.
    llh2::tsg_clock_reset(hw, sel as u32);
    llh2::tsg_clock_en(hw, u32::from(sel == 0), en);
    llh2::tsg_clock_en(hw, sel as u32, en);

    if enable {
        let _ = hw_atl2_adj_clock_freq(hw, 0);
    }

    llh2::tpb_tps_highest_priority_tc_enable_set(hw, en);
}

/// `aq_get_ptp_ts`: the selected TSG clock's current time, 0 before a
/// clock was selected.
pub fn aq_get_ptp_ts(hw: &mut AqHw) -> u64 {
    let clk_sel = hw.clk_select;

    if clk_sel < 0 {
        return 0;
    }
    llh2::tsg_clock_read(hw, clk_sel as u32)
}

/// `hw_atl2_hw_ring_tx_ptp_get_ts(ring)`: the timestamp the hardware
/// wrote back into the descriptor at `sw_head` (`hw_atl2_txts_s`: `ts`
/// in dwords 0–1, `ctrl` in dword 2) once DD and TS_VALID are both set;
/// 0 until then.
pub fn hw_atl2_hw_ring_tx_ptp_get_ts(ring: &AqRing) -> u64 {
    // DD + TS_VALID
    let ctrl = ring.read_desc_dword(ring.sw_head, 2);
    if ctrl & HW_ATL2_TXTS_DD != 0 && ctrl & HW_ATL2_TXTS_TS_VALID != 0 {
        // dma_rmb(): the timestamp is read only after the control word.
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        let lo = ring.read_desc_dword(ring.sw_head, 0);
        let hi = ring.read_desc_dword(ring.sw_head, 1);
        return u64::from(lo) | (u64::from(hi) << 32);
    }

    0
}

/// `hw_atl2_hw_rx_extract_ts(p, len, &timestamp)`: the last 8 bytes of
/// a PTP-ring frame are the little-endian timestamp; returns the trailer
/// length (`HW_ATL2_RX_TS_SIZE`), 0 when the frame is not longer.
pub fn hw_atl2_hw_rx_extract_ts(_hw: &mut AqHw, p: &[u8], timestamp: &mut u64) -> u16 {
    let offset = HW_ATL2_RX_TS_SIZE as usize;
    let len = p.len();

    if len <= offset {
        return 0;
    }

    let mut ts = [0u8; 8];
    ts.copy_from_slice(&p[len - offset..]);
    *timestamp = u64::from_le_bytes(ts);

    HW_ATL2_RX_TS_SIZE as u16
}

/// `hw_atl2_adj_sys_clock`: add / subtract `delta` ns on the selected
/// TSG clock; `-ENODEV` before a clock was selected.
pub fn hw_atl2_adj_sys_clock(hw: &mut AqHw, delta: i64) -> AqResult {
    let clk_sel = hw.clk_select;

    if clk_sel < 0 {
        return Err(NicError::NoDevice);
    }
    if delta >= 0 {
        llh2::tsg_clock_add(hw, clk_sel as u32, delta as u64);
    } else {
        llh2::tsg_clock_sub(hw, clk_sel as u32, delta.wrapping_neg() as u64);
    }

    Ok(())
}

/// `hw_atl2_adj_clock_freq`: the per-tick increment of the
/// `AQ2_HW_PTP_COUNTER_HZ` TSG counter running `ppb` fast, as whole
/// nanoseconds plus a fraction, loaded into the selected clock;
/// `-ENODEV` before a clock was selected.
pub fn hw_atl2_adj_clock_freq(hw: &mut AqHw, ppb: i32) -> AqResult {
    let freq = AQ2_HW_PTP_COUNTER_HZ as u32;
    let mut nsi_frac: u32 = 0;

    let base_ns: u64 = ((i64::from(ppb) + NSEC_PER_SEC as i64) as u64).wrapping_mul(NSEC_PER_SEC)
        / u64::from(freq);
    let nsi = (base_ns / NSEC_PER_SEC) as u32;
    let nsi_rem = (base_ns % NSEC_PER_SEC) as u32;
    if nsi_rem != 0 {
        let divisor: u64 = (NSEC_PER_SEC * NSEC_PER_SEC) / u64::from(nsi_rem);
        nsi_frac = ((AQ_FRAC_PER_NS as u64).wrapping_mul(NSEC_PER_SEC) / divisor) as u32;
    }

    let clk_sel = hw.clk_select;
    if clk_sel < 0 {
        return Err(NicError::NoDevice);
    }
    llh2::tsg_clock_increment_set(hw, clk_sel as u32, nsi, nsi_frac);

    Ok(())
}

/// `hw_atl2_hw_tx_ptp_ring_init`: descriptor timestamp writeback,
/// timestamping and AVB on the PTP TX ring.
pub fn hw_atl2_hw_tx_ptp_ring_init(hw: &mut AqHw, ring: &mut AqRing) -> AqResult {
    llh2::tdm_tx_desc_timestamp_writeback_en_set(hw, 1, ring.idx);
    llh2::tdm_tx_desc_timestamp_en_set(hw, 1, ring.idx);
    llh2::tdm_tx_desc_avb_en_set(hw, 1, ring.idx);

    hw.err_from_flags()
}

/// `hw_atl2_hw_rx_ptp_ring_init`: request RX descriptor timestamps on
/// the PTP RX ring from the selected clock (2 = TSG1, 1 = TSG0).
pub fn hw_atl2_hw_rx_ptp_ring_init(hw: &mut AqHw, ring: &mut AqRing) -> AqResult {
    let clk_sel = hw.clk_select;

    llh2::rpf_rx_desc_timestamp_req_set(
        hw,
        if i32::from(clk_sel) == ATL_TSG_CLOCK_SEL_1 as i32 {
            2
        } else {
            1
        },
        ring.idx,
    );
    hw.err_from_flags()
}

/// `hw_atl2_hw_get_clk_sel`: `clk_select` as the `u32` Linux returns
/// (−1 → `0xffff_ffff`; `aq_nic_map_skb` casts it back to `s32`).
pub fn hw_atl2_hw_get_clk_sel(hw: &mut AqHw) -> u32 {
    i32::from(hw.clk_select) as u32
}

/// `hw_atl2_gpio_pulse`: periodic output on GPIO 1 or 3 (`-EINVAL`
/// otherwise): the pin goes to the clock's event-output mode (plain
/// GPIO when `start` is 0) and the TSG pulse generator is programmed.
pub fn hw_atl2_gpio_pulse(
    hw: &mut AqHw,
    index: u32,
    clk_sel: u32,
    start: u64,
    period: u32,
    hightime: u32,
) -> AqResult {
    if index != 1 && index != 3 {
        return Err(NicError::Invalid);
    }

    let mode = if start == 0 {
        GPIO_PIN_SPEC_MODE_GPIO
    } else if clk_sel == ATL_TSG_CLOCK_SEL_0 {
        GPIO_PIN_SPEC_MODE_TSG0_EVENT_OUTPUT
    } else {
        GPIO_PIN_SPEC_MODE_TSG1_EVENT_OUTPUT
    };

    llh2::gpio_special_mode_set(hw, mode, index);
    llh2::tsg_ptp_gpio_gen_pulse(hw, clk_sel, start, period, hightime);

    Ok(())
}
