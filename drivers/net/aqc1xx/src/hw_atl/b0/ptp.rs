// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

//! B0/B1 PTP clock and timestamp ops — Linux `hw_atl/hw_atl_b0.c`:
//! `hw_atl_b0_get_ptp_ts`, `_adj_params_get`, `_mac_adj_param_calc`,
//! `_adj_sys_clock`, `_set_sys_clock`, `_ts_to_sys_clock`,
//! `_adj_clock_freq`, `_gpio_pulse`, `_extts_gpio_enable`,
//! `_get_sync_ts`, `_rx_extract_ts`, `_extract_hwts`,
//! `_hw_ring_hwts_rx_{fill,receive}`.
//!
//! The Atlantic PTP clock lives in the PHY: the MAC reads a latched copy
//! of the PCS counter and keeps the software offset `ptp_clk_offset`;
//! frequency, offset and GPIO output are firmware requests (FW 3.x,
//! `aq_fw_2x_ops`). `hw_atl_ops_b0` sets no `enable_ptp`,
//! `hw_ring_tx_ptp_get_ts`, `hw_{tx,rx}_ptp_ring_init` or
//! `hw_get_clk_sel` (those are Antigua's), so those keep the trait's
//! NULL-op refusal: TX timestamps arrive on the dedicated HWTS ring
//! instead (`aq_ring_hwts_rx_clean`).

#![allow(dead_code)]

use core::sync::atomic::{compiler_fence, Ordering};

use crate::aq_phy::{aq_phy_read_reg, aq_phy_write_reg};
use crate::hw::{
    AqHw, AqResult, NicError, AQ_FRAC_PER_NS, AQ_HW_MAC_COUNTER_HZ, AQ_HW_PHY_COUNTER_HZ,
};
use crate::hw_atl::llh;
use crate::hw_atl::utils_defs::{
    hw_atl_rxd_hwts_wb_s, hw_fw_request_iface, hw_fw_request_ptp_adj_freq,
    hw_fw_request_ptp_gpio_ctrl, HW_AQ_FW_REQUEST_PTP_ADJ_FREQ, HW_AQ_FW_REQUEST_PTP_GPIO_CTRL,
};
use crate::ring::AqRing;

/// `NSEC_PER_SEC`.
const NSEC_PER_SEC: i64 = 1_000_000_000;
/// `MDIO_MMD_PCS` (`uapi/linux/mdio.h`).
pub(crate) const MDIO_MMD_PCS: u16 = 3;
/// `ETH_P_1588`.
const ETH_P_1588: u16 = 0x88F7;

/// `get_ptp_ts_val_u64(self, indx)`: the low 16 bits of PCS PTP
/// timestamp word `indx`.
fn get_ptp_ts_val_u64(hw: &AqHw, indx: u32) -> u64 {
    u64::from(llh::pcs_ptp_clock_get(hw, indx) & 0xffff)
}

/// `hw_atl_b0_get_ptp_ts`: latch the PCS clock (read-enable 1 then 0),
/// assemble seconds (words 0/1) and nanoseconds (words 3/4), and add
/// `ptp_clk_offset`.
pub fn hw_atl_b0_get_ptp_ts(hw: &mut AqHw) -> u64 {
    llh::pcs_ptp_clock_read_enable(hw, 1);
    llh::pcs_ptp_clock_read_enable(hw, 0);
    let sec = get_ptp_ts_val_u64(hw, 0) + (get_ptp_ts_val_u64(hw, 1) << 16);
    let nsec = get_ptp_ts_val_u64(hw, 3) + (get_ptp_ts_val_u64(hw, 4) << 16);
    let ns = sec.wrapping_mul(NSEC_PER_SEC as u64).wrapping_add(nsec);
    ns.wrapping_add(hw.ptp_clk_offset as u64)
}

/// `hw_atl_b0_adj_params_get(freq, adj, &ns, &fns)`: the per-tick
/// increment of a `freq` Hz counter running `adj` ppb fast, as whole
/// nanoseconds plus a 32-bit binary fraction.
pub(crate) fn hw_atl_b0_adj_params_get(freq: u64, adj: i64) -> (u32, u32) {
    // For accuracy, the digit is extended.
    let mut base_ns: i64 = adj.wrapping_add(NSEC_PER_SEC).wrapping_mul(NSEC_PER_SEC);
    let mut nsi_frac: u64 = 0;

    base_ns /= freq as i64;
    let nsi: u64 = (base_ns as u64) / NSEC_PER_SEC as u64;

    if base_ns != nsi.wrapping_mul(NSEC_PER_SEC as u64) as i64 {
        let divisor: i64 = (NSEC_PER_SEC * NSEC_PER_SEC)
            / base_ns.wrapping_sub(nsi.wrapping_mul(NSEC_PER_SEC as u64) as i64);
        nsi_frac = (AQ_FRAC_PER_NS.wrapping_mul(NSEC_PER_SEC) / divisor) as u64;
    }

    (nsi as u32, nsi_frac as u32)
}

/// `hw_atl_b0_mac_adj_param_calc`: correct the MAC increment so the
/// MAC (`macfreq / 4` MCP counter) and PHY counters drift together;
/// fills `mac_ns_adj` / `mac_fns_adj`.
pub(crate) fn hw_atl_b0_mac_adj_param_calc(
    f: &mut hw_fw_request_ptp_adj_freq,
    phyfreq: u64,
    macfreq: u64,
) {
    let (fns_phy, ns_phy) = (i64::from(f.fns_phy), i64::from(f.ns_phy));
    let (fns_mac, ns_mac) = (i64::from(f.fns_mac), i64::from(f.ns_mac));
    // C: `u64 * s64` is an unsigned product stored back into an s64.
    let fns_in_sec_phy = phyfreq
        .wrapping_mul(fns_phy.wrapping_add(AQ_FRAC_PER_NS.wrapping_mul(ns_phy)) as u64)
        as i64;
    let fns_in_sec_mac = macfreq
        .wrapping_mul(fns_mac.wrapping_add(AQ_FRAC_PER_NS.wrapping_mul(ns_mac)) as u64)
        as i64;
    let fault_in_sec_phy = AQ_FRAC_PER_NS
        .wrapping_mul(NSEC_PER_SEC)
        .wrapping_sub(fns_in_sec_phy);
    let fault_in_sec_mac = AQ_FRAC_PER_NS
        .wrapping_mul(NSEC_PER_SEC)
        .wrapping_sub(fns_in_sec_mac);
    // MAC MCP counter freq is macfreq / 4.
    let mut diff_in_mcp_overflow = fault_in_sec_mac
        .wrapping_sub(fault_in_sec_phy)
        .wrapping_mul(4)
        .wrapping_mul(AQ_FRAC_PER_NS);

    diff_in_mcp_overflow /= AQ_HW_MAC_COUNTER_HZ;
    let adj_fns_val = fns_mac
        .wrapping_add(AQ_FRAC_PER_NS.wrapping_mul(ns_mac))
        .wrapping_add(diff_in_mcp_overflow);

    f.mac_ns_adj = (adj_fns_val / AQ_FRAC_PER_NS) as u32;
    // The u32 just stored is read back, as in C.
    f.mac_fns_adj =
        adj_fns_val.wrapping_sub(i64::from(f.mac_ns_adj).wrapping_mul(AQ_FRAC_PER_NS)) as u32;
}

/// `hw_atl_b0_adj_sys_clock`: move the software offset by `delta` and
/// hand the new offset to the firmware (`aq_fw_ops->adjust_ptp`).
pub fn hw_atl_b0_adj_sys_clock(hw: &mut AqHw, delta: i64) -> AqResult {
    hw.ptp_clk_offset = hw.ptp_clk_offset.wrapping_add(delta);
    let off = hw.ptp_clk_offset as u64;
    // Linux calls through the pointer unconditionally; every FW that
    // reaches here (aq_ptp_init requires `enable_ptp`) sets it.
    if let Ok(fw) = hw.fw() {
        fw.adjust_ptp(hw, off);
    }
    Ok(())
}

/// `hw_atl_b0_set_sys_clock(time, ts)`: the offset that maps the
/// counter value `ts` to `time`.
pub fn hw_atl_b0_set_sys_clock(hw: &mut AqHw, time: u64, ts: u64) -> AqResult {
    let delta = time.wrapping_sub((hw.ptp_clk_offset as u64).wrapping_add(ts)) as i64;
    hw_atl_b0_adj_sys_clock(hw, delta)
}

/// `hw_atl_b0_ts_to_sys_clock`: `ptp_clk_offset + ts`.
pub fn hw_atl_b0_ts_to_sys_clock(hw: &mut AqHw, ts: u64) -> AqResult<u64> {
    Ok((hw.ptp_clk_offset as u64).wrapping_add(ts))
}

/// The bytes of a `hw_fw_request_iface` (`send_fw_request` copies the
/// first `size` of them: `msg_id` plus the member).
fn fwreq_bytes(fwreq: &hw_fw_request_iface) -> [u8; hw_fw_request_iface::SIZE] {
    let mut b = [0u8; hw_fw_request_iface::SIZE];
    for (i, w) in fwreq.0.iter().enumerate() {
        b[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    b
}

/// `hw_atl_b0_adj_clock_freq`: `HW_AQ_FW_REQUEST_PTP_ADJ_FREQ` with the
/// MAC and PHY increments for `ppb` and the MAC correction.
pub fn hw_atl_b0_adj_clock_freq(hw: &mut AqHw, ppb: i32) -> AqResult {
    let mut fwreq = hw_fw_request_iface::ZERO;

    fwreq.set(hw_fw_request_iface::MSG_ID, HW_AQ_FW_REQUEST_PTP_ADJ_FREQ);
    let mut f = hw_fw_request_ptp_adj_freq::ZERO;
    let (ns_mac, fns_mac) = hw_atl_b0_adj_params_get(AQ_HW_MAC_COUNTER_HZ as u64, i64::from(ppb));
    let (ns_phy, fns_phy) = hw_atl_b0_adj_params_get(AQ_HW_PHY_COUNTER_HZ as u64, i64::from(ppb));
    f.ns_mac = ns_mac;
    f.fns_mac = fns_mac;
    f.ns_phy = ns_phy;
    f.fns_phy = fns_phy;
    hw_atl_b0_mac_adj_param_calc(
        &mut f,
        AQ_HW_PHY_COUNTER_HZ as u64,
        AQ_HW_MAC_COUNTER_HZ as u64,
    );
    fwreq.set_ptp_adj_freq(&f);

    let size = 4 + hw_fw_request_ptp_adj_freq::SIZE;
    let bytes = fwreq_bytes(&fwreq);
    let fw = hw.fw()?;
    fw.send_fw_request(hw, &bytes[..size])
}

/// `hw_atl_b0_gpio_pulse`: `HW_AQ_FW_REQUEST_PTP_GPIO_CTRL` (pin
/// `index`, `period` ns, first edge at `start`; period 0 stops). The
/// clock select and high time are not part of the FW 3.x request.
pub fn hw_atl_b0_gpio_pulse(
    hw: &mut AqHw,
    index: u32,
    _clk_sel: u32,
    start: u64,
    period: u32,
    _hightime: u32,
) -> AqResult {
    let mut fwreq = hw_fw_request_iface::ZERO;

    fwreq.set(hw_fw_request_iface::MSG_ID, HW_AQ_FW_REQUEST_PTP_GPIO_CTRL);
    let g = hw_fw_request_ptp_gpio_ctrl {
        index,
        period,
        // Apply time offset.
        start,
    };
    fwreq.set_ptp_gpio_ctrl(&g);

    let size = 4 + hw_fw_request_ptp_gpio_ctrl::SIZE;
    let bytes = fwreq_bytes(&fwreq);
    let fw = hw.fw()?;
    fw.send_fw_request(hw, &bytes[..size])
}

/// `hw_atl_b0_extts_gpio_enable`: Sync1588 GPIO timestamping on/off in
/// the PHY (PCS register `0xc611`: `0x71` / 0).
pub fn hw_atl_b0_extts_gpio_enable(
    hw: &mut AqHw,
    _index: u32,
    _channel: u32,
    enable: bool,
) -> AqResult {
    // Enable/disable Sync1588 GPIO Timestamping.
    aq_phy_write_reg(hw, MDIO_MMD_PCS, 0xc611, if enable { 0x71 } else { 0 });
    Ok(())
}

/// `hw_atl_b0_get_sync_ts`: the PHY's external-GPIO (Sync1588) clock
/// latch, PCS registers `0xc914..0xc917` (seconds 15:0 / 31:16,
/// nanoseconds 15:0 / 31:16).
pub fn hw_atl_b0_get_sync_ts(hw: &mut AqHw) -> AqResult<u64> {
    // PTP external GPIO clock seconds count 15:0
    let sec_l = u64::from(aq_phy_read_reg(hw, MDIO_MMD_PCS, 0xc914));
    // PTP external GPIO clock seconds count 31:16
    let sec_h = u64::from(aq_phy_read_reg(hw, MDIO_MMD_PCS, 0xc915));
    // PTP external GPIO clock nanoseconds count 15:0
    let nsec_l = u64::from(aq_phy_read_reg(hw, MDIO_MMD_PCS, 0xc916));
    // PTP external GPIO clock nanoseconds count 31:16
    let nsec_h = u64::from(aq_phy_read_reg(hw, MDIO_MMD_PCS, 0xc917));

    let sec = (sec_h << 16) + sec_l;
    Ok(((nsec_h << 16) + nsec_l).wrapping_add(sec.wrapping_mul(NSEC_PER_SEC as u64)))
}

/// `hw_atl_b0_rx_extract_ts(p, len, &timestamp)`: the PTP RX ring
/// appends a big-endian `{ u64 sec; u32 ns; u16 stream_id; }` trailer
/// (14 bytes) to every frame; the timestamp is `sec[47:0] * 1e9 + ns +
/// ptp_clk_offset`. Returns the bytes to strip: 12 for an `ETH_P_1588`
/// frame, 14 otherwise, 0 when the frame is not longer than the trailer.
pub fn hw_atl_b0_rx_extract_ts(hw: &mut AqHw, p: &[u8], timestamp: &mut u64) -> u16 {
    let offset = 14usize;
    let len = p.len();

    if len <= offset {
        return 0;
    }

    // The TIMESTAMP in the end of package has following format:
    // (big-endian)
    //   struct {
    //     uint64_t sec;
    //     uint32_t ns;
    //     uint16_t stream_id;
    //   };
    let at = len - offset;
    let mut sec = [0u8; 8];
    sec.copy_from_slice(&p[at..at + 8]);
    let mut ns = [0u8; 4];
    ns.copy_from_slice(&p[at + 8..at + 12]);

    *timestamp = (u64::from_be_bytes(sec) & 0xffff_ffff_ffff)
        .wrapping_mul(NSEC_PER_SEC as u64)
        .wrapping_add(u64::from(u32::from_be_bytes(ns)))
        .wrapping_add(hw.ptp_clk_offset as u64);

    let h_proto = u16::from_be_bytes([p[12], p[13]]);
    if h_proto == ETH_P_1588 {
        12
    } else {
        14
    }
}

/// `hw_atl_b0_extract_hwts(p, len, &timestamp)`: decode one HWTS ring
/// writeback (`hw_atl_rxd_hwts_wb_s`): seconds are split over
/// `sec_lw0[11:2]`, `sec_lw1[31:16]`, `sec_hw[11:0]` and
/// `sec_hw[31:22]`; plus `ns` and `ptp_clk_offset`. (`-EINVAL` for a
/// buffer shorter than one writeback, which Linux never passes.)
pub fn hw_atl_b0_extract_hwts(hw: &mut AqHw, p: &[u8]) -> AqResult<u64> {
    if p.len() < hw_atl_rxd_hwts_wb_s::SIZE {
        return Err(NicError::Invalid);
    }
    let w: [u32; hw_atl_rxd_hwts_wb_s::DWORDS] = core::array::from_fn(|i| {
        u32::from_le_bytes([p[i * 4], p[i * 4 + 1], p[i * 4 + 2], p[i * 4 + 3]])
    });
    let hwts_wb = hw_atl_rxd_hwts_wb_s::from_words(&w);
    let (sec_lw0, sec_lw1, sec_hw, wb_ns) =
        (hwts_wb.sec_lw0, hwts_wb.sec_lw1, hwts_wb.sec_hw, hwts_wb.ns);

    let mut sec: u64 = 0;
    sec += u64::from((sec_lw0 >> 2) & 0x3ff);
    sec += u64::from((sec_lw1 >> 16) & 0xffff) << 10;
    sec += u64::from(sec_hw & 0xfff) << 26;
    sec += u64::from((sec_hw >> 22) & 0x3ff) << 38;
    let ns = sec
        .wrapping_mul(NSEC_PER_SEC as u64)
        .wrapping_add(u64::from(wb_ns));
    Ok(ns.wrapping_add(hw.ptp_clk_offset as u64))
}

/// `hw_atl_b0_hw_ring_hwts_rx_fill`: point every free HWTS descriptor
/// at the scratch area past the descriptor array (`dx_ring_pa + size *
/// dx_size`), then publish the tail.
pub fn hw_atl_b0_hw_ring_hwts_rx_fill(hw: &mut AqHw, ring: &mut AqRing) -> AqResult {
    let buf_addr = ring
        .dx_ring_pa
        .wrapping_add(u64::from(ring.size) * u64::from(ring.dx_size));
    let mut i = ring.avail_dx();
    while i != 0 {
        i -= 1;
        // rxd->buf_addr = dx_ring_pa + size * dx_size; rxd->hdr_addr = 0.
        ring.write_desc(
            ring.sw_tail,
            [buf_addr as u32, (buf_addr >> 32) as u32, 0, 0],
        );
        ring.sw_tail = ring.next_dx(ring.sw_tail);
    }
    // Make sure descriptors are updated before bump tail.
    compiler_fence(Ordering::SeqCst);

    llh::reg_rx_dma_desc_tail_ptr_set(hw, ring.sw_tail, ring.idx);

    hw.err_from_flags()
}

/// `hw_atl_b0_hw_ring_hwts_rx_receive`: advance `hw_head` over the HWTS
/// writebacks whose done bit (`sec_lw0` bit 0) is set.
pub fn hw_atl_b0_hw_ring_hwts_rx_receive(hw: &mut AqHw, ring: &mut AqRing) -> AqResult {
    while ring.hw_head != ring.sw_tail {
        // `sec_lw0` is dword 2 of `hw_atl_rxd_hwts_wb_s`.
        let sec_lw0 = ring.read_desc_dword(ring.hw_head, 2);

        // RxD is not done.
        if sec_lw0 & 0x1 == 0 {
            break;
        }

        ring.hw_head = ring.next_dx(ring.hw_head);
    }

    hw.err_from_flags()
}
