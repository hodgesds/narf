// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

//! PTP smokes (lane ptp): `aq_ptp.c`, the PTP ops of `hw_atl_b0.c` /
//! `hw_atl2.c`, the PTP steps of `aq_ring.c`, `aq_ndev_hwtstamp_*` and
//! `aq_ethtool_get_ts_info`.
//!
//! Fixture discipline: the expected values are not taken from this port.
//! Register addresses and masks were printed by gcc from Linux 7.4-rc5's
//! `hw_atl_llh_internal.h` / `hw_atl2_llh_internal.h`; struct offsets
//! (mailbox, `hw_atl_rxd_hwts_wb_s`, `hw_fw_request_iface`) by gcc from
//! `hw_atl_utils.h`; the arithmetic (`hw_atl_b0_adj_params_get` +
//! `hw_atl_b0_mac_adj_param_calc`, `hw_atl2_adj_clock_freq`,
//! `scaled_ppm_to_ppb`, `hw_atl_b0_rx_extract_ts`,
//! `hw_atl_b0_extract_hwts`, `hw_atl2_hw_rx_extract_ts`, the PPS start,
//! `aq_set_data_fl3l4` over `aq_ptp_fill_udpv{4,6}_mc`) by compiling the
//! Linux function bodies verbatim on the host and printing their results
//! for the inputs used here. The harness is in the lane-ptp scratch
//! directory (`harness.c`, `regs.c`, `layout.c`).
//!
//! The conversations run the real `hw_atl_ops_b0` / `hw_atl2_ops` over a
//! fake register file; `RecOps` wraps an ops table to record the
//! filter / GPIO / EXTTS calls `aq_ptp.c` makes (and to script
//! `hw_get_sync_ts`), `RecFw` stands for the FW 3.x ops and records the
//! firmware requests.

#![cfg(target_arch = "x86_64")]

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
use narf_net::nic::NicControl;
use narf_net::nic::{
    HwTstampConfig, HWTSTAMP_FILTER_ALL, HWTSTAMP_FILTER_NONE, HWTSTAMP_FILTER_PTP_V1_L4_EVENT,
    HWTSTAMP_FILTER_PTP_V2_EVENT, HWTSTAMP_FILTER_PTP_V2_L2_DELAY_REQ,
    HWTSTAMP_FILTER_PTP_V2_L4_SYNC, HWTSTAMP_TX_OFF, HWTSTAMP_TX_ON, HWTSTAMP_TX_ONESTEP_SYNC,
};
use narf_time::phc::{ClockRequest, PerOutRequest, PinDesc, PtpTime, PTP_PF_EXTTS, PTP_PF_PEROUT};

use crate::hw::{
    AqHw, AqResult, AqRxFilterL2, AqRxFilterL3l4, FwOp, FwOps, HwOp, HwOps, RegIo, AQ_HW_IRQ_MSIX,
    AQ_HW_PTP_AVAILABLE, AQ_HW_PTP_L2_ENABLE, AQ_HW_PTP_L4_ENABLE, AQ_NIC_PTP_DPATH_UP,
};
use crate::hw_atl::b0::HW_ATL_OPS_B0;
use crate::hw_atl2::hw::HW_ATL2_OPS;
use crate::nic::{AqNic, AqNicInner};
use crate::pci::{HW_ATL2_CAPS_AQC113, HW_ATL_B0_CAPS_AQC107};
use crate::ptp::*;
use crate::ring::{AqRing, AqRingParam};
use narf_lib::tcb_arena::TcbArc;

// ── Linux constants (gcc over the Linux headers) ────────────────────

/// `ATL_HW_CHIP_ANTIGUA` (`aq_hw.h`).
const CHIP_ANTIGUA: u32 = 0x0800_0000;
/// `hw_atl_utils_hw_chip_features` for a B1 MIF id: ATLANTIC | B1 |
/// MPI_AQ | RPF2 | TPO2 | MIPS.
const CHIP_B1: u32 = 0x0480_0017;
/// `HW_ATL_PCS_PTP_CLOCK_READ_ENABLE_ADR` / `_MSK`.
const PCS_PTP_READ_EN: u64 = 0x4628;
/// `HW_ATL_PCS_PTP_TS_VAL_ADDR(0, 1, 3, 4)`.
const PCS_TS: [u64; 4] = [0x4900, 0x4904, 0x490c, 0x4910];
/// `HW_ATL2_CLK0_CLOCK_CFG_ADR` / `HW_ATL2_CLK1_CLOCK_CFG_ADR`.
const CLK0_CFG: u64 = 0xca0;
const CLK1_CFG: u64 = 0xd50;
/// `HW_ATL2_CLK0_CLOCK_MODIF_CTRL_ADR`, `_MODIF_VAL_LSW_ADR`,
/// `_INC_CFG_ADR`, `_READ_CUR_NS_LSW_ADR` (MSW = LSW + 4).
const CLK0_MODIF_CTRL: u64 = 0xca4;
const CLK0_MODIF_VAL: u64 = 0xca8;
const CLK0_INC_CFG: u64 = 0xcb0;
const CLK0_READ_CUR: u64 = 0xcb8;
/// `HW_ATL2_CLK0_GPIO_EVENT_GEN_CFG_ADR`, `_GEN_TS_LSW_ADR`,
/// `_HIGH_TIME_LSW_ADR`, `_LOW_TIME_LSW_ADR`.
const CLK0_GPIO_GEN_CFG: u64 = 0xce8;
const CLK0_GPIO_GEN_TS: u64 = 0xce0;
const CLK0_GPIO_HIGH: u64 = 0xcf0;
const CLK0_GPIO_LOW: u64 = 0xcf8;
/// `HW_ATL2_GPIO_PIN_SPEC_MODE_ADR(3)`.
const GPIO3_SPEC_MODE: u64 = 0x36a4;
/// `HW_ATL2_TPB_HIGHEST_PRIO_TC_EN_ADR`.
const TPB_PRIO_TC_EN: u64 = 0x7180;
/// `HW_ATL_TX_DMA_DESC_BASE_ADDRLSW_ADR(8)` / `MSW`, `_TDM_DESCDHD_ADR(8)`,
/// `_TX_DMA_DESC_TAIL_PTR_ADR(8)`, and `HW_ATL2_TDM_DESCD_*_EN_ADR(8)`
/// (all three bits share `0x7e08`: WRB `0x40000`, TS `0x20000`, AVB
/// `0x10000`).
const TX8_BASE: u64 = 0x7e00;
const TX8_HEAD: u64 = 0x7e0c;
const TX8_TAIL: u64 = 0x7e10;
const TX8_DESCD: u64 = 0x7e08;
/// `HW_ATL_RX_DMA_DESC_BASE_ADDRLSW_ADR(8)`, `_TAIL_PTR_ADR(8)`,
/// `HW_ATL2_RPF_TIMESTAMP_REQ_DESCD_ADR(8)` (bits 17:16).
const RX8_BASE: u64 = 0x5c00;
const RX8_TAIL: u64 = 0x5c10;
const RX8_TS_REQ: u64 = 0x5c08;
/// `HW_ATL_RX_DMA_DESC_BASE_ADDRLSW_ADR(31)` / `MSW` / `_TAIL_PTR_ADR(31)`.
const RX31_BASE: u64 = 0x5ee0;
const RX31_BASE_MSW: u64 = 0x5ee4;
const RX31_TAIL: u64 = 0x5ef0;
/// `HW_ATL_ITR_IMSRLSW_ADR`.
const ITR_IMSR: u64 = 0x2060;
/// `HW_ATL_GLB_MDIO_IFACE_N_ADR(2/3/4)` and `HW_ATL_GLB_CPU_SEM_ADR(0)`.
const MDIO_IFACE2: u64 = 0x284;
const MDIO_IFACE3: u64 = 0x288;
const MDIO_IFACE4: u64 = 0x28c;
const SEM_MDIO: u64 = 0x3a0;
/// `HW_ATL_MIF_CMD` / `_ADDR` / `_VAL`.
const MIF_CMD: u64 = 0x200;
const MIF_ADDR: u64 = 0x208;
const MIF_VAL: u64 = 0x20c;
/// Where the fake firmware keeps its mailbox.
const FAKE_MBOX_ADDR: u32 = 0x0008_0000;

// ── fakes ───────────────────────────────────────────────────────────

/// A register file: unwritten registers read 0, except the firmware
/// semaphores (`0x3a0..0x3c0`), which read 1 (granted). A MIF command
/// (`MIF_CMD` bit 15) loads `MIF_VAL` from the fake firmware RAM at
/// `MIF_ADDR` and advances `MIF_ADDR` by 4 (the B1 completion signal).
struct Fake {
    regs: IrqSafeSpinLock<BTreeMap<u64, u32>>,
    log: IrqSafeSpinLock<Vec<(u64, u32)>>,
    mem: IrqSafeSpinLock<Vec<u32>>,
}

impl Fake {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            regs: IrqSafeSpinLock::new(BTreeMap::new()),
            log: IrqSafeSpinLock::new(Vec::new()),
            mem: IrqSafeSpinLock::new(alloc::vec![0; 96]),
        })
    }
    fn set(&self, off: u64, v: u32) {
        self.regs.lock().insert(off, v);
    }
    fn get(&self, off: u64) -> u32 {
        self.read32(off)
    }
    fn clear_log(&self) {
        self.log.lock().clear();
    }
    fn writes(&self) -> Vec<(u64, u32)> {
        self.log.lock().clone()
    }
    fn writes_to(&self, offs: &[u64]) -> Vec<(u64, u32)> {
        self.log
            .lock()
            .iter()
            .copied()
            .filter(|(a, _)| offs.contains(a))
            .collect()
    }
    fn logged(&self, off: u64, v: u32) -> bool {
        self.log.lock().iter().any(|&(a, x)| a == off && x == v)
    }
}

impl RegIo for Fake {
    fn read32(&self, off: u64) -> u32 {
        if let Some(v) = self.regs.lock().get(&off) {
            return *v;
        }
        if (0x3a0..0x3c0).contains(&off) {
            1
        } else {
            0
        }
    }
    fn write32(&self, off: u64, value: u32) {
        self.log.lock().push((off, value));
        if off == MIF_CMD && value & 0x8000 != 0 {
            let a = self.read32(MIF_ADDR);
            let i = (a.wrapping_sub(FAKE_MBOX_ADDR) / 4) as usize;
            let v = self.mem.lock().get(i).copied().unwrap_or(0);
            let mut r = self.regs.lock();
            r.insert(MIF_VAL, v);
            r.insert(MIF_ADDR, a.wrapping_add(4));
            r.insert(MIF_CMD, 0);
            return;
        }
        self.regs.lock().insert(off, value);
    }
}

/// What `aq_ptp.c` asked of the backend.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Call {
    /// `hw_filter_l3l4_set`: (cmd, location, ip_dst, ip_src, p_dst,
    /// p_src, is_ipv6).
    L3l4(u32, u8, [u32; 4], [u32; 4], u16, u16, u8),
    /// `hw_filter_l2_set` / `_clear`: (location, ethertype, queue).
    L2Set(u8, u16, i8),
    L2Clear(u8, u16, i8),
    /// `hw_gpio_pulse(index, clk_sel, start, period, hightime)`.
    Gpio(u32, u32, u64, u32, u32),
    /// `hw_extts_gpio_enable(index, channel, enable)`.
    Extts(u32, u32, bool),
}

fn l3l4(d: &AqRxFilterL3l4) -> Call {
    Call::L3l4(
        d.cmd, d.location, d.ip_dst, d.ip_src, d.p_dst, d.p_src, d.is_ipv6,
    )
}

/// An ops table that forwards to `inner`, records the filter / GPIO /
/// EXTTS calls (filters answer `Ok` without touching registers), and
/// returns scripted `hw_get_sync_ts` values first.
struct RecOps {
    inner: &'static dyn HwOps,
    calls: IrqSafeSpinLock<Vec<Call>>,
    sync_ts: IrqSafeSpinLock<Vec<u64>>,
}

impl RecOps {
    fn leak(inner: &'static dyn HwOps) -> &'static RecOps {
        Box::leak(Box::new(RecOps {
            inner,
            calls: IrqSafeSpinLock::new(Vec::new()),
            sync_ts: IrqSafeSpinLock::new(Vec::new()),
        }))
    }
    fn take(&self) -> Vec<Call> {
        core::mem::take(&mut *self.calls.lock())
    }
    fn script_sync(&self, v: &[u64]) {
        *self.sync_ts.lock() = v.to_vec();
    }
}

impl HwOps for RecOps {
    fn name(&self) -> &'static str {
        self.inner.name()
    }
    fn supports(&self, op: HwOp) -> bool {
        self.inner.supports(op)
    }
    fn hw_ring_tx_xmit(&self, hw: &mut AqHw, ring: &mut AqRing, frags: u32) -> AqResult {
        self.inner.hw_ring_tx_xmit(hw, ring, frags)
    }
    fn hw_ring_rx_receive(&self, hw: &mut AqHw, ring: &mut AqRing) -> AqResult {
        self.inner.hw_ring_rx_receive(hw, ring)
    }
    fn hw_ring_rx_fill(&self, hw: &mut AqHw, ring: &mut AqRing, sw_tail_old: u32) -> AqResult {
        self.inner.hw_ring_rx_fill(hw, ring, sw_tail_old)
    }
    fn hw_ring_tx_head_update(&self, hw: &mut AqHw, ring: &mut AqRing) -> AqResult {
        self.inner.hw_ring_tx_head_update(hw, ring)
    }
    fn hw_ring_tx_init(&self, hw: &mut AqHw, ring: &mut AqRing, p: &AqRingParam) -> AqResult {
        self.inner.hw_ring_tx_init(hw, ring, p)
    }
    fn hw_ring_tx_start(&self, hw: &mut AqHw, ring: &mut AqRing) -> AqResult {
        self.inner.hw_ring_tx_start(hw, ring)
    }
    fn hw_ring_tx_stop(&self, hw: &mut AqHw, ring: &mut AqRing) -> AqResult {
        self.inner.hw_ring_tx_stop(hw, ring)
    }
    fn hw_ring_rx_init(&self, hw: &mut AqHw, ring: &mut AqRing, p: &AqRingParam) -> AqResult {
        self.inner.hw_ring_rx_init(hw, ring, p)
    }
    fn hw_ring_rx_start(&self, hw: &mut AqHw, ring: &mut AqRing) -> AqResult {
        self.inner.hw_ring_rx_start(hw, ring)
    }
    fn hw_ring_rx_stop(&self, hw: &mut AqHw, ring: &mut AqRing) -> AqResult {
        self.inner.hw_ring_rx_stop(hw, ring)
    }
    fn hw_irq_enable(&self, hw: &mut AqHw, mask: u64) -> AqResult {
        self.inner.hw_irq_enable(hw, mask)
    }
    fn hw_filter_l3l4_set(&self, _hw: &mut AqHw, data: &AqRxFilterL3l4) -> AqResult {
        self.calls.lock().push(l3l4(data));
        Ok(())
    }
    fn hw_filter_l2_set(&self, _hw: &mut AqHw, d: &AqRxFilterL2) -> AqResult {
        self.calls
            .lock()
            .push(Call::L2Set(d.location, d.ethertype, d.queue));
        Ok(())
    }
    fn hw_filter_l2_clear(&self, _hw: &mut AqHw, d: &AqRxFilterL2) -> AqResult {
        self.calls
            .lock()
            .push(Call::L2Clear(d.location, d.ethertype, d.queue));
        Ok(())
    }
    fn hw_ring_hwts_rx_fill(&self, hw: &mut AqHw, ring: &mut AqRing) -> AqResult {
        self.inner.hw_ring_hwts_rx_fill(hw, ring)
    }
    fn hw_ring_hwts_rx_receive(&self, hw: &mut AqHw, ring: &mut AqRing) -> AqResult {
        self.inner.hw_ring_hwts_rx_receive(hw, ring)
    }
    fn hw_get_ptp_ts(&self, hw: &mut AqHw) -> u64 {
        self.inner.hw_get_ptp_ts(hw)
    }
    fn hw_adj_clock_freq(&self, hw: &mut AqHw, ppb: i32) -> AqResult {
        self.inner.hw_adj_clock_freq(hw, ppb)
    }
    fn hw_adj_sys_clock(&self, hw: &mut AqHw, delta: i64) -> AqResult {
        self.inner.hw_adj_sys_clock(hw, delta)
    }
    fn hw_set_sys_clock(&self, hw: &mut AqHw, time: u64, ts: u64) -> AqResult {
        self.inner.hw_set_sys_clock(hw, time, ts)
    }
    fn hw_ts_to_sys_clock(&self, hw: &mut AqHw, ts: u64) -> AqResult<u64> {
        self.inner.hw_ts_to_sys_clock(hw, ts)
    }
    fn hw_gpio_pulse(
        &self,
        hw: &mut AqHw,
        index: u32,
        clk_sel: u32,
        start: u64,
        period: u32,
        hightime: u32,
    ) -> AqResult {
        self.calls
            .lock()
            .push(Call::Gpio(index, clk_sel, start, period, hightime));
        self.inner
            .hw_gpio_pulse(hw, index, clk_sel, start, period, hightime)
    }
    fn hw_extts_gpio_enable(
        &self,
        hw: &mut AqHw,
        index: u32,
        channel: u32,
        enable: bool,
    ) -> AqResult {
        self.calls.lock().push(Call::Extts(index, channel, enable));
        self.inner.hw_extts_gpio_enable(hw, index, channel, enable)
    }
    fn enable_ptp(&self, hw: &mut AqHw, param: u32, enable: bool) {
        self.inner.enable_ptp(hw, param, enable)
    }
    fn hw_get_sync_ts(&self, hw: &mut AqHw) -> AqResult<u64> {
        let mut s = self.sync_ts.lock();
        if !s.is_empty() {
            return Ok(s.remove(0));
        }
        drop(s);
        self.inner.hw_get_sync_ts(hw)
    }
    fn rx_extract_ts(&self, hw: &mut AqHw, p: &[u8], timestamp: &mut u64) -> u16 {
        self.inner.rx_extract_ts(hw, p, timestamp)
    }
    fn extract_hwts(&self, hw: &mut AqHw, p: &[u8]) -> AqResult<u64> {
        self.inner.extract_hwts(hw, p)
    }
    fn hw_ring_tx_ptp_get_ts(&self, ring: &AqRing) -> u64 {
        self.inner.hw_ring_tx_ptp_get_ts(ring)
    }
    fn hw_tx_ptp_ring_init(&self, hw: &mut AqHw, ring: &mut AqRing) -> AqResult {
        self.inner.hw_tx_ptp_ring_init(hw, ring)
    }
    fn hw_rx_ptp_ring_init(&self, hw: &mut AqHw, ring: &mut AqRing) -> AqResult {
        self.inner.hw_rx_ptp_ring_init(hw, ring)
    }
    fn hw_get_clk_sel(&self, hw: &mut AqHw) -> u32 {
        self.inner.hw_get_clk_sel(hw)
    }
}

/// FW 3.x as far as PTP sees it: `enable_ptp`, `adjust_ptp` and
/// `send_fw_request`, recorded.
struct RecFw {
    reqs: IrqSafeSpinLock<Vec<Vec<u8>>>,
    adjust: IrqSafeSpinLock<Vec<u64>>,
    enable: IrqSafeSpinLock<Vec<bool>>,
}

impl RecFw {
    fn leak() -> &'static RecFw {
        Box::leak(Box::new(RecFw {
            reqs: IrqSafeSpinLock::new(Vec::new()),
            adjust: IrqSafeSpinLock::new(Vec::new()),
            enable: IrqSafeSpinLock::new(Vec::new()),
        }))
    }
    fn last_req(&self) -> Vec<u8> {
        self.reqs.lock().last().cloned().unwrap_or_default()
    }
}

impl FwOps for RecFw {
    fn name(&self) -> &'static str {
        "rec_fw_3x"
    }
    fn supports(&self, op: FwOp) -> bool {
        matches!(op, FwOp::EnablePtp | FwOp::AdjustPtp | FwOp::SendFwRequest)
    }
    fn send_fw_request(&self, _hw: &mut AqHw, fw_req: &[u8]) -> AqResult {
        self.reqs.lock().push(fw_req.to_vec());
        Ok(())
    }
    fn enable_ptp(&self, _hw: &mut AqHw, enable: bool) {
        self.enable.lock().push(enable);
    }
    fn adjust_ptp(&self, _hw: &mut AqHw, adj: u64) {
        self.adjust.lock().push(adj);
    }
}

/// Little-endian bytes of `words` (a `hw_fw_request_iface` prefix).
fn le_words(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_le_bytes()).collect()
}

/// The B1 mailbox a FW 3.x with PTP presents (offsets from gcc over
/// `struct hw_atl_utils_mbox`: `info.ptp_offset` at byte 100,
/// `info.caps_ex` at 276, `info.gpio_pin[3]` at 280): PHY PTP +
/// Sync1588 pin, GPIO0 = PTP0, GPIO2 = PTP1, and the offsets
/// in/eg 11/12 (100M), 21/22 (1G), 31/32 (2.5G), 41/42 (5G), 51/52 (10G).
fn preload_mbox(fake: &Fake, caps_ex: u32) {
    let mut m = fake.mem.lock();
    m[25] = (12 << 16) | 11;
    m[26] = (22 << 16) | 21;
    m[27] = (32 << 16) | 31;
    m[28] = (42 << 16) | 41;
    m[29] = (52 << 16) | 51;
    m[69] = caps_ex;
    m[70] = 8; // GPIO_PIN_FUNCTION_PTP0
    m[71] = 0;
    m[72] = 9; // GPIO_PIN_FUNCTION_PTP1
}
/// `BIT(CAPS_EX_PHY_PTP_EN) | BIT(CAPS_EX_PHY_CTRL_TS_PIN)` (16, 22).
const CAPS_PTP_AND_TS_PIN: u32 = (1 << 16) | (1 << 22);

fn b1_hw(fake: &Arc<Fake>, fw: &'static dyn FwOps) -> AqHw {
    let regs: Arc<dyn RegIo + Send + Sync> = fake.clone();
    let mut hw = AqHw::new(regs, &HW_ATL_B0_CAPS_AQC107);
    hw.chip_features = CHIP_B1;
    hw.fw_ops = Some(fw);
    hw.mbox_addr = FAKE_MBOX_ADDR;
    hw
}

fn a2_hw(fake: &Arc<Fake>) -> AqHw {
    let regs: Arc<dyn RegIo + Send + Sync> = fake.clone();
    let mut hw = AqHw::new(regs, &HW_ATL2_CAPS_AQC113);
    hw.chip_features = CHIP_ANTIGUA;
    hw
}

/// `aq_nic_cfg_start` defaults (one CPU, MSI-X, not wired) with
/// 16-descriptor rings: one vector → 8 TCs → PTP rings at 8.
fn cfg(nic: &mut AqNicInner) {
    nic.aq_nic_cfg_start(AQ_HW_IRQ_MSIX, 1, (0xFFFF, 0, 0), false);
    nic.hw.cfg.rxds = 16;
    nic.hw.cfg.txds = 16;
}

fn b1_inner(fake: &Arc<Fake>, ops: &'static dyn HwOps, fw: &'static dyn FwOps) -> AqNicInner {
    let mut nic = AqNicInner::new(b1_hw(fake, fw), ops, 2);
    cfg(&mut nic);
    nic
}

fn a2_inner(fake: &Arc<Fake>, ops: &'static dyn HwOps) -> AqNicInner {
    let mut nic = AqNicInner::new(a2_hw(fake), ops, 2);
    cfg(&mut nic);
    nic
}

/// A bare `aq_ptp_s` with the given pins, for the callback smokes.
fn manual_ptp(a1: bool, n_per_out: u32, n_ext_ts: u32) -> Box<AqPtp> {
    Box::new(AqPtp {
        a1_ptp: a1,
        a2_ptp: !a1,
        ptp_info: AqPtpClockInfo {
            n_ext_ts,
            n_per_out,
            n_pins: n_per_out + n_ext_ts,
            pps: false,
            pin_config: Vec::new(),
        },
        ..AqPtp::default()
    })
}

fn ptp(nic: &mut AqNicInner) -> &mut AqPtp {
    nic.aq_ptp.as_mut().expect("aq_ptp")
}

// ── 1. clock register conversations ─────────────────────────────────

/// `hw_atl_b0_adj_params_get` + `hw_atl_b0_mac_adj_param_calc` for
/// `ppb`: (ns_mac, fns_mac, ns_phy, fns_phy, mac_ns_adj, mac_fns_adj),
/// printed by the Linux bodies.
const B0_ADJ_FREQ: [(i32, [u32; 6]); 6] = [
    (0, [3, 0x3333_3333, 6, 0x4000_0000, 3, 0xffff_ffff]),
    (1000, [3, 0x3333_68e3, 6, 0x4000_68db, 2, 0x76c8_e9ea]),
    (-1000, [3, 0x3332_fd83, 6, 0x3fff_9724, 3, 0x7ced_5bb8]),
    (12_345_678, [3, 0x3d50_46bb, 6, 0x53c0_ca28, 8, 0xe74c_2e27]),
    (-999_999, [3, 0x3261_7c28, 6, 0x3e66_6680, 7, 0x096b_b998]),
    (
        999_999_999,
        [6, 0x6666_6655, 0xc, 0x7fff_ffe1, 0xc, 0x8312_6e86],
    ),
];

/// `hw_atl2_adj_clock_freq` for the same ppb: the `CLOCK_INC_CFG` word
/// `(nsi & 0xff) | (nsi_frac & 0xffffff00)`.
const A2_INC_CFG: [(i32, u32); 6] = [
    (0, 0x6666_6606),
    (1000, 0x6666_d106),
    (-1000, 0x6665_fb06),
    (12_345_678, 0x7aa0_8d06),
    (-999_999, 0x64c2_f806),
    (999_999_999, 0xcccc_cc0c),
];

fn b0_adj_freq_req(words: &[u32; 6]) -> Vec<u8> {
    let mut w = alloc::vec![0x12u32]; // HW_AQ_FW_REQUEST_PTP_ADJ_FREQ
    w.extend_from_slice(words);
    le_words(&w)
}

fn smoke_aqc1xx_ptp_b0_clock_conversation() -> TestResult {
    let fake = Fake::new();
    let fw = RecFw::leak();
    let mut nic = b1_inner(&fake, &HW_ATL_OPS_B0, fw);

    // gettime: latch (read-enable bit 4 set, then cleared), seconds =
    // words 0 + 1 << 16, ns = words 3 + 4 << 16, low 16 bits each, plus
    // the offset: 371661 s + 999987318 ns − 5000.
    fake.set(PCS_TS[0], 0x1234_ABCD);
    fake.set(PCS_TS[1], 0xFFFF_0005);
    fake.set(PCS_TS[2], 0x0000_9876);
    fake.set(PCS_TS[3], 0x0000_3B9A);
    nic.hw.ptp_clk_offset = -5000;
    fake.clear_log();
    kt_assert_eq!(aq_ptp_gettime(&mut nic), 371_661_999_982_318u64);
    kt_assert_eq!(
        fake.writes_to(&[PCS_PTP_READ_EN]),
        alloc::vec![(PCS_PTP_READ_EN, 0x10), (PCS_PTP_READ_EN, 0)]
    );

    // adjtime: offset += delta, the new offset goes to fw adjust_ptp.
    kt_assert!(aq_ptp_adjtime(&mut nic, 12_345).is_ok());
    kt_assert_eq!(nic.hw.ptp_clk_offset, 7_345);
    kt_assert_eq!(fw.adjust.lock().last().copied(), Some(7_345u64));

    // settime: the offset that maps the counter onto the new time.
    kt_assert!(aq_ptp_settime(&mut nic, 1_000_000_000_000).is_ok());
    kt_assert_eq!(
        nic.hw.ptp_clk_offset,
        1_000_000_000_000i64 - 371_661_999_987_318
    );
    kt_assert_eq!(aq_ptp_gettime(&mut nic), 1_000_000_000_000u64);

    // adj_clock_freq: HW_AQ_FW_REQUEST_PTP_ADJ_FREQ, msg_id + 24 bytes.
    for (ppb, words) in B0_ADJ_FREQ.iter() {
        kt_assert!(HW_ATL_OPS_B0.hw_adj_clock_freq(&mut nic.hw, *ppb).is_ok());
        kt_assert_eq!(fw.last_req(), b0_adj_freq_req(words));
    }
    // adjfine: scaled_ppm_to_ppb(65536) = 1000, (-65536) = -1000.
    kt_assert!(aq_ptp_adjfine(&mut nic, 65_536).is_ok());
    kt_assert_eq!(fw.last_req(), b0_adj_freq_req(&B0_ADJ_FREQ[1].1));
    kt_assert!(aq_ptp_adjfine(&mut nic, -65_536).is_ok());
    kt_assert_eq!(fw.last_req(), b0_adj_freq_req(&B0_ADJ_FREQ[2].1));
    kt_assert_eq!(narf_time::phc::scaled_ppm_to_ppb(819_200), 12_500);

    // ts_to_sys_clock / set_sys_clock.
    nic.hw.ptp_clk_offset = 100;
    kt_assert_eq!(HW_ATL_OPS_B0.hw_ts_to_sys_clock(&mut nic.hw, 900), Ok(1000));
    kt_assert!(HW_ATL_OPS_B0
        .hw_set_sys_clock(&mut nic.hw, 5_000, 900)
        .is_ok());
    kt_assert_eq!(nic.hw.ptp_clk_offset, 4_100);
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc1xx_ptp_b0_clock_conversation);

fn smoke_aqc1xx_ptp_a2_clock_conversation() -> TestResult {
    let fake = Fake::new();
    let mut nic = a2_inner(&fake, &HW_ATL2_OPS);
    let ops: &dyn HwOps = &HW_ATL2_OPS;

    // Before a clock is selected: ENODEV, time 0, clk_sel -1 as u32.
    kt_assert_eq!(nic.hw.clk_select, -1);
    kt_assert_eq!(
        ops.hw_adj_sys_clock(&mut nic.hw, 1),
        Err(crate::hw::NicError::NoDevice)
    );
    kt_assert_eq!(
        ops.hw_adj_clock_freq(&mut nic.hw, 0),
        Err(crate::hw::NicError::NoDevice)
    );
    kt_assert_eq!(ops.hw_get_ptp_ts(&mut nic.hw), 0);
    kt_assert_eq!(ops.hw_get_clk_sel(&mut nic.hw), 0xffff_ffff);

    // hw_atl2_enable_ptp(0, 1): reset TSG0, gate TSG1 then TSG0 on,
    // nominal increment, PTP TC highest priority on.
    fake.clear_log();
    ops.enable_ptp(&mut nic.hw, 0, true);
    kt_assert_eq!(
        fake.writes(),
        alloc::vec![
            (CLK0_CFG, 0x1),
            (CLK0_CFG, 0x0),
            (CLK1_CFG, 0x2),
            (CLK0_CFG, 0x2),
            (CLK0_INC_CFG, 0x6666_6606),
            (CLK0_MODIF_CTRL, 0x8),
            (TPB_PRIO_TC_EN, 0x100),
        ]
    );
    kt_assert_eq!(nic.hw.clk_select, 0);
    kt_assert_eq!(ops.hw_get_clk_sel(&mut nic.hw), 0);

    // adjfine path: the increment word for each ppb.
    for (ppb, word) in A2_INC_CFG.iter() {
        fake.clear_log();
        kt_assert!(ops.hw_adj_clock_freq(&mut nic.hw, *ppb).is_ok());
        kt_assert_eq!(
            fake.writes(),
            alloc::vec![(CLK0_INC_CFG, *word), (CLK0_MODIF_CTRL, 0x8)]
        );
    }

    // adjtime: modif value (64-bit, lo then hi) + ADD (4) / SUBTRACT (2).
    fake.clear_log();
    kt_assert!(ops.hw_adj_sys_clock(&mut nic.hw, 5_000).is_ok());
    kt_assert!(ops.hw_adj_sys_clock(&mut nic.hw, -7_000).is_ok());
    kt_assert_eq!(
        fake.writes(),
        alloc::vec![
            (CLK0_MODIF_VAL, 5_000),
            (CLK0_MODIF_VAL + 4, 0),
            (CLK0_MODIF_CTRL, 0x4),
            (CLK0_MODIF_VAL, 7_000),
            (CLK0_MODIF_VAL + 4, 0),
            (CLK0_MODIF_CTRL, 0x2),
        ]
    );

    // gettime: READ_CUR_NS lo/hi.
    fake.set(CLK0_READ_CUR, 0x89AB_CDEF);
    fake.set(CLK0_READ_CUR + 4, 0x12);
    kt_assert_eq!(aq_ptp_gettime(&mut nic), 0x12_89AB_CDEFu64);

    // hw_atl2_enable_ptp(0, 0): no increment load, priority off.
    fake.clear_log();
    ops.enable_ptp(&mut nic.hw, 0, false);
    kt_assert_eq!(
        fake.writes(),
        alloc::vec![
            (CLK0_CFG, 0x3),
            (CLK0_CFG, 0x2),
            (CLK1_CFG, 0x0),
            (CLK0_CFG, 0x0),
            (TPB_PRIO_TC_EN, 0x0),
        ]
    );
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc1xx_ptp_a2_clock_conversation);

// ── 2. GPIO pulse / periodic output ─────────────────────────────────

fn smoke_aqc1xx_ptp_gpio_pulse_programming() -> TestResult {
    // B0: HW_AQ_FW_REQUEST_PTP_GPIO_CTRL (0x11) + {index, period, start}.
    let fake = Fake::new();
    let fw = RecFw::leak();
    let mut b0 = b1_inner(&fake, &HW_ATL_OPS_B0, fw);
    kt_assert!(HW_ATL_OPS_B0
        .hw_gpio_pulse(
            &mut b0.hw,
            1,
            0,
            0x1122_3344_5566_7788,
            1_000_000_000,
            100_000
        )
        .is_ok());
    kt_assert_eq!(
        fw.last_req(),
        le_words(&[0x11, 1, 1_000_000_000, 0x5566_7788, 0x1122_3344])
    );

    // A2: GPIO 1/3 only; event-output mode for TSG0 (2 << 2), pulse
    // start / high / low (period - high) and the generator enable
    // (SET_ON_TIME << 1 | GEN_OUTPUT_EN | OUTPUT_EN = 0xf).
    let fake2 = Fake::new();
    let mut a2 = a2_inner(&fake2, &HW_ATL2_OPS);
    let ops: &dyn HwOps = &HW_ATL2_OPS;
    kt_assert_eq!(
        ops.hw_gpio_pulse(&mut a2.hw, 2, 0, 1, 1, 1),
        Err(crate::hw::NicError::Invalid)
    );
    fake2.clear_log();
    kt_assert!(ops
        .hw_gpio_pulse(&mut a2.hw, 3, 0, 5_000_000_000, 1_000_000_000, 100_000)
        .is_ok());
    kt_assert_eq!(
        fake2.writes(),
        alloc::vec![
            (GPIO3_SPEC_MODE, 0x8),
            (CLK0_GPIO_GEN_TS, (5_000_000_000u64 & 0xffff_ffff) as u32),
            (CLK0_GPIO_GEN_TS + 4, (5_000_000_000u64 >> 32) as u32),
            (CLK0_GPIO_HIGH, 100_000),
            (CLK0_GPIO_HIGH + 4, 0),
            (CLK0_GPIO_LOW, 999_900_000),
            (CLK0_GPIO_LOW + 4, 0),
            (CLK0_GPIO_GEN_CFG, 0xf),
        ]
    );
    // start 0: plain GPIO mode (3 << 2), generator off.
    fake2.clear_log();
    kt_assert!(ops.hw_gpio_pulse(&mut a2.hw, 3, 0, 0, 0, 100_000).is_ok());
    kt_assert_eq!(
        fake2.writes(),
        alloc::vec![(GPIO3_SPEC_MODE, 0xc), (CLK0_GPIO_GEN_CFG, 0x0)]
    );

    // aq_ptp_perout_pin_configure / aq_ptp_pps_pin_configure on B0.
    let rec = RecOps::leak(&HW_ATL_OPS_B0);
    let fake3 = Fake::new();
    let mut nic = b1_inner(&fake3, rec, RecFw::leak());
    nic.aq_ptp = Some(manual_ptp(true, 1, 0));
    let perout = |index, start: PtpTime, period: PtpTime| {
        ClockRequest::PerOut(PerOutRequest {
            index,
            flags: 0,
            start,
            period,
            on: PtpTime::default(),
        })
    };
    let t = |sec, nsec| PtpTime { sec, nsec };
    kt_assert_eq!(
        aq_ptp_gpio_feature_enable(&mut nic, &perout(1, t(0, 0), t(1, 0)), true),
        Err(22)
    );
    kt_assert_eq!(
        aq_ptp_gpio_feature_enable(&mut nic, &perout(0, t(0, 0), t(5, 0)), true),
        Err(34)
    );
    kt_assert_eq!(
        aq_ptp_gpio_feature_enable(&mut nic, &perout(0, t(0, 0), t(-1, 0)), true),
        Err(34)
    );
    // 4.999999999 s does not fit the 32-bit period register.
    kt_assert_eq!(
        aq_ptp_gpio_feature_enable(&mut nic, &perout(0, t(0, 0), t(4, 999_999_999)), true),
        Err(34)
    );
    // Non-normalised nsec / negative start must not wrap silently.
    kt_assert_eq!(
        aq_ptp_gpio_feature_enable(&mut nic, &perout(0, t(0, 0), t(1, 1_000_000_000)), true),
        Err(34)
    );
    kt_assert_eq!(
        aq_ptp_gpio_feature_enable(&mut nic, &perout(0, t(-5, 0), t(1, 0)), true),
        Err(34)
    );
    kt_assert!(rec.take().is_empty());
    kt_assert!(aq_ptp_gpio_feature_enable(&mut nic, &perout(0, t(100, 5), t(1, 0)), true).is_ok());
    kt_assert!(aq_ptp_gpio_feature_enable(&mut nic, &perout(0, t(100, 5), t(1, 0)), false).is_ok());
    kt_assert_eq!(
        rec.take(),
        alloc::vec![
            Call::Gpio(0, 0, 100_000_000_005, 1_000_000_000, 100_000),
            Call::Gpio(0, 0, 0, 0, 100_000),
        ]
    );
    // PPS: the next full second, or the one after within 10 ms of it.
    for (now, start) in [
        (5_000_000_123u64, 6_000_000_000u64),
        (7_990_000_001, 9_000_000_000),
        (7_990_000_000, 8_000_000_000),
    ] {
        let (sec, ns) = (now / 1_000_000_000, now % 1_000_000_000);
        fake3.set(PCS_TS[0], (sec & 0xffff) as u32);
        fake3.set(PCS_TS[1], (sec >> 16) as u32);
        fake3.set(PCS_TS[2], (ns & 0xffff) as u32);
        fake3.set(PCS_TS[3], (ns >> 16) as u32);
        nic.hw.ptp_clk_offset = 0;
        kt_assert!(aq_ptp_gpio_feature_enable(&mut nic, &ClockRequest::Pps, true).is_ok());
        kt_assert_eq!(
            rec.take(),
            alloc::vec![Call::Gpio(0, 0, start, 1_000_000_000, 100_000)]
        );
    }
    kt_assert!(aq_ptp_gpio_feature_enable(&mut nic, &ClockRequest::Pps, false).is_ok());
    kt_assert_eq!(rec.take(), alloc::vec![Call::Gpio(0, 0, 0, 0, 100_000)]);
    // No PEROUT channel: PPS is -EINVAL too.
    ptp(&mut nic).ptp_info.n_per_out = 0;
    kt_assert_eq!(
        aq_ptp_gpio_feature_enable(&mut nic, &ClockRequest::Pps, true),
        Err(22)
    );
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/aqc113",
    smoke_aqc1xx_ptp_gpio_pulse_programming
);

// ── 3. EXTTS enable + the Sync1588 poll ─────────────────────────────

fn smoke_aqc1xx_ptp_extts_enable_and_sync_poll() -> TestResult {
    let fake = Fake::new();
    let rec = RecOps::leak(&HW_ATL_OPS_B0);
    let mut nic = b1_inner(&fake, rec, RecFw::leak());
    nic.aq_ptp = Some(manual_ptp(true, 0, 1));
    nic.hw.ptp_clk_offset = 1_000;
    let extts = |index| ClockRequest::ExtTs { index, flags: 1 };

    kt_assert_eq!(
        aq_ptp_gpio_feature_enable(&mut nic, &extts(1), true),
        Err(22)
    );
    let gen0 = ptp(&mut nic).poll_sync.gen;
    kt_assert!(aq_ptp_gpio_feature_enable(&mut nic, &extts(0), true).is_ok());
    kt_assert_eq!(rec.take(), alloc::vec![Call::Extts(0, 0, true)]);
    {
        let p = ptp(&mut nic);
        kt_assert!(p.extts_pin_enabled);
        kt_assert_eq!(p.poll_timeout_ms, 15);
        // cancel_delayed_work_sync + schedule_delayed_work.
        kt_assert_eq!(p.poll_sync.gen, gen0.wrapping_add(1));
        kt_assert!(p.poll_sync.pending);
    }

    // A new latch read twice the same: one EXTTS event at
    // ptp_clk_offset + ts (hw_ts_to_sys_clock), index n_pins - 1.
    rec.script_sync(&[777, 777]);
    kt_assert!(aq_ptp_poll_sync_work_cb(&mut nic));
    kt_assert_eq!(
        core::mem::take(&mut ptp(&mut nic).clock_events),
        alloc::vec![narf_time::phc::ClockEvent::ExtTs {
            index: 0,
            timestamp_ns: 1_777
        }]
    );
    kt_assert_eq!(ptp(&mut nic).last_sync1588_ts, 777);
    // Unchanged latch: nothing.
    rec.script_sync(&[777]);
    kt_assert!(aq_ptp_poll_sync_work_cb(&mut nic));
    kt_assert!(ptp(&mut nic).clock_events.is_empty());
    // Three disagreeing reads: "Unable to get correct GPIO TS", ts 0.
    rec.script_sync(&[5, 6, 7]);
    kt_assert!(aq_ptp_poll_sync_work_cb(&mut nic));
    kt_assert_eq!(
        core::mem::take(&mut ptp(&mut nic).clock_events),
        alloc::vec![narf_time::phc::ClockEvent::ExtTs {
            index: 0,
            timestamp_ns: 1_000
        }]
    );
    kt_assert_eq!(ptp(&mut nic).last_sync1588_ts, 0);
    // Second read differs, third agrees with it.
    rec.script_sync(&[5, 9, 9]);
    kt_assert!(aq_ptp_poll_sync_work_cb(&mut nic));
    kt_assert_eq!(ptp(&mut nic).last_sync1588_ts, 9);
    ptp(&mut nic).clock_events.clear();

    // Link down cancels the work; link up re-arms it with a fresh
    // latch (aq_ptp_start_work).
    nic.hw.aq_link_status.mbps = 0;
    kt_assert!(aq_ptp_link_change(&mut nic).is_ok());
    kt_assert!(!ptp(&mut nic).poll_sync.pending);
    nic.hw.aq_link_status.mbps = 1000;
    rec.script_sync(&[4_242]);
    kt_assert!(aq_ptp_link_change(&mut nic).is_ok());
    kt_assert!(ptp(&mut nic).poll_sync.pending);
    kt_assert_eq!(ptp(&mut nic).last_sync1588_ts, 4_242);

    // Off: the pin is gated and the work stops re-arming.
    kt_assert!(aq_ptp_gpio_feature_enable(&mut nic, &extts(0), false).is_ok());
    kt_assert_eq!(rec.take(), alloc::vec![Call::Extts(0, 0, false)]);
    rec.script_sync(&[4_242]);
    kt_assert!(!aq_ptp_poll_sync_work_cb(&mut nic));

    // Antigua has no hw_extts_gpio_enable: nothing is called.
    let fake2 = Fake::new();
    let rec2 = RecOps::leak(&HW_ATL2_OPS);
    let mut a2 = a2_inner(&fake2, rec2);
    a2.aq_ptp = Some(manual_ptp(false, 0, 1));
    kt_assert!(aq_ptp_gpio_feature_enable(&mut a2, &extts(0), true).is_ok());
    kt_assert!(rec2.take().is_empty());
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/aqc113",
    smoke_aqc1xx_ptp_extts_enable_and_sync_poll
);

/// `hw_atl_b0_extts_gpio_enable` → `aq_phy_write_reg(MDIO_MMD_PCS,
/// 0xc611, 0x71 / 0)`: the MDIO interface writes Linux `aq_mdio_write_word`
/// makes for PHY 0 (`phy_addr = 0 << 5 | 3`): address 0xc611 (iface 4),
/// address command `EXECUTE | 3 << 12 | 3` (iface 2), data (iface 3),
/// write command `EXECUTE | 2 << 12 | 3`, then the MDIO semaphore
/// release. Needs lane fw's `aq_mdio_write_word` (aq_phy.c).
fn smoke_aqc1xx_ptp_b0_extts_mdio() -> TestResult {
    let fake = Fake::new();
    let mut hw = b1_hw(&fake, RecFw::leak());
    hw.phy_id = 0;
    let watch = [MDIO_IFACE2, MDIO_IFACE3, MDIO_IFACE4, SEM_MDIO];
    for (enable, data) in [(true, 0x71u32), (false, 0)] {
        fake.clear_log();
        kt_assert!(HW_ATL_OPS_B0
            .hw_extts_gpio_enable(&mut hw, 0, 0, enable)
            .is_ok());
        kt_assert_eq!(
            fake.writes_to(&watch),
            alloc::vec![
                (MDIO_IFACE4, 0xc611),
                (MDIO_IFACE2, 0xb003),
                (MDIO_IFACE3, data),
                (MDIO_IFACE2, 0xa003),
                (SEM_MDIO, 1),
            ]
        );
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc1xx_ptp_b0_extts_mdio);

// ── 4. hwtstamp: filter coercion, reserved filter images, ts_info ───

/// `aq_set_data_fl3l4` images for the A1 PTP filter (UDPv4 → 319,
/// queue 8, location 7) and the A2 multicast set (queue 16, locations
/// 7..4), printed by Linux's code.
fn a1_udp_image() -> Call {
    Call::L3l4(0x8681_0801, 7, [0; 4], [0; 4], 319, 0, 0)
}
fn a2_udp_images() -> Vec<Call> {
    alloc::vec![
        Call::L3l4(0x9681_1001, 7, [0xe000_0181, 0, 0, 0], [0; 4], 319, 0, 0),
        Call::L3l4(0xd681_1001, 6, [0xff02_0000, 0, 0, 0x6b], [0; 4], 319, 0, 1),
        Call::L3l4(
            0xd681_1001,
            5,
            [0xff0e_0000, 0, 0, 0x181],
            [0; 4],
            319,
            0,
            1
        ),
        Call::L3l4(0x9681_1001, 4, [0xe000_006b, 0, 0, 0], [0; 4], 319, 0, 0),
    ]
}
/// `aq_nic_reserve_filter`: ethertype 31 - 16 - 0 = 15; L3/L4
/// (39 - 32) - n = 7, 6, 5, 4.
fn set_reserved_locations(p: &mut AqPtp) {
    p.eth_type_filter.location = 15;
    for (i, f) in p.udp_filter.iter_mut().enumerate() {
        f.location = 7 - i as u8;
    }
}

fn smoke_aqc1xx_ptp_hwtstamp_filters() -> TestResult {
    // A1: clear the four, program UDPv4 → 319 and ETH_P_1588 → queue 8.
    let fake = Fake::new();
    let rec = RecOps::leak(&HW_ATL_OPS_B0);
    let mut nic = b1_inner(&fake, rec, RecFw::leak());
    nic.aq_ptp = Some(manual_ptp(true, 0, 0));
    set_reserved_locations(ptp(&mut nic));
    let cleared = |locs: [u8; 4]| -> Vec<Call> {
        locs.iter()
            .map(|&l| Call::L3l4(0, l, [0; 4], [0; 4], 0, 0, 0))
            .collect()
    };
    kt_assert!(aq_ptp_dpath_enable(&mut nic, AQ_HW_PTP_L4_ENABLE | AQ_HW_PTP_L2_ENABLE, 8).is_ok());
    let mut want = cleared([7, 6, 5, 4]);
    want.push(a1_udp_image());
    want.push(Call::L2Set(15, 0x88F7, 8));
    kt_assert_eq!(rec.take(), want);
    // Disable: the enable bit drops from the programmed image, the
    // ethertype filter is cleared.
    kt_assert!(aq_ptp_dpath_enable(&mut nic, 0, 8).is_ok());
    let mut want = alloc::vec![Call::L3l4(0x0681_0801, 7, [0; 4], [0; 4], 319, 0, 0)];
    for l in [6u8, 5, 4] {
        want.push(Call::L3l4(0, l, [0; 4], [0; 4], 0, 0, 0));
    }
    want.push(Call::L2Clear(15, 0x88F7, 8));
    kt_assert_eq!(rec.take(), want);
    // L2 only: no UDP filter is programmed.
    kt_assert!(aq_ptp_dpath_enable(&mut nic, AQ_HW_PTP_L2_ENABLE, 8).is_ok());
    let calls = rec.take();
    kt_assert_eq!(calls.len(), 5);
    kt_assert_eq!(calls[4], Call::L2Set(15, 0x88F7, 8));

    // A2: the four multicast groups to queue 16.
    let fake2 = Fake::new();
    let rec2 = RecOps::leak(&HW_ATL2_OPS);
    let mut a2 = a2_inner(&fake2, rec2);
    a2.aq_ptp = Some(manual_ptp(false, 0, 0));
    set_reserved_locations(ptp(&mut a2));
    kt_assert!(aq_ptp_dpath_enable(&mut a2, AQ_HW_PTP_L4_ENABLE | AQ_HW_PTP_L2_ENABLE, 16).is_ok());
    let mut want = cleared([7, 6, 5, 4]);
    want.extend(a2_udp_images());
    want.push(Call::L2Set(15, 0x88F7, 16));
    kt_assert_eq!(rec2.take(), want);

    // aq_ndev_hwtstamp_set / _get and aq_ethtool_get_ts_info on an
    // Antigua NIC, through the NicControl surface (SIOC[GS]HWTSTAMP,
    // ETHTOOL_GET_TS_INFO).
    let fake3 = Fake::new();
    let rec3 = RecOps::leak(&HW_ATL2_OPS);
    let board = crate::pci::aq_pci_probe_get_hw_by_id(0x1D6A, 0x04C0, 0).expect("AQC113");
    let anic = TcbArc::new(AqNic::new(board, a2_hw(&fake3), None, 2));
    anic.disable_timer_tasks();
    let ctl = crate::netdev::AqNetIf { nic: anic.clone() };
    let req = |tx_type, rx_filter| HwTstampConfig {
        flags: 0,
        tx_type,
        rx_filter,
    };
    kt_assert_eq!(
        ctl.hwtstamp_set(req(HWTSTAMP_TX_ON, HWTSTAMP_FILTER_NONE)),
        Err(95)
    );
    kt_assert_eq!(ctl.hwtstamp_get(), Err(95));
    kt_assert_eq!(ctl.timestamp_info(), (0x1a, 0, 0));
    kt_assert_eq!(ctl.clock_index(), -1);
    {
        let mut g = anic.lock();
        g.aq_hw_ops = rec3;
        cfg(&mut g);
        let mut p = manual_ptp(false, 0, 0);
        set_reserved_locations(&mut p);
        p.ptp_clock = Some(7);
        p.owner = TcbArc::downgrade(&anic);
        g.aq_ptp = Some(p);
    }
    // PTPv2 L4 SYNC → V2_EVENT; the datapath goes up (filters
    // programmed to the PTP RX ring, 0 here: none allocated).
    kt_assert_eq!(
        ctl.hwtstamp_set(req(HWTSTAMP_TX_ON, HWTSTAMP_FILTER_PTP_V2_L4_SYNC)),
        Ok(req(HWTSTAMP_TX_ON, HWTSTAMP_FILTER_PTP_V2_EVENT))
    );
    kt_assert!(anic.flags_test(AQ_NIC_PTP_DPATH_UP));
    kt_assert_eq!(rec3.take().len(), 9);
    // L2 DELAY_REQ coerces to the same filter: nothing reprogrammed.
    kt_assert_eq!(
        ctl.hwtstamp_set(req(HWTSTAMP_TX_OFF, HWTSTAMP_FILTER_PTP_V2_L2_DELAY_REQ)),
        Ok(req(HWTSTAMP_TX_OFF, HWTSTAMP_FILTER_PTP_V2_EVENT))
    );
    kt_assert!(rec3.take().is_empty());
    // -ERANGE: V1 / ALL filters, one-step TX.
    for bad in [
        req(HWTSTAMP_TX_OFF, HWTSTAMP_FILTER_PTP_V1_L4_EVENT),
        req(HWTSTAMP_TX_OFF, HWTSTAMP_FILTER_ALL),
        req(HWTSTAMP_TX_ONESTEP_SYNC, HWTSTAMP_FILTER_NONE),
    ] {
        kt_assert_eq!(ctl.hwtstamp_set(bad), Err(34));
    }
    // NONE: filters cleared, datapath down.
    kt_assert_eq!(
        ctl.hwtstamp_set(req(HWTSTAMP_TX_OFF, HWTSTAMP_FILTER_NONE)),
        Ok(req(HWTSTAMP_TX_OFF, HWTSTAMP_FILTER_NONE))
    );
    kt_assert!(!anic.flags_test(AQ_NIC_PTP_DPATH_UP));
    let calls = rec3.take();
    kt_assert_eq!(calls.len(), 5);
    kt_assert_eq!(calls[4], Call::L2Clear(15, 0x88F7, 0));
    kt_assert_eq!(
        ctl.hwtstamp_get(),
        Ok(req(HWTSTAMP_TX_OFF, HWTSTAMP_FILTER_NONE))
    );
    // get_ts_info with PTP: TX/RX/RAW hardware + software, TX OFF|ON,
    // NONE | V2_L4_EVENT | V2_L2_EVENT | V2_EVENT, the PHC index.
    kt_assert_eq!(ctl.timestamp_info(), (0x5f, 0x3, 0x1241));
    kt_assert_eq!(ctl.clock_index(), 7);
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc1xx_ptp_hwtstamp_filters);

// ── 5. init + PTP ring init words ───────────────────────────────────

fn smoke_aqc1xx_ptp_a2_init_and_rings() -> TestResult {
    let fake = Fake::new();
    let mut nic = a2_inner(&fake, &HW_ATL2_OPS);
    kt_assert!(aq_ptp_init(&mut nic, 1, narf_lib::tcb_arena::TcbWeak::new()).is_ok());
    let Some(index) = nic.aq_ptp.as_ref().and_then(|p| p.ptp_clock) else {
        return TestResult::Fail("A2 PTP not initialised");
    };
    {
        let p = ptp(&mut nic);
        kt_assert!(p.a2_ptp && !p.a1_ptp);
        kt_assert_eq!(p.ptp_info.n_pins, 0);
        kt_assert_eq!(p.eth_type_filter.location, 15);
        kt_assert_eq!(
            [
                p.udp_filter[0].location,
                p.udp_filter[1].location,
                p.udp_filter[2].location,
                p.udp_filter[3].location
            ],
            [7, 6, 5, 4]
        );
    }
    kt_assert!(nic.hw.flags_test(AQ_HW_PTP_AVAILABLE));
    kt_assert_eq!(nic.hw.clk_select, 0);
    kt_assert_eq!(nic.aq_hw_rx_fltrs.fet_reserved_count, 1);
    kt_assert_eq!(nic.aq_hw_rx_fltrs.fl3l4.reserved_count, 4);
    let caps = narf_time::phc::caps(index).expect("phc registered");
    kt_assert_eq!(caps.max_adj, 999_999_999);
    kt_assert_eq!(caps.n_pins, 0);
    // HW_ATL2_PTP_OFFSET_{EGRESS,INGRESS}_* (hw_atl2_internal.h).
    aq_ptp_tm_offset_set(&mut nic, 1000);
    kt_assert_eq!(
        (ptp(&mut nic).offset_egress, ptp(&mut nic).offset_ingress),
        (105, 510)
    );
    aq_ptp_tm_offset_set(&mut nic, 10000);
    kt_assert_eq!(
        (ptp(&mut nic).offset_egress, ptp(&mut nic).offset_ingress),
        (203, 997)
    );
    aq_ptp_tm_offset_set(&mut nic, 10);
    kt_assert_eq!(
        (ptp(&mut nic).offset_egress, ptp(&mut nic).offset_ingress),
        (0, 0)
    );

    kt_assert!(aq_ptp_ring_alloc(&mut nic).is_ok());
    fake.clear_log();
    kt_assert!(aq_ptp_ring_init(&mut nic).is_ok());
    let (tx_pa, rx_pa) = {
        let p = ptp(&mut nic);
        kt_assert!(p.hwts_rx.is_none());
        kt_assert_eq!(p.skb_ring.size, 16);
        kt_assert_eq!(
            (
                p.ptp_ring_param.vec_idx,
                p.ptp_ring_param.cpu,
                p.ptp_ring_param.affinity_mask
            ),
            (1, 1, narf_lib::cpumask::CpuMask::single(1))
        );
        let (Some(tx), Some(rx)) = (p.ptp_tx.as_ref(), p.ptp_rx.as_ref()) else {
            return TestResult::Fail("PTP rings missing");
        };
        kt_assert_eq!((tx.idx, rx.idx), (8, 8));
        (tx.dx_ring_pa, rx.dx_ring_pa)
    };
    kt_assert_eq!(fake.get(TX8_BASE), tx_pa as u32);
    kt_assert_eq!(fake.get(TX8_BASE + 4), (tx_pa >> 32) as u32);
    kt_assert_eq!(fake.get(RX8_BASE), rx_pa as u32);
    // hw_atl2_hw_tx_ptp_ring_init: TS writeback, TS, AVB on queue 8.
    kt_assert_eq!(fake.get(TX8_DESCD) & 0x7_0000, 0x7_0000);
    // hw_atl2_hw_rx_ptp_ring_init: TSG0 → request 1.
    kt_assert_eq!((fake.get(RX8_TS_REQ) >> 16) & 0x3, 1);
    // RX filled: 15 descriptors, tail 15.
    kt_assert_eq!(fake.get(RX8_TAIL), 15);

    kt_assert!(aq_ptp_ring_start(&mut nic).is_ok());
    kt_assert!(ptp(&mut nic).napi_enabled);
    aq_ptp_ring_stop(&mut nic);
    kt_assert!(!ptp(&mut nic).napi_enabled);

    // Teardown: PHC gone, TSG gated off, reservations returned.
    aq_ptp_unregister(&mut nic);
    kt_assert!(narf_time::phc::get(index).is_none());
    aq_ptp_ring_deinit(&mut nic);
    aq_ptp_ring_free(&mut nic);
    fake.clear_log();
    aq_ptp_free(&mut nic);
    kt_assert!(nic.aq_ptp.is_none());
    kt_assert!(!nic.hw.flags_test(AQ_HW_PTP_AVAILABLE));
    kt_assert_eq!(nic.aq_hw_rx_fltrs.fet_reserved_count, 0);
    kt_assert_eq!(nic.aq_hw_rx_fltrs.fl3l4.reserved_count, 0);
    kt_assert!(fake.logged(TPB_PRIO_TC_EN, 0));
    kt_assert!(fake.logged(CLK1_CFG, 0));
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc1xx_ptp_a2_init_and_rings);

fn smoke_aqc1xx_ptp_b1_init_phc_and_rings() -> TestResult {
    // Gates: no PHY PTP cap, one IRQ vector, FW 1.x (no enable_ptp).
    for (caps_ex, irqvecs, fw1x) in [
        (1u32 << 22, 2u32, false),
        (CAPS_PTP_AND_TS_PIN, 1, false),
        (CAPS_PTP_AND_TS_PIN, 2, true),
    ] {
        let fake = Fake::new();
        preload_mbox(&fake, caps_ex);
        let fw: &'static dyn FwOps = if fw1x {
            &crate::hw_atl::utils::AQ_FW_1X_OPS
        } else {
            RecFw::leak()
        };
        let mut nic = AqNicInner::new(b1_hw(&fake, fw), &HW_ATL_OPS_B0, irqvecs);
        cfg(&mut nic);
        kt_assert!(aq_ptp_init(&mut nic, 1, narf_lib::tcb_arena::TcbWeak::new()).is_ok());
        kt_assert!(nic.aq_ptp.is_none());
    }

    let fake = Fake::new();
    preload_mbox(&fake, CAPS_PTP_AND_TS_PIN);
    let fw = RecFw::leak();
    let rec = RecOps::leak(&HW_ATL_OPS_B0);
    let board = crate::pci::aq_pci_probe_get_hw_by_id(0x1D6A, 0x07B1, 0).expect("AQC107");
    let anic = TcbArc::new(AqNic::new(board, b1_hw(&fake, fw), None, 2));
    anic.disable_timer_tasks();
    let index = {
        let mut g = anic.lock();
        g.aq_hw_ops = rec;
        cfg(&mut g);
        kt_assert!(aq_ptp_init(&mut g, 1, TcbArc::downgrade(&anic)).is_ok());
        let Some(index) = g.aq_ptp.as_ref().and_then(|p| p.ptp_clock) else {
            return TestResult::Fail("B1 PTP not initialised");
        };
        kt_assert_eq!(fw.enable.lock().clone(), alloc::vec![true]);
        // settime at first init went through adjust_ptp.
        kt_assert_eq!(fw.adjust.lock().len(), 1);
        aq_ptp_tm_offset_set(&mut g, 2500);
        kt_assert_eq!(
            (ptp(&mut g).offset_egress, ptp(&mut g).offset_ingress),
            (32, 31)
        );
        index
    };

    // Pins: GPIO0 = PTP0 → PEROUT 0, GPIO2 = PTP1 → PEROUT 1, the
    // Sync1588 pin → EXTTS channel 0 (named after its index).
    let caps = narf_time::phc::caps(index).expect("phc");
    kt_assert_eq!(
        (caps.n_per_out, caps.n_ext_ts, caps.n_pins, caps.pps),
        (2, 1, 3, true)
    );
    let h = narf_time::phc::open(index).expect("phc");
    kt_assert_eq!(
        h.pin_get(0),
        Ok(PinDesc::new("AQ_GPIO0", 0, PTP_PF_PEROUT, 0))
    );
    kt_assert_eq!(
        h.pin_get(1),
        Ok(PinDesc::new("AQ_GPIO2", 1, PTP_PF_PEROUT, 1))
    );
    kt_assert_eq!(
        h.pin_get(2),
        Ok(PinDesc::new("AQ_GPIO2", 2, PTP_PF_EXTTS, 0))
    );
    let clock = narf_time::phc::get(index).expect("phc");
    kt_assert_eq!(clock.verify(0, PTP_PF_PEROUT, 0), Ok(()));
    kt_assert_eq!(clock.verify(2, PTP_PF_EXTTS, 0), Ok(()));
    kt_assert_eq!(clock.verify(0, PTP_PF_EXTTS, 0), Err(22));
    kt_assert_eq!(clock.verify(1, PTP_PF_PEROUT, 0), Err(22));
    kt_assert_eq!(clock.verify(3, PTP_PF_PEROUT, 0), Err(22));

    // The PHC ops reach the hardware through the NIC.
    kt_assert_eq!(clock.adjfine(65_536), Ok(()));
    kt_assert_eq!(fw.last_req(), b0_adj_freq_req(&B0_ADJ_FREQ[1].1));
    kt_assert_eq!(clock.frequency_ppb(), 1000);
    // Beyond max_adj: the PTP core's -ERANGE (`ptp_clock_adjtime`); the
    // driver is not asked.
    let mut tx = narf_time::phc::PhcTimex {
        modes: narf_time::phc::ADJ_FREQUENCY,
        freq: 1i64 << 40,
        ..Default::default()
    };
    kt_assert_eq!(narf_time::phc::clock_adjtime(&*clock, &mut tx), Err(34));
    kt_assert_eq!(fw.last_req(), b0_adj_freq_req(&B0_ADJ_FREQ[1].1));
    kt_assert_eq!(clock.frequency_ppb(), 1000);
    kt_assert_eq!(clock.set_ns(5_000_000_000_000), Ok(()));
    kt_assert_eq!(clock.read_ns(), Ok(5_000_000_000_000));
    kt_assert_eq!(clock.adjust(1_000, 0), Ok(()));
    kt_assert_eq!(clock.read_ns(), Ok(5_000_000_001_000));
    let off = anic.lock().hw.ptp_clk_offset as u64;
    kt_assert_eq!(fw.adjust.lock().last().copied(), Some(off));
    kt_assert_eq!(
        h.perout_request(
            false,
            PerOutRequest {
                index: 1,
                flags: 0,
                start: PtpTime { sec: 10, nsec: 0 },
                period: PtpTime { sec: 1, nsec: 0 },
                on: PtpTime::default(),
            },
            false
        ),
        Ok(())
    );
    kt_assert_eq!(
        rec.take(),
        alloc::vec![Call::Gpio(1, 0, 10_000_000_000, 1_000_000_000, 100_000)]
    );
    // EXTTS: enable, then a latch becomes an event on the open queue.
    let q = h.subscribe();
    kt_assert_eq!(h.extts_request(false, 0, 1, [0, 0]), Ok(()));
    kt_assert_eq!(rec.take(), alloc::vec![Call::Extts(0, 0, true)]);
    rec.script_sync(&[3_000_000_123, 3_000_000_123]);
    let d = {
        let mut g = anic.lock();
        kt_assert!(aq_ptp_poll_sync_work_cb(&mut g));
        aq_ptp_take_deliveries(&mut g)
    };
    aq_ptp_deliver(&anic, d);
    let ev = q.pop(8);
    let t = off.wrapping_add(3_000_000_123);
    kt_assert_eq!(ev.len(), 1);
    kt_assert_eq!(ev[0].index, 2);
    kt_assert_eq!(
        (ev[0].t.sec as u64, ev[0].t.nsec),
        (t / 1_000_000_000, (t % 1_000_000_000) as u32)
    );

    // Rings: the HWTS ring at 31 (16 × 16-byte descriptors) points every
    // descriptor at the scratch past the array, tail 15.
    {
        let mut g = anic.lock();
        kt_assert!(aq_ptp_ring_alloc(&mut g).is_ok());
        kt_assert!(aq_ptp_ring_init(&mut g).is_ok());
        let p = ptp(&mut g);
        let Some(hwts) = p.hwts_rx.as_ref() else {
            return TestResult::Fail("HWTS ring missing");
        };
        kt_assert_eq!((hwts.idx, hwts.size), (31, 16));
        let pa = hwts.dx_ring_pa;
        let scratch = pa + 16 * 16;
        for i in 0..15 {
            kt_assert_eq!(hwts.read_desc_dword(i, 0), scratch as u32);
            kt_assert_eq!(hwts.read_desc_dword(i, 1), (scratch >> 32) as u32);
        }
        kt_assert_eq!(fake.get(RX31_BASE), pa as u32);
        kt_assert_eq!(fake.get(RX31_BASE_MSW), (pa >> 32) as u32);
        kt_assert_eq!(fake.get(RX31_TAIL), 15);
        kt_assert_eq!(aq_ptp_get_ring_cnt(&g, crate::ring::AtlRingType::Rx), 2);
        kt_assert_eq!(aq_ptp_get_ring_cnt(&g, crate::ring::AtlRingType::Tx), 1);
        let mut stats = Vec::new();
        aq_ptp_get_stats(&g, &mut stats);
        // 16 RX counters (ptp_rx) + 2 TX (ptp_tx) + 16 RX (hwts_rx).
        kt_assert_eq!(stats.len(), 34);

        aq_ptp_unregister(&mut g);
        aq_ptp_ring_free(&mut g);
        aq_ptp_free(&mut g);
    }
    kt_assert!(narf_time::phc::get(index).is_none());
    kt_assert_eq!(fw.enable.lock().last().copied(), Some(false));
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc1xx_ptp_b1_init_phc_and_rings);

// ── 6. TX / RX timestamp extraction ─────────────────────────────────

fn smoke_aqc1xx_ptp_timestamp_extraction() -> TestResult {
    let fake = Fake::new();
    let mut b0 = b1_hw(&fake, RecFw::leak());
    let mut a2 = a2_hw(&fake);

    // B0 trailer: big-endian sec (48 bits used), ns, stream id.
    let mut p = [0u8; 60];
    p[46..60].copy_from_slice(&[
        0xAA, 0xBB, 0x00, 0x00, 0x12, 0x34, 0x56, 0x78, 0x0F, 0x00, 0x00, 0x01, 0xC0, 0xDE,
    ]);
    b0.ptp_clk_offset = -1000;
    let mut ts = 0;
    p[12] = 0x88;
    p[13] = 0xF7;
    kt_assert_eq!(HW_ATL_OPS_B0.rx_extract_ts(&mut b0, &p, &mut ts), 12);
    kt_assert_eq!(ts, 305_419_896_251_657_241u64);
    p[12] = 0x08;
    p[13] = 0x00;
    ts = 0;
    kt_assert_eq!(HW_ATL_OPS_B0.rx_extract_ts(&mut b0, &p, &mut ts), 14);
    kt_assert_eq!(ts, 305_419_896_251_657_241u64);
    kt_assert_eq!(HW_ATL_OPS_B0.rx_extract_ts(&mut b0, &p[..14], &mut ts), 0);

    // A2 trailer: 8 bytes little-endian.
    let mut q = [0u8; 50];
    q[42..50].copy_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x07, 0x00]);
    kt_assert_eq!(HW_ATL2_OPS.rx_extract_ts(&mut a2, &q, &mut ts), 8);
    kt_assert_eq!(ts, 0x0007_6655_4433_2211u64);
    kt_assert_eq!(HW_ATL2_OPS.rx_extract_ts(&mut a2, &q[..8], &mut ts), 0);

    // B0 HWTS writeback (sec_hw, ns, sec_lw0, sec_lw1).
    b0.ptp_clk_offset = 777;
    kt_assert_eq!(
        HW_ATL_OPS_B0.extract_hwts(
            &mut b0,
            &le_words(&[0x80C0_0123, 123_456_789, 0x0000_0A5D, 0xBEEF_1234])
        ),
        Ok(2_940_042_622_314_804_766u64)
    );

    // A2 TX descriptor writeback: DD (bit 3) + TS_VALID (bit 20).
    let mut ncfg = crate::hw::AqNicCfg::new(&HW_ATL2_CAPS_AQC113);
    ncfg.txds = 16;
    let Ok(ring) = AqRing::tx_alloc(8, &ncfg) else {
        return TestResult::Fail("ring alloc");
    };
    ring.write_desc(0, [0x3456_789A, 0x12, (1 << 3) | (1 << 20), 0]);
    kt_assert_eq!(HW_ATL2_OPS.hw_ring_tx_ptp_get_ts(&ring), 0x12_3456_789Au64);
    ring.write_desc(0, [0x3456_789A, 0x12, 1 << 3, 0]);
    kt_assert_eq!(HW_ATL2_OPS.hw_ring_tx_ptp_get_ts(&ring), 0);
    ring.write_desc(0, [0x3456_789A, 0x12, 1 << 20, 0]);
    kt_assert_eq!(HW_ATL2_OPS.hw_ring_tx_ptp_get_ts(&ring), 0);
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc1xx_ptp_timestamp_extraction);

fn smoke_aqc1xx_ptp_skb_ring_and_tx_timeout() -> TestResult {
    let mut r = PtpSkbRing::default();
    kt_assert!(r.init(4).is_ok());
    let skb = |c| PtpSkb {
        cookie: Some(c),
        len: 60,
    };
    // One slot stays empty: three fit.
    kt_assert!(r.put(skb(1)).is_ok() && r.put(skb(2)).is_ok() && r.put(skb(3)).is_ok());
    kt_assert_eq!(r.put(skb(4)), Err(crate::hw::NicError::NoMemory));
    kt_assert_eq!(r.buf_len(), 3);
    kt_assert_eq!(r.get(), Some(skb(1)));
    kt_assert!(r.put(skb(4)).is_ok());
    kt_assert_eq!(r.buf_len(), 3);
    kt_assert_eq!(
        (r.get(), r.get(), r.get(), r.get()),
        (Some(skb(2)), Some(skb(3)), Some(skb(4)), None)
    );

    // The 10 s TX timestamp timeout flushes the skb ring.
    let mut p = AqPtp::default();
    kt_assert!(p.skb_ring.init(8).is_ok());
    kt_assert!(p.skb_ring.put(skb(9)).is_ok());
    p.ptp_tx_timeout.active = true;
    p.ptp_tx_timeout.tx_start = 1_000;
    aq_ptp_tx_timeout_check(&mut p, 1_000 + 10_000_000_000);
    kt_assert!(p.ptp_tx_timeout.active);
    kt_assert_eq!(p.skb_ring.buf_len(), 1);
    aq_ptp_tx_timeout_check(&mut p, 1_000 + 10_000_000_001);
    kt_assert!(!p.ptp_tx_timeout.active);
    kt_assert_eq!(p.skb_ring.buf_len(), 0);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/aqc113",
    smoke_aqc1xx_ptp_skb_ring_and_tx_timeout
);

// ── 7. the PTP datapath end to end ──────────────────────────────────

/// The NIC's DMA of `data` into RX slot `i`'s page window.
fn rx_slot_write(ring: &AqRing, i: u32, data: &[u8]) -> bool {
    let Some(r) = ring.rxdata.get(i as usize) else {
        return false;
    };
    let Some(page) = r.page.as_ref() else {
        return false;
    };
    page.write(r.pg_off, data);
    true
}

/// Mark RX descriptor `i` of `ring` written back: DD | EOP, `len`.
fn rx_writeback(ring: &AqRing, i: u32, len: u32) {
    ring.write_desc(i, [0, 0, (len << 16) | 0x3, 0]);
}

fn smoke_aqc1xx_ptp_a2_datapath() -> TestResult {
    let fake = Fake::new();
    let mut nic = a2_inner(&fake, &HW_ATL2_OPS);
    kt_assert!(aq_ptp_init(&mut nic, 1, narf_lib::tcb_arena::TcbWeak::new()).is_ok());
    kt_assert!(aq_ptp_ring_alloc(&mut nic).is_ok());
    kt_assert!(aq_ptp_ring_init(&mut nic).is_ok());
    kt_assert!(aq_ptp_ring_start(&mut nic).is_ok());
    aq_ptp_tm_offset_set(&mut nic, 1000);

    // TX: the frame asks for a timestamp; Antigua requests it in the
    // descriptor (TS_EN | TS_TSG0, no WB).
    let mut frame = [0x5Au8; 60];
    frame[12] = 0x88;
    frame[13] = 0xF7;
    kt_assert!(aq_ptp_xmit(&mut nic, &frame, Some(0xC0FFEE)).is_ok());
    {
        let p = ptp(&mut nic);
        kt_assert_eq!(p.skb_ring.buf_len(), 1);
        kt_assert!(p.ptp_tx_timeout.active);
        let Some(tx) = p.ptp_tx.as_ref() else {
            return TestResult::Fail("no PTP TX ring");
        };
        kt_assert!(tx.buff_ring[0].request_ts);
        kt_assert_eq!(tx.buff_ring[0].clk_sel, 0);
        let ctl = tx.read_desc_dword(0, 2);
        kt_assert_eq!(ctl & 0xC000_0000, 0xC000_0000);
        kt_assert_eq!(ctl & (1 << 27), 0);
        kt_assert_eq!(ctl & 0x0020_0000, 0x0020_0000);
        kt_assert_eq!(tx.stats.tx.packets, 1);
    }
    kt_assert_eq!(fake.get(TX8_TAIL), 1);
    // Hardware completes it and writes the timestamp back.
    fake.set(TX8_HEAD, 1);
    if let Some(tx) = ptp(&mut nic).ptp_tx.as_ref() {
        tx.write_desc(0, [0x3456_789A, 0x12, (1 << 3) | (1 << 20), 0]);
    }
    let mut out = Vec::new();
    kt_assert_eq!(aq_ptp_poll(&mut nic, 64, &mut out), 64);
    let d = aq_ptp_take_deliveries(&mut nic);
    kt_assert_eq!(d.tx_tstamps, alloc::vec![(0xC0FFEE, 0x12_3456_789A + 105)]);
    kt_assert_eq!(ptp(&mut nic).skb_ring.buf_len(), 0);
    kt_assert!(!ptp(&mut nic).ptp_tx_timeout.active);
    kt_assert!(out.is_empty());

    // No timestamp yet: the clean stops at the frame until the deadline,
    // then drops the skb-ring head without a timestamp.
    kt_assert!(aq_ptp_xmit(&mut nic, &frame, Some(7)).is_ok());
    fake.set(TX8_HEAD, 2);
    aq_ptp_poll(&mut nic, 64, &mut out);
    {
        let p = ptp(&mut nic);
        kt_assert!(p.tx_tstamps.is_empty());
        kt_assert_eq!(p.skb_ring.buf_len(), 1);
        let Some(tx) = p.ptp_tx.as_mut() else {
            return TestResult::Fail("no PTP TX ring");
        };
        kt_assert_eq!(tx.sw_head, 1);
        tx.ptp_ts_deadline = 0;
    }
    aq_ptp_poll(&mut nic, 64, &mut out);
    {
        let p = ptp(&mut nic);
        kt_assert!(p.tx_tstamps.is_empty());
        kt_assert_eq!(p.skb_ring.buf_len(), 0);
        kt_assert_eq!(p.ptp_tx.as_ref().map(|t| t.sw_head), Some(2));
    }

    // RX: the 8-byte trailer is stripped, its timestamp (minus the
    // ingress offset) rides in RxMeta; under budget the PTP vector's
    // interrupt is re-enabled.
    let rx_ts: u64 = 0x42_0000_1000;
    let mut data = frame.to_vec();
    data.extend_from_slice(&rx_ts.to_le_bytes());
    if let Some(rx) = ptp(&mut nic).ptp_rx.as_ref() {
        kt_assert!(rx_slot_write(rx, 0, &data));
        rx_writeback(rx, 0, data.len() as u32);
    }
    fake.clear_log();
    kt_assert_eq!(aq_ptp_poll(&mut nic, 64, &mut out), 1);
    kt_assert_eq!(out.len(), 1);
    kt_assert_eq!(out[0].to_vec().as_slice(), &frame[..]);
    kt_assert_eq!(out[0].meta.timestamp_ns, Some(rx_ts - 510));
    kt_assert!(fake.logged(ITR_IMSR, 0x2));

    aq_ptp_ring_stop(&mut nic);
    aq_ptp_unregister(&mut nic);
    aq_ptp_ring_deinit(&mut nic);
    aq_ptp_ring_free(&mut nic);
    aq_ptp_free(&mut nic);
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc1xx_ptp_a2_datapath);

fn smoke_aqc1xx_ptp_b1_hwts_datapath() -> TestResult {
    let fake = Fake::new();
    preload_mbox(&fake, CAPS_PTP_AND_TS_PIN);
    let mut nic = b1_inner(&fake, &HW_ATL_OPS_B0, RecFw::leak());
    kt_assert!(aq_ptp_init(&mut nic, 1, narf_lib::tcb_arena::TcbWeak::new()).is_ok());
    kt_assert!(aq_ptp_ring_alloc(&mut nic).is_ok());
    kt_assert!(aq_ptp_ring_init(&mut nic).is_ok());
    kt_assert!(aq_ptp_ring_start(&mut nic).is_ok());
    aq_ptp_tm_offset_set(&mut nic, 1000);
    let off = nic.hw.ptp_clk_offset as u64;

    // TX on B0: no descriptor timestamp request (hw_atl_ops_b0 has no
    // enable_ptp / hw_get_clk_sel), a normal WB descriptor.
    let frame = [0x33u8; 60];
    kt_assert!(aq_ptp_xmit(&mut nic, &frame, Some(42)).is_ok());
    if let Some(tx) = ptp(&mut nic).ptp_tx.as_ref() {
        kt_assert!(!tx.buff_ring[0].request_ts);
        let ctl = tx.read_desc_dword(0, 2);
        kt_assert_eq!(ctl & (1 << 27), 1 << 27);
        kt_assert_eq!(ctl & 0xC000_0000, 0);
    }
    // The frame completes; its timestamp lands on the HWTS ring.
    fake.set(TX8_HEAD, 1);
    if let Some(h) = ptp(&mut nic).hwts_rx.as_ref() {
        h.write_desc(0, [0x80C0_0123, 123_456_789, 0x0000_0A5D, 0xBEEF_1234]);
    }
    let mut out = Vec::new();
    aq_ptp_poll(&mut nic, 64, &mut out);
    // Linux's decode with offset 0, plus this NIC's offset, plus the
    // 1G egress offset from the mailbox (22).
    let raw: u64 = 2_940_042_622_314_804_766 - 777;
    let d = aq_ptp_take_deliveries(&mut nic);
    kt_assert_eq!(d.tx_tstamps, alloc::vec![(42, raw.wrapping_add(off) + 22)]);
    {
        let p = ptp(&mut nic);
        kt_assert_eq!(
            p.hwts_rx.as_ref().map(|h| (h.sw_head, h.hw_head)),
            Some((1, 1))
        );
    }
    // hw_ring_hwts_rx_fill refilled the one free slot: tail wraps to 0.
    kt_assert_eq!(fake.get(RX31_TAIL), 0);

    // RX on B0: an ETH_P_1588 frame loses 12 of its 14 trailer bytes,
    // the timestamp is Linux's decode + offset − 1G ingress (21).
    let mut p = [0u8; 60];
    p[12] = 0x88;
    p[13] = 0xF7;
    p[46..60].copy_from_slice(&[
        0xAA, 0xBB, 0x00, 0x00, 0x12, 0x34, 0x56, 0x78, 0x0F, 0x00, 0x00, 0x01, 0xC0, 0xDE,
    ]);
    if let Some(rx) = ptp(&mut nic).ptp_rx.as_ref() {
        kt_assert!(rx_slot_write(rx, 0, &p));
        rx_writeback(rx, 0, 60);
    }
    out.clear();
    aq_ptp_poll(&mut nic, 64, &mut out);
    kt_assert_eq!(out.len(), 1);
    kt_assert_eq!(out[0].to_vec().as_slice(), &p[..48]);
    let ts = 305_419_896_251_658_241u64.wrapping_add(off) - 21;
    kt_assert_eq!(out[0].meta.timestamp_ns, Some(ts));

    aq_ptp_ring_stop(&mut nic);
    aq_ptp_unregister(&mut nic);
    aq_ptp_ring_deinit(&mut nic);
    aq_ptp_ring_free(&mut nic);
    aq_ptp_free(&mut nic);
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc1xx_ptp_b1_hwts_datapath);

fn smoke_aqc1xx_ptp_bit_values() -> TestResult {
    // aq_ptp.h / aq_hw.h values the datapath keys on.
    kt_assert_eq!(aq_ptp_ring_idx(crate::hw::AqTcMode::Tcs8), 8);
    kt_assert_eq!(aq_ptp_ring_idx(crate::hw::AqTcMode::Tcs4), 16);
    kt_assert_eq!(PTP_HWST_RING_IDX, 31);
    kt_assert_eq!((AQ_HW_PTP_L2_ENABLE, AQ_HW_PTP_L4_ENABLE), (2, 4));
    kt_assert_eq!(aq_ptp_parse_rx_filters(HWTSTAMP_FILTER_NONE), 0);
    kt_assert_eq!(
        aq_ptp_parse_rx_filters(HWTSTAMP_FILTER_PTP_V2_L2_DELAY_REQ),
        2
    );
    kt_assert_eq!(aq_ptp_parse_rx_filters(HWTSTAMP_FILTER_PTP_V1_L4_EVENT), 4);
    kt_assert_eq!(aq_ptp_parse_rx_filters(HWTSTAMP_FILTER_PTP_V2_EVENT), 6);
    kt_assert_eq!(aq_ptp_parse_rx_filters(HWTSTAMP_FILTER_ALL), 6);
    kt_assert_eq!(aq_ptp_parse_rx_filters(15), 6);
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc1xx_ptp_bit_values);

/// Ethtool stats alignment: the NIC block under-fills (no vectors
/// allocated against cfg.vecs=1 × cfg.tcs=1, the `AQ_CFG_TCS_DEF`
/// default — `tc_mode` Tcs8 is the ring layout, not the TC count) and
/// the PTP RX ring is absent, so the PTP TX sentinel must still land
/// at its counted offset — 22 fixed + 18×1×1 queue + 16 PTP-RX names
/// = index 56 of 58 — not shifted up against the names.
fn smoke_aqc1xx_ethtool_stats_block_alignment() -> TestResult {
    let fake = Fake::new();
    let mut nic = a2_inner(&fake, &HW_ATL2_OPS);
    nic.aq_ptp = Some(manual_ptp(false, 0, 0));
    let Ok(mut tx) = AqRing::tx_alloc(8, &nic.hw.cfg) else {
        return TestResult::Fail("PTP TX ring alloc failed");
    };
    tx.stats.tx.packets = 777;
    ptp(&mut nic).ptp_tx = Some(tx);
    let names = crate::ethtool::aq_ethtool_get_strings(&nic);
    let values = crate::ethtool::aq_ethtool_stats(&mut nic);
    kt_assert_eq!(names.len(), 58);
    kt_assert_eq!(values.len(), 58);
    kt_assert_eq!(values[56], 777);
    kt_assert!(values[..56].iter().all(|v| *v == 0));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/aqc113",
    smoke_aqc1xx_ethtool_stats_block_alignment
);
