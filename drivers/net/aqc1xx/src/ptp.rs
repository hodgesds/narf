// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

//! PTP hardware clock and timestamping — Linux `atlantic/aq_ptp.c`.
//!
//! [`AqPtp`] is `struct aq_ptp_s`; it lives in `AqNicInner::aq_ptp`
//! (NULL = no PTP) and every `aq_ptp_*` entry point takes the NIC the
//! way Linux takes `aq_nic`. Both families:
//!
//! - **Atlantic (`a1_ptp`, B0/B1, FW 3.x):** the clock is the PHY's PCS
//!   counter plus `ptp_clk_offset`; frequency, offset and GPIO output
//!   are firmware requests. TX timestamps come back on the dedicated
//!   HWTS ring (`PTP_HWST_RING_IDX`), RX timestamps as a 14-byte trailer.
//!   One GPIO may carry the Sync1588 external-timestamp input, polled
//!   every `POLL_SYNC_TIMER_MS`.
//! - **Antigua (`a2_ptp`, AQC113):** the MAC's TSG clock 0; TX
//!   timestamps are written back into the PTP TX ring's descriptors, RX
//!   timestamps are an 8-byte trailer; four multicast UDP filters steer
//!   PTP to the PTP RX ring.
//!
//! The PHC is a `narf_time::phc::HardwareClock` ([`AqPtpClock`],
//! `aq_ptp_clock` + `ptp_clock_register`); the dedicated rings run on
//! their own IRQ vector (`aq_ptp_irq_alloc` → [`aq_ptp_isr`] →
//! `aq_ptp_poll`).
//!
//! ## NARF mapping
//!
//! - `ptp_lock`, `ptp_ring_lock`, `ptp_filter_lock` and `fwreq_mutex`
//!   are all the NIC lock: every entry point runs under it.
//! - The "skb" in the skb ring is [`PtpSkb`]: `SKBTX_HW_TSTAMP` is a
//!   stack timestamp cookie (`TxTiming::timestamp_cookie`). TX
//!   timestamps (`skb_tstamp_tx`) and EXTTS events (`ptp_clock_event`)
//!   are produced under the NIC lock and delivered after it is released
//!   ([`aq_ptp_deliver`]).
//! - `poll_sync` (`delayed_work`) is a generation-checked task; NAPI is
//!   `napi_enabled` + [`aq_ptp_isr`].
//! - `jiffies` deadlines are monotonic nanoseconds.

#![allow(dead_code)]

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicI32, Ordering};

use crate::os::{narf_console, narf_lib, narf_net, narf_scheduler, narf_time};
use narf_net::nic::{
    HwTstampConfig, HWTSTAMP_FILTER_ALL, HWTSTAMP_FILTER_NONE, HWTSTAMP_FILTER_PTP_V1_L4_DELAY_REQ,
    HWTSTAMP_FILTER_PTP_V1_L4_EVENT, HWTSTAMP_FILTER_PTP_V1_L4_SYNC,
    HWTSTAMP_FILTER_PTP_V2_DELAY_REQ, HWTSTAMP_FILTER_PTP_V2_EVENT,
    HWTSTAMP_FILTER_PTP_V2_L2_DELAY_REQ, HWTSTAMP_FILTER_PTP_V2_L2_EVENT,
    HWTSTAMP_FILTER_PTP_V2_L2_SYNC, HWTSTAMP_FILTER_PTP_V2_L4_DELAY_REQ,
    HWTSTAMP_FILTER_PTP_V2_L4_EVENT, HWTSTAMP_FILTER_PTP_V2_L4_SYNC, HWTSTAMP_FILTER_PTP_V2_SYNC,
    UDP_V4_FLOW, UDP_V6_FLOW,
};
use narf_time::phc::{ClockEvent, ClockRequest, HardwareClock, PerOutRequest, PinDesc};

use crate::filters::{aq_set_data_fl3l4, EthtoolRxFlowSpec};
use crate::hw::{
    AqResult, AqRxFilterL2, AqRxFilterL3l4, AqRxFilterType, AqTcMode, FwOp, HwOp, NicError,
    AQ_CFG_SKB_FRAGS_MAX, AQ_HW_PTP_AVAILABLE, AQ_HW_PTP_DISABLE, AQ_HW_PTP_IRQS,
    AQ_HW_PTP_L2_ENABLE, AQ_HW_PTP_L4_ENABLE, AQ_NIC_PTP_DPATH_UP, ATL_HW_CHIP_ANTIGUA,
    ATL_HW_CHIP_ATLANTIC, ATL_TSG_CLOCK_SEL_0,
};
use crate::hw_atl::utils_defs::{
    hw_atl_info, hw_atl_ptp_offset, hw_atl_utils_mbox, CAPS_EX_PHY_CTRL_TS_PIN, CAPS_EX_PHY_PTP_EN,
    GPIO_PIN_FUNCTION_PTP0, HW_ATL_RX_ENABLE_FLTR_L3L4,
};
use crate::hw_atl2::internal::{
    HW_ATL2_PTP_OFFSET_EGRESS_100, HW_ATL2_PTP_OFFSET_EGRESS_1000, HW_ATL2_PTP_OFFSET_EGRESS_10000,
    HW_ATL2_PTP_OFFSET_EGRESS_2500, HW_ATL2_PTP_OFFSET_EGRESS_5000, HW_ATL2_PTP_OFFSET_INGRESS_100,
    HW_ATL2_PTP_OFFSET_INGRESS_1000, HW_ATL2_PTP_OFFSET_INGRESS_10000,
    HW_ATL2_PTP_OFFSET_INGRESS_2500, HW_ATL2_PTP_OFFSET_INGRESS_5000,
};
use crate::nic::{AqNic, AqNicInner, AQ_NAPI_BUDGET};
use crate::os::narf_lib::tcb_arena::TcbArc;
use crate::os::narf_lib::tcb_arena::TcbWeak;
use crate::ring::{AqRing, AqRingParam, AqRxFrame, AtlRingType, TxTsEvent, TxTsHook};

/// `enum aq_ptp_state`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AqPtpState {
    /// `AQ_PTP_NO_LINK`.
    NoLink,
    /// `AQ_PTP_FIRST_INIT`.
    FirstInit,
    /// `AQ_PTP_LINK_UP`.
    LinkUp,
}

/// `PTP_8TC_RING_IDX` / `PTP_4TC_RING_IDX` / `PTP_HWST_RING_IDX`.
pub const PTP_8TC_RING_IDX: u32 = 8;
pub const PTP_4TC_RING_IDX: u32 = 16;
pub const PTP_HWST_RING_IDX: u32 = 31;

/// `aq_ptp_ring_idx`: 8 with 8 TCs, 16 with 4.
pub const fn aq_ptp_ring_idx(tc_mode: AqTcMode) -> u32 {
    match tc_mode {
        AqTcMode::Tcs8 => PTP_8TC_RING_IDX,
        _ => PTP_4TC_RING_IDX,
    }
}

const NSEC_PER_SEC: u64 = 1_000_000_000;
/// `AQ_PTP_TX_TIMEOUT` (`HZ * 10`), in ns.
pub const AQ_PTP_TX_TIMEOUT_NS: u64 = 10 * NSEC_PER_SEC;
/// `POLL_SYNC_TIMER_MS`.
pub const POLL_SYNC_TIMER_MS: u32 = 15;
/// `PTP_UDP_FILTERS_CNT`.
pub const PTP_UDP_FILTERS_CNT: usize = 4;
/// `PTP_IPV4_MC_ADDR1` (224.0.1.129) / `PTP_IPV4_MC_ADDR2` (224.0.0.107).
pub const PTP_IPV4_MC_ADDR1: u32 = 0xE000_0181;
pub const PTP_IPV4_MC_ADDR2: u32 = 0xE000_006B;
/// `PTP_IPV6_MC_ADDR10/14/20/24`: ff0e::181 and ff02::6b.
pub const PTP_IPV6_MC_ADDR10: u32 = 0xFF0E;
pub const PTP_IPV6_MC_ADDR14: u32 = 0x0181;
pub const PTP_IPV6_MC_ADDR20: u32 = 0xFF02;
pub const PTP_IPV6_MC_ADDR24: u32 = 0x006B;
/// `PTP_GPIO_HIGHTIME`.
pub const PTP_GPIO_HIGHTIME: u32 = 100_000;
/// `MAX_PTP_GPIO_COUNT`.
pub const MAX_PTP_GPIO_COUNT: usize = 4;
/// `PTP_EV_PORT` / `PTP_GEN_PORT` (`linux/ptp_classify.h`).
pub const PTP_EV_PORT: u16 = 319;
pub const PTP_GEN_PORT: u16 = 320;
/// `ETH_P_1588`.
pub const ETH_P_1588: u16 = 0x88F7;
/// `HZ` worth of nanoseconds (`ring->ptp_ts_deadline = jiffies + HZ`).
const PTP_TS_DEADLINE_NS: u64 = NSEC_PER_SEC;
/// `aq_ptp_clock.max_adj`.
pub const AQ_PTP_MAX_ADJ: u32 = 999_999_999;

/// `enum ptp_speed_offsets`.
pub const PTP_OFFSET_IDX_10: usize = 0;
pub const PTP_OFFSET_IDX_100: usize = 1;
pub const PTP_OFFSET_IDX_1000: usize = 2;
pub const PTP_OFFSET_IDX_2500: usize = 3;
pub const PTP_OFFSET_IDX_5000: usize = 4;
pub const PTP_OFFSET_IDX_10000: usize = 5;

/// One entry of the skb ring: the frame `aq_ptp_xmit` queued, `cookie`
/// being `SKBTX_HW_TSTAMP` (the stack asked for a hardware timestamp).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct PtpSkb {
    pub cookie: Option<u64>,
    pub len: u32,
}

/// `struct ptp_skb_ring`.
#[derive(Clone, Debug, Default)]
pub struct PtpSkbRing {
    pub buff: Vec<Option<PtpSkb>>,
    /// The reference each queued skb holds on its sender's timestamp
    /// request (`skb_get(skb)` in `aq_ptp_skb_put`): dropped with the entry
    /// (`dev_kfree_skb_any`), handed on with the timestamp.
    pub holds: Vec<Option<Arc<narf_net::raw_sock::TxTstamp>>>,
    pub size: u32,
    pub head: u32,
    pub tail: u32,
}

impl PtpSkbRing {
    /// `__aq_ptp_skb_put` / `aq_ptp_skb_put`: `-ENOMEM` when full.
    pub fn put(&mut self, skb: PtpSkb) -> AqResult {
        self.put_held(skb, None)
    }

    /// [`Self::put`] keeping `hold`, the skb's timestamp request.
    pub fn put_held(
        &mut self,
        skb: PtpSkb,
        hold: Option<Arc<narf_net::raw_sock::TxTstamp>>,
    ) -> AqResult {
        if self.size == 0 {
            return Err(NicError::NoMemory);
        }
        let next_head = (self.head + 1) % self.size;
        if next_head == self.tail {
            return Err(NicError::NoMemory);
        }
        self.buff[self.head as usize] = Some(skb);
        if let Some(slot) = self.holds.get_mut(self.head as usize) {
            *slot = hold;
        }
        self.head = next_head;
        Ok(())
    }

    /// `__aq_ptp_skb_get` / `aq_ptp_skb_get`.
    pub fn get(&mut self) -> Option<PtpSkb> {
        self.get_held().map(|(skb, _)| skb)
    }

    /// [`Self::get`] with the skb's timestamp request.
    pub fn get_held(&mut self) -> Option<(PtpSkb, Option<Arc<narf_net::raw_sock::TxTstamp>>)> {
        if self.tail == self.head {
            return None;
        }
        let skb = self.buff[self.tail as usize].take();
        let hold = self
            .holds
            .get_mut(self.tail as usize)
            .and_then(Option::take);
        self.tail = (self.tail + 1) % self.size;
        skb.map(|skb| (skb, hold))
    }

    /// `aq_ptp_skb_buf_len`.
    pub fn buf_len(&self) -> u32 {
        if self.head >= self.tail {
            self.head - self.tail
        } else {
            self.size - self.tail + self.head
        }
    }

    /// `aq_ptp_skb_ring_init`.
    pub fn init(&mut self, size: u32) -> AqResult {
        let mut buff = Vec::new();
        buff.try_reserve_exact(size as usize)
            .map_err(|_| NicError::NoMemory)?;
        buff.resize(size as usize, None);
        let mut holds = Vec::new();
        holds
            .try_reserve_exact(size as usize)
            .map_err(|_| NicError::NoMemory)?;
        holds.resize(size as usize, None);
        self.buff = buff;
        self.holds = holds;
        self.size = size;
        self.head = 0;
        self.tail = 0;
        Ok(())
    }

    /// `aq_ptp_skb_ring_clean`.
    pub fn clean(&mut self) {
        while self.get().is_some() {}
    }

    /// `aq_ptp_skb_ring_release`.
    pub fn release(&mut self) {
        if !self.buff.is_empty() {
            self.clean();
            self.buff = Vec::new();
            self.holds = Vec::new();
        }
    }
}

/// `struct ptp_tx_timeout`.
#[derive(Copy, Clone, Debug, Default)]
pub struct PtpTxTimeout {
    pub active: bool,
    /// `tx_start` (monotonic ns).
    pub tx_start: u64,
}

/// `struct ptp_tm_offset`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct PtpTmOffset {
    pub mbps: u32,
    pub egress: i32,
    pub ingress: i32,
}

/// The parts of `struct ptp_clock_info` the driver fills
/// (`aq_ptp_clock` + `aq_ptp_gpio_init`).
#[derive(Clone, Debug, Default)]
pub struct AqPtpClockInfo {
    pub n_ext_ts: u32,
    pub n_per_out: u32,
    pub n_pins: u32,
    pub pps: bool,
    pub pin_config: Vec<PinDesc>,
}

/// `struct delayed_work poll_sync` (NARF: a generation-checked task).
#[derive(Copy, Clone, Debug, Default)]
pub struct PtpWork {
    /// Bumped by `cancel_delayed_work_sync`.
    pub gen: u32,
    /// Scheduled and not yet run.
    pub pending: bool,
}

/// `struct aq_ptp_s`.
#[derive(Debug, Default)]
pub struct AqPtp {
    /// `aq_nic` (Linux's `container_of` target).
    pub owner: TcbWeak<AqNic>,
    /// `struct kernel_hwtstamp_config hwtstamp_config`.
    pub hwtstamp_config: HwTstampConfig,
    /// `ptp_clock`: the `narf_time::phc` index.
    pub ptp_clock: Option<u32>,
    pub ptp_info: AqPtpClockInfo,
    pub offset_egress: i32,
    pub offset_ingress: i32,
    pub ptp_ring_param: AqRingParam,
    pub ptp_tx_timeout: PtpTxTimeout,
    pub idx_ptp_vector: u32,
    /// `napi` enabled (`napi_enable` / `napi_disable`).
    pub napi_enabled: bool,
    /// `napi` (`netif_napi_add(.., aq_ptp_poll)`): `aq_ptp_isr` schedules
    /// it, its poll task polls.
    pub napi: Arc<crate::vec::AqNapi>,
    pub ptp_tx: Option<AqRing>,
    pub ptp_rx: Option<AqRing>,
    pub hwts_rx: Option<AqRing>,
    pub skb_ring: PtpSkbRing,
    pub udp_filter: [AqRxFilterL3l4; PTP_UDP_FILTERS_CNT],
    pub eth_type_filter: AqRxFilterL2,
    pub poll_sync: PtpWork,
    pub poll_timeout_ms: u32,
    pub extts_pin_enabled: bool,
    pub last_sync1588_ts: u64,
    /// TSG clock selection: 0 - PTP, 1 - PTM.
    pub ptp_clock_sel: u32,
    pub a1_ptp: bool,
    pub a2_ptp: bool,
    pub ptp_offset: [PtpTmOffset; 6],
    /// NARF: `(cookie, ns)` TX timestamps for `skb_tstamp_tx`, delivered
    /// once the NIC lock is released.
    pub tx_tstamps: Vec<(u64, u64)>,
    /// The skbs' timestamp requests, kept until the timestamps are
    /// delivered (the skb `aq_ptp_tx_hwtstamp` frees after
    /// `skb_tstamp_tx`).
    pub tx_tstamp_holds: Vec<Arc<narf_net::raw_sock::TxTstamp>>,
    /// NARF: `ptp_clock_event` events, delivered once the NIC lock is
    /// released.
    pub clock_events: Vec<ClockEvent>,
}

/// Undelivered TX timestamps / events kept at most (a consumer that
/// never runs must not grow the NIC state without bound).
const AQ_PTP_PENDING_MAX: usize = 256;

fn netdev_msg(level: &str, msg: core::fmt::Arguments<'_>) {
    let _ = writeln!(narf_console::Writer, "[atlantic] {level}: {msg}");
}

fn now_ns() -> u64 {
    narf_time::monotonic_ns()
}

/// `aq_ptp_tm_offset_set(aq_nic, mbps)`: the egress / ingress
/// correction for the link speed (0 for a speed without an entry).
pub fn aq_ptp_tm_offset_set(nic: &mut AqNicInner, mbps: u32) {
    let Some(ptp) = nic.aq_ptp.as_mut() else {
        return;
    };
    let (mut egress, mut ingress) = (0, 0);
    for o in ptp.ptp_offset.iter() {
        if mbps == o.mbps {
            egress = o.egress;
            ingress = o.ingress;
            break;
        }
    }
    ptp.offset_egress = egress;
    ptp.offset_ingress = ingress;
}

/// `aq_ptp_tx_timeout_init`.
fn aq_ptp_tx_timeout_init(timeout: &mut PtpTxTimeout) {
    timeout.active = false;
}

/// `aq_ptp_tx_timeout_start`.
fn aq_ptp_tx_timeout_start(ptp: &mut AqPtp, now: u64) {
    ptp.ptp_tx_timeout.active = true;
    ptp.ptp_tx_timeout.tx_start = now;
}

/// `aq_ptp_tx_timeout_update`: no timestamp outstanding → inactive.
fn aq_ptp_tx_timeout_update(ptp: &mut AqPtp) {
    if ptp.skb_ring.buf_len() == 0 {
        ptp.ptp_tx_timeout.active = false;
    }
}

/// `aq_ptp_tx_timeout_check` at `now`: after `AQ_PTP_TX_TIMEOUT` with a
/// timestamp outstanding the skb ring is flushed.
pub fn aq_ptp_tx_timeout_check(ptp: &mut AqPtp, now: u64) {
    let mut timeout_flag = false;
    if ptp.ptp_tx_timeout.active {
        timeout_flag = now
            > ptp
                .ptp_tx_timeout
                .tx_start
                .wrapping_add(AQ_PTP_TX_TIMEOUT_NS);
        // reset active flag if timeout detected
        if timeout_flag {
            ptp.ptp_tx_timeout.active = false;
        }
    }
    if timeout_flag {
        ptp.skb_ring.clean();
        netdev_msg(
            "err",
            format_args!("PTP Timeout. Clearing Tx Timestamp SKBs"),
        );
    }
}

/// `aq_ptp_tx_skb_drop_head`.
pub fn aq_ptp_tx_skb_drop_head(nic: &mut AqNicInner) {
    let Some(ptp) = nic.aq_ptp.as_mut() else {
        return;
    };
    let _ = ptp.skb_ring.get();
}

// ── ptp_clock_info ops ──────────────────────────────────────────────

/// `aq_ptp_adjfine(ptp, scaled_ppm)`: `hw_adj_clock_freq` with
/// `scaled_ppm_to_ppb(scaled_ppm)` (truncated to `s32`).
pub fn aq_ptp_adjfine(nic: &mut AqNicInner, scaled_ppm: i64) -> Result<(), i32> {
    let ops = nic.aq_hw_ops;
    let ppb = narf_time::phc::scaled_ppm_to_ppb(scaled_ppm) as i32;
    let _ = ops.hw_adj_clock_freq(&mut nic.hw, ppb);
    Ok(())
}

/// `aq_ptp_adjtime(ptp, delta)`: `hw_adj_sys_clock`.
pub fn aq_ptp_adjtime(nic: &mut AqNicInner, delta: i64) -> Result<(), i32> {
    let ops = nic.aq_hw_ops;
    let _ = ops.hw_adj_sys_clock(&mut nic.hw, delta);
    Ok(())
}

/// `aq_ptp_gettime(ptp, ts)`: `hw_get_ptp_ts`, in ns.
pub fn aq_ptp_gettime(nic: &mut AqNicInner) -> u64 {
    let ops = nic.aq_hw_ops;
    ops.hw_get_ptp_ts(&mut nic.hw)
}

/// `aq_ptp_settime(ptp, ts)`: read the clock, then move it by the
/// difference to `ns`.
pub fn aq_ptp_settime(nic: &mut AqNicInner, ns: u64) -> Result<(), i32> {
    let ops = nic.aq_hw_ops;
    let now = ops.hw_get_ptp_ts(&mut nic.hw);
    let _ = ops.hw_adj_sys_clock(&mut nic.hw, (ns as i64).wrapping_sub(now as i64));
    Ok(())
}

/// `aq_ptp_hw_pin_conf(aq_nic, pin_index, start, period)`: program the
/// periodic output (`period` 0 disables).
fn aq_ptp_hw_pin_conf(nic: &mut AqNicInner, pin_index: u32, start: u64, period: u64) {
    let ops = nic.aq_hw_ops;
    let Some(clk_sel) = nic.aq_ptp.as_ref().map(|p| p.ptp_clock_sel) else {
        return;
    };
    // Notify hardware of request to being sending pulses.
    // If period is ZERO then pulsen is disabled.
    let _ = ops.hw_gpio_pulse(
        &mut nic.hw,
        pin_index,
        clk_sel,
        start,
        period as u32,
        PTP_GPIO_HIGHTIME,
    );
}

/// `aq_ptp_perout_pin_configure`: channel bound (`-EINVAL`), periods
/// of 0..=4 s that fit 32 bits (`-ERANGE`), absolute start.
fn aq_ptp_perout_pin_configure(
    nic: &mut AqNicInner,
    rq: &PerOutRequest,
    on: bool,
) -> Result<(), i32> {
    let n_per_out = nic.aq_ptp.as_ref().map_or(0, |p| p.ptp_info.n_per_out);
    let t = &rq.period;
    let s = &rq.start;
    let pin_index = rq.index;

    // verify the request channel is there
    if pin_index >= n_per_out {
        return Err(crate::hw::EINVAL);
    }

    // we cannot support periods greater than 4 seconds due to reg limit
    if t.sec > 4 || t.sec < 0 {
        return Err(crate::hw::ERANGE);
    }

    // A non-normalised nsec field or a negative start would wrap
    // silently in the u64 conversions below; refuse both instead
    // of programming a different period/start than requested.
    if u64::from(t.nsec) >= NSEC_PER_SEC || u64::from(s.nsec) >= NSEC_PER_SEC || (on && s.sec < 0) {
        return Err(crate::hw::ERANGE);
    }

    // convert to unsigned 64b ns, verify we can put it in a 32b register
    let period: u64 = if on {
        (t.sec as u64) * NSEC_PER_SEC + u64::from(t.nsec)
    } else {
        0
    };

    // verify the value is in range supported by hardware
    if period > u64::from(u32::MAX) {
        return Err(crate::hw::ERANGE);
    }
    // convert to unsigned 64b ns
    // TODO convert to AQ time
    let start: u64 = if on {
        (s.sec as u64)
            .wrapping_mul(NSEC_PER_SEC)
            .wrapping_add(u64::from(s.nsec))
    } else {
        0
    };

    aq_ptp_hw_pin_conf(nic, pin_index, start, period);

    Ok(())
}

/// `aq_ptp_pps_pin_configure`: a 1 s period on output 0 starting at the
/// next full second (the one after when within 10 ms of it).
fn aq_ptp_pps_pin_configure(nic: &mut AqNicInner, on: bool) -> Result<(), i32> {
    let n_per_out = nic.aq_ptp.as_ref().map_or(0, |p| p.ptp_info.n_per_out);
    let pin_index = 0u32;

    // verify the request channel is there
    if pin_index >= n_per_out {
        return Err(crate::hw::EINVAL);
    }

    let ops = nic.aq_hw_ops;
    let mut start = ops.hw_get_ptp_ts(&mut nic.hw);
    let rest = (start % NSEC_PER_SEC) as u32;
    let period = if on { NSEC_PER_SEC } else { 0 }; // PPS - pulse per second
    start = if on {
        start - u64::from(rest) + NSEC_PER_SEC * if rest > 990_000_000 { 2 } else { 1 }
    } else {
        0
    };

    aq_ptp_hw_pin_conf(nic, pin_index, start, period);

    Ok(())
}

/// `aq_ptp_extts_pin_ctrl`: Sync1588 input on / off (when the backend
/// has `hw_extts_gpio_enable`).
fn aq_ptp_extts_pin_ctrl(nic: &mut AqNicInner) {
    let ops = nic.aq_hw_ops;
    let Some(ptp) = nic.aq_ptp.as_ref() else {
        return;
    };
    let (enable, clk_sel) = (ptp.extts_pin_enabled, ptp.ptp_clock_sel);

    if ops.supports(HwOp::ExttsGpioEnable) {
        let _ = ops.hw_extts_gpio_enable(&mut nic.hw, 0, clk_sel, enable);
    }
}

/// `aq_ptp_extts_pin_configure`: channel bound (`-EINVAL`); enabling
/// (re)starts the `POLL_SYNC_TIMER_MS` poll.
fn aq_ptp_extts_pin_configure(nic: &mut AqNicInner, index: u32, on: bool) -> Result<(), i32> {
    let Some(ptp) = nic.aq_ptp.as_mut() else {
        return Err(crate::hw::ENODEV);
    };
    let pin_index = index;

    if pin_index >= ptp.ptp_info.n_ext_ts {
        return Err(crate::hw::EINVAL);
    }

    ptp.extts_pin_enabled = on;
    if on {
        ptp.poll_timeout_ms = POLL_SYNC_TIMER_MS;
        cancel_delayed_work_sync(ptp);
        let t = ptp.poll_timeout_ms;
        schedule_delayed_work(ptp, t);
    }

    aq_ptp_extts_pin_ctrl(nic);
    Ok(())
}

/// `aq_ptp_gpio_feature_enable(ptp, rq, on)` (`ptp_clock_info.enable`).
pub fn aq_ptp_gpio_feature_enable(
    nic: &mut AqNicInner,
    rq: &ClockRequest,
    on: bool,
) -> Result<(), i32> {
    match rq {
        ClockRequest::ExtTs { index, .. } => aq_ptp_extts_pin_configure(nic, *index, on),
        ClockRequest::PerOut(p) => aq_ptp_perout_pin_configure(nic, p, on),
        ClockRequest::Pps => aq_ptp_pps_pin_configure(nic, on),
    }
}

/// `aq_ptp_verify(ptp, pin, func, chan)`: pins, their functions and
/// channels are fixed.
pub fn aq_ptp_verify(pin_config: &[PinDesc], pin: u32, func: u32, chan: u32) -> Result<(), i32> {
    // verify the requested pin is there
    let Some(p) = pin_config.get(pin as usize) else {
        return Err(crate::hw::EINVAL);
    };

    // enforce locked channels, no changing them
    if chan != p.chan {
        return Err(crate::hw::EINVAL);
    }

    // we want to keep the functions locked as well
    if func != p.func {
        return Err(crate::hw::EINVAL);
    }

    Ok(())
}

// ── TX / RX timestamps ──────────────────────────────────────────────

/// `aq_ptp_tx_hwtstamp(aq_nic, timestamp)`: the oldest queued PTP
/// frame gets `timestamp + offset_egress` when it asked for one
/// (`SKBTX_HW_TSTAMP`), then leaves the skb ring.
pub fn aq_ptp_tx_hwtstamp(nic: &mut AqNicInner, timestamp: u64) {
    let Some(ptp) = nic.aq_ptp.as_mut() else {
        return;
    };
    let Some((skb, hold)) = ptp.skb_ring.get_held() else {
        netdev_msg("err", format_args!("have timestamp but tx_queues empty"));
        return;
    };

    if let Some(cookie) = skb.cookie {
        let ts = timestamp.wrapping_add(ptp.offset_egress as i64 as u64);
        if ptp.tx_tstamps.len() < AQ_PTP_PENDING_MAX {
            ptp.tx_tstamps.push((cookie, ts));
            ptp.tx_tstamp_holds.extend(hold);
        }
    }

    aq_ptp_tx_timeout_update(ptp);
}

// `struct ethtool_tcpip4_spec` / `ethtool_tcpip6_spec` byte offsets in
// the raw `ethtool_flow_union` (`h_u` / `m_u`).
const IP4_DST: usize = 4;
const IP4_PDST: usize = 10;
const IP6_DST: usize = 16;
const IP6_PDST: usize = 34;

/// `aq_ptp_fill_udpv4_mc(fsp, rx_queue, mc_addr)`: UDP to port
/// `PTP_EV_PORT` at IPv4 `mc_addr` (host order), to `rx_queue`.
fn aq_ptp_fill_udpv4_mc(fsp: &mut EthtoolRxFlowSpec, rx_queue: u16, mc_addr: u32) {
    *fsp = EthtoolRxFlowSpec::ZERO;
    fsp.ring_cookie = u64::from(rx_queue);
    fsp.flow_type = UDP_V4_FLOW;
    fsp.h_u[IP4_PDST..IP4_PDST + 2].copy_from_slice(&PTP_EV_PORT.to_be_bytes());
    fsp.m_u[IP4_PDST..IP4_PDST + 2].copy_from_slice(&0xffffu16.to_be_bytes());
    fsp.h_u[IP4_DST..IP4_DST + 4].copy_from_slice(&mc_addr.to_be_bytes());
    fsp.m_u[IP4_DST..IP4_DST + 4].copy_from_slice(&0xffff_ffffu32.to_be_bytes());
}

/// `aq_ptp_fill_udpv6_mc(fsp, rx_queue, ip6dst_hi, ip6dst_hi_mask,
/// ip6dst_lo, ip6dst_lo_mask)`: UDP to port `PTP_EV_PORT` at the IPv6
/// address whose first / last 32-bit words (host order) are given.
fn aq_ptp_fill_udpv6_mc(
    fsp: &mut EthtoolRxFlowSpec,
    rx_queue: u16,
    ip6dst_hi: u32,
    ip6dst_hi_mask: u32,
    ip6dst_lo: u32,
    ip6dst_lo_mask: u32,
) {
    *fsp = EthtoolRxFlowSpec::ZERO;
    fsp.ring_cookie = u64::from(rx_queue);
    fsp.flow_type = UDP_V6_FLOW;
    fsp.h_u[IP6_PDST..IP6_PDST + 2].copy_from_slice(&PTP_EV_PORT.to_be_bytes());
    fsp.m_u[IP6_PDST..IP6_PDST + 2].copy_from_slice(&0xffffu16.to_be_bytes());
    // ip6dst[0]
    fsp.h_u[IP6_DST..IP6_DST + 4].copy_from_slice(&ip6dst_hi.to_be_bytes());
    fsp.m_u[IP6_DST..IP6_DST + 4].copy_from_slice(&ip6dst_hi_mask.to_be_bytes());
    // ip6dst[3]
    fsp.h_u[IP6_DST + 12..IP6_DST + 16].copy_from_slice(&ip6dst_lo.to_be_bytes());
    fsp.m_u[IP6_DST + 12..IP6_DST + 16].copy_from_slice(&ip6dst_lo_mask.to_be_bytes());
}

/// `aq_ptp_add_a2_filter`: the next reserved UDP filter from `fsp`.
fn aq_ptp_add_a2_filter(ptp: &mut AqPtp, fsp: &EthtoolRxFlowSpec, flt_idx: &mut usize) {
    let location = ptp.udp_filter[*flt_idx].location;
    let _ = aq_set_data_fl3l4(
        fsp,
        &mut ptp.udp_filter[*flt_idx],
        i32::from(location),
        true,
    );
    *flt_idx += 1;
}

/// `aq_ptp_dpath_enable(aq_ptp, enable_flags, rx_queue)`: with flags,
/// clear the four reserved UDP filters, rebuild them (A1: UDPv4 to
/// `PTP_EV_PORT`; A2: the four PTP multicast groups) and program them
/// plus the `ETH_P_1588` ethertype filter, all to `rx_queue`; without,
/// clear the UDP filters and the ethertype filter. Errors follow
/// Linux's `err` threading exactly.
pub fn aq_ptp_dpath_enable(nic: &mut AqNicInner, enable_flags: u32, rx_queue: u16) -> AqResult {
    let ops = nic.aq_hw_ops;
    let AqNicInner { hw, aq_ptp, .. } = nic;
    let Some(ptp) = aq_ptp.as_mut() else {
        return Err(NicError::NoDevice);
    };
    // `struct ethtool_rxnfc cmd = { 0 }`: one zeroed flow spec.
    let mut fsp = EthtoolRxFlowSpec::ZERO;
    let mut err: AqResult = Ok(());
    let mut flt_idx = 0usize;

    if enable_flags != 0 {
        // Clear all existing L4 filters before applying new config
        for i in 0..PTP_UDP_FILTERS_CNT {
            ptp.udp_filter[i].cmd &= !HW_ATL_RX_ENABLE_FLTR_L3L4;
            if ops.supports(HwOp::FilterL3l4Set) {
                err = ops.hw_filter_l3l4_set(hw, &ptp.udp_filter[i]);
            }
        }
        if enable_flags & AQ_HW_PTP_L4_ENABLE != 0 {
            if ptp.a1_ptp {
                fsp.ring_cookie = u64::from(rx_queue);
                fsp.flow_type = UDP_V4_FLOW;
                fsp.h_u[IP4_PDST..IP4_PDST + 2].copy_from_slice(&PTP_EV_PORT.to_be_bytes());
                fsp.m_u[IP4_PDST..IP4_PDST + 2].copy_from_slice(&0xffffu16.to_be_bytes());
                let location = ptp.udp_filter[flt_idx].location;
                err = aq_set_data_fl3l4(
                    &fsp,
                    &mut ptp.udp_filter[flt_idx],
                    i32::from(location),
                    true,
                );
                if err.is_ok() {
                    flt_idx += 1;
                }
            } else {
                aq_ptp_fill_udpv4_mc(&mut fsp, rx_queue, PTP_IPV4_MC_ADDR1);
                aq_ptp_add_a2_filter(ptp, &fsp, &mut flt_idx);

                aq_ptp_fill_udpv6_mc(
                    &mut fsp,
                    rx_queue,
                    PTP_IPV6_MC_ADDR20 << 16,
                    0xffff_0000,
                    PTP_IPV6_MC_ADDR24,
                    0x0000_ffff,
                );
                aq_ptp_add_a2_filter(ptp, &fsp, &mut flt_idx);

                aq_ptp_fill_udpv6_mc(
                    &mut fsp,
                    rx_queue,
                    PTP_IPV6_MC_ADDR10 << 16,
                    0xffff_0000,
                    PTP_IPV6_MC_ADDR14,
                    0x0000_ffff,
                );
                aq_ptp_add_a2_filter(ptp, &fsp, &mut flt_idx);

                aq_ptp_fill_udpv4_mc(&mut fsp, rx_queue, PTP_IPV4_MC_ADDR2);
                aq_ptp_add_a2_filter(ptp, &fsp, &mut flt_idx);
            }
        }

        if enable_flags & AQ_HW_PTP_L2_ENABLE != 0 {
            ptp.eth_type_filter.ethertype = ETH_P_1588;
            ptp.eth_type_filter.queue = rx_queue as i8;
        }

        if ops.supports(HwOp::FilterL3l4Set) {
            for i in 0..flt_idx {
                err = ops.hw_filter_l3l4_set(hw, &ptp.udp_filter[i]);
                if err.is_err() {
                    break;
                }
            }
        }

        if err.is_ok() && enable_flags & AQ_HW_PTP_L2_ENABLE != 0 && ops.supports(HwOp::FilterL2Set)
        {
            err = ops.hw_filter_l2_set(hw, &ptp.eth_type_filter);
        }
    } else {
        // PTP disabled, clear all UDP/L2 filters
        for i in 0..PTP_UDP_FILTERS_CNT {
            ptp.udp_filter[i].cmd &= !HW_ATL_RX_ENABLE_FLTR_L3L4;
            if ops.supports(HwOp::FilterL3l4Set) {
                err = ops.hw_filter_l3l4_set(hw, &ptp.udp_filter[i]);
            }
        }

        if err.is_ok() && ops.supports(HwOp::FilterL2Clear) {
            err = ops.hw_filter_l2_clear(hw, &ptp.eth_type_filter);
        }
    }

    err
}

/// `aq_ptp_rx_hwtstamp`: `timestamp - offset_ingress`.
fn aq_ptp_rx_hwtstamp(ptp: &AqPtp, timestamp: u64) -> u64 {
    timestamp.wrapping_sub(ptp.offset_ingress as i64 as u64)
}

/// `aq_ptp_hwtstamp_config_get`.
pub fn aq_ptp_hwtstamp_config_get(ptp: &AqPtp) -> HwTstampConfig {
    ptp.hwtstamp_config
}

/// `aq_ptp_parse_rx_filters`: which of the L2 / L4 PTP datapaths an RX
/// filter needs (unknown filters get both).
pub fn aq_ptp_parse_rx_filters(rx_filter: u32) -> u32 {
    match rx_filter {
        HWTSTAMP_FILTER_NONE => AQ_HW_PTP_DISABLE,
        HWTSTAMP_FILTER_PTP_V2_L2_EVENT
        | HWTSTAMP_FILTER_PTP_V2_L2_SYNC
        | HWTSTAMP_FILTER_PTP_V2_L2_DELAY_REQ => AQ_HW_PTP_L2_ENABLE,
        HWTSTAMP_FILTER_PTP_V1_L4_EVENT
        | HWTSTAMP_FILTER_PTP_V1_L4_SYNC
        | HWTSTAMP_FILTER_PTP_V1_L4_DELAY_REQ
        | HWTSTAMP_FILTER_PTP_V2_L4_SYNC
        | HWTSTAMP_FILTER_PTP_V2_L4_EVENT
        | HWTSTAMP_FILTER_PTP_V2_L4_DELAY_REQ => AQ_HW_PTP_L4_ENABLE,
        HWTSTAMP_FILTER_PTP_V2_EVENT
        | HWTSTAMP_FILTER_PTP_V2_SYNC
        | HWTSTAMP_FILTER_PTP_V2_DELAY_REQ
        | HWTSTAMP_FILTER_ALL => AQ_HW_PTP_L4_ENABLE | AQ_HW_PTP_L2_ENABLE,
        _ => AQ_HW_PTP_L4_ENABLE | AQ_HW_PTP_L2_ENABLE,
    }
}

/// `aq_ptp_hwtstamp_config_set(aq_ptp, config)`: reprogram the PTP
/// filters when the RX filter changed (`-EREMOTEIO` when that fails),
/// raise or drop `AQ_NIC_PTP_DPATH_UP` in `aq_ptp->aq_nic->flags` (the
/// owner), keep the config.
pub fn aq_ptp_hwtstamp_config_set(nic: &mut AqNicInner, config: &HwTstampConfig) -> AqResult {
    let ptp_en_flags = aq_ptp_parse_rx_filters(config.rx_filter);
    let Some(ptp) = nic.aq_ptp.as_ref() else {
        return Err(NicError::NotSupported);
    };
    let mut err: AqResult = Ok(());

    if ptp.hwtstamp_config.rx_filter != config.rx_filter {
        let rx_queue = ptp.ptp_rx.as_ref().map_or(0, |r| r.idx) as u16;
        err = aq_ptp_dpath_enable(nic, ptp_en_flags, rx_queue);
    }

    if err.is_err() {
        return Err(NicError::RemoteIo);
    }

    if let Some(ptp) = nic.aq_ptp.as_mut() {
        if let Some(aq_nic) = ptp.owner.upgrade() {
            if ptp_en_flags != AQ_HW_PTP_DISABLE {
                aq_nic.flags_set(AQ_NIC_PTP_DPATH_UP);
            } else {
                aq_nic.flags_clear(AQ_NIC_PTP_DPATH_UP);
            }
        }
        ptp.hwtstamp_config = *config;
    }
    Ok(())
}

/// `aq_ptp_ring(aq_nic, ring)`: whether `ring` is one of the PTP TX /
/// RX / HWTS rings (they exist only inside `aq_ptp`, so the flag set at
/// `aq_ptp_ring_alloc` is the pointer comparison).
pub fn aq_ptp_ring(ring: &AqRing) -> bool {
    ring.is_ptp
}

/// `aq_ptp_extract_ts(aq_nic, shhwtstamps, p, len)`: the backend's
/// `rx_extract_ts`; when it found a trailer `ts` gets the hardware
/// timestamp minus `offset_ingress`. Returns the trailer length.
pub fn aq_ptp_extract_ts(nic: &mut AqNicInner, p: &[u8], ts: &mut u64) -> u16 {
    let ops = nic.aq_hw_ops;
    let mut timestamp = 0u64;
    let ret = ops.rx_extract_ts(&mut nic.hw, p, &mut timestamp);

    if ret > 0 {
        if let Some(ptp) = nic.aq_ptp.as_ref() {
            *ts = aq_ptp_rx_hwtstamp(ptp, timestamp);
        }
    }

    ret
}

// ── NAPI / IRQ ──────────────────────────────────────────────────────

/// `aq_ptp_poll(napi, budget)`: TX head update + clean (TX timestamps),
/// on A1 the HWTS ring (receive, clean → TX timestamps, refill), then
/// the PTP RX ring (receive, clean with the timestamp trailer, refill);
/// any cleaning counts as a full budget; under budget the PTP vector's
/// interrupt is re-enabled. RX frames land in `out`. Returns
/// `work_done`.
pub fn aq_ptp_poll(nic: &mut AqNicInner, budget: i32, out: &mut Vec<AqRxFrame>) -> i32 {
    aq_ptp_poll_xdp(nic, budget, out, None)
}

/// [`aq_ptp_poll`] with the XDP receive context: the PTP RX ring's program
/// runs inside the clean (`__aq_ring_xdp_clean`), XDP_TX going out
/// `aq_ring_tx[ptp_rx->idx]` (none at that index: `NETDEV_TX_BUSY`).
pub fn aq_ptp_poll_xdp(
    nic: &mut AqNicInner,
    budget: i32,
    out: &mut Vec<AqRxFrame>,
    env: Option<&mut crate::vec::AqXdpEnv<'_>>,
) -> i32 {
    let ops = nic.aq_hw_ops;
    let mut was_cleaned = false;
    let mut work_done = 0i32;

    let Some(ptp) = nic.aq_ptp.as_mut() else {
        return 0;
    };
    let a1_ptp = ptp.a1_ptp;
    let vec_idx = ptp.ptp_ring_param.vec_idx;
    let (Some(mut tx), Some(mut rx)) = (ptp.ptp_tx.take(), ptp.ptp_rx.take()) else {
        return 0;
    };
    let mut hwts = ptp.hwts_rx.take();

    'exit: {
        // Processing PTP TX traffic
        if ops.hw_ring_tx_head_update(&mut nic.hw, &mut tx).is_err() {
            break 'exit;
        }

        if tx.sw_head != tx.hw_head {
            let now = now_ns();
            let mut sink = |e: TxTsEvent| match e {
                TxTsEvent::Stamp(t) => aq_ptp_tx_hwtstamp(nic, t),
                TxTsEvent::DropHead => aq_ptp_tx_skb_drop_head(nic),
            };
            tx.tx_clean_ts(Some(TxTsHook {
                ops,
                now_ns: now,
                event: &mut sink,
            }));

            was_cleaned = true;
        }

        if a1_ptp {
            if let Some(h) = hwts.as_mut() {
                // Processing HW_TIMESTAMP RX traffic
                if ops.hw_ring_hwts_rx_receive(&mut nic.hw, h).is_err() {
                    break 'exit;
                }

                if h.sw_head != h.hw_head {
                    crate::ring::aq_ring_hwts_rx_clean(h, nic);

                    if ops.hw_ring_hwts_rx_fill(&mut nic.hw, h).is_err() {
                        break 'exit;
                    }

                    was_cleaned = true;
                }
            }
        }

        // Processing PTP RX traffic
        if ops.hw_ring_rx_receive(&mut nic.hw, &mut rx).is_err() {
            break 'exit;
        }

        if rx.sw_head != rx.hw_head {
            let features = nic.hw.cfg.features;
            // aq_xdp_locking_key: the XDP receive path while any Atlantic
            // device has a program; the PTP ring records queue 0.
            let xdp = crate::netdev::aq_xdp_locking_key();
            let AqNicInner {
                hw,
                aq_ptp,
                aq_vec,
                aq_ring_tx,
                ..
            } = &mut *nic;
            let ptp_state = aq_ptp.as_deref();
            let mut extract = |hw: &mut crate::hw::AqHw, p: &[u8]| {
                // aq_ptp_extract_ts.
                let mut timestamp = 0u64;
                let ret = ops.rx_extract_ts(hw, p, &mut timestamp);
                let mut ts = 0u64;
                if ret > 0 {
                    if let Some(ptp) = ptp_state {
                        ts = aq_ptp_rx_hwtstamp(ptp, timestamp);
                    }
                }
                (ret, ts)
            };
            // aq_nic->aq_ring_tx[rx_ring->idx] for XDP_TX.
            let tx = aq_ring_tx
                .get(rx.idx as usize)
                .copied()
                .flatten()
                .and_then(|(v, t)| aq_vec.get_mut(v as usize)?.tx.get_mut(t as usize));
            let mut ctx = env.map(|e| crate::ring::AqXdpCtx {
                iface: e.iface,
                tx,
                ops,
                mirror_all: e.mirror_all,
                mirror_queues: e.mirror_queues,
                out: &mut *e.out,
            });
            let r = rx.rx_clean_ts(
                features,
                &mut work_done,
                budget,
                xdp,
                0,
                out,
                Some(&mut extract),
                ctx.as_mut(),
                Some(hw),
            );
            if r.is_err() {
                break 'exit;
            }

            let sw_tail_old = rx.sw_tail;
            if rx.rx_fill().is_err() {
                break 'exit;
            }

            if ops
                .hw_ring_rx_fill(&mut nic.hw, &mut rx, sw_tail_old)
                .is_err()
            {
                break 'exit;
            }
        }

        if was_cleaned {
            work_done = budget;
        }

        if work_done < budget {
            if let Some(ptp) = nic.aq_ptp.as_ref() {
                ptp.napi.napi_complete_done();
            }
            let _ = ops.hw_irq_enable(&mut nic.hw, 1u64 << vec_idx);
        }
    }

    if let Some(ptp) = nic.aq_ptp.as_mut() {
        ptp.ptp_tx = Some(tx);
        ptp.ptp_rx = Some(rx);
        ptp.hwts_rx = hwts;
    }
    work_done
}

/// TX timestamps and clock events to hand out after the NIC lock.
#[derive(Debug, Default)]
pub struct AqPtpDeliveries {
    pub tx_tstamps: Vec<(u64, u64)>,
    /// The requests [`Self::tx_tstamps`] answer, released after delivery.
    pub tx_tstamp_holds: Vec<Arc<narf_net::raw_sock::TxTstamp>>,
    pub clock_events: Vec<ClockEvent>,
    pub ptp_clock: Option<u32>,
}

/// Take what the last poll / work produced under the NIC lock.
pub fn aq_ptp_take_deliveries(nic: &mut AqNicInner) -> AqPtpDeliveries {
    match nic.aq_ptp.as_mut() {
        Some(ptp) => AqPtpDeliveries {
            tx_tstamps: core::mem::take(&mut ptp.tx_tstamps),
            tx_tstamp_holds: core::mem::take(&mut ptp.tx_tstamp_holds),
            clock_events: core::mem::take(&mut ptp.clock_events),
            ptp_clock: ptp.ptp_clock,
        },
        None => AqPtpDeliveries::default(),
    }
}

/// `skb_tstamp_tx` for every TX timestamp and `ptp_clock_event` for
/// every event, outside the NIC lock.
pub fn aq_ptp_deliver(nic: &AqNic, d: AqPtpDeliveries) {
    let name = nic.ifname();
    for (cookie, ns) in d.tx_tstamps {
        let _ = narf_net::raw_sock::complete_tx_timestamp(
            name,
            narf_net::nic::Timestamp {
                cookie,
                nanoseconds: ns,
                transmit: true,
                error: None,
            },
        );
    }
    if let Some(index) = d.ptp_clock {
        for ev in d.clock_events {
            let _ = narf_time::phc::clock_event(index, ev);
        }
    }
}

/// One `aq_ptp_poll` NAPI pass: poll under the lock, then the
/// timestamps and the RX frames go out with it released. `true` when
/// the pass used its whole budget (NAPI polls again).
fn aq_ptp_napi_poll(nic: &AqNic) -> bool {
    aq_ptp_napi_poll_work(nic) >= AQ_NAPI_BUDGET
}

/// [`aq_ptp_napi_poll`]'s `work_done` (the PTP NAPI poll task's pass).
pub(crate) fn aq_ptp_napi_poll_work(nic: &AqNic) -> i32 {
    let mut frames = Vec::new();
    let xdp = crate::netdev::aq_xdp_locking_key();
    let mut xout = crate::ring::AqXdpOut::default();
    let (mirror_all, mirror_queues) = if xdp {
        crate::netdev::aq_ndev_mirror_mask(nic)
    } else {
        (false, 0)
    };
    let iface = nic.ndev.ifname.get();
    let (work_done, d) = {
        let mut g = nic.lock();
        let Some(ptp) = g.aq_ptp.as_ref() else {
            return 0;
        };
        if !ptp.napi_enabled {
            return 0;
        }
        let mut env = crate::vec::AqXdpEnv {
            iface,
            mirror_all,
            mirror_queues,
            out: &mut xout,
        };
        let w = aq_ptp_poll_xdp(&mut g, AQ_NAPI_BUDGET, &mut frames, Some(&mut env));
        (w, aq_ptp_take_deliveries(&mut g))
    };
    aq_ptp_deliver(nic, d);
    crate::netdev::aq_ndev_xdp_finish(nic, xout);
    crate::netdev::aq_ndev_rx(nic, frames);
    work_done
}

/// `aq_ptp_isr` → `napi_schedule(&aq_ptp->napi)`: the PTP NAPI poll task
/// polls (`aq_ptp_poll` passes until one completes under budget and
/// re-enables the PTP vector); the interrupt thread does not.
pub fn aq_ptp_isr(nic: &TcbArc<AqNic>) {
    let napi = nic.lock().aq_ptp.as_ref().map(|p| p.napi.clone());
    if let Some(napi) = napi {
        napi.napi_schedule();
    }
}

/// The PTP NAPI instance and its generation, for its poll task (after
/// `aq_ptp_ring_start`'s `napi_enable`).
pub(crate) fn aq_ptp_napi(nic: &AqNicInner) -> Option<(Arc<crate::vec::AqNapi>, u32, u32)> {
    let ptp = nic.aq_ptp.as_ref()?;
    ptp.napi_enabled
        .then(|| (ptp.napi.clone(), ptp.napi.generation(), ptp.idx_ptp_vector))
}

/// `aq_ptp_xmit(aq_nic, skb)`: queue `frame` on the PTP TX ring. A
/// frame that is empty or does not fit is dropped (`NETDEV_TX_OK`); a
/// full skb ring is `NETDEV_TX_BUSY` (`TxRingFull`). `cookie` is the
/// stack's hardware-timestamp request (`SKBTX_HW_TSTAMP`).
pub fn aq_ptp_xmit(nic: &mut AqNicInner, frame: &[u8], cookie: Option<u64>) -> AqResult {
    aq_ptp_xmit_inner(nic, crate::nic::AqSkb::Lent(frame), cookie).map_err(|(e, _)| e)
}

/// `aq_ptp_xmit(aq_nic, skb)` for the skb `aq_ndev_start_xmit` hands it:
/// an owned frame is mapped where it lies (`aq_nic_map_skb` on the PTP
/// ring), a lent one copied. Its `SKBTX_HW_TSTAMP` is the frame's
/// `TxTiming::timestamp_cookie`; the skb ring keeps a reference on the
/// sender's request (`skb_get`), which is marked `SKBTX_IN_PROGRESS`
/// before `skb_tx_timestamp`. `NETDEV_TX_BUSY` (a full skb ring, a failed
/// map) hands the skb back.
// NETDEV_TX_BUSY hands the skb back by value for the qdisc's requeue
// (`dev_requeue_skb`); boxing it would allocate on the busy path.
#[allow(clippy::result_large_err)]
pub fn aq_ptp_xmit_skb<'a>(
    nic: &mut AqNicInner,
    skb: crate::nic::AqSkb<'a>,
) -> Result<(), (NicError, Option<crate::nic::AqSkb<'a>>)> {
    let cookie = skb.timestamp_cookie();
    aq_ptp_xmit_inner(nic, skb, cookie)
}

// NETDEV_TX_BUSY hands the skb back by value for the qdisc's requeue
// (`dev_requeue_skb`); boxing it would allocate on the busy path.
#[allow(clippy::result_large_err)]
fn aq_ptp_xmit_inner<'a>(
    nic: &mut AqNicInner,
    skb: crate::nic::AqSkb<'a>,
    cookie: Option<u64>,
) -> Result<(), (NicError, Option<crate::nic::AqSkb<'a>>)> {
    let ops = nic.aq_hw_ops;
    let AqNicInner { hw, aq_ptp, .. } = nic;
    let Some(ptp) = aq_ptp.as_mut() else {
        return Err((NicError::NotSupported, None));
    };

    let len = skb.bytes().len();
    if len == 0 {
        return Ok(());
    }

    let Some(mut ring) = ptp.ptp_tx.take() else {
        return Err((NicError::NotSupported, None));
    };

    let res = 'exit: {
        let frags = 1u32;
        // Frags cannot be bigger 16KB because PTP usually works without
        // Jumbo even in a background.
        if frags > AQ_CFG_SKB_FRAGS_MAX || frags > ring.avail_dx() {
            // Drop packet because it doesn't make sence to delay it.
            break 'exit Ok(());
        }

        let hold = skb.tx_tstamp().cloned();
        if ptp
            .skb_ring
            .put_held(
                PtpSkb {
                    cookie,
                    len: len as u32,
                },
                hold.clone(),
            )
            .is_err()
        {
            netdev_msg("err", format_args!("SKB Ring is overflow ({})!", ring.size));
            break 'exit Err((NicError::TxRingFull, Some(skb)));
        }
        // skb_shinfo(skb)->tx_flags |= SKBTX_IN_PROGRESS;
        if let Some(h) = &hold {
            h.set_in_progress();
        }
        let now = now_ns();
        aq_ptp_tx_timeout_start(ptp, now);
        // skb_tx_timestamp(skb).
        if let Some(h) = &hold {
            h.skb_tx_timestamp();
        }

        let dx = ring.sw_tail;
        let frags = match crate::nic::aq_nic_map_skb_from(
            &hw.cfg,
            &mut ring,
            skb,
            &narf_net::TxMeta::plain(),
        ) {
            Ok(frags) => frags,
            Err(skb) => break 'exit Err((NicError::TxRingFull, Some(skb))),
        };

        if frags != 0 {
            // The SKBTX_IN_PROGRESS tail of `aq_nic_map_skb`: request
            // the descriptor timestamp on Antigua.
            if ops.supports(HwOp::EnablePtp) && ops.supports(HwOp::GetClkSel) && aq_ptp_ring(&ring)
            {
                let clk_sel = ops.hw_get_clk_sel(hw) as i32;
                if clk_sel >= 0 {
                    // The frame's last descriptor is its EOP.
                    let eop = ((dx + frags - 1) % ring.size) as usize;
                    if let Some(b) = ring.buff_ring.get_mut(eop) {
                        b.request_ts = true;
                        b.clk_sel = clk_sel as u8;
                    }
                    ring.ptp_ts_deadline = now.wrapping_add(PTP_TS_DEADLINE_NS);
                }
            }
            let err = ops.hw_ring_tx_xmit(hw, &mut ring, frags);
            if err.is_ok() {
                ring.stats.tx.packets += 1;
                ring.stats.tx.bytes += len as u64;
            }
            err.map_err(|e| (e, None))
        } else {
            Err((NicError::TxRingFull, None))
        }
    };

    ptp.ptp_tx = Some(ring);
    res
}

/// `aq_ptp_service_task`: the TX timestamp timeout.
pub fn aq_ptp_service_task(nic: &mut AqNicInner) {
    let Some(ptp) = nic.aq_ptp.as_mut() else {
        return;
    };
    aq_ptp_tx_timeout_check(ptp, now_ns());
}

/// `aq_ptp_irq_alloc`: `request_irq` on MSI-X / MSI vector
/// `idx_ptp_vector` for [`aq_ptp_isr`]; `-EINVAL` without one.
pub fn aq_ptp_irq_alloc(nic: &TcbArc<AqNic>) -> AqResult {
    let Some(idx_ptp_vector) = nic.lock().aq_ptp.as_ref().map(|p| p.idx_ptp_vector) else {
        return Ok(());
    };
    let msi = nic
        .pdev
        .as_ref()
        .is_some_and(|p| p.pci_irq_vector(idx_ptp_vector).is_some());
    if !msi {
        return Err(NicError::Invalid);
    }
    crate::pci::request_irq(
        nic,
        idx_ptp_vector,
        crate::pci::AqIrqHandler::Nic(aq_ptp_isr),
    )
}

/// `aq_ptp_irq_free`: `free_irq` of the PTP vector (its task exits on
/// its next wake).
pub fn aq_ptp_irq_free(nic: &AqNic, inner: &AqNicInner) {
    let Some(ptp) = inner.aq_ptp.as_ref() else {
        return;
    };
    crate::pci::free_irq(nic, ptp.idx_ptp_vector);
}

// ── rings ───────────────────────────────────────────────────────────

/// `aq_ptp_ring_init`: TX init + `hw_ring_tx_init`, RX init +
/// `hw_ring_rx_init` + fill (`hw_ring_rx_fill(0)`); on A1 also the HWTS
/// ring (`hw_ring_rx_init` + `hw_ring_hwts_rx_fill`).
pub fn aq_ptp_ring_init(nic: &mut AqNicInner) -> AqResult {
    let ops = nic.aq_hw_ops;
    let AqNicInner { hw, aq_ptp, .. } = nic;
    let Some(ptp) = aq_ptp.as_mut() else {
        return Ok(());
    };
    let param = ptp.ptp_ring_param;
    let (Some(tx), Some(rx)) = (ptp.ptp_tx.as_mut(), ptp.ptp_rx.as_mut()) else {
        return Err(NicError::NoMemory);
    };

    tx.init(AtlRingType::Tx);
    ops.hw_ring_tx_init(hw, tx, &param)?;

    rx.init(AtlRingType::Rx);
    ops.hw_ring_rx_init(hw, rx, &param)?;

    if let Err(e) = rx.rx_fill() {
        rx.rx_deinit();
        return Err(e);
    }
    if let Err(e) = ops.hw_ring_rx_fill(hw, rx, 0) {
        rx.rx_deinit();
        return Err(e);
    }

    if ptp.a2_ptp {
        return Ok(());
    }

    let Some(hwts) = ptp.hwts_rx.as_mut() else {
        if let Some(rx) = ptp.ptp_rx.as_mut() {
            rx.rx_deinit();
        }
        return Err(NicError::NoMemory);
    };
    hwts.init(AtlRingType::Rx);
    ops.hw_ring_rx_init(hw, hwts, &param)?;
    ops.hw_ring_hwts_rx_fill(hw, hwts)?;

    Ok(())
}

/// `aq_ptp_ring_start`: start TX, RX (and on A1 the HWTS ring), then
/// `napi_enable`.
pub fn aq_ptp_ring_start(nic: &mut AqNicInner) -> AqResult {
    let ops = nic.aq_hw_ops;
    let AqNicInner { hw, aq_ptp, .. } = nic;
    let Some(ptp) = aq_ptp.as_mut() else {
        return Ok(());
    };

    if let Some(tx) = ptp.ptp_tx.as_mut() {
        ops.hw_ring_tx_start(hw, tx)?;
    }
    if let Some(rx) = ptp.ptp_rx.as_mut() {
        ops.hw_ring_rx_start(hw, rx)?;
    }
    if ptp.a1_ptp {
        if let Some(hwts) = ptp.hwts_rx.as_mut() {
            ops.hw_ring_rx_start(hw, hwts)?;
        }
    }

    ptp.napi_enabled = true;
    ptp.napi.napi_enable();
    Ok(())
}

/// `aq_ptp_ring_stop`: stop TX, RX (and on A1 the HWTS ring), then
/// `napi_disable`.
pub fn aq_ptp_ring_stop(nic: &mut AqNicInner) {
    let ops = nic.aq_hw_ops;
    let AqNicInner { hw, aq_ptp, .. } = nic;
    let Some(ptp) = aq_ptp.as_mut() else {
        return;
    };

    if let Some(tx) = ptp.ptp_tx.as_mut() {
        let _ = ops.hw_ring_tx_stop(hw, tx);
    }
    if let Some(rx) = ptp.ptp_rx.as_mut() {
        let _ = ops.hw_ring_rx_stop(hw, rx);
    }
    if ptp.a1_ptp {
        if let Some(hwts) = ptp.hwts_rx.as_mut() {
            let _ = ops.hw_ring_rx_stop(hw, hwts);
        }
    }

    ptp.napi_enabled = false;
    ptp.napi.napi_disable();
}

/// `aq_ptp_ring_deinit`: clean the TX ring (timestamps still owed are
/// handed out), deinit the RX ring.
pub fn aq_ptp_ring_deinit(nic: &mut AqNicInner) {
    let ops = nic.aq_hw_ops;
    let Some(ptp) = nic.aq_ptp.as_mut() else {
        return;
    };
    if ptp.ptp_tx.is_none() || ptp.ptp_rx.is_none() {
        return;
    }
    let Some(mut tx) = ptp.ptp_tx.take() else {
        return;
    };

    let now = now_ns();
    let mut sink = |e: TxTsEvent| match e {
        TxTsEvent::Stamp(t) => aq_ptp_tx_hwtstamp(nic, t),
        TxTsEvent::DropHead => aq_ptp_tx_skb_drop_head(nic),
    };
    tx.tx_clean_ts(Some(TxTsHook {
        ops,
        now_ns: now,
        event: &mut sink,
    }));

    if let Some(ptp) = nic.aq_ptp.as_mut() {
        ptp.ptp_tx = Some(tx);
        if let Some(rx) = ptp.ptp_rx.as_mut() {
            rx.rx_deinit();
        }
    }
}

/// `aq_ptp_ring_alloc`: the PTP TX and RX rings at
/// `aq_ptp_ring_idx(tc_mode)`, on A1 the HWTS ring at
/// `PTP_HWST_RING_IDX` (`rxds` descriptors), the skb ring (`rxds`
/// entries), and the PTP vector's ring parameters. Failures free what
/// was allocated.
pub fn aq_ptp_ring_alloc(nic: &mut AqNicInner) -> AqResult {
    let xdp_prog = nic.xdp_prog.clone();
    let AqNicInner { hw, aq_ptp, .. } = nic;
    let Some(ptp) = aq_ptp.as_mut() else {
        return Ok(());
    };
    let cfg = &hw.cfg;

    let tx_ring_idx = aq_ptp_ring_idx(cfg.tc_mode);
    let mut tx = AqRing::tx_alloc(tx_ring_idx, cfg)?;
    tx.is_ptp = true;

    let rx_ring_idx = aq_ptp_ring_idx(cfg.tc_mode);
    let mut rx = match AqRing::rx_alloc_xdp(rx_ring_idx, cfg, xdp_prog) {
        Ok(r) => r,
        Err(e) => {
            tx.free();
            return Err(e);
        }
    };
    rx.is_ptp = true;

    let mut hwts = None;
    if ptp.a1_ptp {
        match crate::ring::aq_ring_hwts_rx_alloc_on(
            crate::ring::ring_dev(cfg),
            PTP_HWST_RING_IDX,
            cfg.rxds,
            u32::from(cfg.aq_hw_caps.rxd_size),
        ) {
            Ok(mut r) => {
                r.is_ptp = true;
                hwts = Some(r);
            }
            Err(e) => {
                rx.free();
                tx.free();
                return Err(e);
            }
        }
    }

    if ptp.skb_ring.init(cfg.rxds).is_err() {
        if let Some(h) = hwts.as_mut() {
            crate::ring::aq_ring_hwts_rx_free(h);
        }
        rx.free();
        tx.free();
        return Err(NicError::NoMemory);
    }

    ptp.ptp_tx = Some(tx);
    ptp.ptp_rx = Some(rx);
    ptp.hwts_rx = hwts;

    ptp.ptp_ring_param.vec_idx = ptp.idx_ptp_vector;
    ptp.ptp_ring_param.cpu = ptp.ptp_ring_param.vec_idx + u32::from(cfg.aq_rss.base_cpu_number);
    let cpu = ptp.ptp_ring_param.cpu as usize;
    ptp.ptp_ring_param.affinity_mask.set(cpu);

    Ok(())
}

/// `aq_ptp_ring_free`: the TX, RX (and A1 HWTS) rings and the skb
/// ring.
pub fn aq_ptp_ring_free(nic: &mut AqNicInner) {
    let Some(ptp) = nic.aq_ptp.as_mut() else {
        return;
    };

    if let Some(mut r) = ptp.ptp_tx.take() {
        r.free();
    }
    if let Some(mut r) = ptp.ptp_rx.take() {
        r.free();
    }
    if ptp.a1_ptp {
        if let Some(mut r) = ptp.hwts_rx.take() {
            crate::ring::aq_ring_hwts_rx_free(&mut r);
        }
    }

    ptp.skb_ring.release();
}

// ── clock registration ──────────────────────────────────────────────

/// `ptp_offset_init`.
fn ptp_offset_init(ptp: &mut AqPtp, idx: usize, mbps: u32, egress: i32, ingress: i32) {
    ptp.ptp_offset[idx] = PtpTmOffset {
        mbps,
        egress,
        ingress,
    };
}

/// `aq_ptp_offset_init_from_fw`: the firmware / Antigua table for
/// 100M, 1G, 2.5G, 5G, 10G (10M stays zero).
fn aq_ptp_offset_init_from_fw(ptp: &mut AqPtp, offsets: &hw_atl_ptp_offset) {
    let o = *offsets;
    // Load offsets for PTP
    for i in 0..ptp.ptp_offset.len() {
        let (mbps, egress, ingress) = match i {
            // 100M
            PTP_OFFSET_IDX_100 => (100, o.egress_100, o.ingress_100),
            // 1G
            PTP_OFFSET_IDX_1000 => (1000, o.egress_1000, o.ingress_1000),
            // 2.5G
            PTP_OFFSET_IDX_2500 => (2500, o.egress_2500, o.ingress_2500),
            // 5G
            PTP_OFFSET_IDX_5000 => (5000, o.egress_5000, o.ingress_5000),
            // 10G
            PTP_OFFSET_IDX_10000 => (10000, o.egress_10000, o.ingress_10000),
            _ => continue,
        };
        ptp_offset_init(ptp, i, mbps, i32::from(egress), i32::from(ingress));
    }
}

/// `aq_ptp_offset_init`.
fn aq_ptp_offset_init(ptp: &mut AqPtp, offsets: &hw_atl_ptp_offset) {
    ptp.ptp_offset = [PtpTmOffset::default(); 6];
    aq_ptp_offset_init_from_fw(ptp, offsets);
}

/// `aq_ptp_gpio_init(info, hw_info)`: a PEROUT pin per GPIO whose
/// firmware function is the next `GPIO_PIN_FUNCTION_PTPn`, plus one
/// EXTTS pin (channel 0) when the PHY has the Sync1588 timestamp pin.
pub fn aq_ptp_gpio_init(info: &mut AqPtpClockInfo, hw_info: &hw_atl_info) {
    let gpio_pin = hw_info.gpio_pin;
    let caps_ex = hw_info.caps_ex;
    let mut pin_desc: Vec<PinDesc> = Vec::new();
    let mut extts_pin_cnt = 0u32;
    let mut out_pin_cnt = 0u32;

    for (i, &func) in gpio_pin.iter().enumerate().take(MAX_PTP_GPIO_COUNT - 1) {
        if func == GPIO_PIN_FUNCTION_PTP0 + out_pin_cnt {
            let name = alloc::format!("AQ_GPIO{i}");
            pin_desc.push(PinDesc::new(
                &name,
                out_pin_cnt,
                narf_time::phc::PTP_PF_PEROUT,
                out_pin_cnt,
            ));
            out_pin_cnt += 1;
        }
    }

    info.n_per_out = out_pin_cnt;

    if caps_ex & (1 << CAPS_EX_PHY_CTRL_TS_PIN) != 0 {
        extts_pin_cnt += 1;

        let name = alloc::format!("AQ_GPIO{out_pin_cnt}");
        pin_desc.push(PinDesc::new(
            &name,
            out_pin_cnt,
            narf_time::phc::PTP_PF_EXTTS,
            0,
        ));
    }

    info.n_pins = out_pin_cnt + extts_pin_cnt;
    info.n_ext_ts = extts_pin_cnt;
    // PPS is a 1 s PEROUT on output 0 (`aq_ptp_pps_pin_configure`
    // refuses without one), so the caps flag follows n_per_out.
    // It was never set, so userspace saw pps=0 on hardware whose
    // PPS path exists (tracker #3720).
    info.pps = out_pin_cnt != 0;

    if info.n_pins == 0 {
        return;
    }

    info.pin_config = pin_desc;
}

/// `aq_ptp_clock_init(aq_nic, state)`: set the clock to wall time (A1
/// on every link change, A2 at first init); on A2 after a link change
/// re-arm the PTP filters for the configured RX filter (link up) or
/// clear them (no usable link).
pub fn aq_ptp_clock_init(nic: &mut AqNicInner, state: AqPtpState) {
    let Some(ptp) = nic.aq_ptp.as_ref() else {
        return;
    };
    let a1_ptp = ptp.a1_ptp;

    if a1_ptp || state == AqPtpState::FirstInit {
        let wall = narf_time::now_wall();
        let ns = (wall.secs as u64)
            .wrapping_mul(NSEC_PER_SEC)
            .wrapping_add(u64::from(wall.nanos));
        let _ = aq_ptp_settime(nic, ns);
    }

    if !a1_ptp && state != AqPtpState::FirstInit {
        let Some(ptp) = nic.aq_ptp.as_ref() else {
            return;
        };
        let ptp_en_flags = aq_ptp_parse_rx_filters(if state == AqPtpState::LinkUp {
            ptp.hwtstamp_config.rx_filter
        } else {
            HWTSTAMP_FILTER_NONE
        });
        let rx_queue = ptp.ptp_rx.as_ref().map_or(0, |r| r.idx) as u16;
        if aq_ptp_dpath_enable(nic, ptp_en_flags, rx_queue).is_err() {
            netdev_msg(
                "warn",
                format_args!("PTP RX filter restore failed in link change"),
            );
        }
    }
}

/// `aq_ptp_init(aq_nic, idx_ptp_vec)`: no PTP (and success) unless the
/// chip is Atlantic or Antigua, the backend reads a PTP clock, Atlantic
/// firmware can enable PTP, a spare IRQ vector exists and (Atlantic)
/// the firmware reports `CAPS_EX_PHY_PTP_EN`. Otherwise: offsets (from
/// the mailbox, or Antigua's constants), pins, `ptp_clock_register`,
/// the clock enabled on TSG clock 0, the ethertype and four L3/L4
/// filters reserved, and the clock set (`AQ_PTP_FIRST_INIT`). `owner`
/// is the NIC the PHC and the poll work reach back to.
pub fn aq_ptp_init(nic: &mut AqNicInner, idx_ptp_vec: u32, owner: TcbWeak<AqNic>) -> AqResult {
    let a1_ptp = nic.hw.is_chip_feature(ATL_HW_CHIP_ATLANTIC);
    let a2_ptp = nic.hw.is_chip_feature(ATL_HW_CHIP_ANTIGUA);
    let ops = nic.aq_hw_ops;

    if !a1_ptp && !a2_ptp {
        nic.aq_ptp = None;
        return Ok(());
    }

    if !ops.supports(HwOp::GetPtpTs) {
        nic.aq_ptp = None;
        return Ok(());
    }

    if a1_ptp {
        let fw_enable_ptp = nic.hw.fw_ops.is_some_and(|fw| fw.supports(FwOp::EnablePtp));
        if !fw_enable_ptp {
            nic.aq_ptp = None;
            return Ok(());
        }
    }

    // PTP requires at least 1 free irq vector for itself
    if nic.irqvecs <= AQ_HW_PTP_IRQS {
        netdev_msg(
            "warn",
            format_args!("Disabling PTP due to insufficient number of available IRQ vectors."),
        );
        nic.aq_ptp = None;
        return Ok(());
    }

    let mut mbox = Box::new(hw_atl_utils_mbox::ZERO);
    if a1_ptp {
        *mbox = crate::hw_atl::utils::hw_atl_utils_mpi_read_stats(&nic.hw);
        let caps_ex = mbox.info.caps_ex;
        if caps_ex & (1 << CAPS_EX_PHY_PTP_EN) == 0 {
            nic.aq_ptp = None;
            return Ok(());
        }
    } else if a2_ptp {
        mbox.info.ptp_offset = hw_atl_ptp_offset {
            ingress_100: HW_ATL2_PTP_OFFSET_INGRESS_100 as u16,
            egress_100: HW_ATL2_PTP_OFFSET_EGRESS_100 as u16,
            ingress_1000: HW_ATL2_PTP_OFFSET_INGRESS_1000 as u16,
            egress_1000: HW_ATL2_PTP_OFFSET_EGRESS_1000 as u16,
            ingress_2500: HW_ATL2_PTP_OFFSET_INGRESS_2500 as u16,
            egress_2500: HW_ATL2_PTP_OFFSET_EGRESS_2500 as u16,
            ingress_5000: HW_ATL2_PTP_OFFSET_INGRESS_5000 as u16,
            egress_5000: HW_ATL2_PTP_OFFSET_EGRESS_5000 as u16,
            ingress_10000: HW_ATL2_PTP_OFFSET_INGRESS_10000 as u16,
            egress_10000: HW_ATL2_PTP_OFFSET_EGRESS_10000 as u16,
        };
    }

    let mut ptp = Box::new(AqPtp {
        owner: owner.clone(),
        a1_ptp,
        a2_ptp,
        ..AqPtp::default()
    });

    let offsets = mbox.info.ptp_offset;
    aq_ptp_offset_init(&mut ptp, &offsets);
    ptp.ptp_info = AqPtpClockInfo::default();
    let info = mbox.info;
    aq_ptp_gpio_init(&mut ptp.ptp_info, &info);
    let clock = narf_lib::sync::shared_arc(AqPtpClock {
        nic: owner,
        n_ext_ts: ptp.ptp_info.n_ext_ts,
        n_per_out: ptp.ptp_info.n_per_out,
        pps: ptp.ptp_info.pps,
        pins: ptp.ptp_info.pin_config.clone(),
        dialed_ppb: AtomicI32::new(0),
    });
    ptp.ptp_clock = Some(narf_time::phc::register(clock));
    aq_ptp_tx_timeout_init(&mut ptp.ptp_tx_timeout);

    ptp.offset_egress = 0;
    ptp.offset_ingress = 0;

    // netif_napi_add: `ptp.napi` (AqPtp::default), polled by its task.

    ptp.idx_ptp_vector = idx_ptp_vec;

    nic.aq_ptp = Some(ptp);

    // enable ptp counter
    let ptp_clock_sel = ATL_TSG_CLOCK_SEL_0;
    if let Some(p) = nic.aq_ptp.as_mut() {
        p.ptp_clock_sel = ptp_clock_sel;
    }
    nic.hw.flags_set(AQ_HW_PTP_AVAILABLE);
    if a1_ptp {
        if let Ok(fw) = nic.hw.fw() {
            fw.enable_ptp(&mut nic.hw, true);
        }
    }
    if a2_ptp {
        ops.enable_ptp(&mut nic.hw, ptp_clock_sel, true);
    }

    // INIT_DELAYED_WORK(&aq_ptp->poll_sync, aq_ptp_poll_sync_work_cb).
    let eth_loc = nic.aq_nic_reserve_filter(AqRxFilterType::Ethertype);
    let mut udp_locs = [0u8; PTP_UDP_FILTERS_CNT];
    for loc in udp_locs.iter_mut() {
        *loc = nic.aq_nic_reserve_filter(AqRxFilterType::L3l4);
    }
    if let Some(p) = nic.aq_ptp.as_mut() {
        p.eth_type_filter.location = eth_loc;
        for (f, loc) in p.udp_filter.iter_mut().zip(udp_locs) {
            f.location = loc;
        }
    }

    aq_ptp_clock_init(nic, AqPtpState::FirstInit);
    let n_pins = nic.aq_ptp.as_ref().map_or(0, |p| p.ptp_info.n_pins);
    netdev_msg("info", format_args!("Enable PTP Support. {n_pins} GPIO(s)"));

    Ok(())
}

/// `aq_ptp_unregister`: `ptp_clock_unregister`.
pub fn aq_ptp_unregister(nic: &mut AqNicInner) {
    let Some(ptp) = nic.aq_ptp.as_mut() else {
        return;
    };

    if let Some(index) = ptp.ptp_clock.take() {
        narf_time::phc::unregister(index);
    }
}

/// `aq_ptp_free`: stop the poll work, disable PTP (A1 firmware, A2
/// TSG), release the reserved filters, clear `AQ_HW_PTP_AVAILABLE`,
/// drop `aq_ptp`.
pub fn aq_ptp_free(nic: &mut AqNicInner) {
    let ops = nic.aq_hw_ops;
    let Some(ptp) = nic.aq_ptp.as_mut() else {
        return;
    };

    cancel_delayed_work_sync(ptp);
    let (a1_ptp, a2_ptp, clk_sel) = (ptp.a1_ptp, ptp.a2_ptp, ptp.ptp_clock_sel);
    let eth_loc = ptp.eth_type_filter.location;
    let udp_locs: [u8; PTP_UDP_FILTERS_CNT] = core::array::from_fn(|i| ptp.udp_filter[i].location);

    // disable ptp
    if a1_ptp {
        if let Ok(fw) = nic.hw.fw() {
            fw.enable_ptp(&mut nic.hw, false);
        }
    }

    if a2_ptp {
        ops.enable_ptp(&mut nic.hw, clk_sel, false);
    }

    nic.aq_nic_release_filter(AqRxFilterType::Ethertype, u32::from(eth_loc));
    for loc in udp_locs {
        nic.aq_nic_release_filter(AqRxFilterType::L3l4, u32::from(loc));
    }

    // netif_napi_del.
    nic.hw.flags_clear(AQ_HW_PTP_AVAILABLE);
    nic.aq_ptp = None;
}

/// `aq_ptp_get_ptp_clock`: the PHC index (`ptp_clock_index`).
pub fn aq_ptp_get_ptp_clock(ptp: &AqPtp) -> Option<u32> {
    ptp.ptp_clock
}

// ── Sync1588 (EXTTS) poll ───────────────────────────────────────────

/// `schedule_delayed_work(&aq_ptp->poll_sync, delay)`: a no-op while
/// pending; fixtures (`disable_timer_tasks`) only mark it pending and
/// run [`aq_ptp_poll_sync_work_cb`] by hand.
fn schedule_delayed_work(ptp: &mut AqPtp, delay_ms: u32) {
    if ptp.poll_sync.pending {
        return;
    }
    ptp.poll_sync.pending = true;
    let Some(nic) = ptp.owner.upgrade() else {
        return;
    };
    if !nic.timer_tasks_enabled() {
        return;
    }
    let gen = ptp.poll_sync.gen;
    narf_scheduler::spawn(async move {
        aq_ptp_poll_sync_work(nic, gen, delay_ms).await;
    });
}

/// `cancel_delayed_work_sync(&aq_ptp->poll_sync)`.
fn cancel_delayed_work_sync(ptp: &mut AqPtp) {
    ptp.poll_sync.gen = ptp.poll_sync.gen.wrapping_add(1);
    ptp.poll_sync.pending = false;
}

/// The `poll_sync` delayed work: sleep, run the callback under the NIC
/// lock, deliver its EXTTS events, re-arm while it asks to.
async fn aq_ptp_poll_sync_work(nic: TcbArc<AqNic>, gen: u32, delay_ms: u32) {
    let mut delay = delay_ms;
    loop {
        narf_time::sleep_ms(u64::from(delay)).await;
        let (d, again) = {
            let mut g = nic.lock();
            let current = g
                .aq_ptp
                .as_ref()
                .is_some_and(|p| p.poll_sync.gen == gen && p.poll_sync.pending);
            if !current {
                return;
            }
            if let Some(p) = g.aq_ptp.as_mut() {
                p.poll_sync.pending = false;
            }
            let again = aq_ptp_poll_sync_work_cb(&mut g);
            if let Some(p) = g.aq_ptp.as_mut() {
                if again {
                    // schedule_delayed_work from the callback.
                    p.poll_sync.pending = true;
                    delay = p.poll_timeout_ms;
                }
            }
            (aq_ptp_take_deliveries(&mut g), again)
        };
        aq_ptp_deliver(&nic, d);
        if !again {
            return;
        }
    }
}

/// `aq_ptp_get_sync1588_ts`: PTP external GPIO nanoseconds count (0
/// without `hw_get_sync_ts`).
fn aq_ptp_get_sync1588_ts(nic: &mut AqNicInner) -> u64 {
    let ops = nic.aq_hw_ops;
    if ops.supports(HwOp::GetSyncTs) {
        return ops.hw_get_sync_ts(&mut nic.hw).unwrap_or(0);
    }
    0
}

/// `aq_ptp_start_work`: with the EXTTS pin on, remember the current
/// Sync1588 latch and start the poll.
fn aq_ptp_start_work(nic: &mut AqNicInner) {
    let enabled = nic.aq_ptp.as_ref().is_some_and(|p| p.extts_pin_enabled);
    if enabled {
        let ts = aq_ptp_get_sync1588_ts(nic);
        if let Some(ptp) = nic.aq_ptp.as_mut() {
            ptp.poll_timeout_ms = POLL_SYNC_TIMER_MS;
            ptp.last_sync1588_ts = ts;
            let t = ptp.poll_timeout_ms;
            schedule_delayed_work(ptp, t);
        }
    }
}

/// `aq_ptp_link_change`: poll the Sync1588 input only while the link
/// is up.
pub fn aq_ptp_link_change(nic: &mut AqNicInner) -> AqResult {
    if nic.aq_ptp.is_none() {
        return Ok(());
    }

    if nic.hw.aq_link_status.mbps != 0 {
        aq_ptp_start_work(nic);
    } else if let Some(ptp) = nic.aq_ptp.as_mut() {
        cancel_delayed_work_sync(ptp);
    }

    Ok(())
}

/// `aq_ptp_sync_ts_updated`: a new Sync1588 latch, read until two
/// consecutive reads agree (0 after three disagreeing reads).
fn aq_ptp_sync_ts_updated(nic: &mut AqNicInner) -> Option<u64> {
    let last = nic.aq_ptp.as_ref()?.last_sync1588_ts;
    let mut sync_ts = aq_ptp_get_sync1588_ts(nic);

    if sync_ts != last {
        let mut sync_ts2 = aq_ptp_get_sync1588_ts(nic);
        if sync_ts != sync_ts2 {
            sync_ts = sync_ts2;
            sync_ts2 = aq_ptp_get_sync1588_ts(nic);
            if sync_ts != sync_ts2 {
                netdev_msg(
                    "err",
                    format_args!("aq_ptp_sync_ts_updated: Unable to get correct GPIO TS"),
                );
                sync_ts = 0;
            }
        }

        return Some(sync_ts);
    }
    None
}

/// `aq_ptp_check_sync1588`: a triggered Sync1588 pin becomes a
/// `PTP_CLOCK_EXTTS` event (index `n_pins - 1`, the latch converted with
/// `hw_ts_to_sys_clock`) while the EXTTS pin is enabled.
fn aq_ptp_check_sync1588(nic: &mut AqNicInner) {
    // Sync1588 pin was triggered
    let Some(sync_ts) = aq_ptp_sync_ts_updated(nic) else {
        return;
    };
    let ops = nic.aq_hw_ops;
    let enabled = nic.aq_ptp.as_ref().is_some_and(|p| p.extts_pin_enabled);
    if enabled {
        let time = ops.hw_ts_to_sys_clock(&mut nic.hw, sync_ts).unwrap_or(0);
        if let Some(ptp) = nic.aq_ptp.as_mut() {
            let index = ptp.ptp_info.n_pins.wrapping_sub(1);
            if ptp.clock_events.len() < AQ_PTP_PENDING_MAX {
                ptp.clock_events.push(ClockEvent::ExtTs {
                    index,
                    timestamp_ns: time,
                });
            }
        }
    }

    if let Some(ptp) = nic.aq_ptp.as_mut() {
        ptp.last_sync1588_ts = sync_ts;
    }
}

/// `aq_ptp_poll_sync_work_cb`: check the Sync1588 latch; `true` when
/// the work re-arms (`poll_timeout_ms`, EXTTS still enabled).
pub fn aq_ptp_poll_sync_work_cb(nic: &mut AqNicInner) -> bool {
    aq_ptp_check_sync1588(nic);

    nic.aq_ptp.as_ref().is_some_and(|p| p.extts_pin_enabled)
}

// ── ethtool ─────────────────────────────────────────────────────────

/// `aq_ptp_get_ring_cnt(aq_nic, ring_type)`: the PTP rings ethtool
/// reports (A1 has the extra HWTS RX ring).
pub fn aq_ptp_get_ring_cnt(nic: &AqNicInner, ring_type: AtlRingType) -> u32 {
    let Some(ptp) = nic.aq_ptp.as_ref() else {
        return 0;
    };

    // Additional RX ring is allocated for PTP HWTS on A1
    if ptp.a1_ptp && ring_type == AtlRingType::Rx {
        2
    } else {
        1
    }
}

/// `aq_ptp_get_stats(aq_nic, data)`: the PTP RX, TX (and A1 HWTS)
/// ring counters. `aq_ptp_get_ring_cnt` counts every ring whenever
/// `aq_ptp` exists (Linux's rings are embedded structs, always
/// present), so an unallocated ring pads its counted width with
/// zeroes instead of shifting the following rings' values against
/// `aq_ethtool_get_strings`' names.
pub fn aq_ptp_get_stats(nic: &AqNicInner, data: &mut Vec<u64>) {
    let Some(ptp) = nic.aq_ptp.as_ref() else {
        return;
    };

    let rx_width = crate::ethtool::AQ_ETHTOOL_QUEUE_RX_STAT_NAMES.len();
    let tx_width = crate::ethtool::AQ_ETHTOOL_QUEUE_TX_STAT_NAMES.len();
    match ptp.ptp_rx.as_ref() {
        Some(r) => {
            r.fill_stats_data(data);
        }
        None => data.resize(data.len() + rx_width, 0),
    }
    match ptp.ptp_tx.as_ref() {
        Some(r) => {
            r.fill_stats_data(data);
        }
        None => data.resize(data.len() + tx_width, 0),
    }

    if ptp.a1_ptp {
        // Only Receive ring for HWTS
        match ptp.hwts_rx.as_ref() {
            Some(r) => {
                r.fill_stats_data(data);
            }
            None => data.resize(data.len() + rx_width, 0),
        }
    }
}

// ── the PHC (`aq_ptp_clock` / `ptp_clock_info`) ─────────────────────

/// The registered PHC (`struct ptp_clock_info aq_ptp_clock` with the
/// pins `aq_ptp_gpio_init` found). Every op takes the NIC lock and
/// runs the `aq_ptp_*` callback.
#[derive(Debug)]
pub struct AqPtpClock {
    nic: TcbWeak<AqNic>,
    n_ext_ts: u32,
    n_per_out: u32,
    pps: bool,
    pins: Vec<PinDesc>,
    /// The last dialed frequency as ppb (`frequency_ppb`). The exact
    /// `ptp->dialed_frequency` a modes-0 `clock_adjtime` reads back is the
    /// PTP core's (`narf_time::phc` registry state); Atlantic has no
    /// `.adjphase` / `.getmaxphase`, so ADJ_OFFSET stays -EOPNOTSUPP there
    /// (the `HardwareClock` defaults).
    dialed_ppb: AtomicI32,
}

impl AqPtpClock {
    fn with_ptp<R>(&self, f: impl FnOnce(&mut AqNicInner) -> R) -> Result<R, i32> {
        let nic = self.nic.upgrade().ok_or(crate::hw::ENODEV)?;
        let mut g = nic.lock();
        if g.aq_ptp.is_none() {
            return Err(crate::hw::ENODEV);
        }
        Ok(f(&mut g))
    }
}

impl HardwareClock for AqPtpClock {
    /// `aq_ptp_gettime`.
    fn read_ns(&self) -> Result<u64, i32> {
        self.with_ptp(aq_ptp_gettime)
    }
    /// `aq_ptp_settime`.
    fn set_ns(&self, ns: u64) -> Result<(), i32> {
        self.with_ptp(|g| aq_ptp_settime(g, ns))?
    }
    /// `aq_ptp_adjtime` (ADJ_SETOFFSET; the PTP core applies no
    /// frequency with an offset).
    fn adjust(&self, delta_ns: i64, _ppb: i32) -> Result<(), i32> {
        self.with_ptp(|g| aq_ptp_adjtime(g, delta_ns))?
    }
    fn frequency_ppb(&self) -> i32 {
        self.dialed_ppb.load(Ordering::Acquire)
    }
    fn max_adjust_ppb(&self) -> u32 {
        AQ_PTP_MAX_ADJ
    }
    /// `aq_ptp_adjfine`. The `max_adj` bound (-ERANGE) is the PTP core's
    /// (`narf_time::phc::clock_adjtime`, Linux `ptp_clock_adjtime`); the
    /// dialed frequency it reads back is recorded here after a successful
    /// call.
    fn adjfine(&self, scaled_ppm: i64) -> Result<(), i32> {
        self.with_ptp(|g| aq_ptp_adjfine(g, scaled_ppm))??;
        let ppb = narf_time::phc::scaled_ppm_to_ppb(scaled_ppm);
        self.dialed_ppb.store(ppb as i32, Ordering::Release);
        Ok(())
    }
    fn n_ext_ts(&self) -> u32 {
        self.n_ext_ts
    }
    fn n_per_out(&self) -> u32 {
        self.n_per_out
    }
    fn pps(&self) -> bool {
        self.pps
    }
    fn pin_config(&self) -> Vec<PinDesc> {
        self.pins.clone()
    }
    /// `aq_ptp_gpio_feature_enable`.
    fn enable(&self, request: &ClockRequest, on: bool) -> Result<(), i32> {
        self.with_ptp(|g| aq_ptp_gpio_feature_enable(g, request, on))?
    }
    /// `aq_ptp_verify`.
    fn verify(&self, pin: u32, func: u32, chan: u32) -> Result<(), i32> {
        aq_ptp_verify(&self.pins, pin, func, chan)
    }
}
