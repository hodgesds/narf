//! Interrupt vectors (ring pairs per IRQ) — Linux `atlantic/aq_vec.c`.
//!
//! A vector owns one TX + one RX ring per traffic class
//! (`ring[AQ_CFG_TCS_MAX][2]`); `AQ_NIC_CFG_TCVEC2RING` maps
//! (tc, vector) to the hardware queue index. [`AqVec::poll`] is
//! `aq_vec_poll` (NAPI): TX head update + clean, RX receive + clean +
//! refill, then re-enable the vector's interrupt when under budget.

#![allow(dead_code)]

use alloc::vec::Vec;

// The kernel services, through the OS facade (`crate::os`).
use crate::os::narf_scheduler;

use crate::hw::{AqHw, AqNicCfg, AqResult, HwOp, HwOps, AQ_HW_QUEUES};
use crate::nic::AqNic;
use crate::ring::{AqRing, AqRingParam, AqRxFrame, AqXdpCtx, AqXdpOut, AtlRingType};

/// What the NAPI poll hands the XDP receive path from outside the NIC lock:
/// the netdev name (the program's interface), which frames the ring
/// consumers copy, and where redirects / copies queue for after the lock.
#[derive(Debug)]
pub struct AqXdpEnv<'a> {
    pub iface: &'a str,
    pub mirror_all: bool,
    pub mirror_queues: u64,
    pub out: &'a mut AqXdpOut,
}

/// `AQ_VEC_TX_ID`.
pub const AQ_VEC_TX_ID: usize = 0;
/// `AQ_VEC_RX_ID`.
pub const AQ_VEC_RX_ID: usize = 1;

/// Where `aq_nic_s.aq_ring_tx[idx]` points: (vector, tc).
pub type TxRingRef = Option<(u8, u8)>;

/// `struct aq_vec_s`.
#[derive(Debug)]
pub struct AqVec {
    /// Per-tc TX rings (`ring[tc][AQ_VEC_TX_ID]`); `len()` is `tx_rings`.
    pub tx: Vec<AqRing>,
    /// Per-tc RX rings (`ring[tc][AQ_VEC_RX_ID]`); `len()` is `rx_rings`.
    pub rx: Vec<AqRing>,
    pub aq_ring_param: AqRingParam,
}

impl AqVec {
    /// `aq_vec_alloc`: vector `idx`, CPU `idx + aq_rss.base_cpu_number`,
    /// affinity mask with that CPU set.
    pub fn alloc(idx: u32, cfg: &AqNicCfg) -> Self {
        let cpu = idx + u32::from(cfg.aq_rss.base_cpu_number);
        Self {
            tx: Vec::new(),
            rx: Vec::new(),
            aq_ring_param: AqRingParam {
                vec_idx: idx,
                cpu,
                affinity_mask: if cpu < 64 { 1u64 << cpu } else { 0 },
            },
        }
    }

    /// `tx_rings`.
    pub fn tx_rings(&self) -> u32 {
        self.tx.len() as u32
    }

    /// `rx_rings`.
    pub fn rx_rings(&self) -> u32 {
        self.rx.len() as u32
    }

    /// `aq_vec_ring_alloc`: one TX + RX ring per tc at hardware queue
    /// `AQ_NIC_CFG_TCVEC2RING(cfg, tc, idx)`, recording each TX ring in
    /// `aq_ring_tx` (`aq_nic_set_tx_ring`). On failure every ring is
    /// freed again (`aq_vec_ring_free`).
    pub fn ring_alloc(
        &mut self,
        idx: u32,
        cfg: &AqNicCfg,
        aq_ring_tx: &mut [TxRingRef; AQ_HW_QUEUES],
        xdp_prog: bool,
    ) -> AqResult {
        self.ring_alloc_inner(idx, cfg, aq_ring_tx, xdp_prog, None)
    }

    /// [`AqVec::ring_alloc`] with the device's XDP program, which each RX
    /// ring keeps (`aq_ring_rx_alloc`: `self->xdp_prog = aq_nic->xdp_prog`).
    pub fn ring_alloc_xdp(
        &mut self,
        idx: u32,
        cfg: &AqNicCfg,
        aq_ring_tx: &mut [TxRingRef; AQ_HW_QUEUES],
        xdp_prog: Option<crate::nic::AqXdpProg>,
    ) -> AqResult {
        let layout = xdp_prog.is_some();
        self.ring_alloc_inner(idx, cfg, aq_ring_tx, layout, xdp_prog)
    }

    fn ring_alloc_inner(
        &mut self,
        idx: u32,
        cfg: &AqNicCfg,
        aq_ring_tx: &mut [TxRingRef; AQ_HW_QUEUES],
        xdp_layout: bool,
        xdp_prog: Option<crate::nic::AqXdpProg>,
    ) -> AqResult {
        for tc in 0..u32::from(cfg.tcs) {
            let idx_ring = cfg.tcvec2ring(tc, idx);
            let tx = match AqRing::tx_alloc(idx_ring, cfg) {
                Ok(r) => r,
                Err(e) => {
                    self.ring_free();
                    return Err(e);
                }
            };
            self.tx.push(tx);
            if let Some(slot) = aq_ring_tx.get_mut(idx_ring as usize) {
                *slot = Some((idx as u8, tc as u8));
            }
            // xdp_rxq_info_reg / _reg_mem_model(MEM_TYPE_PAGE_SHARED):
            // NARF has no XDP rxq registry; the page model is the ring's.
            let rx = match match xdp_prog.clone() {
                Some(p) => AqRing::rx_alloc_xdp(idx_ring, cfg, Some(p)),
                None => AqRing::rx_alloc(idx_ring, cfg, xdp_layout),
            } {
                Ok(r) => r,
                Err(e) => {
                    self.ring_free();
                    return Err(e);
                }
            };
            self.rx.push(rx);
        }
        Ok(())
    }

    /// `aq_vec_init`: per tc — TX ring init + `hw_ring_tx_init`, RX ring
    /// init + `hw_ring_rx_init`, RX fill + `hw_ring_rx_fill(0)`.
    pub fn init(&mut self, ops: &dyn HwOps, hw: &mut AqHw) -> AqResult {
        let param = self.aq_ring_param;
        for tc in 0..self.tx.len() {
            let tx = &mut self.tx[tc];
            tx.init(AtlRingType::Tx);
            ops.hw_ring_tx_init(hw, tx, &param)?;
            let Some(rx) = self.rx.get_mut(tc) else {
                break;
            };
            rx.init(AtlRingType::Rx);
            ops.hw_ring_rx_init(hw, rx, &param)?;
            rx.rx_fill()?;
            ops.hw_ring_rx_fill(hw, rx, 0)?;
        }
        Ok(())
    }

    /// `aq_vec_start`: `hw_ring_tx_start` + `hw_ring_rx_start` per tc
    /// (then `napi_enable`).
    pub fn start(&mut self, ops: &dyn HwOps, hw: &mut AqHw) -> AqResult {
        for tc in 0..self.tx.len() {
            ops.hw_ring_tx_start(hw, &mut self.tx[tc])?;
            if let Some(rx) = self.rx.get_mut(tc) {
                ops.hw_ring_rx_start(hw, rx)?;
            }
        }
        Ok(())
    }

    /// `aq_vec_stop`: `hw_ring_tx_stop` + `hw_ring_rx_stop` per tc
    /// (then `napi_disable`). Errors are ignored, as in Linux.
    pub fn stop(&mut self, ops: &dyn HwOps, hw: &mut AqHw) {
        for tc in 0..self.tx.len() {
            let _ = ops.hw_ring_tx_stop(hw, &mut self.tx[tc]);
            if let Some(rx) = self.rx.get_mut(tc) {
                let _ = ops.hw_ring_rx_stop(hw, rx);
            }
        }
    }

    /// `aq_vec_deinit`: `aq_ring_tx_deinit` + `aq_ring_rx_deinit`.
    pub fn deinit(&mut self) {
        for tc in 0..self.tx.len() {
            self.tx[tc].tx_deinit();
            if let Some(rx) = self.rx.get_mut(tc) {
                rx.rx_deinit();
            }
        }
    }

    /// `aq_vec_ring_free`.
    pub fn ring_free(&mut self) {
        for r in self.tx.iter_mut() {
            r.free();
        }
        for r in self.rx.iter_mut() {
            r.free();
        }
        self.tx.clear();
        self.rx.clear();
    }

    /// `aq_vec_poll` (the NAPI poll, minus `napi_complete_done`): for
    /// each tc, TX head update + clean + queue state, RX receive + clean
    /// and refill. Frames land in `out`. An op error ends the walk (Linux
    /// `goto err_exit`) but the pass still completes: a TX ring cleaned
    /// only up to its budget claims the whole budget, and under budget
    /// the vector's interrupt is re-enabled
    /// (`hw_irq_enable(1 << vec_idx)`). Returns `work_done`. `xdp`
    /// selects `__aq_ring_xdp_clean` over `__aq_ring_rx_clean` (a program
    /// is attached: `aq_xdp_locking_key`).
    pub fn poll(
        &mut self,
        ops: &dyn HwOps,
        hw: &mut AqHw,
        budget: i32,
        xdp: bool,
        out: &mut Vec<AqRxFrame>,
    ) -> i32 {
        self.poll_xdp(ops, hw, budget, xdp, out, None)
    }

    /// [`AqVec::poll`] with the XDP receive context: each RX ring's
    /// program runs inside the clean loop (`aq_xdp_run_prog`), XDP_TX goes
    /// out the same-index TX ring of this vector (`aq_ring_tx[rx_ring->idx]`),
    /// and redirects and the ring consumer's copies queue in `env`.
    pub fn poll_xdp(
        &mut self,
        ops: &dyn HwOps,
        hw: &mut AqHw,
        budget: i32,
        xdp: bool,
        out: &mut Vec<AqRxFrame>,
        mut env: Option<&mut AqXdpEnv<'_>>,
    ) -> i32 {
        let mut work_done = 0i32;
        let mut was_tx_cleaned = true;
        let features = hw.cfg.features;
        let ring_per_tc = hw.cfg.ring_per_tc();
        let aq_vecs = hw.cfg.vecs;
        for tc in 0..self.tx.len() {
            if let Some(rx) = self.rx.get_mut(tc) {
                rx.stats.rx.polls += 1;
            }
            let Self {
                tx: txs, rx: rxs, ..
            } = self;
            let tx = &mut txs[tc];
            if ops.supports(HwOp::RingTxHeadUpdate) && ops.hw_ring_tx_head_update(hw, tx).is_err() {
                break;
            }
            if tx.sw_head != tx.hw_head {
                was_tx_cleaned = tx.tx_clean();
                tx.update_queue_state();
            }
            let Some(rx) = rxs.get_mut(tc) else {
                break;
            };
            if ops.hw_ring_rx_receive(hw, rx).is_err() {
                break;
            }
            if rx.sw_head != rx.hw_head {
                let remaining = budget - work_done;
                // AQ_NIC_RING2QMAP(aq_nic, ring->idx).
                let qmap = rx.idx / ring_per_tc * aq_vecs + rx.idx % ring_per_tc;
                let mut ctx = env.as_deref_mut().map(|e| AqXdpCtx {
                    iface: e.iface,
                    tx: Some(&mut *tx),
                    ops,
                    mirror_all: e.mirror_all,
                    mirror_queues: e.mirror_queues,
                    out: &mut *e.out,
                });
                let r = rx.rx_clean_ts(
                    features,
                    &mut work_done,
                    remaining,
                    xdp,
                    qmap as u16,
                    out,
                    None,
                    ctx.as_mut(),
                    Some(&mut *hw),
                );
                drop(ctx);
                if r.is_err() {
                    break;
                }
                let sw_tail_old = rx.sw_tail;
                if rx.rx_fill().is_err() {
                    break;
                }
                if ops.hw_ring_rx_fill(hw, rx, sw_tail_old).is_err() {
                    break;
                }
            }
        }
        if !was_tx_cleaned {
            work_done = budget;
        }
        if work_done < budget {
            let _ = ops.hw_irq_enable(hw, 1u64 << self.aq_ring_param.vec_idx);
        }
        work_done
    }

    /// `aq_vec_is_valid_tc`.
    pub fn is_valid_tc(&self, tc: u32) -> bool {
        tc < self.rx_rings() && tc < self.tx_rings()
    }

    /// `aq_vec_get_sw_stats`: RX then TX ring counters for `tc`.
    pub fn get_sw_stats(&self, tc: u32, data: &mut Vec<u64>) -> u32 {
        if !self.is_valid_tc(tc) {
            return 0;
        }
        let mut count = self.rx[tc as usize].fill_stats_data(data);
        count += self.tx[tc as usize].fill_stats_data(data);
        count
    }

    /// `aq_vec_get_affinity_mask`.
    pub fn affinity_mask(&self) -> u64 {
        self.aq_ring_param.affinity_mask
    }
}

/// `aq_vec_isr`: `napi_schedule(&self->napi)`. NARF runs the NAPI poll
/// here, in the interrupt thread: `aq_vec_poll` passes of
/// `NAPI_POLL_WEIGHT` until one finishes under budget (which re-enabled
/// the vector), yielding between passes as the NAPI softirq does.
pub async fn aq_vec_isr(nic: &AqNic, idx: u32) {
    while nic.aq_vec_napi_poll(idx as usize) {
        narf_scheduler::yield_now().await;
    }
}

/// `aq_vec_isr_legacy` (shared INTx): read the cause register; with a
/// cause pending mask this vector and schedule its NAPI, otherwise
/// re-enable vector 0 and report `IRQ_NONE`.
pub async fn aq_vec_isr_legacy(nic: &AqNic, idx: u32) {
    let scheduled = {
        let mut g = nic.lock();
        let ops = g.aq_hw_ops;
        let Some(vec_idx) = g.aq_vec.get(idx as usize).map(|v| v.aq_ring_param.vec_idx) else {
            return;
        };
        match ops.hw_irq_read(&mut g.hw) {
            Err(_) => false,
            Ok(0) => {
                let _ = ops.hw_irq_enable(&mut g.hw, 1);
                false
            }
            Ok(_) => {
                let _ = ops.hw_irq_disable(&mut g.hw, 1u64 << vec_idx);
                true
            }
        }
    };
    if scheduled {
        aq_vec_isr(nic, idx).await;
    }
}
