// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

//! Interrupt vectors (ring pairs per IRQ) — Linux `atlantic/aq_vec.c`.
//!
//! A vector owns one TX + one RX ring per traffic class
//! (`ring[AQ_CFG_TCS_MAX][2]`); `AQ_NIC_CFG_TCVEC2RING` maps
//! (tc, vector) to the hardware queue index. [`AqVec::poll`] is
//! `aq_vec_poll` (NAPI): TX head update + clean, RX receive + clean +
//! refill, then `napi_complete_done` and re-enable the vector's interrupt
//! when under budget. [`AqNapi`] is the NAPI instance the ISR schedules and
//! a poll task serves.

#![allow(dead_code)]

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use core::task::Waker;

use narf_lib::sync::IrqSafeSpinLock;

// The kernel services, through the OS facade (`crate::os`).
use crate::os::{narf_lib, narf_net, narf_scheduler, narf_time};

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

// ── NAPI ────────────────────────────────────────────────────────────

const NAPI_STATE_SCHED: u32 = 1 << 0;
const NAPI_STATE_MISSED: u32 = 1 << 1;
const NAPI_STATE_DISABLE: u32 = 1 << 2;
/// A poll pass is running (`__napi_poll` inside `net_rx_action`, which owns
/// `SCHED` in Linux); `napi_disable` waits for it to end.
const NAPI_STATE_IN_POLL: u32 = 1 << 3;

/// `struct napi_struct`'s scheduling half: `NAPI_STATE_SCHED` (one poller
/// owns the instance), `NAPI_STATE_MISSED` (a `napi_schedule` landed while
/// it was being polled) and `NAPI_STATE_DISABLE`. The poll runs in a task
/// per instance ([`aq_napi_poll_task`], `net_rx_action`): the ISR only
/// schedules (`napi_schedule`), each pass polls with `NAPI_POLL_WEIGHT`,
/// a pass under budget completes (`napi_complete_done`) and re-enables the
/// interrupt, and a pass that used its budget stays scheduled and is
/// polled again after the task yielded to the executor — bounded like a
/// softirq run and handed on like `ksoftirqd`
/// (`narf_net::napi::softirq_run` / `deferral_run`).
pub struct AqNapi {
    state: AtomicU32,
    /// Bumped by `napi_enable` / `napi_disable`; a poll task of another
    /// generation exits.
    gen: AtomicU32,
    waker: IrqSafeSpinLock<Option<Waker>>,
    /// The deferral (`ksoftirqd`) task's wake for the end of a generation.
    deferral_waker: IrqSafeSpinLock<Option<Waker>>,
    /// The softirq / `ksoftirqd` hand-over of the instance.
    pub handoff: narf_net::napi::SoftirqHandoff,
    /// What `napi_defer_hard_irqs` has left (`napi->defer_hard_irqs_count`).
    deferral: narf_net::napi::CompletionDeferral,
    /// `napi->timer` for the pump to wait by, in nanoseconds; 0: none.
    pub(crate) timer_ns: AtomicU64,
    /// `napi->napi_id` (`napi_hash_add` at enable; 0 while disabled).
    pub napi_id: AtomicU32,
}

impl core::fmt::Debug for AqNapi {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AqNapi")
            .field("state", &self.state.load(Ordering::Relaxed))
            .field("gen", &self.gen.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl Default for AqNapi {
    fn default() -> Self {
        Self::new()
    }
}

impl AqNapi {
    /// `netif_napi_add`: scheduled and disabled until `napi_enable`.
    pub fn new() -> Self {
        Self {
            state: AtomicU32::new(NAPI_STATE_SCHED | NAPI_STATE_DISABLE),
            gen: AtomicU32::new(0),
            waker: IrqSafeSpinLock::new(None),
            deferral_waker: IrqSafeSpinLock::new(None),
            handoff: narf_net::napi::SoftirqHandoff::new(),
            deferral: narf_net::napi::CompletionDeferral::new(),
            timer_ns: AtomicU64::new(0),
            napi_id: AtomicU32::new(0),
        }
    }

    /// `napi_enable`: clears `SCHED` / `DISABLE`; returns the generation a
    /// poll task serves.
    pub fn napi_enable(&self) -> u32 {
        // `napi_disable` cancelled the timer.
        self.timer_ns.store(0, Ordering::Release);
        self.state.store(0, Ordering::Release);
        self.gen.fetch_add(1, Ordering::AcqRel) + 1
    }

    /// `napi_disable`'s first half: no further scheduling and no new pass
    /// (`NAPI_STATE_DISABLE`, `SCHED` taken); the poll tasks exit at their
    /// next wake. A pass already running finishes:
    /// [`Self::napi_disable_sync`] waits for it.
    pub fn napi_disable(&self) {
        self.state
            .fetch_or(NAPI_STATE_DISABLE | NAPI_STATE_SCHED, Ordering::AcqRel);
        self.gen.fetch_add(1, Ordering::AcqRel);
        self.wake();
        let w = self.deferral_waker.lock().take();
        if let Some(w) = w {
            w.wake();
        }
    }

    /// `napi_disable`'s wait: return once no poll pass is in flight
    /// (`while (val & (NAPIF_STATE_SCHED | NAPIF_STATE_NPSVC))
    /// usleep_range(20, 200)`). The pass takes the NIC lock, so this must be
    /// called without it; a pass never yields, so one in flight runs on
    /// another CPU.
    pub fn napi_disable_sync(&self) {
        while self.state.load(Ordering::Acquire) & NAPI_STATE_IN_POLL != 0 {
            let _ = narf_scheduler::responsive_spin_until(
                || self.state.load(Ordering::Acquire) & NAPI_STATE_IN_POLL == 0,
                narf_time::Deadline::after_ms(10),
            );
        }
    }

    /// Start a poll pass: refused (`false`) once `napi_disable` began, else
    /// the pass is in flight until [`Self::poll_end`].
    pub fn poll_begin(&self) -> bool {
        let mut v = self.state.load(Ordering::Acquire);
        loop {
            if v & NAPI_STATE_DISABLE != 0 {
                return false;
            }
            match self.state.compare_exchange(
                v,
                v | NAPI_STATE_IN_POLL,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(cur) => v = cur,
            }
        }
    }

    /// End the pass [`Self::poll_begin`] started.
    pub fn poll_end(&self) {
        self.state.fetch_and(!NAPI_STATE_IN_POLL, Ordering::AcqRel);
    }

    /// The generation [`Self::napi_enable`] last returned.
    pub fn generation(&self) -> u32 {
        self.gen.load(Ordering::Acquire)
    }

    /// `napi_schedule`: `napi_schedule_prep` (refused while disabled; an
    /// instance already scheduled records `NAPI_STATE_MISSED`) and
    /// `__napi_schedule` (wake the poll). `true` when this call scheduled
    /// it.
    pub fn napi_schedule(&self) -> bool {
        let mut v = self.state.load(Ordering::Acquire);
        loop {
            if v & NAPI_STATE_DISABLE != 0 {
                return false;
            }
            let new = if v & NAPI_STATE_SCHED != 0 {
                v | NAPI_STATE_MISSED
            } else {
                v | NAPI_STATE_SCHED
            };
            match self
                .state
                .compare_exchange(v, new, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => break,
                Err(cur) => v = cur,
            }
        }
        if v & NAPI_STATE_SCHED != 0 {
            return false;
        }
        self.wake();
        true
    }

    /// `napi_complete_done`: clears `SCHED`, unless a schedule was missed
    /// while polling — then the instance stays scheduled (`__napi_schedule`)
    /// and `false` says it will be polled again.
    pub fn napi_complete_done(&self) -> bool {
        let mut v = self.state.load(Ordering::Acquire);
        loop {
            let (new, done) = if v & NAPI_STATE_MISSED != 0 {
                ((v & !NAPI_STATE_MISSED) | NAPI_STATE_SCHED, false)
            } else {
                (v & !NAPI_STATE_SCHED, true)
            };
            match self
                .state
                .compare_exchange(v, new, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return done,
                Err(cur) => v = cur,
            }
        }
    }

    /// The rest of `napi_complete_done`. The poll completed the instance with the NIC lock
    /// held, and here the stack gets frames, so the pass does this after the poll. As with
    /// `aq_vec_poll` the interrupt is on whatever the settings say; `napi_defer_hard_irqs`
    /// has the instance polled again at each `gro_flush_timeout`.
    fn completed(&self, work_done: i32) {
        let done = self
            .deferral
            .complete(self.napi_id.load(Ordering::Acquire), work_done > 0);
        self.timer_ns.store(done.timeout_ns, Ordering::Release);
    }

    /// `napi_watchdog`: schedule the instance without `NAPI_STATE_MISSED`, as this is no
    /// interrupt of the device.
    fn napi_watchdog(&self) {
        let _ = self
            .state
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |v| {
                (v & NAPI_STATE_DISABLE == 0).then_some(v | NAPI_STATE_SCHED)
            });
    }

    /// `NAPI_STATE_SCHED`.
    pub fn is_scheduled(&self) -> bool {
        self.state.load(Ordering::Acquire) & NAPI_STATE_SCHED != 0
    }

    fn wake(&self) {
        let w = self.waker.lock().take();
        if let Some(w) = w {
            w.wake();
        }
    }

    /// Resolves `true` once the pump handed the instance to the deferral
    /// task (`wakeup_softirqd`), `false` once generation `gen` ended.
    async fn deferred(&self, gen: u32) -> bool {
        let mut taken = core::pin::pin!(self.handoff.taken());
        core::future::poll_fn(|cx| {
            if self.gen.load(Ordering::Acquire) != gen {
                return core::task::Poll::Ready(false);
            }
            *self.deferral_waker.lock() = Some(cx.waker().clone());
            if self.gen.load(Ordering::Acquire) != gen {
                return core::task::Poll::Ready(false);
            }
            taken.as_mut().poll(cx).map(|()| true)
        })
        .await
    }

    /// Resolves `true` once the deferral task handed the instance back,
    /// `false` once generation `gen` ended.
    async fn returned(&self, gen: u32) -> bool {
        let mut back = core::pin::pin!(self.handoff.returned());
        core::future::poll_fn(|cx| {
            if self.gen.load(Ordering::Acquire) != gen {
                return core::task::Poll::Ready(false);
            }
            *self.waker.lock() = Some(cx.waker().clone());
            if self.gen.load(Ordering::Acquire) != gen {
                return core::task::Poll::Ready(false);
            }
            back.as_mut().poll(cx).map(|()| true)
        })
        .await
    }

    /// Resolves `true` once the instance is scheduled for generation `gen`, which the
    /// timer of its last completion does too, `false` once that generation ended.
    pub(crate) async fn scheduled(&self, gen: u32) -> bool {
        let timeout = self.timer_ns.swap(0, Ordering::AcqRel);
        let mut timer = (timeout != 0).then(|| {
            narf_time::schedule_hrtimeout_range(narf_time::Deadline::after_ns(timeout), 0)
        });
        core::future::poll_fn(|cx| {
            let fired = timer.as_mut().is_some_and(|timer| {
                core::future::Future::poll(core::pin::Pin::new(timer), cx).is_ready()
            });
            if fired {
                timer = None;
                self.napi_watchdog();
            }
            let ready = |n: &Self| {
                if n.gen.load(Ordering::Acquire) != gen {
                    Some(false)
                } else if n.state.load(Ordering::Acquire) & (NAPI_STATE_SCHED | NAPI_STATE_DISABLE)
                    == NAPI_STATE_SCHED
                {
                    Some(true)
                } else {
                    None
                }
            };
            if let Some(r) = ready(self) {
                return core::task::Poll::Ready(r);
            }
            *self.waker.lock() = Some(cx.waker().clone());
            match ready(self) {
                Some(r) => core::task::Poll::Ready(r),
                None => core::task::Poll::Pending,
            }
        })
        .await
    }
}

/// One poll pass of a NAPI instance for generation `gen` (`__napi_poll`):
/// none once the generation ended or `napi_disable` began; else `poll`
/// (the instance's poll, returning `work_done`) runs as the in-flight pass
/// `napi_disable` waits for.
fn napi_pass(napi: &AqNapi, gen: u32, poll: &mut impl FnMut() -> i32) -> (u32, bool) {
    if napi.generation() != gen || !napi.poll_begin() {
        return (0, false);
    }
    let w = poll();
    if w < crate::nic::AQ_NAPI_BUDGET {
        napi.completed(w);
    }
    napi.poll_end();
    (w.max(0) as u32, napi.is_scheduled())
}

/// The NAPI pump of one instance for generation `gen` (`net_rx_action` →
/// `__napi_poll`): wait for `napi_schedule`, then poll — a pass that leaves
/// the instance scheduled (budget used, or a schedule missed) is polled
/// again after a yield, within the softirq bound; past it the instance goes
/// to the deferral task ([`aq_napi_deferral_task`], `ksoftirqd`) and the
/// pump waits for it back. Spawned on the CPU the instance's interrupt is
/// steered to, ahead of that CPU's tasks (`narf_net::napi::rx_pump_spec`).
/// Exits once the generation ends (`napi_disable`).
/// Without a deferral task (`deferral_task` false: the module build) the
/// pump carries on as `ksoftirqd` itself after a yield.
pub(crate) async fn aq_napi_poll_task(
    napi: Arc<AqNapi>,
    gen: u32,
    deferral_task: bool,
    mut poll: impl FnMut() -> i32,
) {
    use narf_net::napi::{deferral_run, softirq_run, SoftirqEnd};
    loop {
        if !napi.scheduled(gen).await {
            return;
        }
        let end = softirq_run(
            || napi_pass(&napi, gen, &mut poll),
            || false,
            &napi.handoff,
            narf_time::monotonic_ns,
        )
        .await;
        if end != SoftirqEnd::Deferred {
            continue;
        }
        if deferral_task {
            if !napi.returned(gen).await {
                return;
            }
        } else {
            deferral_run(
                || napi_pass(&napi, gen, &mut poll),
                &napi.handoff,
                narf_time::monotonic_ns,
            )
            .await;
        }
    }
}

/// The deferral task of one instance (`ksoftirqd` on the same CPU, at the
/// CPU's normal class, `narf_net::napi::rx_deferral_spec`): bounded runs
/// once the pump handed the instance over, then hands it back. Exits once
/// the generation ends, handing back an instance it still held.
pub(crate) async fn aq_napi_deferral_task(
    napi: Arc<AqNapi>,
    gen: u32,
    mut poll: impl FnMut() -> i32,
) {
    use narf_net::napi::deferral_run;
    while napi.deferred(gen).await {
        deferral_run(
            || napi_pass(&napi, gen, &mut poll),
            &napi.handoff,
            narf_time::monotonic_ns,
        )
        .await;
    }
    if napi.handoff.is_deferred() {
        napi.handoff.hand_back();
    }
}

/// What [`AqVec::poll_clean`] leaves for [`AqVec::poll_refill`]: the work
/// done, whether every TX ring was cleaned within its budget, and which tcs'
/// RX rings were cleaned without error and want their refill (bit per tc).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct AqVecPass {
    pub work_done: i32,
    pub was_tx_cleaned: bool,
    pub refill: u32,
    /// An op error ended the clean walk (`goto err_exit`): the refill
    /// must not re-arm the vector's interrupt (poll-error backoff).
    pub error: bool,
}

/// `struct aq_vec_s`.
#[derive(Debug)]
pub struct AqVec {
    /// Per-tc TX rings (`ring[tc][AQ_VEC_TX_ID]`); `len()` is `tx_rings`.
    pub tx: Vec<AqRing>,
    /// Per-tc RX rings (`ring[tc][AQ_VEC_RX_ID]`); `len()` is `rx_rings`.
    pub rx: Vec<AqRing>,
    pub aq_ring_param: AqRingParam,
    /// `napi` (`netif_napi_add` in `aq_vec_alloc`).
    pub napi: Arc<AqNapi>,
    /// Consecutive poll passes that ended on an op error (poll-error
    /// backoff: the IRQ stays masked, the service-task watchdog
    /// retries via `napi_schedule` and escalates to a reset).
    pub poll_errors: u32,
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
                affinity_mask: narf_lib::cpumask::CpuMask::single(cpu as usize),
            },
            // netif_napi_add(aq_nic_get_ndev(aq_nic), &self->napi, aq_vec_poll).
            napi: Arc::new(AqNapi::new()),
            poll_errors: 0,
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

    /// `aq_vec_start`: `hw_ring_tx_start` + `hw_ring_rx_start` per tc,
    /// then `napi_enable` (the caller starts the poll task for the
    /// returned generation).
    pub fn start(&mut self, ops: &dyn HwOps, hw: &mut AqHw) -> AqResult {
        for tc in 0..self.tx.len() {
            ops.hw_ring_tx_start(hw, &mut self.tx[tc])?;
            if let Some(rx) = self.rx.get_mut(tc) {
                ops.hw_ring_rx_start(hw, rx)?;
            }
        }
        self.napi.napi_enable();
        Ok(())
    }

    /// `aq_vec_stop`: `hw_ring_tx_stop` + `hw_ring_rx_stop` per tc, then
    /// `napi_disable`. Errors are ignored, as in Linux.
    pub fn stop(&mut self, ops: &dyn HwOps, hw: &mut AqHw) {
        for tc in 0..self.tx.len() {
            let _ = ops.hw_ring_tx_stop(hw, &mut self.tx[tc]);
            if let Some(rx) = self.rx.get_mut(tc) {
                let _ = ops.hw_ring_rx_stop(hw, rx);
            }
        }
        self.napi.napi_disable();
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
        env: Option<&mut AqXdpEnv<'_>>,
    ) -> i32 {
        let pass = self.poll_clean(ops, hw, budget, xdp, out, env);
        self.poll_refill(ops, hw, budget, pass)
    }

    /// `aq_vec_poll` up to the delivery: for each tc, TX head update +
    /// clean + queue state, RX receive + clean (the XDP verdicts inside the
    /// loop). The frames for the stack land in `out`; Linux hands each to
    /// `napi_gro_receive` inside the clean, before the refill, so the caller
    /// delivers them (and flushes the XDP redirects) before
    /// [`Self::poll_refill`] — the refill then sees exactly the page
    /// references the stack kept (`pg_reuses` / `pg_flips`).
    pub fn poll_clean(
        &mut self,
        ops: &dyn HwOps,
        hw: &mut AqHw,
        budget: i32,
        xdp: bool,
        out: &mut Vec<AqRxFrame>,
        mut env: Option<&mut AqXdpEnv<'_>>,
    ) -> AqVecPass {
        let mut pass = AqVecPass {
            work_done: 0,
            was_tx_cleaned: true,
            refill: 0,
            error: false,
        };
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
                pass.error = true;
                break;
            }
            if tx.sw_head != tx.hw_head {
                was_tx_cleaned &= tx.tx_clean();
                tx.update_queue_state();
            }
            let Some(rx) = rxs.get_mut(tc) else {
                break;
            };
            if ops.hw_ring_rx_receive(hw, rx).is_err() {
                pass.error = true;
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
                if r.is_err() {
                    pass.error = true;
                    break;
                }
                // The refill follows, once the frames are delivered.
                pass.refill |= 1 << tc;
            }
        }
        pass.work_done = work_done;
        pass.was_tx_cleaned = was_tx_cleaned;
        pass
    }

    /// The rest of `aq_vec_poll` after [`Self::poll_clean`]: each cleaned RX
    /// ring's refill (`aq_ring_rx_fill` + `hw_ring_rx_fill`; an error ends the
    /// walk, `goto err_exit`), then a TX ring cleaned only up to its budget
    /// claims the whole budget, and under budget `napi_complete_done` and
    /// the vector's interrupt (`hw_irq_enable(1 << vec_idx)`). Returns
    /// `work_done`.
    pub fn poll_refill(
        &mut self,
        ops: &dyn HwOps,
        hw: &mut AqHw,
        budget: i32,
        pass: AqVecPass,
    ) -> i32 {
        let mut work_done = pass.work_done;
        let mut error = pass.error;
        for tc in 0..self.rx.len() {
            if pass.refill & (1 << tc) == 0 {
                continue;
            }
            let rx = &mut self.rx[tc];
            let sw_tail_old = rx.sw_tail;
            if rx.rx_fill().is_err() {
                // Publish whatever the partial fill wrote: the tail must
                // never later advance over descriptors this pass left
                // unwritten (a wedged RX ring), so hand the hardware the
                // filled prefix before ending the walk.
                let _ = ops.hw_ring_rx_fill(hw, rx, sw_tail_old);
                error = true;
                break;
            }
            if ops.hw_ring_rx_fill(hw, rx, sw_tail_old).is_err() {
                error = true;
                break;
            }
        }
        if !pass.was_tx_cleaned {
            work_done = budget;
        }
        if error {
            // Poll-error backoff (deliberate Linux deviation): complete
            // NAPI but do not re-enable the vector's interrupt — an
            // erroring datapath re-armed at once storms or wedges. The
            // service-task watchdog retries with `napi_schedule` once
            // per interval and escalates repeated errors to a reset.
            self.poll_errors = self.poll_errors.saturating_add(1);
            self.napi.napi_complete_done();
        } else {
            self.poll_errors = 0;
            if work_done < budget {
                self.napi.napi_complete_done();
                let _ = ops.hw_irq_enable(hw, 1u64 << self.aq_ring_param.vec_idx);
            }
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
    pub fn affinity_mask(&self) -> narf_lib::cpumask::CpuMask {
        self.aq_ring_param.affinity_mask
    }
}

/// `aq_vec_isr`: `napi_schedule(&self->napi)` — the vector's NAPI poll
/// task ([`aq_napi_poll_task`]) polls; the interrupt thread does not.
pub async fn aq_vec_isr(nic: &AqNic, idx: u32) {
    let napi = nic.lock().aq_vec.get(idx as usize).map(|v| v.napi.clone());
    if let Some(napi) = napi {
        napi.napi_schedule();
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
