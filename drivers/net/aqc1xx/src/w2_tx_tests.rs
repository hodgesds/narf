// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

//! Fixtures for wave-2 lane tx: the per-queue transmit contract
//! (`narf_net::txq::TxBackpressure`, Linux `aq_ring_update_queue_state` /
//! `aq_ring_queue_stop` / `aq_ring_queue_wake` from `aq_nic_xmit` and
//! `aq_vec_poll`), owned-frame TX mapped in place, and the
//! `SKBTX_HW_TSTAMP` request of an owned frame reaching `aq_ptp_xmit` and
//! `aq_ptp_tx_hwtstamp`.
//!
//! Expected values come from Linux 7.4-rc5: `aq_ring_avail_dx` is
//! `(size - 1) - sw_tail + sw_head`; the queue stops once
//! `avail <= AQ_CFG_SKB_FRAGS_MAX` (32) when `aq_nic_xmit` tests it,
//! before the map, and wakes once `avail > AQ_CFG_RESTART_DESC_THRES`
//! (64) when `aq_vec_poll` tests it after the clean, counting
//! `queue_restarts` only for a queue that was stopped. The B0 TXD words
//! are `hw_atl_b0_hw_ring_tx_xmit`'s (`buf_addr`, `ctl = len << 4 | TXD |
//! EOP | WB`, `ctl2 = len << 14`).

#![cfg(target_arch = "x86_64")]

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_driver_runtime::DomainId;
use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
use narf_net::txq::{TxAccount, TxBackpressure, TxQueue, TxRefusal};
use narf_net::{Frame, TxMeta, TxTiming};

use crate::hw::{AqHw, RegIo, AQ_HW_IRQ_MSIX, AQ_NIC_PTP_DPATH_UP};
use crate::netdev::AqNetIf;
use crate::nic::{AqNic, AqNicInner};
use crate::ptp::PtpSkb;
use crate::vec::AqVec;
use narf_lib::tcb_arena::TcbArc;

/// A register file that remembers writes (unwritten registers read 0,
/// the hardware semaphores at `0x3A0..0x3C0` read free).
struct Regs(IrqSafeSpinLock<BTreeMap<u64, u32>>);

impl Regs {
    fn new() -> Arc<Self> {
        Arc::new(Self(IrqSafeSpinLock::new(BTreeMap::new())))
    }
    fn set(&self, off: u64, v: u32) {
        self.0.lock().insert(off, v);
    }
    fn get(&self, off: u64) -> u32 {
        self.read32(off)
    }
}

impl RegIo for Regs {
    fn read32(&self, off: u64) -> u32 {
        match self.0.lock().get(&off) {
            Some(v) => *v,
            None if (0x3A0..0x3C0).contains(&off) => 1,
            None => 0,
        }
    }
    fn write32(&self, off: u64, value: u32) {
        self.0.lock().insert(off, value);
    }
}

/// `HW_ATL_TDM_DESCDHD_ADR(ring)` / `HW_ATL_TDM_DESCDTDR_ADR(ring)`.
const fn tx_head_reg(ring: u64) -> u64 {
    0x7C0C + ring * 0x40
}
const fn tx_tail_reg(ring: u64) -> u64 {
    0x7C10 + ring * 0x40
}

/// An AQC107 (B0 ops) with one vector, one TC and a `txds`-descriptor TX
/// ring at hardware queue 0, its rings allocated and initialised as
/// `aq_nic_init` does, `real_num_tx_queues` 1 as `aq_nic_start` sets it,
/// and the TX queues started (`netif_tx_start_all_queues`, which binds
/// the ring to its `netdev_queue`).
fn b0_nic(regs: &Arc<Regs>, txds: u32) -> Option<TcbArc<AqNic>> {
    let board = crate::pci::aq_pci_probe_get_hw_by_id(0x1D6A, 0x07B1, 0)?;
    let r: Arc<dyn RegIo + Send + Sync> = regs.clone();
    let nic = TcbArc::new(AqNic::new(board, AqHw::new(r, board.caps), None, 1));
    nic.disable_timer_tasks();
    {
        let mut g = nic.lock();
        g.aq_nic_cfg_start(AQ_HW_IRQ_MSIX, 1, (0xFFFF, 0, 0), false);
        g.hw.cfg.tcs = 1;
        g.hw.cfg.txds = txds;
        g.hw.cfg.rxds = 16;
        let cfg = g.hw.cfg.clone();
        let ops = g.aq_hw_ops;
        g.aq_vec = (0..cfg.vecs).map(|i| AqVec::alloc(i, &cfg)).collect();
        let AqNicInner {
            aq_vec,
            aq_ring_tx,
            hw,
            ndev,
            ..
        } = &mut *g;
        for (i, v) in aq_vec.iter_mut().enumerate() {
            v.ring_alloc(i as u32, &cfg, aq_ring_tx, false).ok()?;
            let _ = v.init(ops, hw);
        }
        ndev.real_num_tx_queues = aq_vec.len() as u32 * u32::from(cfg.tcs);
        ndev.real_num_rx_queues = ndev.real_num_tx_queues;
    }
    crate::netdev::netif_tx_start_all_queues(&nic);
    Some(nic)
}

/// An owned frame of `bytes` starting `offset` bytes into its DMA buffer.
fn owned(bytes: &[u8], offset: u32) -> Option<Frame> {
    let off = offset as usize;
    let mut buf =
        narf_driver_runtime::alloc_coherent(off + bytes.len(), DomainId::DRIVER_0).ok()?;
    buf.as_mut_slice()[off..off + bytes.len()].copy_from_slice(bytes);
    Some(Frame::with_offset(buf, offset, bytes.len() as u32))
}

/// Ring 0 with `sw_head = hw_head = head` and `sw_tail = tail`.
fn set_ring(nic: &AqNic, head: u32, tail: u32) {
    nic.with_ring0(true, |r| {
        r.sw_head = head;
        r.hw_head = head;
        r.sw_tail = tail;
    });
}

fn ring0<R>(nic: &AqNic, f: impl FnOnce(&crate::ring::AqRing) -> R) -> Option<R> {
    nic.with_ring0(true, |r| f(r))
}

/// The hardware completed up to `head`; one NAPI pass (`aq_vec_poll`:
/// head update, clean, queue state; then the wake pass).
fn complete(regs: &Regs, nic: &AqNic, head: u32) {
    regs.set(tx_head_reg(0), head);
    nic.aq_vec_napi_poll(0);
}

fn desc(nic: &AqNic, i: u32) -> [u32; 4] {
    ring0(nic, |r| [0, 1, 2, 3].map(|d| r.read_desc_dword(i, d))).unwrap_or([0; 4])
}

// ── stop / wake ─────────────────────────────────────────────────────

/// `aq_nic_xmit` → `aq_ring_update_queue_state` before the map: with 33
/// descriptors free the frame goes out and the queue stays running (Linux
/// does not stop after the post); at 32 free the next frame stops the
/// queue and is `NETDEV_TX_BUSY`, and a stopped queue takes nothing.
/// `aq_vec_poll` → `aq_ring_tx_clean` + `aq_ring_update_queue_state`: 64
/// free is not enough to wake (`> AQ_CFG_RESTART_DESC_THRES`), 65 is, and
/// that one wake counts in `queue_restarts`.
fn smoke_aqc_w2_tx_queue_stop_wake_linux_thresholds() -> TestResult {
    let regs = Regs::new();
    let Some(nic) = b0_nic(&regs, 512) else {
        return TestResult::Fail("B0 fixture");
    };
    let ndev = AqNetIf { nic: nic.clone() };
    let Some(q) = ndev.tx_queue(0) else {
        return TestResult::Fail("no TxQueue for queue 0");
    };
    // The ring is bound to netdev queue AQ_NIC_RING2QMAP(0) = 0, sized to
    // the ring; only the real queues are offered.
    kt_assert_eq!(
        ring0(&nic, |r| r
            .txq
            .as_ref()
            .is_some_and(|t| TcbArc::ptr_eq(t, &q))),
        Some(true)
    );
    kt_assert_eq!(q.geometry().ring_len, 512);
    kt_assert_eq!(q.geometry().max_frame_descs, 33);
    kt_assert_eq!(ndev.tx_queue_count(), 1);
    kt_assert!(ndev.tx_queue(1).is_none());
    kt_assert!(!q.is_stopped());

    set_ring(&nic, 0, 478);
    kt_assert_eq!(ring0(&nic, |r| r.avail_dx()), Some(33));
    let Some(f) = owned(&[0x5A; 60], 0) else {
        return TestResult::Fail("frame alloc");
    };
    kt_assert_eq!(ndev.try_xmit(0, f, TxMeta::plain()), Ok(()));
    kt_assert!(
        !q.is_stopped(),
        "stopped after the post (Linux tests before the map)"
    );
    kt_assert_eq!(ring0(&nic, |r| (r.avail_dx(), r.sw_tail)), Some((32, 479)));
    kt_assert_eq!(regs.get(tx_tail_reg(0)), 479);

    let Some(f) = owned(&[0x5B; 60], 0) else {
        return TestResult::Fail("frame alloc");
    };
    kt_assert_eq!(ndev.try_xmit(0, f, TxMeta::plain()), Err(TxRefusal::Busy));
    kt_assert!(q.is_stopped(), "avail 32 did not stop the queue");
    kt_assert_eq!(ring0(&nic, |r| r.sw_tail), Some(479));
    // A stopped queue: the core does not call the driver.
    let Some(f) = owned(&[0x5C; 60], 0) else {
        return TestResult::Fail("frame alloc");
    };
    kt_assert_eq!(ndev.try_xmit(0, f, TxMeta::plain()), Err(TxRefusal::Busy));
    // The copy send hook reaches aq_nic_xmit, which keeps it BUSY.
    kt_assert_eq!(
        crate::netdev::aq_ndev_start_xmit(&nic, &[0x5D; 60], &TxMeta::plain()),
        Err(crate::hw::NicError::TxRingFull)
    );
    kt_assert_eq!(ring0(&nic, |r| r.sw_tail), Some(479));
    kt_assert_eq!(q.busy(), 0, "a driver stop counted as a framework refusal");

    // Cleaned to 64 free: still stopped.
    complete(&regs, &nic, 32);
    kt_assert_eq!(ring0(&nic, |r| r.avail_dx()), Some(64));
    kt_assert!(q.is_stopped(), "woken at avail 64");
    kt_assert_eq!(ring0(&nic, |r| r.stats.tx.queue_restarts), Some(0));
    // 65 free: woken, one restart.
    complete(&regs, &nic, 33);
    kt_assert!(!q.is_stopped(), "not woken at avail 65");
    kt_assert_eq!(ring0(&nic, |r| r.stats.tx.queue_restarts), Some(1));
    kt_assert_eq!(q.restarts(), 1);
    // A clean of a running queue counts nothing.
    complete(&regs, &nic, 40);
    kt_assert_eq!(ring0(&nic, |r| r.stats.tx.queue_restarts), Some(1));
    // And the queue takes frames again.
    let Some(f) = owned(&[0x5E; 60], 0) else {
        return TestResult::Fail("frame alloc");
    };
    kt_assert_eq!(ndev.try_xmit(0, f, TxMeta::plain()), Ok(()));
    kt_assert_eq!(ring0(&nic, |r| r.sw_tail), Some(480));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/aqc113",
    smoke_aqc_w2_tx_queue_stop_wake_linux_thresholds
);

// ── owned frames ────────────────────────────────────────────────────

/// An owned frame is the skb: its descriptor points into its own DMA
/// buffer at the payload offset (no copy), the EOP slot holds it until the
/// clean, and so does its connection's byte charge, returned when the
/// clean frees it (`dev_kfree_skb_any` → `tcp_wfree`), whose TSQ wake the
/// poll's wake pass runs. `try_xmit_copy` copies into a frame that
/// carries the charge the same way.
fn smoke_aqc_w2_tx_owned_frame_mapped_in_place() -> TestResult {
    let regs = Regs::new();
    let Some(nic) = b0_nic(&regs, 512) else {
        return TestResult::Fail("B0 fixture");
    };
    let ndev = AqNetIf { nic: nic.clone() };
    let Some(q) = ndev.tx_queue(0) else {
        return TestResult::Fail("no TxQueue for queue 0");
    };
    let account = TxAccount::new(0xfff0_0101, q.clone());
    let payload: Vec<u8> = (0..60u8).collect();
    let Some(mut f) = owned(&payload, 16) else {
        return TestResult::Fail("frame alloc");
    };
    let base = f.buf().dma_addr().raw();
    f.set_tx_charge(account.charge(60));
    kt_assert_eq!(ndev.try_xmit(0, f, TxMeta::plain()), Ok(()));
    let w = desc(&nic, 0);
    kt_assert_eq!(u64::from(w[0]) | (u64::from(w[1]) << 32), base + 16);
    kt_assert_eq!(w[2], (60 << 4) | 0x1 | (1 << 21) | (1 << 27));
    kt_assert_eq!(w[3], 60 << 14);
    kt_assert_eq!(
        ring0(&nic, |r| r.copy_from_slot(0, 60)),
        Some(payload.clone())
    );
    kt_assert_eq!(account.queued(), 60, "the charge left with the post");
    // A throttled connection: its completion schedules the TSQ wake.
    kt_assert!(account.throttle(0));
    complete(&regs, &nic, 1);
    kt_assert_eq!(account.queued(), 0, "the clean did not free the skb");
    kt_assert_eq!(
        ring0(&nic, |r| (r.stats.tx.packets, r.stats.tx.bytes)),
        Some((1, 60))
    );
    kt_assert_eq!(q.run_wakeups(), 0, "the poll did not run the wake pass");

    // try_xmit_copy: a copy (the stack's bytes are lent), charged.
    let bytes = [0xA5u8; 100];
    kt_assert_eq!(
        ndev.try_xmit_copy(0, &bytes, TxMeta::plain(), Some(account.charge(100))),
        Ok(())
    );
    kt_assert_eq!(
        ring0(&nic, |r| r.copy_from_slot(1, 100)),
        Some(bytes.to_vec())
    );
    kt_assert_eq!(desc(&nic, 1)[2], (100 << 4) | 0x1 | (1 << 21) | (1 << 27));
    kt_assert_eq!(account.queued(), 100);
    complete(&regs, &nic, 2);
    kt_assert_eq!(account.queued(), 0);
    // Empty: dropped, nothing posted.
    kt_assert_eq!(
        ndev.try_xmit_copy(0, &[], TxMeta::plain(), None),
        Err(TxRefusal::Dropped)
    );
    kt_assert_eq!(ring0(&nic, |r| r.sw_tail), Some(2));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/aqc113",
    smoke_aqc_w2_tx_owned_frame_mapped_in_place
);

// ── netif_tx_* and the device-wide gate ─────────────────────────────

/// `netif_tx_disable` stops every queue (`try_xmit` is Busy, nothing is
/// posted). A clean that finds the queue stopped wakes it and counts the
/// restart, as `aq_ring_queue_wake` does after `netif_tx_disable` in
/// Linux; the device-wide gate still refuses and stops the queue again,
/// so the sender waits for `netif_tx_wake_all_queues`. A queue beyond
/// `real_num_tx_queues` is Dropped; the copy send hook still transmits.
fn smoke_aqc_w2_tx_disable_and_wake_all() -> TestResult {
    let regs = Regs::new();
    let Some(nic) = b0_nic(&regs, 512) else {
        return TestResult::Fail("B0 fixture");
    };
    let ndev = AqNetIf { nic: nic.clone() };
    let Some(q) = ndev.tx_queue(0) else {
        return TestResult::Fail("no TxQueue for queue 0");
    };
    crate::netdev::netif_tx_disable(&nic);
    kt_assert!(q.is_stopped());
    let Some(f) = owned(&[1; 60], 0) else {
        return TestResult::Fail("frame alloc");
    };
    kt_assert_eq!(ndev.try_xmit(0, f, TxMeta::plain()), Err(TxRefusal::Busy));
    kt_assert_eq!(ring0(&nic, |r| r.sw_tail), Some(0));

    // Something to clean (slot 0), plenty free: the poll wakes the queue.
    set_ring(&nic, 0, 2);
    complete(&regs, &nic, 1);
    kt_assert!(!q.is_stopped(), "the clean did not wake a disabled queue");
    kt_assert_eq!(ring0(&nic, |r| r.stats.tx.queue_restarts), Some(1));
    let Some(f) = owned(&[2; 60], 0) else {
        return TestResult::Fail("frame alloc");
    };
    kt_assert_eq!(ndev.try_xmit(0, f, TxMeta::plain()), Err(TxRefusal::Busy));
    kt_assert!(q.is_stopped(), "a closed gate left the queue running");
    kt_assert_eq!(q.busy(), 1);
    kt_assert_eq!(ring0(&nic, |r| r.sw_tail), Some(2));

    crate::netdev::netif_tx_wake_all_queues(&nic);
    kt_assert!(!q.is_stopped());
    // Driver restarts only count aq_ring_queue_wake's.
    kt_assert_eq!(ring0(&nic, |r| r.stats.tx.queue_restarts), Some(1));
    let Some(f) = owned(&[3; 60], 0) else {
        return TestResult::Fail("frame alloc");
    };
    kt_assert_eq!(ndev.try_xmit(0, f, TxMeta::plain()), Ok(()));
    kt_assert_eq!(ring0(&nic, |r| r.sw_tail), Some(3));
    // Lent frames still go through the copy send hook.
    kt_assert_eq!(
        crate::netdev::aq_ndev_start_xmit(&nic, &[4; 60], &TxMeta::plain()),
        Ok(())
    );
    kt_assert_eq!(
        ring0(&nic, |r| r.copy_from_slot(3, 60)),
        Some(alloc::vec![4u8; 60])
    );
    let Some(f) = owned(&[5; 60], 0) else {
        return TestResult::Fail("frame alloc");
    };
    kt_assert_eq!(
        ndev.try_xmit(1, f, TxMeta::plain()),
        Err(TxRefusal::Dropped)
    );
    // A detached device: Busy, queue stopped (netif_device_detach stops
    // all queues).
    crate::netdev::netif_device_detach(&nic);
    let Some(f) = owned(&[6; 60], 0) else {
        return TestResult::Fail("frame alloc");
    };
    kt_assert_eq!(ndev.try_xmit(0, f, TxMeta::plain()), Err(TxRefusal::Busy));
    kt_assert!(q.is_stopped());
    kt_assert_eq!(ring0(&nic, |r| r.sw_tail), Some(4));
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_w2_tx_disable_and_wake_all);

/// `ethtool -G`: a ring of another size gets a queue of that geometry
/// when the queues start again; the old queue's waiters are released
/// (`TxQueue::reset`) so they rebind.
fn smoke_aqc_w2_tx_ring_resize_replaces_queue() -> TestResult {
    let regs = Regs::new();
    let Some(nic) = b0_nic(&regs, 512) else {
        return TestResult::Fail("B0 fixture");
    };
    let ndev = AqNetIf { nic: nic.clone() };
    let Some(old) = ndev.tx_queue(0) else {
        return TestResult::Fail("no TxQueue for queue 0");
    };
    // The rings are reallocated at 1024 descriptors (aq_nic_init).
    {
        let mut g = nic.lock();
        g.hw.cfg.txds = 1024;
        let cfg = g.hw.cfg.clone();
        let ops = g.aq_hw_ops;
        let AqNicInner {
            aq_vec,
            aq_ring_tx,
            hw,
            ..
        } = &mut *g;
        for (i, v) in aq_vec.iter_mut().enumerate() {
            v.ring_free();
            if v.ring_alloc(i as u32, &cfg, aq_ring_tx, false).is_err() {
                return TestResult::Fail("ring realloc");
            }
            let _ = v.init(ops, hw);
        }
    }
    old.stop();
    crate::netdev::netif_tx_start_all_queues(&nic);
    let Some(new) = ndev.tx_queue(0) else {
        return TestResult::Fail("no TxQueue for queue 0");
    };
    kt_assert!(!TcbArc::ptr_eq(&old, &new), "queue not replaced");
    kt_assert_eq!(new.geometry().ring_len, 1024);
    kt_assert!(
        !old.is_stopped(),
        "the replaced queue still holds its waiters"
    );
    kt_assert!(!new.is_stopped());
    kt_assert_eq!(
        ring0(&nic, |r| r
            .txq
            .as_ref()
            .is_some_and(|t| TcbArc::ptr_eq(t, &new))),
        Some(true)
    );
    // Same size again: the queue is kept.
    crate::netdev::netif_tx_start_all_queues(&nic);
    kt_assert!(ndev
        .tx_queue(0)
        .is_some_and(|q: TcbArc<TxQueue>| TcbArc::ptr_eq(&q, &new)));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/aqc113",
    smoke_aqc_w2_tx_ring_resize_replaces_queue
);

// ── TX hardware timestamps ──────────────────────────────────────────

/// `ETH_P_1588`, the rest zero: `aq_ndev_start_xmit` sends it to the PTP
/// ring while the PTP datapath is up.
fn ptp_frame() -> [u8; 60] {
    let mut f = [0u8; 60];
    f[12] = 0x88;
    f[13] = 0xF7;
    f
}

/// `HW_ATL_TDM_DESCDHD_ADR(8)`: the AQC113 PTP TX ring (one vector, so
/// the PTP rings sit at 8).
const PTP_TX_HEAD: u64 = 0x7E0C;

/// An owned frame's `SKBTX_HW_TSTAMP` (`TxTiming::timestamp_cookie`)
/// reaches `aq_ptp_xmit`, rides the skb ring and comes back with the
/// timestamp `aq_ptp_tx_hwtstamp` reads (raw `0x12_3456_789A` from the
/// written-back descriptor, `offset_egress` 0 before any link speed);
/// a frame the copy hook lends asks for none.
fn smoke_aqc_w2_tx_owned_frame_hw_timestamp_cookie() -> TestResult {
    let regs = Regs::new();
    let Some(board) = crate::pci::aq_pci_probe_get_hw_by_id(0x1D6A, 0x04C0, 0) else {
        return TestResult::Fail("AQC113 board");
    };
    let r: Arc<dyn RegIo + Send + Sync> = regs.clone();
    let mut hw = AqHw::new(r, board.caps);
    hw.chip_features = 0x0800_0000; // ATL_HW_CHIP_ANTIGUA
    let nic = TcbArc::new(AqNic::new(board, hw, None, 2));
    nic.disable_timer_tasks();
    {
        let mut g = nic.lock();
        g.aq_nic_cfg_start(AQ_HW_IRQ_MSIX, 1, (0xFFFF, 0, 0), false);
        g.hw.cfg.rxds = 16;
        g.hw.cfg.txds = 16;
        if crate::ptp::aq_ptp_init(&mut g, 1, TcbArc::downgrade(&nic)).is_err()
            || g.aq_ptp.is_none()
        {
            return TestResult::Fail("aq_ptp_init");
        }
        if crate::ptp::aq_ptp_ring_alloc(&mut g).is_err()
            || crate::ptp::aq_ptp_ring_init(&mut g).is_err()
            || crate::ptp::aq_ptp_ring_start(&mut g).is_err()
        {
            return TestResult::Fail("PTP rings");
        }
    }
    nic.flags_set(AQ_NIC_PTP_DPATH_UP);
    crate::netdev::netif_tx_start_all_queues(&nic);

    let r = (|| {
        let mut frame = owned(&ptp_frame(), 0).ok_or("frame alloc")?;
        frame.set_tx_timing(TxTiming {
            timestamp_cookie: Some(0xC0FFEE),
            ..TxTiming::default()
        });
        if crate::netdev::aq_ndev_start_xmit_frame(&nic, frame, &TxMeta::plain()).is_err() {
            return Err("owned PTP frame refused");
        }
        {
            let g = nic.lock();
            let p = g.aq_ptp.as_ref().ok_or("aq_ptp")?;
            if p.skb_ring.buf_len() != 1
                || p.skb_ring
                    .buff
                    .get(p.skb_ring.tail as usize)
                    .copied()
                    .flatten()
                    != Some(PtpSkb {
                        cookie: Some(0xC0FFEE),
                        len: 60,
                    })
            {
                return Err("SKBTX_HW_TSTAMP did not reach the skb ring");
            }
            let tx = p.ptp_tx.as_ref().ok_or("PTP TX ring")?;
            if !tx.buff_ring[0].request_ts {
                return Err("descriptor timestamp not requested");
            }
            // The hardware sends it and writes the timestamp back.
            tx.write_desc(0, [0x3456_789A, 0x12, (1 << 3) | (1 << 20), 0]);
        }
        regs.set(PTP_TX_HEAD, 1);
        let d = {
            let mut g = nic.lock();
            let mut out = Vec::new();
            crate::ptp::aq_ptp_poll(&mut g, 64, &mut out);
            crate::ptp::aq_ptp_take_deliveries(&mut g)
        };
        if d.tx_tstamps != [(0xC0FFEE, 0x12_3456_789A)] {
            return Err("TX timestamp not delivered to the cookie");
        }
        // A lent frame: no SKBTX_HW_TSTAMP.
        if crate::netdev::aq_ndev_start_xmit(&nic, &ptp_frame(), &TxMeta::plain()).is_err() {
            return Err("lent PTP frame refused");
        }
        let g = nic.lock();
        let p = g.aq_ptp.as_ref().ok_or("aq_ptp")?;
        if p.skb_ring
            .buff
            .get(p.skb_ring.tail as usize)
            .copied()
            .flatten()
            != Some(PtpSkb {
                cookie: None,
                len: 60,
            })
        {
            return Err("a lent frame asked for a timestamp");
        }
        Ok(())
    })();
    {
        let mut g = nic.lock();
        crate::ptp::aq_ptp_ring_stop(&mut g);
        crate::ptp::aq_ptp_unregister(&mut g);
        crate::ptp::aq_ptp_ring_deinit(&mut g);
        crate::ptp::aq_ptp_ring_free(&mut g);
        crate::ptp::aq_ptp_free(&mut g);
    }
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!(
    "drivers/net/aqc113",
    smoke_aqc_w2_tx_owned_frame_hw_timestamp_cookie
);
