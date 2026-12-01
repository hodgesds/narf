//! Fixtures for wave-3 lane txmap: frames the stack builds in per-queue
//! zero-copy pools mapped in place (Linux maps the skb in `aq_nic_map_skb`:
//! `dma_map_single(skb->data)`), `NETDEV_TX_BUSY` handing the frame back for
//! the qdisc to requeue (`dev_requeue_skb`), `skb_tx_hash` with a recorded RX
//! queue, `dev_activate` / `dev_deactivate` around the carrier, and the
//! timestamp paths (`skb_tx_timestamp`, `aq_ptp_xmit` mapping the frame).
//!
//! Expected values come from Linux 7.4-rc5: the B0 TXD words are
//! `hw_atl_b0_hw_ring_tx_xmit`'s (`buf_addr`, `ctl = len << 4 | TXD | EOP |
//! WB`, `ctl2 = len << 14`); `aq_ring_update_queue_state` stops at
//! `avail <= AQ_CFG_SKB_FRAGS_MAX` (32); `skb_tx_hash` subtracts `qoffset`
//! from `skb_get_rx_queue` when it is at least that, folds by `qcount`, and
//! adds `qoffset` back.

#![cfg(target_arch = "x86_64")]

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
use narf_net::txq::{TxBackpressure, TxRefusal, TxSkbInfo};
use narf_net::{Frame, TxMeta};

use crate::hw::{AqHw, RegIo, AQ_HW_IRQ_MSIX};
use crate::netdev::{AqNetIf, AQ_GSO_MAX_SIZE};
use crate::nic::{AqNic, AqNicInner};
use crate::vec::AqVec;

/// A register file that remembers writes (the hardware semaphores at
/// `0x3A0..0x3C0` read free).
struct Regs(IrqSafeSpinLock<BTreeMap<u64, u32>>);

impl Regs {
    fn new() -> Arc<Self> {
        Arc::new(Self(IrqSafeSpinLock::new(BTreeMap::new())))
    }
    fn set(&self, off: u64, v: u32) {
        self.0.lock().insert(off, v);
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

/// `HW_ATL_TDM_DESCDHD_ADR(0)`.
const TX_HEAD0: u64 = 0x7C0C;

/// An AQC107 (B0 ops), one vector, one TC, a `txds`-descriptor TX ring at
/// queue 0 initialised as `aq_nic_init` does, its pools made as a
/// registered device's are, and the TX queues started.
fn b0_nic(regs: &Arc<Regs>, txds: u32) -> Option<Arc<AqNic>> {
    let board = crate::pci::aq_pci_probe_get_hw_by_id(0x1D6A, 0x07B1, 0)?;
    let r: Arc<dyn RegIo + Send + Sync> = regs.clone();
    let nic = Arc::new(AqNic::new(board, AqHw::new(r, board.caps), None, 1));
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
    crate::netdev::aq_ndev_alloc_tx_pools(&nic);
    crate::netdev::netif_tx_start_all_queues(&nic);
    Some(nic)
}

fn ring0<R>(nic: &AqNic, f: impl FnOnce(&crate::ring::AqRing) -> R) -> Option<R> {
    nic.with_ring0(true, |r| f(r))
}

fn desc(nic: &AqNic, i: u32) -> [u32; 4] {
    ring0(nic, |r| [0, 1, 2, 3].map(|d| r.read_desc_dword(i, d))).unwrap_or([0; 4])
}

fn complete(regs: &Regs, nic: &AqNic, head: u32) {
    regs.set(TX_HEAD0, head);
    nic.aq_vec_napi_poll(0);
}

/// A frame of `bytes` built in a buffer of queue `q`'s pool, as the
/// stack's `tx_acquire_on_queue` builds it.
fn pool_frame(nic: &AqNic, q: u16, bytes: &[u8]) -> Option<Frame> {
    let mut buf = nic.ndev.tx_pool(q)?.try_acquire()?;
    buf.as_mut_slice()[..bytes.len()].copy_from_slice(bytes);
    Some(Frame::with_offset_on_queue(buf, 0, bytes.len() as u32, q))
}

/// The pools: one 64 KiB (`GSO_LEGACY_MAX_SIZE`) buffer per worst-case
/// frame the ring holds (`txds / 33`). A frame the stack built in one is
/// mapped where it lies — the descriptor points into the pool buffer —
/// and the clean returns the buffer to the pool (`dev_kfree_skb_any`). A
/// lent frame is copied into a pool buffer, which comes back the same way.
fn smoke_aqc_w3_txmap_pool_frames_mapped_in_place() -> TestResult {
    let regs = Regs::new();
    let Some(nic) = b0_nic(&regs, 512) else {
        return TestResult::Fail("B0 fixture");
    };
    let ndev = AqNetIf { nic: nic.clone() };
    let Some(pool) = nic.ndev.tx_pool(0) else {
        return TestResult::Fail("no pool for queue 0");
    };
    kt_assert_eq!(pool.buf_len(), AQ_GSO_MAX_SIZE as usize);
    kt_assert_eq!(crate::netdev::aq_tx_pool_bufs(512), 15);
    kt_assert_eq!(crate::netdev::aq_tx_pool_bufs(16), 1);
    kt_assert_eq!(pool.available(), 15);
    kt_assert!(
        ring0(&nic, |r| r
            .tx_pool
            .as_ref()
            .is_some_and(|p| Arc::ptr_eq(p, &pool)))
            == Some(true),
        "the ring is not bound to its queue's pool"
    );
    let payload: Vec<u8> = (0..60u8).collect();
    let Some(f) = pool_frame(&nic, 0, &payload) else {
        return TestResult::Fail("pool frame");
    };
    let base = f.buf().dma_addr().raw();
    kt_assert_eq!(pool.available(), 14);
    kt_assert_eq!(ndev.try_xmit(0, f, TxMeta::plain()), Ok(()));
    let w = desc(&nic, 0);
    kt_assert_eq!(u64::from(w[0]) | (u64::from(w[1]) << 32), base);
    kt_assert_eq!(w[2], (60 << 4) | 0x1 | (1 << 21) | (1 << 27));
    kt_assert_eq!(w[3], 60 << 14);
    complete(&regs, &nic, 1);
    kt_assert_eq!(pool.available(), 15, "the clean did not return the buffer");

    // A lent frame: copied into a pool buffer, mapped, returned.
    let bytes = [0x5Au8; 100];
    kt_assert_eq!(ndev.try_xmit_copy(0, &bytes, TxMeta::plain(), None), Ok(()));
    kt_assert_eq!(pool.available(), 14, "the copy did not use the pool");
    kt_assert_eq!(
        ring0(&nic, |r| r.copy_from_slot(1, 100)),
        Some(bytes.to_vec())
    );
    complete(&regs, &nic, 2);
    kt_assert_eq!(pool.available(), 15);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/aqc113",
    smoke_aqc_w3_txmap_pool_frames_mapped_in_place
);

/// `aq_nic_xmit` with `aq_ring_update_queue_state` stopping the queue
/// (32 free) returns `NETDEV_TX_BUSY`; the qdisc's `dev_hard_start_xmit`
/// (`try_xmit_requeue`) gets the frame back, untouched, to requeue
/// (`dev_requeue_skb`), and nothing was posted. On a stopped queue the
/// frame comes back without reaching the ring.
fn smoke_aqc_w3_txmap_busy_hands_the_frame_back() -> TestResult {
    let regs = Regs::new();
    let Some(nic) = b0_nic(&regs, 512) else {
        return TestResult::Fail("B0 fixture");
    };
    let ndev = AqNetIf { nic: nic.clone() };
    let Some(q) = ndev.tx_queue(0) else {
        return TestResult::Fail("no TxQueue for queue 0");
    };
    // avail = 511 - tail + head = 32.
    nic.with_ring0(true, |r| {
        r.sw_head = 0;
        r.hw_head = 0;
        r.sw_tail = 479;
    });
    let Some(f) = pool_frame(&nic, 0, &[7u8; 60]) else {
        return TestResult::Fail("pool frame");
    };
    let r = ndev.try_xmit_requeue(0, f, TxMeta::plain());
    let Err((TxRefusal::Busy, Some(back))) = r else {
        return TestResult::Fail("NETDEV_TX_BUSY did not hand the frame back");
    };
    kt_assert!(back.payload() == [7u8; 60], "the frame came back changed");
    kt_assert!(q.is_stopped(), "the queue was not stopped");
    kt_assert_eq!(
        ring0(&nic, |r| r.sw_tail),
        Some(479),
        "something was posted"
    );
    let r = ndev.try_xmit_requeue(0, back, TxMeta::plain());
    kt_assert!(
        matches!(r, Err((TxRefusal::Busy, Some(_)))),
        "a stopped queue did not hand the frame back"
    );
    kt_assert!(ndev.tx_uses_picked_queue());
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/aqc113",
    smoke_aqc_w3_txmap_busy_hands_the_frame_back
);

/// `netdev_pick_tx` → `skb_tx_hash` for a forwarded skb
/// (`skb_rx_queue_recorded`): with 4 real queues and no TC, RX queue 6
/// maps to 6 - 4 = 2; with two TCs of 4 queues (offsets 0, 4) and
/// priority 5 in TC 1, RX queue 6 is 6 - 4 = 2 + 4 = 6 and RX queue 1
/// (below `qoffset`, not reduced) 1 + 4 = 5. Priority 5 without an RX
/// queue stays inside TC 1's range.
fn smoke_aqc_w3_txmap_skb_tx_hash_uses_rx_queue() -> TestResult {
    let regs = Regs::new();
    let Some(nic) = b0_nic(&regs, 64) else {
        return TestResult::Fail("B0 fixture");
    };
    let frame = [0u8; 60];
    let mut g = nic.lock();
    g.ndev.num_tc = 0;
    g.ndev.real_num_tx_queues = 4;
    let pick = |g: &AqNicInner, prio, rxq| crate::netdev::netdev_pick_tx_skb(g, &frame, prio, rxq);
    kt_assert_eq!(pick(&*g, 0, Some(6)), 2);
    kt_assert_eq!(pick(&*g, 0, Some(3)), 3);
    g.ndev.real_num_tx_queues = 8;
    g.ndev.num_tc = 2;
    g.ndev.tc_queue[0] = (4, 0);
    g.ndev.tc_queue[1] = (4, 4);
    if let Some(m) = g.hw.cfg.prio_tc_map.get_mut(5) {
        *m = 1;
    }
    kt_assert_eq!(pick(&*g, 5, Some(6)), 6);
    kt_assert_eq!(pick(&*g, 5, Some(1)), 5);
    kt_assert_eq!(pick(&*g, 0, Some(9)), 1, "TC 0: 9 folds to 1");
    let hashed = pick(&*g, 5, None);
    kt_assert!((4..8).contains(&hashed), "priority 5 left TC 1's queues");
    drop(g);
    let ndev = AqNetIf { nic: nic.clone() };
    let info = TxSkbInfo {
        priority: 5,
        rx_queue: Some(6),
    };
    kt_assert_eq!(ndev.tx_select_queue_skb(&frame, info), 6);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/aqc113",
    smoke_aqc_w3_txmap_skb_tx_hash_uses_rx_queue
);

/// The queues start with `noop_qdisc` (`alloc_etherdev_mq`, no
/// `dev_activate` yet); carrier on attaches the qdiscs (`dev_activate`),
/// carrier off puts `noop_qdisc` back (`dev_deactivate`).
fn smoke_aqc_w3_txmap_carrier_activates_qdiscs() -> TestResult {
    let regs = Regs::new();
    let Some(nic) = b0_nic(&regs, 64) else {
        return TestResult::Fail("B0 fixture");
    };
    let Some(q) = nic.ndev.tx_queue(0) else {
        return TestResult::Fail("no TxQueue for queue 0");
    };
    kt_assert!(!q.is_active(), "a queue had a qdisc before the carrier");
    crate::netdev::netif_carrier_on(&nic);
    kt_assert!(q.is_active(), "carrier on did not dev_activate");
    crate::netdev::netif_carrier_off(&nic);
    kt_assert!(!q.is_active(), "carrier off did not dev_deactivate");
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/aqc113",
    smoke_aqc_w3_txmap_carrier_activates_qdiscs
);
