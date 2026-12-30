// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The per-queue qdisc (`net/txq/qdisc`): Linux's `pfifo_fast` under `mq`
//! for a device with a transmit-queue contract. Expected values follow
//! `net/sched/sch_generic.c` (`prio2band`, `pfifo_fast_enqueue` /
//! `_dequeue`, `dev_requeue_skb`, `sch_direct_xmit`) and `net/core/dev.c`
//! (`__dev_xmit_skb`, `__dev_direct_xmit`, `__netif_schedule`,
//! `net_tx_action`).

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::{QdiscKind, TxBackpressure, TxCharge, TxQueue, TxQueueGeometry, TxRefusal};
use crate::iface::{self, TxSkbInfo};
use narf_lib::tcb_arena::TcbArc;

/// Frames the interface's ordinary copy hook was handed.
static HOOKED: IrqSafeSpinLock<Vec<Vec<u8>>> = IrqSafeSpinLock::new(Vec::new());
/// The ordinary hook refuses.
static HOOK_REFUSES: AtomicBool = AtomicBool::new(false);
/// The queue a refusing hook stops first (`netif_tx_stop_queue` before
/// `NETDEV_TX_BUSY`).
static STOP_ON_REFUSE: IrqSafeSpinLock<Option<TcbArc<TxQueue>>> = IrqSafeSpinLock::new(None);

fn hook(frame: &[u8], _: crate::TxMeta) -> Result<(), ()> {
    if HOOK_REFUSES.load(Ordering::SeqCst) {
        let stop = STOP_ON_REFUSE.lock().clone();
        if let Some(q) = stop {
            q.stop();
        }
        return Err(());
    }
    HOOKED.lock().push(frame.to_vec());
    Ok(())
}

/// A one-queue device that takes `room` frames, then stops its queue and
/// answers busy (`NETDEV_TX_BUSY` after `netif_tx_stop_queue`).
#[derive(Debug)]
struct QdiscNic {
    queue: IrqSafeSpinLock<TcbArc<TxQueue>>,
    posted: IrqSafeSpinLock<Vec<Vec<u8>>>,
    room: AtomicU32,
    hand_back: AtomicBool,
    picked: AtomicBool,
    /// Every `netdev_core_pick_tx` the stack asked for, with its frame's
    /// IP protocol (0 for a non-IPv4 frame).
    picks: IrqSafeSpinLock<Vec<(u8, TxSkbInfo)>>,
    /// `(buffer length, lent)` of every frame offered: owned frames keep
    /// their DMA buffer, lent ones (`try_xmit_copy`) have none.
    offered: IrqSafeSpinLock<Vec<(usize, bool)>>,
    /// With no room, answer busy without stopping the queue.
    busy_without_stop: AtomicBool,
    /// `xmit_more` of every frame posted.
    more: IrqSafeSpinLock<Vec<bool>>,
    /// Report each posted frame to BQL (`netdev_tx_sent_queue`).
    bql: AtomicBool,
}

impl QdiscNic {
    fn new() -> TcbArc<Self> {
        TcbArc::new(Self {
            queue: IrqSafeSpinLock::new(TxQueue::new(TxQueueGeometry {
                ring_len: 64,
                max_frame_descs: 2,
            })),
            posted: IrqSafeSpinLock::new(Vec::new()),
            room: AtomicU32::new(u32::MAX),
            hand_back: AtomicBool::new(true),
            picked: AtomicBool::new(false),
            picks: IrqSafeSpinLock::new(Vec::new()),
            offered: IrqSafeSpinLock::new(Vec::new()),
            busy_without_stop: AtomicBool::new(false),
            more: IrqSafeSpinLock::new(Vec::new()),
            bql: AtomicBool::new(false),
        })
    }
    fn q(&self) -> TcbArc<TxQueue> {
        self.queue.lock().clone()
    }
    fn take(&self, bytes: &[u8]) -> Result<(), TxRefusal> {
        if self.room.load(Ordering::SeqCst) == 0 {
            if !self.busy_without_stop.load(Ordering::SeqCst) {
                self.q().stop();
            }
            return Err(TxRefusal::Busy);
        }
        self.room.fetch_sub(1, Ordering::SeqCst);
        self.posted.lock().push(bytes.to_vec());
        if self.bql.load(Ordering::SeqCst) {
            self.q().sent(bytes.len() as u32, || 63);
        }
        Ok(())
    }
    fn posted(&self) -> Vec<u8> {
        self.posted.lock().iter().map(|f| f[14]).collect()
    }
}

impl TxBackpressure for QdiscNic {
    fn tx_queue_count(&self) -> u16 {
        1
    }
    fn tx_queue(&self, q: u16) -> Option<TcbArc<TxQueue>> {
        (q == 0).then(|| self.q())
    }
    fn tx_select_queue(&self, _frame: &[u8]) -> u16 {
        0
    }
    fn tx_select_queue_skb(&self, frame: &[u8], skb: TxSkbInfo) -> u16 {
        let proto = if frame.len() > 23 && frame[12..14] == [0x08, 0x00] {
            frame[23]
        } else {
            0
        };
        self.picks.lock().push((proto, skb));
        0
    }
    fn tx_link_speed_mbps(&self) -> u32 {
        0
    }
    fn try_xmit(&self, _q: u16, frame: crate::Frame, _: crate::TxMeta) -> Result<(), TxRefusal> {
        self.take(frame.payload())
    }
    fn try_xmit_copy(
        &self,
        _q: u16,
        frame: &[u8],
        _: crate::TxMeta,
        _: Option<TxCharge>,
    ) -> Result<(), TxRefusal> {
        self.offered.lock().push((0, true));
        self.take(frame)
    }
    fn try_xmit_requeue(
        &self,
        _q: u16,
        frame: crate::Frame,
        meta: crate::TxMeta,
    ) -> Result<(), (TxRefusal, Option<crate::Frame>)> {
        self.offered.lock().push((frame.buf().len(), false));
        match self.take(frame.payload()) {
            Ok(()) => {
                self.more.lock().push(meta.more);
                Ok(())
            }
            Err(r) if self.hand_back.load(Ordering::SeqCst) => Err((r, Some(frame))),
            Err(r) => Err((r, None)),
        }
    }
    fn tx_uses_picked_queue(&self) -> bool {
        self.picked.load(Ordering::SeqCst)
    }
}

/// A 60-byte frame whose byte 14 (the first payload byte) is `tag`.
fn frame(tag: u8) -> [u8; 60] {
    let mut f = [0u8; 60];
    f[..6].copy_from_slice(&[2, 0, 0, 0, 0, 2]);
    f[6..12].copy_from_slice(&[2, 0, 0, 0, 0, 1]);
    f[12..14].copy_from_slice(&0x88b5u16.to_be_bytes());
    f[14] = tag;
    f
}

/// The softirq runs where the test says (`__net_tx_action_for_test`) while
/// this lives; dropping it runs what is still scheduled.
struct InlineTxAction;

impl InlineTxAction {
    fn new() -> Self {
        super::__set_tx_action_inline_for_test(true);
        Self
    }
}

impl Drop for InlineTxAction {
    fn drop(&mut self) {
        super::__net_tx_action_for_test();
        super::__set_tx_action_inline_for_test(false);
    }
}

fn setup(
    name: &str,
) -> (
    TcbArc<QdiscNic>,
    iface::NetIfaceSnapshot,
    alloc::string::String,
) {
    HOOKED.lock().clear();
    HOOK_REFUSES.store(false, Ordering::SeqCst);
    *STOP_ON_REFUSE.lock() = None;
    let name = iface::register(name, [2, 0, 0, 0, 0, 1], hook);
    let nic = QdiscNic::new();
    let _ = iface::set_tx_backpressure(&name, nic.clone());
    let dev = iface::lookup(&name).expect("registered");
    (nic, dev, name)
}

fn send(dev: &iface::NetIfaceSnapshot, tag: u8, priority: u32) -> Result<(), ()> {
    dev.xmit_meta_info(
        &frame(tag),
        crate::TxMeta::plain(),
        TxSkbInfo {
            priority,
            rx_queue: None,
            edt_ns: 0,
            ..Default::default()
        },
    )
}

/// A stopped queue takes nothing from the driver path. The first frame,
/// offered while the qdisc was empty, takes the bypass and finds the queue
/// stopped in `sch_direct_xmit`: it is requeued (`dev_requeue_skb`, the
/// qdisc's `gso_skb`) and the qdisc marked draining
/// (`qdisc_maybe_clear_missed`), so the rest queue in the `pfifo_fast` bands
/// (`prio2band`: priority 6 and 7 → band 0, 0 → band 1, 1 → band 2). The
/// wake pass sends the requeued frame, then band 0 first, each band in
/// arrival order. The ordinary hook is never used for them.
fn txq_qdisc_stopped_queue_sends_by_band_at_the_wake() -> TestResult {
    let _inline = InlineTxAction::new();
    let (nic, dev, name) = setup("qdisc%d");
    let q = nic.q();
    q.stop();
    let sent: Vec<_> = [(1u8, 0u32), (2, 6), (3, 1), (4, 7), (5, 0)]
        .iter()
        .map(|&(tag, prio)| send(&dev, tag, prio))
        .collect();
    let (held, requeues) = (q.qdisc_len(), q.qdisc_requeues());
    let early = nic.posted();
    kt_assert!(q.wake());
    q.run_wakeups();
    let order = nic.posted();
    let hooked = HOOKED.lock().len();
    iface::unregister(&name);
    kt_assert!(sent.iter().all(Result::is_ok), "a queued frame was refused");
    kt_assert_eq!(held, 5, "the stopped queue's qdisc did not hold the frames");
    kt_assert_eq!(requeues, 1, "the bypassing frame was not requeued");
    kt_assert!(
        early.is_empty(),
        "the driver was offered a frame on a stopped queue"
    );
    kt_assert_eq!(
        order,
        alloc::vec![1, 2, 4, 5, 3],
        "not gso_skb, then pfifo_fast band order"
    );
    kt_assert_eq!(hooked, 0, "a queued frame went through the ordinary hook");
    kt_assert_eq!(q.qdisc_len(), 0);
    TestResult::Pass
}
kernel_test_in!(
    "net/txq/qdisc",
    txq_qdisc_stopped_queue_sends_by_band_at_the_wake
);

/// Each band holds `tx_queue_len` frames; the next is dropped
/// (`qdisc_drop` → `NET_XMIT_DROP`) while another band still has room. The
/// first frame is the requeued one (`gso_skb`), outside the bands.
fn txq_qdisc_band_holds_tx_queue_len() -> TestResult {
    let _inline = InlineTxAction::new();
    let (nic, _, name) = setup("qdisc%d");
    let _ = iface::with_features(&name, |e| e.tx_queue_len = 2);
    let dev = iface::lookup(&name).expect("registered");
    let q = nic.q();
    q.stop();
    let r = [
        send(&dev, 1, 0),
        send(&dev, 2, 0),
        send(&dev, 3, 0),
        send(&dev, 4, 0),
        send(&dev, 5, 6),
    ];
    let (len, drops) = (q.qdisc_len(), q.qdisc_drops());
    iface::unregister(&name);
    kt_assert_eq!(r, [Ok(()), Ok(()), Ok(()), Err(()), Ok(())]);
    kt_assert_eq!(len, 4);
    kt_assert_eq!(drops, 1);
    TestResult::Pass
}
kernel_test_in!("net/txq/qdisc", txq_qdisc_band_holds_tx_queue_len);

/// A running queue with an empty qdisc sends at once (`TCQ_F_CAN_BYPASS`).
/// The frame the driver refuses as busy is requeued ahead of the bands
/// (`dev_requeue_skb`, counted in `requeues`) and later frames queue behind
/// it; the wake sends them in order. A driver on the picked queue gets
/// every frame through the contract, none through the hook.
fn txq_qdisc_busy_frame_is_requeued_first() -> TestResult {
    let _inline = InlineTxAction::new();
    let (nic, dev, name) = setup("qdisc%d");
    nic.picked.store(true, Ordering::SeqCst);
    nic.room.store(1, Ordering::SeqCst);
    let q = nic.q();
    let r = [send(&dev, 1, 0), send(&dev, 2, 0), send(&dev, 3, 6)];
    let (stopped, len, requeues) = (q.is_stopped(), q.qdisc_len(), q.qdisc_requeues());
    nic.room.store(u32::MAX, Ordering::SeqCst);
    kt_assert!(q.wake());
    q.run_wakeups();
    let order = nic.posted();
    let hooked = HOOKED.lock().len();
    iface::unregister(&name);
    kt_assert_eq!(
        r,
        [Ok(()), Ok(()), Ok(())],
        "a requeued frame was reported lost"
    );
    kt_assert!(stopped && len == 2 && requeues == 1);
    kt_assert_eq!(
        order,
        alloc::vec![1, 2, 3],
        "the requeued frame did not go first"
    );
    kt_assert_eq!(hooked, 0);
    TestResult::Pass
}
kernel_test_in!("net/txq/qdisc", txq_qdisc_busy_frame_is_requeued_first);

/// Through the ordinary hook: a refusal with the queue still running is a
/// drop (`Err`), as before; a refusal from a driver that stopped its queue
/// is `NETDEV_TX_BUSY` and the frame is requeued; the frames behind it
/// queue, and the wake sends them through the contract in order.
fn txq_qdisc_hook_refusal_on_a_stopped_queue_requeues() -> TestResult {
    let _inline = InlineTxAction::new();
    let (nic, dev, name) = setup("qdisc%d");
    let q = nic.q();
    HOOK_REFUSES.store(true, Ordering::SeqCst);
    let dropped = send(&dev, 1, 0);
    let after_drop = q.qdisc_len();
    *STOP_ON_REFUSE.lock() = Some(q.clone());
    let busy = send(&dev, 2, 0);
    let (requeued, requeues) = (q.qdisc_len(), q.qdisc_requeues());
    let queued = send(&dev, 3, 0);
    HOOK_REFUSES.store(false, Ordering::SeqCst);
    *STOP_ON_REFUSE.lock() = None;
    kt_assert!(q.wake());
    q.run_wakeups();
    let order = nic.posted();
    let hooked = HOOKED.lock().len();
    iface::unregister(&name);
    kt_assert_eq!(
        dropped,
        Err(()),
        "a refusal on a running queue was not a drop"
    );
    kt_assert_eq!(after_drop, 0);
    kt_assert_eq!(busy, Ok(()), "a requeued frame was reported lost");
    kt_assert!(
        requeued == 1 && requeues == 1,
        "the busy frame was not requeued"
    );
    kt_assert_eq!(queued, Ok(()));
    kt_assert_eq!(order, alloc::vec![2, 3]);
    kt_assert_eq!(hooked, 0);
    TestResult::Pass
}
kernel_test_in!(
    "net/txq/qdisc",
    txq_qdisc_hook_refusal_on_a_stopped_queue_requeues
);

/// `PACKET_QDISC_BYPASS` (`__dev_direct_xmit`): a stopped queue takes
/// nothing and nothing is queued; the frame is refused (ENOBUFS).
fn txq_qdisc_direct_xmit_skips_the_qdisc() -> TestResult {
    let (nic, dev, name) = setup("qdisc%d");
    let q = nic.q();
    q.stop();
    let r = dev.xmit_direct(&frame(1));
    let (len, posted, hooked) = (q.qdisc_len(), nic.posted(), HOOKED.lock().len());
    let _ = q.wake();
    let running = dev.xmit_direct(&frame(2));
    let hooked_after = HOOKED.lock().len();
    iface::unregister(&name);
    kt_assert_eq!(r, Err(()));
    kt_assert!(len == 0 && posted.is_empty() && hooked == 0);
    kt_assert_eq!(running, Ok(()));
    kt_assert_eq!(
        hooked_after,
        1,
        "a running queue's direct frame missed the driver"
    );
    TestResult::Pass
}
kernel_test_in!("net/txq/qdisc", txq_qdisc_direct_xmit_skips_the_qdisc);

/// A queue the device no longer uses (`ethtool -G` replaced it) has its
/// qdisc reset when it runs: the waiting frames are dropped, never sent
/// on a ring they were not queued for.
fn txq_qdisc_replaced_queue_is_reset() -> TestResult {
    let _inline = InlineTxAction::new();
    let (nic, dev, name) = setup("qdisc%d");
    let old = nic.q();
    old.stop();
    let _ = send(&dev, 1, 0);
    let _ = send(&dev, 2, 0);
    *nic.queue.lock() = TxQueue::new(TxQueueGeometry {
        ring_len: 128,
        max_frame_descs: 2,
    });
    old.reset();
    old.run_wakeups();
    let (len, drops, posted) = (old.qdisc_len(), old.qdisc_drops(), nic.posted());
    iface::unregister(&name);
    kt_assert_eq!(len, 0);
    kt_assert_eq!(drops, 2);
    kt_assert!(
        posted.is_empty(),
        "a frame went out on the replacement queue"
    );
    TestResult::Pass
}
kernel_test_in!("net/txq/qdisc", txq_qdisc_replaced_queue_is_reset);

/// A busy refusal on a queue the driver did not stop is retried from the
/// softirq, not left for a wake that never comes: `dev_requeue_skb` sets
/// `__QDISC_STATE_MISSED`, `qdisc_run_end` schedules the qdisc
/// (`__netif_schedule`), and `net_tx_action` runs it again. A refusal that
/// persists is requeued and rescheduled each time; once the driver takes
/// frames the queue drains in order.
fn txq_qdisc_busy_without_stop_is_retried_by_net_tx_action() -> TestResult {
    let _inline = InlineTxAction::new();
    let (nic, dev, name) = setup("qdisc%d");
    nic.picked.store(true, Ordering::SeqCst);
    nic.busy_without_stop.store(true, Ordering::SeqCst);
    nic.room.store(0, Ordering::SeqCst);
    let q = nic.q();
    let r = [send(&dev, 1, 0), send(&dev, 2, 0)];
    let (stopped, len, sched) = (q.is_stopped(), q.qdisc_len(), q.qdisc_scheduled());
    // Still busy: requeued and scheduled again.
    let ran = super::__net_tx_action_for_test();
    let (len_busy, sched_busy, requeues) = (q.qdisc_len(), q.qdisc_scheduled(), q.qdisc_requeues());
    nic.room.store(u32::MAX, Ordering::SeqCst);
    let ran_again = super::__net_tx_action_for_test();
    let (order, left, sched_after) = (nic.posted(), q.qdisc_len(), q.qdisc_scheduled());
    iface::unregister(&name);
    kt_assert_eq!(r, [Ok(()), Ok(())]);
    kt_assert!(!stopped, "the driver stopped the queue");
    kt_assert_eq!(len, 2);
    kt_assert!(sched, "the busy refusal did not schedule the qdisc");
    kt_assert_eq!(ran, 1);
    kt_assert!(
        len_busy == 2 && sched_busy,
        "a persisting refusal was not rescheduled"
    );
    // The bypass, the second sender's run and the softirq's retry each
    // requeue the refused frame (`qstats.requeues`).
    kt_assert_eq!(requeues, 3);
    kt_assert_eq!(ran_again, 1);
    kt_assert_eq!(order, alloc::vec![1, 2], "the retry lost the order");
    kt_assert!(left == 0 && !sched_after);
    TestResult::Pass
}
kernel_test_in!(
    "net/txq/qdisc",
    txq_qdisc_busy_without_stop_is_retried_by_net_tx_action
);

/// `__qdisc_run` sends at most `dev_tx_weight` (64) frames, then leaves the
/// rest to `net_tx_action` (`__QDISC_STATE_MISSED` → `__netif_schedule`).
fn txq_qdisc_run_stops_at_dev_tx_weight() -> TestResult {
    let _inline = InlineTxAction::new();
    let (nic, dev, name) = setup("qdisc%d");
    nic.picked.store(true, Ordering::SeqCst);
    let q = nic.q();
    q.stop();
    let sent = (0..100u32)
        .filter(|i| send(&dev, *i as u8, 0).is_ok())
        .count();
    kt_assert!(q.wake());
    q.run_wakeups();
    let (first_run, left, sched) = (nic.posted().len(), q.qdisc_len(), q.qdisc_scheduled());
    super::__net_tx_action_for_test();
    let (all, left_after) = (nic.posted(), q.qdisc_len());
    iface::unregister(&name);
    kt_assert_eq!(sent, 100);
    kt_assert_eq!(super::DEV_TX_WEIGHT.load(Ordering::Relaxed), 64);
    kt_assert_eq!(first_run, 64, "the wake pass did not stop at the quota");
    kt_assert!(
        left == 36 && sched,
        "the rest was not handed to the softirq"
    );
    kt_assert_eq!(all.len(), 100);
    kt_assert!(
        all.iter().enumerate().all(|(i, t)| *t == i as u8),
        "frames left out of order"
    );
    kt_assert_eq!(left_after, 0);
    TestResult::Pass
}
kernel_test_in!("net/txq/qdisc", txq_qdisc_run_stops_at_dev_tx_weight);

/// A sender that finds the qdisc running (`qdisc_run_begin` fails) enqueues
/// and marks the run owed (`MISSED`); the runner's `qdisc_run_end`
/// schedules it and the softirq sends the frame.
fn txq_qdisc_contended_run_is_rescheduled() -> TestResult {
    let _inline = InlineTxAction::new();
    let (nic, dev, name) = setup("qdisc%d");
    nic.picked.store(true, Ordering::SeqCst);
    let q = nic.q();
    // Another CPU's run.
    kt_assert!(q.qdisc_run_begin());
    let r = send(&dev, 7, 0);
    let (posted_during, len) = (nic.posted(), q.qdisc_len());
    q.qdisc_run_end();
    let sched = q.qdisc_scheduled();
    super::__net_tx_action_for_test();
    let posted = nic.posted();
    iface::unregister(&name);
    kt_assert_eq!(r, Ok(()));
    kt_assert!(
        posted_during.is_empty() && len == 1,
        "the frame bypassed a running qdisc"
    );
    kt_assert!(sched, "qdisc_run_end did not schedule the owed run");
    kt_assert_eq!(posted, alloc::vec![7]);
    TestResult::Pass
}
kernel_test_in!("net/txq/qdisc", txq_qdisc_contended_run_is_rescheduled);

/// A deactivated qdisc (`noop_qdisc`) is never scheduled
/// (`__QDISC_STATE_DEACTIVATED` in `__netif_schedule`).
fn txq_qdisc_deactivated_is_not_scheduled() -> TestResult {
    let _inline = InlineTxAction::new();
    let q = TxQueue::new(TxQueueGeometry {
        ring_len: 64,
        max_frame_descs: 2,
    });
    q.deactivate();
    q.netif_schedule();
    let off = q.qdisc_scheduled();
    q.activate();
    q.netif_schedule();
    let on = q.qdisc_scheduled();
    super::__net_tx_action_for_test();
    kt_assert!(!off, "a deactivated qdisc was scheduled");
    kt_assert!(on);
    kt_assert!(!q.qdisc_scheduled(), "net_tx_action left SCHED set");
    TestResult::Pass
}
kernel_test_in!("net/txq/qdisc", txq_qdisc_deactivated_is_not_scheduled);

// ── byte queue limits (`net/txq/bql`) ──────────────────────────────────

/// `netdev_tx_sent_queue` / `netdev_tx_completed_queue`: BQL's first frame
/// overruns the zero limit, so the queue is stopped for the stack
/// (`__QUEUE_STATE_STACK_XOFF`, `netif_xmit_stopped`) though not by the
/// driver (`netif_tx_queue_stopped`), until the completion raises the
/// limit (`dql_completed`) and schedules the wake pass. A reset clears it
/// (`netdev_tx_reset_queue`); a queue without BQL never stops this way.
fn txq_bql_stack_xoff_until_completion() -> TestResult {
    let q = TxQueue::with_bql(TxQueueGeometry {
        ring_len: 256,
        max_frame_descs: 20,
    });
    kt_assert!(q.uses_bql());
    q.sent(1514, || 255);
    kt_assert!(
        q.xmit_stopped() && !q.is_stopped(),
        "BQL did not stop the queue"
    );
    kt_assert_eq!(q.dql().snapshot().inflight, 1514);
    q.completed(1, 1514, 255);
    kt_assert!(!q.xmit_stopped(), "the completion did not clear STACK_XOFF");
    kt_assert_eq!(q.dql().snapshot().limit, 1514);
    kt_assert_eq!(q.restarts(), 0, "a BQL restart counted as the driver's");
    q.sent(1000, || 255);
    kt_assert!(!q.xmit_stopped(), "stopped with 514 bytes of limit left");
    q.sent(1000, || 255);
    kt_assert!(q.xmit_stopped());
    q.reset();
    kt_assert!(!q.xmit_stopped() && q.dql().snapshot().inflight == 0);
    let plain = TxQueue::new(TxQueueGeometry {
        ring_len: 256,
        max_frame_descs: 20,
    });
    plain.sent(100_000, || 255);
    kt_assert!(
        !plain.xmit_stopped(),
        "a queue without BQL was stack-stopped"
    );
    kt_assert_eq!(plain.dql().snapshot().inflight, 0);
    TestResult::Pass
}
kernel_test_in!("net/txq/bql", txq_bql_stack_xoff_until_completion);

/// Through the qdisc: a BQL-stopped queue takes nothing more; the frames
/// wait (the first requeued by the bypass, the next in a band) and leave
/// when the completion frees the limit. Once the limit has room for more
/// than one frame, the qdisc dequeues a bulk (`try_bulk_dequeue_skb`,
/// `qdisc_avail_bulklimit` = `dql_avail`) and sends it with `xmit_more`
/// on all but the last frame.
fn txq_bql_holds_frames_in_the_qdisc_and_bulks() -> TestResult {
    let _inline = InlineTxAction::new();
    let (nic, dev, name) = setup("qdisc%d");
    nic.picked.store(true, Ordering::SeqCst);
    *nic.queue.lock() = TxQueue::with_bql(TxQueueGeometry {
        ring_len: 64,
        max_frame_descs: 2,
    });
    nic.bql.store(true, Ordering::SeqCst);
    let q = nic.q();
    let r = [send(&dev, 1, 0), send(&dev, 2, 0), send(&dev, 3, 0)];
    let (held, early) = (q.qdisc_len(), nic.posted());
    q.completed(1, 60, 63);
    q.run_wakeups();
    let after = nic.posted();
    // A limit with room for a bulk.
    q.completed(2, 120, 63);
    q.dql().set_limit_min(10_000);
    q.sent(60, || 63);
    q.completed(1, 60, 63);
    // The driver's wake pass after its completions (`netif_schedule_queue`)
    // finds the qdisc empty and clears `DRAINING`.
    q.run_wakeups();
    nic.more.lock().clear();
    q.stop();
    for tag in 4..8u8 {
        let _ = send(&dev, tag, 0);
    }
    kt_assert!(q.wake());
    q.run_wakeups();
    let (order, more) = (nic.posted(), nic.more.lock().clone());
    iface::unregister(&name);
    kt_assert_eq!(r, [Ok(()), Ok(()), Ok(())]);
    kt_assert_eq!(early, alloc::vec![1], "a frame went past the BQL limit");
    kt_assert_eq!(held, 2);
    kt_assert_eq!(after, alloc::vec![1, 2, 3]);
    kt_assert_eq!(order, alloc::vec![1, 2, 3, 4, 5, 6, 7]);
    kt_assert_eq!(
        more,
        alloc::vec![false, true, true, false],
        "the requeued frame alone, then one bulk with xmit_more"
    );
    TestResult::Pass
}
kernel_test_in!("net/txq/bql", txq_bql_holds_frames_in_the_qdisc_and_bulks);

// ── link watch (`net/txq/linkwatch`) ──────────────────────────────────

/// `linkwatch_do_dev` for any driver with a transmit-queue contract: on an
/// up device a reported carrier loss puts `noop_qdisc` on its queues
/// (`dev_deactivate`: what waited is dropped, a frame sent is dropped and
/// counted in `tx_dropped` while the sender sees success, `NET_XMIT_CN`) and
/// carrier back attaches them (`dev_activate`). `dev_close` deactivates;
/// `dev_open` activates only with carrier ("Delay activation until next
/// carrier-on event"). A driver that never reported carrier counts as having
/// it.
fn txq_linkwatch_follows_carrier_and_admin_state() -> TestResult {
    let _inline = InlineTxAction::new();
    let (nic, _, name) = setup("lwatch%d");
    let q = nic.q();
    iface::set_link_state(&name, true);
    let never_reported = q.is_active();
    iface::set_link_metadata(&name, true, Some(1000), None);
    let on = q.is_active();
    q.stop();
    let dev = iface::lookup(&name).expect("registered");
    let _ = send(&dev, 1, 0);
    let held = q.qdisc_len();
    iface::set_link_metadata(&name, false, None, None);
    iface::linkwatch_run_queue();
    let (off, purged) = (!q.is_active(), q.qdisc_len());
    let drops_before = iface::lookup(&name).map_or(0, |d| d.stats.tx_drop);
    let dev = iface::lookup(&name).expect("registered");
    let noop = send(&dev, 2, 0);
    let drops_after = iface::lookup(&name).map_or(0, |d| d.stats.tx_drop);
    let _ = q.wake();
    iface::set_link_metadata(&name, true, Some(1000), None);
    let back = q.is_active();
    iface::set_link_state(&name, false);
    let closed = !q.is_active();
    iface::set_link_metadata(&name, false, None, None);
    iface::set_link_state(&name, true);
    let opened_without_carrier = q.is_active();
    iface::set_link_metadata(&name, true, Some(1000), None);
    let opened_with_carrier = q.is_active();
    let posted = nic.posted();
    iface::unregister(&name);
    kt_assert!(
        never_reported,
        "a device that never reported carrier was deactivated"
    );
    kt_assert!(on);
    kt_assert_eq!(held, 1);
    kt_assert!(off && purged == 0, "carrier loss did not reset the qdisc");
    kt_assert_eq!(noop, Ok(()), "noop_enqueue is NET_XMIT_CN");
    kt_assert_eq!(
        drops_after,
        drops_before + 1,
        "noop_qdisc did not count tx_dropped"
    );
    kt_assert!(back, "carrier on did not dev_activate");
    kt_assert!(closed, "dev_close did not dev_deactivate");
    kt_assert!(
        !opened_without_carrier,
        "dev_open activated without carrier"
    );
    kt_assert!(opened_with_carrier);
    kt_assert!(
        posted.is_empty(),
        "a frame reached the driver through noop_qdisc"
    );
    TestResult::Pass
}
kernel_test_in!(
    "net/txq/linkwatch",
    txq_linkwatch_follows_carrier_and_admin_state
);

/// A contract installed on an up device without carrier starts
/// deactivated, as `dev_activate` left the device.
fn txq_linkwatch_new_contract_takes_the_device_state() -> TestResult {
    let _inline = InlineTxAction::new();
    HOOKED.lock().clear();
    let name = iface::register("lwatch%d", [2, 0, 0, 0, 0, 3], hook);
    iface::set_link_state(&name, true);
    iface::set_link_metadata(&name, false, None, None);
    iface::linkwatch_run_queue();
    let nic = QdiscNic::new();
    let _ = iface::set_tx_backpressure(&name, nic.clone());
    let inactive = !nic.q().is_active();
    iface::set_link_metadata(&name, true, None, None);
    let active = nic.q().is_active();
    iface::unregister(&name);
    kt_assert!(
        inactive,
        "a carrier-less up device's new queues were active"
    );
    kt_assert!(active);
    TestResult::Pass
}
kernel_test_in!(
    "net/txq/linkwatch",
    txq_linkwatch_new_contract_takes_the_device_state
);

/// `net/core/default_qdisc` is honoured at activation
/// (`attach_default_qdiscs`): with the sysctl at `fq_codel`, a default
/// queue (handle 0) takes `fq_codel` with Linux `fq_codel_init`
/// defaults and carries traffic; after writing `pfifo` and a carrier
/// flap it takes `pfifo` limited to `tx_queue_len`. The boot default
/// `pfifo_fast` is restored for later tests.
fn txq_default_qdisc_sysctl_is_honoured_at_activation() -> TestResult {
    let _inline = InlineTxAction::new();
    narf_lib::sysctl::core::set_default_qdisc("fq_codel");
    let (nic, _, name) = setup("dfltq%d");
    let q = nic.q();
    iface::set_link_state(&name, true);
    iface::set_link_metadata(&name, true, Some(1000), None);
    let (kind, handle, params) = (q.qdisc_kind(), q.qdisc_handle(), q.qdisc_fq_codel_params());
    let dev = iface::lookup(&name).expect("registered");
    let tx_queue_len = dev.tx_queue_len;
    let sent = send(&dev, 1, 0);
    narf_lib::sysctl::core::set_default_qdisc("pfifo");
    iface::set_link_metadata(&name, false, None, None);
    iface::linkwatch_run_queue();
    iface::set_link_metadata(&name, true, Some(1000), None);
    let (kind2, limit2) = (q.qdisc_kind(), q.qdisc_limit());
    narf_lib::sysctl::core::set_default_qdisc("pfifo_fast");
    let posted = nic.posted();
    iface::unregister(&name);
    kt_assert!(
        kind == QdiscKind::FqCodel && handle == 0,
        "default queue did not take fq_codel"
    );
    kt_assert_eq!(params, Some(crate::fq_codel::FqCodelParams::default()));
    kt_assert_eq!(sent, Ok(()));
    kt_assert_eq!(posted, alloc::vec![1]);
    kt_assert!(
        kind2 == QdiscKind::Pfifo,
        "carrier flap did not take pfifo default"
    );
    kt_assert_eq!(limit2, tx_queue_len);
    TestResult::Pass
}
kernel_test_in!(
    "net/txq/linkwatch",
    txq_default_qdisc_sysctl_is_honoured_at_activation
);

// ── tc qdisc over rtnetlink (`net/txq/tc`) ─────────────────────────────

/// A four-queue device that takes every frame, on the queue the stack
/// picks (`frame[14] % 4`).
#[derive(Debug)]
struct MqNic {
    queues: Vec<TcbArc<TxQueue>>,
    posted: IrqSafeSpinLock<Vec<(u16, u8)>>,
}

impl MqNic {
    fn new() -> TcbArc<Self> {
        TcbArc::new(Self {
            queues: (0..4)
                .map(|_| {
                    TxQueue::new(TxQueueGeometry {
                        ring_len: 64,
                        max_frame_descs: 2,
                    })
                })
                .collect(),
            posted: IrqSafeSpinLock::new(Vec::new()),
        })
    }
}

impl TxBackpressure for MqNic {
    fn tx_queue_count(&self) -> u16 {
        4
    }
    fn tx_queue(&self, q: u16) -> Option<TcbArc<TxQueue>> {
        self.queues.get(usize::from(q)).cloned()
    }
    fn tx_select_queue(&self, frame: &[u8]) -> u16 {
        u16::from(frame.get(14).copied().unwrap_or(0) % 4)
    }
    fn tx_link_speed_mbps(&self) -> u32 {
        0
    }
    fn try_xmit(&self, q: u16, frame: crate::Frame, _: crate::TxMeta) -> Result<(), TxRefusal> {
        self.posted.lock().push((q, frame.payload()[14]));
        Ok(())
    }
    fn try_xmit_copy(
        &self,
        q: u16,
        frame: &[u8],
        _: crate::TxMeta,
        _: Option<TxCharge>,
    ) -> Result<(), TxRefusal> {
        self.posted.lock().push((q, frame[14]));
        Ok(())
    }
    fn tx_uses_picked_queue(&self) -> bool {
        true
    }
}

const RTM_NEWQDISC: u16 = 36;
const RTM_DELQDISC: u16 = 37;
const RTM_GETQDISC: u16 = 38;
const RTM_SETLINK: u16 = 19;
const F_REQUEST: u16 = 0x1;
const F_ACK: u16 = 0x4;
const F_DUMP: u16 = 0x300;
const F_REPLACE: u16 = 0x100;
const F_EXCL: u16 = 0x200;
const F_CREATE: u16 = 0x400;
const ROOT: u32 = 0xFFFF_FFFF;

fn nla(kind: u16, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&((4 + payload.len()) as u16).to_ne_bytes());
    v.extend_from_slice(&kind.to_ne_bytes());
    v.extend_from_slice(payload);
    while v.len() % 4 != 0 {
        v.push(0);
    }
    v
}

fn nl_msg(ty: u16, flags: u16, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&((16 + payload.len()) as u32).to_ne_bytes());
    v.extend_from_slice(&ty.to_ne_bytes());
    v.extend_from_slice(&flags.to_ne_bytes());
    v.extend_from_slice(&7u32.to_ne_bytes());
    v.extend_from_slice(&0u32.to_ne_bytes());
    v.extend_from_slice(payload);
    v
}

fn tcmsg(ifindex: u32, handle: u32, parent: u32) -> Vec<u8> {
    let mut v = alloc::vec![0u8; 4];
    v.extend_from_slice(&(ifindex as i32).to_ne_bytes());
    v.extend_from_slice(&handle.to_ne_bytes());
    v.extend_from_slice(&parent.to_ne_bytes());
    v.extend_from_slice(&0u32.to_ne_bytes());
    v
}

/// `tc qdisc <op>`: the errno of the reply (0 for the ACK).
fn tc(
    ty: u16,
    flags: u16,
    ifindex: u32,
    handle: u32,
    parent: u32,
    kind: &str,
    opt: Option<&[u8]>,
) -> i32 {
    let mut p = tcmsg(ifindex, handle, parent);
    if !kind.is_empty() {
        let mut k = Vec::from(kind.as_bytes());
        k.push(0);
        p.extend(nla(1, &k));
    }
    if let Some(opt) = opt {
        p.extend(nla(2, opt));
    }
    let replies = crate::netlink_route::build_replies_with_options(
        &nl_msg(ty, F_REQUEST | F_ACK | flags, &p),
        None,
        crate::netlink_route::ReplyOptions {
            net_admin: true,
            ..Default::default()
        },
    )
    .unwrap_or_default();
    replies
        .iter()
        .find_map(|r| {
            (r.len() >= 20 && u16::from_ne_bytes([r[4], r[5]]) == 2)
                .then(|| -i32::from_ne_bytes([r[16], r[17], r[18], r[19]]))
        })
        .unwrap_or(-1)
}

fn attr(msg: &[u8], kind: u16) -> Option<Vec<u8>> {
    let mut off = 16 + 20;
    while off + 4 <= msg.len() {
        let len = usize::from(u16::from_ne_bytes([msg[off], msg[off + 1]]));
        let ty = u16::from_ne_bytes([msg[off + 2], msg[off + 3]]) & 0x3FFF;
        if len < 4 || off + len > msg.len() {
            break;
        }
        if ty == kind {
            return Some(msg[off + 4..off + len].to_vec());
        }
        off += (len + 3) & !3;
    }
    None
}

/// `(kind, handle, parent, tcm_info)` of every qdisc dumped for `ifindex`.
fn qdiscs(ifindex: u32) -> Vec<(alloc::string::String, u32, u32, u32)> {
    let msgs =
        crate::netlink_route::build_dump(&nl_msg(RTM_GETQDISC, F_REQUEST | F_DUMP, &[0u8; 20]));
    msgs.iter()
        .filter(|m| m.len() >= 36 && u16::from_ne_bytes([m[4], m[5]]) == RTM_NEWQDISC)
        .filter(|m| u32::from_ne_bytes([m[20], m[21], m[22], m[23]]) == ifindex)
        .map(|m| {
            let u = |o: usize| u32::from_ne_bytes([m[o], m[o + 1], m[o + 2], m[o + 3]]);
            let kind = attr(m, 1).unwrap_or_default();
            let kind =
                alloc::string::String::from_utf8_lossy(kind.strip_suffix(&[0]).unwrap_or(&kind))
                    .into_owned();
            (kind, u(24), u(28), u(32))
        })
        .collect()
}

fn mq_device() -> (TcbArc<MqNic>, alloc::string::String, u32) {
    let name = iface::register("tcmq%d", [2, 0, 0, 0, 0, 7], hook);
    let nic = MqNic::new();
    let _ = iface::set_tx_backpressure(&name, nic.clone());
    let ifindex = iface::ifindex_of(&name).expect("registered");
    (nic, name, ifindex)
}

fn s(v: &str) -> alloc::string::String {
    alloc::string::String::from(v)
}

/// `attach_default_qdiscs` on a multi-queue device: root `mq 0:`
/// (refcnt 1), each queue's `pfifo_fast 0:` under class `:n` (dumped
/// newest first, as the qdisc hash walk returns them) with `pfifo_fast_dump`'s
/// `tc_prio_qopt`; a single-queue device has `pfifo_fast 0: root refcnt 2`.
fn tc_dump_shows_the_default_tree() -> TestResult {
    let (_nic, name, ifindex) = mq_device();
    let mq = qdiscs(ifindex);
    let msgs =
        crate::netlink_route::build_dump(&nl_msg(RTM_GETQDISC, F_REQUEST | F_DUMP, &[0u8; 20]));
    let child = msgs
        .iter()
        .find(|m| {
            m.len() >= 36
                && u32::from_ne_bytes([m[20], m[21], m[22], m[23]]) == ifindex
                && u32::from_ne_bytes([m[28], m[29], m[30], m[31]]) == 1
        })
        .and_then(|m| attr(m, 2));
    iface::unregister(&name);
    let (_one, _dev, single) = setup("tcone%d");
    let one = qdiscs(iface::ifindex_of(&single).unwrap_or(0));
    iface::unregister(&single);
    kt_assert_eq!(
        mq,
        alloc::vec![
            (s("mq"), 0, ROOT, 1),
            (s("pfifo_fast"), 0, 4, 1),
            (s("pfifo_fast"), 0, 3, 1),
            (s("pfifo_fast"), 0, 2, 1),
            (s("pfifo_fast"), 0, 1, 1),
        ]
    );
    let mut prio = alloc::vec![3u8, 0, 0, 0];
    prio.extend_from_slice(&[1, 2, 2, 2, 1, 2, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1]);
    kt_assert_eq!(child, Some(prio), "not tc_prio_qopt");
    kt_assert_eq!(one, alloc::vec![(s("pfifo_fast"), 0, ROOT, 2)]);
    TestResult::Pass
}
kernel_test_in!("net/txq/tc", tc_dump_shows_the_default_tree);

/// `tc_dump_tclass` is of the device `tcm_ifindex` and, with a `tcm_parent`, of the
/// qdisc with that major number; `tc_dump_qdisc` is of the qdisc `tcm_handle` when
/// there is one.
fn tc_dump_is_of_what_was_asked_for() -> TestResult {
    const RTM_GETTCLASS: u16 = 42;
    const MQ: u32 = 0x1_0000;
    let (_nic, name, ifindex) = mq_device();
    let made = tc(
        RTM_NEWQDISC,
        F_CREATE | F_REPLACE,
        ifindex,
        MQ,
        ROOT,
        "mq",
        None,
    );
    // The handles of the messages before NLMSG_DONE.
    let handles = |ty: u16, ifindex: u32, handle: u32, parent: u32| -> Vec<u32> {
        let request = nl_msg(ty, F_REQUEST | F_DUMP, &tcmsg(ifindex, handle, parent));
        crate::netlink_route::build_dump(&request)
            .iter()
            .filter(|m| m.len() >= 36)
            .map(|m| u32::from_ne_bytes([m[24], m[25], m[26], m[27]]))
            .collect()
    };
    let classes = [
        handles(RTM_GETTCLASS, ifindex, 0, 0),
        handles(RTM_GETTCLASS, ifindex, 0, MQ),
        handles(RTM_GETTCLASS, ifindex, 0, 0x2_0000),
        handles(RTM_GETTCLASS, 0, 0, 0),
    ];
    let of_mq = handles(RTM_GETQDISC, ifindex, MQ, 0);
    let of_none = handles(RTM_GETQDISC, ifindex, 0x2_0000, 0);
    iface::unregister(&name);
    kt_assert_eq!(made, 0);
    let all: Vec<u32> = (1..=4).map(|n| MQ | n).collect();
    kt_assert_eq!(classes, [all.clone(), all, Vec::new(), Vec::new()]);
    kt_assert_eq!(of_mq, alloc::vec![MQ]);
    kt_assert!(of_none.is_empty());
    TestResult::Pass
}
kernel_test_in!("net/txq/tc", tc_dump_is_of_what_was_asked_for);

/// `tc qdisc replace dev X parent :1 pfifo limit 2`: an auto handle
/// (`qdisc_alloc_handle`), the queue's frames in one FIFO of two (requeued
/// included, then `qdisc_drop`); `tc qdisc del` of it leaves `noop_qdisc`
/// in the class (not dumped, every frame dropped). The default child
/// cannot be deleted ("Cannot delete qdisc with handle of zero").
fn tc_class_pfifo_replace_and_delete() -> TestResult {
    let _inline = InlineTxAction::new();
    let (nic, name, ifindex) = mq_device();
    let r = tc(
        RTM_NEWQDISC,
        F_CREATE | F_REPLACE,
        ifindex,
        0,
        1,
        "pfifo",
        Some(&2u32.to_ne_bytes()),
    );
    let q0 = nic.queues[0].clone();
    let (kind, handle, limit) = (q0.qdisc_kind(), q0.qdisc_handle(), q0.qdisc_limit());
    let tree = qdiscs(ifindex);
    q0.stop();
    let dev = iface::lookup(&name).expect("registered");
    let sent = [send(&dev, 4, 0), send(&dev, 8, 0), send(&dev, 12, 0)];
    let stats = q0.qdisc_stats();
    let del_default = tc(RTM_DELQDISC, 0, ifindex, 0, 2, "", None);
    let del = tc(RTM_DELQDISC, 0, ifindex, handle, 1, "", None);
    let after = qdiscs(ifindex);
    let _ = q0.wake();
    let noop = send(&dev, 16, 0);
    let posted = nic.posted.lock().clone();
    iface::unregister(&name);
    kt_assert_eq!(r, 0);
    kt_assert!(kind == QdiscKind::Pfifo && limit == 2);
    kt_assert!(
        handle >= 0x8000_0000 && handle & 0xFFFF == 0,
        "not an auto handle"
    );
    kt_assert!(tree.contains(&(s("pfifo"), handle, 1, 1)));
    kt_assert_eq!(sent, [Ok(()), Ok(()), Err(())]);
    kt_assert!(stats.qlen == 2 && stats.drops == 1 && stats.requeues == 1);
    kt_assert_eq!(del_default, 2, "the default child was deleted");
    kt_assert_eq!(del, 0);
    kt_assert!(
        !after.iter().any(|(_, _, parent, _)| *parent == 1),
        "noop_qdisc was dumped"
    );
    kt_assert_eq!(noop, Ok(()), "noop_enqueue is NET_XMIT_CN");
    kt_assert!(
        posted.iter().all(|(q, _)| *q != 0),
        "a frame left through noop_qdisc"
    );
    TestResult::Pass
}
kernel_test_in!("net/txq/tc", tc_class_pfifo_replace_and_delete);

/// `tc qdisc replace dev X parent :1 pfifo_head_drop limit 2`
/// (`sch_fifo.c`): at a full queue the arriving frame queues and the
/// head of `sch->q` is dropped (`NET_XMIT_CN`, counted in
/// `qstats.drops`). The first frame took the bypass and was requeued on
/// `gso_skb`, which `__qdisc_queue_drop_head` does not touch, so the
/// second is dropped and the wake posts the first and third. Then
/// `bfifo limit 60` changed to 120 (`fifo_init` as `change`): the byte
/// backlog admits two 60-byte frames and drops the third.
fn tc_class_pfifo_head_drop_and_bfifo() -> TestResult {
    let _inline = InlineTxAction::new();
    let (nic, name, ifindex) = mq_device();
    let r = tc(
        RTM_NEWQDISC,
        F_CREATE | F_REPLACE,
        ifindex,
        0,
        1,
        "pfifo_head_drop",
        Some(&2u32.to_ne_bytes()),
    );
    let q0 = nic.queues[0].clone();
    let (kind, limit) = (q0.qdisc_kind(), q0.qdisc_limit());
    let tree = qdiscs(ifindex);
    q0.stop();
    let dev = iface::lookup(&name).expect("registered");
    let sent = [send(&dev, 4, 0), send(&dev, 8, 0), send(&dev, 12, 0)];
    let stats = q0.qdisc_stats();
    let _ = q0.wake();
    q0.run_wakeups();
    let posted = nic.posted.lock().clone();
    // `bfifo` on the same class, then a `change` of its byte limit.
    let rb = tc(
        RTM_NEWQDISC,
        F_CREATE | F_REPLACE,
        ifindex,
        0,
        1,
        "bfifo",
        Some(&60u32.to_ne_bytes()),
    );
    let change = tc(
        RTM_NEWQDISC,
        0,
        ifindex,
        0,
        1,
        "bfifo",
        Some(&120u32.to_ne_bytes()),
    );
    let (bkind, blimit) = (q0.qdisc_kind(), q0.qdisc_limit());
    q0.stop();
    let bsent = [send(&dev, 4, 0), send(&dev, 8, 0), send(&dev, 12, 0)];
    let bstats = q0.qdisc_stats();
    let _ = q0.wake();
    q0.run_wakeups();
    iface::unregister(&name);
    kt_assert_eq!(r, 0);
    kt_assert!(kind == QdiscKind::PfifoHeadDrop && limit == 2);
    kt_assert!(tree
        .iter()
        .any(|(k, _, parent, _)| k == "pfifo_head_drop" && *parent == 1));
    kt_assert_eq!(
        sent,
        [Ok(()), Ok(()), Ok(())],
        "head_drop never drops the sender"
    );
    kt_assert!(stats.qlen == 2 && stats.drops == 1 && stats.backlog == 120);
    kt_assert_eq!(
        posted,
        alloc::vec![(0, 4), (0, 12)],
        "the head dropped was not sch->q's"
    );
    kt_assert_eq!(rb, 0);
    kt_assert_eq!(change, 0, "fifo_init change refused");
    kt_assert!(bkind == QdiscKind::Bfifo && blimit == 120);
    kt_assert_eq!(bsent, [Ok(()), Ok(()), Err(())]);
    kt_assert!(bstats.qlen == 2 && bstats.drops == 1 && bstats.backlog == 120);
    TestResult::Pass
}
kernel_test_in!("net/txq/tc", tc_class_pfifo_head_drop_and_bfifo);

/// `pfifo_tail_enqueue` with only a requeued frame waiting at limit 1:
/// `sch->q` is empty, so nothing is dropped, the arriving frame queues
/// past the limit and `qstats.drops` still counts.
fn tc_pfifo_head_drop_keeps_the_requeued_frame() -> TestResult {
    let _inline = InlineTxAction::new();
    let (nic, name, ifindex) = mq_device();
    let r = tc(
        RTM_NEWQDISC,
        F_CREATE | F_REPLACE,
        ifindex,
        0,
        1,
        "pfifo_head_drop",
        Some(&1u32.to_ne_bytes()),
    );
    let q0 = nic.queues[0].clone();
    q0.stop();
    let dev = iface::lookup(&name).expect("registered");
    let sent = [send(&dev, 4, 0), send(&dev, 8, 0)];
    let stats = q0.qdisc_stats();
    let _ = q0.wake();
    q0.run_wakeups();
    let posted = nic.posted.lock().clone();
    iface::unregister(&name);
    kt_assert_eq!(r, 0);
    kt_assert_eq!(sent, [Ok(()), Ok(())]);
    kt_assert!(stats.requeues == 1 && stats.qlen == 2 && stats.backlog == 120);
    kt_assert_eq!(stats.drops, 1);
    kt_assert_eq!(posted, alloc::vec![(0, 4), (0, 8)]);
    TestResult::Pass
}
kernel_test_in!("net/txq/tc", tc_pfifo_head_drop_keeps_the_requeued_frame);

/// `__fifo_init` for `bfifo`: `TCQ_F_CAN_BYPASS` is set when the byte
/// limit holds a full frame (`psched_mtu`). A bypassed frame that finds
/// the queue stopped is requeued (`requeues`); an enqueued one is not.
fn tc_bfifo_bypasses_when_a_full_frame_fits() -> TestResult {
    let _inline = InlineTxAction::new();
    let (nic, name, ifindex) = mq_device();
    let dev = iface::lookup(&name).expect("registered");
    let mtu = super::psched_mtu(&dev);
    let set = |flags: u16, limit: u32| {
        tc(
            RTM_NEWQDISC,
            flags,
            ifindex,
            0,
            1,
            "bfifo",
            Some(&limit.to_ne_bytes()),
        )
    };
    let q0 = nic.queues[0].clone();
    let small = set(F_CREATE | F_REPLACE, mtu - 1);
    q0.stop();
    let first = send(&dev, 4, 0);
    let below = q0.qdisc_stats();
    let _ = q0.wake();
    q0.run_wakeups();
    let large = set(0, mtu);
    q0.stop();
    let second = send(&dev, 8, 0);
    let at = q0.qdisc_stats();
    let _ = q0.wake();
    q0.run_wakeups();
    let posted = nic.posted.lock().clone();
    iface::unregister(&name);
    kt_assert_eq!([small, large], [0, 0]);
    kt_assert_eq!([first, second], [Ok(()), Ok(())]);
    kt_assert!(below.qlen == 1 && below.requeues == 0, "bypassed too early");
    kt_assert!(
        at.qlen == 1 && at.requeues == 1,
        "a full frame fits: bypass"
    );
    kt_assert_eq!(posted, alloc::vec![(0, 4), (0, 8)]);
    TestResult::Pass
}
kernel_test_in!("net/txq/tc", tc_bfifo_bypasses_when_a_full_frame_fits);

/// An Ethernet + IPv4 + TCP frame with `payload` bytes behind 54 bytes of
/// headers.
fn tcp_frame(payload: usize) -> Vec<u8> {
    let mut f = alloc::vec![0u8; 54 + payload];
    f[12..14].copy_from_slice(&[0x08, 0x00]);
    f[14] = 0x45;
    f[23] = 6;
    f[46] = 5 << 4;
    f
}

/// `qdisc_pkt_len_segs_init` and `bstats_update`: a TSO frame counts one
/// packet per segment and the headers each segment repeats, on the bypass,
/// through the queue and on TCP's own offer to the driver.
fn txq_qdisc_counts_tso_segments() -> TestResult {
    let _inline = InlineTxAction::new();
    let tso = crate::TxMeta::with_tso(1448);
    let big = tcp_frame(3000);
    let mut tagged = big[..12].to_vec();
    tagged.extend_from_slice(&[0x81, 0x00, 0, 5]);
    tagged.extend_from_slice(&big[12..]);
    let whole = super::qdisc_pkt_len_segs(&big, &crate::TxMeta::plain());
    let cut = super::qdisc_pkt_len_segs(&big, &tso);
    let vlan = super::qdisc_pkt_len_segs(&tagged, &tso);
    let one = super::qdisc_pkt_len_segs(&tcp_frame(1448), &tso);
    let none = super::qdisc_pkt_len_segs(&tcp_frame(0), &tso);
    let (nic, dev, name) = setup("qdisc%d");
    nic.picked.store(true, Ordering::SeqCst);
    let q = nic.q();
    let info = TxSkbInfo {
        priority: 0,
        rx_queue: None,
        edt_ns: 0,
        ..Default::default()
    };
    let bypass = dev.xmit_meta_info(&big, tso, info);
    let after_bypass = q.qdisc_stats();
    q.stop();
    let held = [
        dev.xmit_meta_info(&big, tso, info),
        dev.xmit_meta_info(&big, tso, info),
    ];
    let waiting = q.qdisc_stats();
    let _ = q.wake();
    q.run_wakeups();
    let sent = q.qdisc_stats();
    let direct = dev.try_xmit_copy(&*nic, 0, &big, tso, None, info);
    let after_direct = q.qdisc_stats();
    iface::unregister(&name);
    kt_assert_eq!(whole, (3054, 1));
    kt_assert_eq!(cut, (3054 + 2 * 54, 3));
    kt_assert_eq!(vlan, (3058 + 2 * 58, 3));
    kt_assert_eq!(one, (1502, 1));
    kt_assert_eq!(none, (54, 1));
    kt_assert_eq!(bypass, Ok(()));
    kt_assert_eq!(held, [Ok(()), Ok(())]);
    kt_assert!(after_bypass.packets == 3 && after_bypass.bytes == 3162);
    kt_assert!(waiting.qlen == 2 && waiting.backlog == 2 * 3162);
    kt_assert!(sent.qlen == 0 && sent.backlog == 0);
    kt_assert!(sent.packets == 9 && sent.bytes == 3 * 3162);
    kt_assert_eq!(direct, Ok(()));
    kt_assert!(after_direct.packets == 12 && after_direct.bytes == 4 * 3162);
    TestResult::Pass
}
kernel_test_in!("net/txq/qdisc", txq_qdisc_counts_tso_segments);

/// `tc qdisc replace dev X parent :1 fq_codel flows 16 quantum 1514`:
/// grafted on queue 0 with Linux defaults elsewhere, dumped with nested
/// `TCA_FQ_CODEL_*` options and `TCA_XSTATS`; frames queue while the
/// queue is stopped and leave in flow order at the wake. Honesty:
/// `ce_threshold` is refused `-EOPNOTSUPP` (not implemented), a
/// `flows` change is `-EINVAL` (table allocated at init), a `target`
/// change applies. Overlimit sheds from the longest flow: the sender
/// still succeeds (`NET_XMIT_CN`) and `drop_overlimit` counts it.
fn tc_class_fq_codel_replace_change_and_datapath() -> TestResult {
    let _inline = InlineTxAction::new();
    let (nic, name, ifindex) = mq_device();
    let mut opt = Vec::new();
    opt.extend(nla(5, &16u32.to_ne_bytes())); // TCA_FQ_CODEL_FLOWS
    opt.extend(nla(6, &1514u32.to_ne_bytes())); // TCA_FQ_CODEL_QUANTUM
    let r = tc(
        RTM_NEWQDISC,
        F_CREATE | F_REPLACE,
        ifindex,
        0,
        1,
        "fq_codel",
        Some(&opt),
    );
    let q0 = nic.queues[0].clone();
    let (kind, handle, params) = (
        q0.qdisc_kind(),
        q0.qdisc_handle(),
        q0.qdisc_fq_codel_params(),
    );
    let tree = qdiscs(ifindex);
    let msgs =
        crate::netlink_route::build_dump(&nl_msg(RTM_GETQDISC, F_REQUEST | F_DUMP, &[0u8; 20]));
    let fq_msg = msgs.iter().find(|m| {
        m.len() >= 36
            && u32::from_ne_bytes([m[20], m[21], m[22], m[23]]) == ifindex
            && u32::from_ne_bytes([m[28], m[29], m[30], m[31]]) == 1
    });
    let dumped_opts = fq_msg.and_then(|m| attr(m, 2)).unwrap_or_default();
    let dumped_xstats = fq_msg.and_then(|m| attr(m, 4)).unwrap_or_default();
    // ce_threshold on another class: refused, nothing grafted.
    let mut ce_opt = Vec::new();
    ce_opt.extend(nla(7, &1000u32.to_ne_bytes())); // TCA_FQ_CODEL_CE_THRESHOLD
    let ce = tc(
        RTM_NEWQDISC,
        F_CREATE | F_REPLACE,
        ifindex,
        0,
        2,
        "fq_codel",
        Some(&ce_opt),
    );
    let q1_kind = nic.queues[1].qdisc_kind();
    // Change: target applies, flows does not.
    let mut target_opt = Vec::new();
    target_opt.extend(nla(1, &3000u32.to_ne_bytes())); // TARGET 3ms
    let ch_target = tc(
        RTM_NEWQDISC,
        0,
        ifindex,
        handle,
        1,
        "fq_codel",
        Some(&target_opt),
    );
    let mut flows_opt = Vec::new();
    flows_opt.extend(nla(5, &32u32.to_ne_bytes()));
    let ch_flows = tc(
        RTM_NEWQDISC,
        0,
        ifindex,
        handle,
        1,
        "fq_codel",
        Some(&flows_opt),
    );
    let target_after = q0.qdisc_fq_codel_params().map(|p| p.target_us);
    // Datapath: stopped queue holds frames; wake drains in order.
    q0.stop();
    let dev = iface::lookup(&name).expect("registered");
    let sent = [send(&dev, 4, 0), send(&dev, 8, 0), send(&dev, 12, 0)];
    let held = q0.qdisc_stats();
    let _ = q0.wake();
    q0.run_wakeups();
    let posted: Vec<u8> = nic
        .posted
        .lock()
        .iter()
        .filter(|(q, _)| *q == 0)
        .map(|(_, tag)| *tag)
        .collect();
    iface::unregister(&name);
    kt_assert_eq!(r, 0);
    kt_assert!(kind == QdiscKind::FqCodel);
    let params = params.expect("fq_codel params");
    kt_assert!(params.flows == 16 && params.quantum == 1514);
    kt_assert!(params.limit == 10240 && params.target_us == 5000 && params.ecn);
    kt_assert!(tree.contains(&(s("fq_codel"), handle, 1, 1)));
    // Nested options carry TARGET=5000 first; xstats is the 40-byte
    // tc_fq_codel_xstats with type 0.
    kt_assert!(dumped_opts.len() >= 8 && dumped_opts[4..8] == 5000u32.to_ne_bytes());
    kt_assert!(dumped_xstats.len() == 40 && dumped_xstats[..4] == [0, 0, 0, 0]);
    kt_assert_eq!(ce, 95, "ce_threshold was not refused EOPNOTSUPP");
    kt_assert!(
        q1_kind == QdiscKind::PfifoFast,
        "refused graft left fq_codel"
    );
    kt_assert_eq!(ch_target, 0);
    kt_assert_eq!(target_after, Some(3000));
    kt_assert_eq!(ch_flows, 22, "flows change was not refused EINVAL");
    kt_assert_eq!(sent, [Ok(()), Ok(()), Ok(())]);
    kt_assert!(held.qlen == 3 && held.drops == 0);
    kt_assert_eq!(posted, alloc::vec![4, 8, 12]);
    TestResult::Pass
}
kernel_test_in!("net/txq/tc", tc_class_fq_codel_replace_change_and_datapath);

fn send_edt(dev: &iface::NetIfaceSnapshot, tag: u8, priority: u32, edt_ns: u64) -> Result<(), ()> {
    dev.xmit_meta_info(
        &frame(tag),
        crate::TxMeta::plain(),
        TxSkbInfo {
            priority,
            rx_queue: None,
            edt_ns,
            ..Default::default()
        },
    )
}

/// `tc qdisc replace dev X parent :1 fq buckets 16`: grafted with
/// Linux defaults elsewhere, dumped with nested `TCA_FQ_*` options
/// and `tc_fq_qd_stats` xstats. Datapath: a frame whose EDT is in
/// the future is held by pacing (counted `overlimits`), a
/// `TC_PRIO_CONTROL` frame passes it, and the watchdog releases the
/// paced frame at its EDT with no further transmit. `maxrate` /
/// `orphan_mask` / `low_rate_threshold` graft and dump; a `buckets`
/// change is `-EINVAL`.
fn tc_class_fq_pacing_replace_and_edt_datapath() -> TestResult {
    let _inline = InlineTxAction::new();
    let (nic, name, ifindex) = mq_device();
    let mut opt = Vec::new();
    opt.extend(nla(8, &4u32.to_ne_bytes())); // TCA_FQ_BUCKETS_LOG: 16
    let r = tc(
        RTM_NEWQDISC,
        F_CREATE | F_REPLACE,
        ifindex,
        0,
        1,
        "fq",
        Some(&opt),
    );
    let q0 = nic.queues[0].clone();
    let (kind, handle, params) = (q0.qdisc_kind(), q0.qdisc_handle(), q0.qdisc_fq_params());
    let tree = qdiscs(ifindex);
    let msgs =
        crate::netlink_route::build_dump(&nl_msg(RTM_GETQDISC, F_REQUEST | F_DUMP, &[0u8; 20]));
    let fq_msg = msgs.iter().find(|m| {
        m.len() >= 36
            && u32::from_ne_bytes([m[20], m[21], m[22], m[23]]) == ifindex
            && u32::from_ne_bytes([m[28], m[29], m[30], m[31]]) == 1
    });
    let dumped_opts = fq_msg.and_then(|m| attr(m, 2)).unwrap_or_default();
    let dumped_xstats = fq_msg.and_then(|m| attr(m, 4)).unwrap_or_default();
    // maxrate/orphan_mask/low_rate_threshold on another class:
    // grafted with those parameters.
    let mut maxrate_opt = Vec::new();
    maxrate_opt.extend(nla(7, &1_000_000u32.to_ne_bytes())); // TCA_FQ_FLOW_MAX_RATE
    maxrate_opt.extend(nla(10, &255u32.to_ne_bytes())); // TCA_FQ_ORPHAN_MASK
    maxrate_opt.extend(nla(11, &1_000u32.to_ne_bytes())); // TCA_FQ_LOW_RATE_THRESHOLD
    let maxrate = tc(
        RTM_NEWQDISC,
        F_CREATE | F_REPLACE,
        ifindex,
        0,
        2,
        "fq",
        Some(&maxrate_opt),
    );
    let q1_kind = nic.queues[1].qdisc_kind();
    let q1_params = nic.queues[1].qdisc_fq_params();
    // Change: buckets does not apply (table allocated at init).
    let mut buckets_opt = Vec::new();
    buckets_opt.extend(nla(8, &5u32.to_ne_bytes()));
    let ch_buckets = tc(
        RTM_NEWQDISC,
        0,
        ifindex,
        handle,
        1,
        "fq",
        Some(&buckets_opt),
    );
    // Datapath: the paced frame is held for its EDT; control passes.
    let dev = iface::lookup(&name).expect("registered");
    let edt = narf_scheduler::narf_time::monotonic_ns() + 3_000_000;
    let sent_paced = send_edt(&dev, 4, 0, edt);
    let held = q0.qdisc_stats();
    let sent_ctrl = send_edt(&dev, 8, 7, edt + 60_000_000);
    let posted_early: Vec<u8> = nic
        .posted
        .lock()
        .iter()
        .filter(|(q, _)| *q == 0)
        .map(|(_, tag)| *tag)
        .collect();
    // The watchdog fires at the EDT; run the softirq + output queue
    // where the executor would.
    let deadline = edt + 1_000_000_000;
    while narf_scheduler::narf_time::monotonic_ns() < edt {
        core::hint::spin_loop();
    }
    let _ = narf_scheduler::narf_time::hrtimer::hrtimer_run_softirq();
    super::__net_tx_action_for_test();
    let mut posted: Vec<u8> = nic
        .posted
        .lock()
        .iter()
        .filter(|(q, _)| *q == 0)
        .map(|(_, tag)| *tag)
        .collect();
    // Bounded retry if the watchdog landed on another CPU's base.
    // The soft watchdog expires at EDT + timer slack, after the
    // one-shot softirq run above, and run_all_bases only raises the
    // softirq: drive the softirq in the retry too, where the
    // executor would, or the callback never runs while this test
    // spins.
    while posted.len() < 2 && narf_scheduler::narf_time::monotonic_ns() < deadline {
        let _ = narf_scheduler::narf_time::hrtimer::hrtimer_run_all_bases();
        let _ = narf_scheduler::narf_time::hrtimer::hrtimer_run_softirq();
        super::__net_tx_action_for_test();
        posted = nic
            .posted
            .lock()
            .iter()
            .filter(|(q, _)| *q == 0)
            .map(|(_, tag)| *tag)
            .collect();
        core::hint::spin_loop();
    }
    iface::unregister(&name);
    kt_assert_eq!(r, 0);
    kt_assert!(kind == QdiscKind::Fq);
    let params = params.expect("fq params");
    kt_assert!(params.buckets == 16 && params.quantum == 3028);
    kt_assert!(params.limit == 10000 && params.flow_limit == 100 && params.pacing);
    kt_assert!(params.initial_quantum == 15140);
    kt_assert!(tree.contains(&(s("fq"), handle, 1, 1)));
    // Nested options carry PLIMIT=10000 first; xstats is the 80-byte
    // tc_fq_qd_stats.
    kt_assert!(dumped_opts.len() >= 8 && dumped_opts[4..8] == 10000u32.to_ne_bytes());
    kt_assert_eq!(dumped_xstats.len(), 80);
    kt_assert_eq!(maxrate, 0, "maxrate graft failed");
    kt_assert!(q1_kind == QdiscKind::Fq, "maxrate graft left no fq");
    let q1_params = q1_params.expect("fq params on maxrate class");
    kt_assert_eq!(q1_params.flow_max_rate, 1_000_000);
    kt_assert_eq!(q1_params.orphan_mask, 255);
    kt_assert_eq!(q1_params.low_rate_threshold, 1_000);
    kt_assert_eq!(ch_buckets, 22, "buckets change was not refused EINVAL");
    kt_assert_eq!(sent_paced, Ok(()));
    kt_assert_eq!(sent_ctrl, Ok(()));
    kt_assert!(
        held.qlen == 1 && held.overlimits >= 1,
        "paced frame not held"
    );
    kt_assert_eq!(posted_early, alloc::vec![8], "control frame did not pass");
    kt_assert_eq!(posted, alloc::vec![8, 4], "watchdog did not release at EDT");
    TestResult::Pass
}
kernel_test_in!("net/txq/tc", tc_class_fq_pacing_replace_and_edt_datapath);

/// `tc qdisc replace dev X root mq` makes a new `mq` with fresh default
/// children under its handle; deleting it brings the default tree back
/// (`attach_default_qdiscs`), whose root then cannot be deleted. The
/// errors are `__tc_modify_qdisc`'s and the kinds' own.
fn tc_root_mq_and_errors() -> TestResult {
    let (_nic, name, ifindex) = mq_device();
    let r = tc(
        RTM_NEWQDISC,
        F_CREATE | F_REPLACE,
        ifindex,
        0,
        ROOT,
        "mq",
        None,
    );
    let tree = qdiscs(ifindex);
    let h = tree.first().map_or(0, |q| q.1);
    let change_opts = tc(RTM_NEWQDISC, 0, ifindex, h, ROOT, "mq", Some(&[0u8; 4]));
    let excl = tc(
        RTM_NEWQDISC,
        F_CREATE | F_EXCL,
        ifindex,
        h,
        ROOT,
        "mq",
        None,
    );
    let no_create = tc(RTM_NEWQDISC, F_REPLACE, ifindex, 0, h | 2, "pfifo", None);
    // Handle 0 under a named `mq` is its default child, which has no
    // classes ("Parent qdisc is not classful").
    let classless = tc(
        RTM_NEWQDISC,
        F_CREATE | F_REPLACE,
        ifindex,
        0,
        2,
        "pfifo",
        None,
    );
    let class_noqueue = tc(
        RTM_NEWQDISC,
        F_CREATE | F_REPLACE,
        ifindex,
        0,
        h | 2,
        "noqueue",
        None,
    );
    let bad_class = tc(
        RTM_NEWQDISC,
        F_CREATE | F_REPLACE,
        ifindex,
        0,
        h | 9,
        "pfifo",
        None,
    );
    let root_pfifo = tc(
        RTM_NEWQDISC,
        F_CREATE | F_REPLACE,
        ifindex,
        0,
        ROOT,
        "pfifo",
        None,
    );
    let minor = tc(
        RTM_NEWQDISC,
        F_CREATE | F_REPLACE,
        ifindex,
        0x1_0001,
        ROOT,
        "mq",
        None,
    );
    let del = tc(RTM_DELQDISC, 0, ifindex, h, ROOT, "", None);
    let back = qdiscs(ifindex);
    let del_default = tc(RTM_DELQDISC, 0, ifindex, 0, ROOT, "", None);
    let noqueue = tc(
        RTM_NEWQDISC,
        F_CREATE | F_REPLACE,
        ifindex,
        0,
        ROOT,
        "noqueue",
        None,
    );
    let noqueue_tree = qdiscs(ifindex);
    iface::unregister(&name);
    let (_one, _dev, single) = setup("tcone%d");
    let single_mq = tc(
        RTM_NEWQDISC,
        F_CREATE | F_REPLACE,
        iface::ifindex_of(&single).unwrap_or(0),
        0,
        ROOT,
        "mq",
        None,
    );
    iface::unregister(&single);
    kt_assert_eq!(r, 0);
    kt_assert!(h >= 0x8000_0000 && h & 0xFFFF == 0);
    kt_assert_eq!(tree.len(), 5);
    kt_assert!(tree
        .iter()
        .skip(1)
        .all(|(k, hd, p, _)| k == "pfifo_fast" && *hd == 0 && p & 0xFFFF_0000 == h));
    kt_assert_eq!(change_opts, 22, "mq has no change op");
    kt_assert_eq!(excl, 17);
    kt_assert_eq!(no_create, 2, "created without NLM_F_CREATE");
    kt_assert_eq!(classless, 95);
    kt_assert_eq!(class_noqueue, 22, "noqueue assigned to a class");
    kt_assert_eq!(bad_class, 2);
    kt_assert_eq!(root_pfifo, 95, "a root pfifo shared by every queue");
    kt_assert_eq!(minor, 22, "Invalid minor handle");
    kt_assert_eq!(del, 0);
    kt_assert_eq!(back.first().cloned(), Some((s("mq"), 0, ROOT, 1)));
    kt_assert_eq!(del_default, 2);
    kt_assert_eq!(noqueue, 0);
    kt_assert!(noqueue_tree.len() == 1 && noqueue_tree[0].0 == "noqueue" && noqueue_tree[0].3 == 5);
    kt_assert_eq!(single_mq, 95, "mq on a single-queue device");
    TestResult::Pass
}
kernel_test_in!("net/txq/tc", tc_root_mq_and_errors);

/// `qdisc_notify`: RTNLGRP_TC hears in one datagram of the qdisc that went and of the one
/// that came, with NLM_F_REPLACE, or of the one that changed; a sender with NLM_F_ECHO
/// gets it as an answer. `noop_qdisc` is told of to nobody, and neither is a request
/// that fails.
fn tc_changes_are_told() -> TestResult {
    const F_ECHO: u16 = 0x8;
    const PORT: u32 = 91;
    const MQ: u32 = 0x1_0000;
    const LEAF: u32 = 0x2_0000;
    let (_nic, name, ifindex) = mq_device();
    // The type, the flags, the kind, the handle, the parent and the limit of each message.
    type Told = (u16, u16, alloc::string::String, u32, u32, Option<u32>);
    let read = |datagram: &[u8]| -> Vec<Told> {
        let mut told = Vec::new();
        let mut rest = datagram;
        while rest.len() >= 36 {
            let word = |at: usize| {
                u32::from_ne_bytes([rest[at], rest[at + 1], rest[at + 2], rest[at + 3]])
            };
            let half = |at: usize| u16::from_ne_bytes([rest[at], rest[at + 1]]);
            let len = word(0) as usize;
            if len < 36 || len > rest.len() || word(8) != 7 || word(12) != PORT {
                break;
            }
            let (message, more) = rest.split_at(len);
            let kind = attr(message, 1).unwrap_or_default();
            let kind = alloc::string::String::from_utf8_lossy(&kind);
            let kind = kind.trim_end_matches('\0').into();
            let limit = attr(message, 2).and_then(|raw| <[u8; 4]>::try_from(raw).ok());
            let limit = limit.map(u32::from_ne_bytes);
            told.push((half(4), half(6), kind, word(24), word(28), limit));
            rest = more;
        }
        told
    };
    // What the listeners of RTNLGRP_TC are told, and whether the sender is told the same.
    let ask = |ty: u16, flags: u16, handle: u32, parent: u32, kind: &str, limit: Option<u32>| {
        let mut p = tcmsg(ifindex, handle, parent);
        if !kind.is_empty() {
            let mut k = Vec::from(kind.as_bytes());
            k.push(0);
            p.extend(nla(1, &k));
        }
        if let Some(limit) = limit {
            p.extend(nla(2, &limit.to_ne_bytes()));
        }
        let options = crate::netlink_route::ReplyOptions {
            net_admin: true,
            portid: PORT,
            ..Default::default()
        };
        let request = nl_msg(ty, F_REQUEST | F_ACK | F_ECHO | flags, &p);
        let answer =
            crate::netlink_route::build_replies_and_notifications_in(0, &request, None, options);
        let (replies, events) = answer.unwrap_or_default();
        // The ACK, or the error, is the last one.
        let answers = &replies[..replies.len().saturating_sub(1)];
        let heard: Vec<Vec<u8>> = events.iter().map(|(_, m)| m.clone()).collect();
        let same = answers == heard && events.iter().all(|(group, _)| *group == 8);
        (
            events.iter().flat_map(|(_, m)| read(m)).collect::<Vec<_>>(),
            same,
        )
    };
    let make = F_CREATE | F_REPLACE;
    let asked = [
        ask(RTM_NEWQDISC, make, MQ, ROOT, "mq", None),
        ask(RTM_NEWQDISC, make, LEAF, MQ | 1, "pfifo", Some(5)),
        ask(RTM_NEWQDISC, 0, LEAF, MQ | 1, "pfifo", Some(7)),
        ask(RTM_DELQDISC, 0, LEAF, MQ | 1, "", None),
        ask(RTM_NEWQDISC, make, LEAF, MQ | 1, "pfifo", Some(9)),
        ask(RTM_NEWQDISC, make, LEAF, MQ | 9, "pfifo", Some(9)),
        ask(RTM_DELQDISC, 0, MQ, ROOT, "", None),
    ];
    iface::unregister(&name);
    let old = |kind: &str, handle: u32, parent: u32, limit: Option<u32>| -> Told {
        (RTM_DELQDISC, 0, s(kind), handle, parent, limit)
    };
    let new = |flags: u16, kind: &str, handle: u32, parent: u32, limit: Option<u32>| -> Told {
        (RTM_NEWQDISC, flags, s(kind), handle, parent, limit)
    };
    let want = [
        alloc::vec![
            old("mq", 0, ROOT, None),
            new(F_REPLACE, "mq", MQ, ROOT, None),
        ],
        alloc::vec![
            old("pfifo_fast", 0, MQ | 1, None),
            new(F_REPLACE, "pfifo", LEAF, MQ | 1, Some(5)),
        ],
        alloc::vec![new(0, "pfifo", LEAF, MQ | 1, Some(7))],
        alloc::vec![old("pfifo", LEAF, MQ | 1, Some(7))],
        alloc::vec![new(F_REPLACE, "pfifo", LEAF, MQ | 1, Some(9))],
        Vec::new(),
        alloc::vec![old("mq", MQ, ROOT, None)],
    ];
    for ((told, same), want) in asked.iter().zip(&want) {
        kt_assert_eq!(told, want);
        kt_assert!(
            *same,
            "the sender is told something else than the listeners"
        );
    }
    TestResult::Pass
}
kernel_test_in!("net/txq/tc", tc_changes_are_told);

/// A `noqueue` queue never queues (`__dev_queue_xmit` without
/// `q->enqueue`): an up device's running queue sends at once, a stopped one
/// drops ("Virtual device asks to queue packet!", `tx_dropped`), as does a
/// device that is down.
fn tc_noqueue_sends_or_drops() -> TestResult {
    let (nic, dev, name) = setup("tcnoq%d");
    let ifindex = iface::ifindex_of(&name).unwrap_or(0);
    nic.picked.store(true, Ordering::SeqCst);
    let r = tc(
        RTM_NEWQDISC,
        F_CREATE | F_REPLACE,
        ifindex,
        0,
        ROOT,
        "noqueue",
        None,
    );
    let down = send(&dev, 1, 0);
    iface::set_link_state(&name, true);
    let dev = iface::lookup(&name).expect("registered");
    let up = send(&dev, 2, 0);
    let q = nic.q();
    q.stop();
    let drops = iface::lookup(&name).map_or(0, |d| d.stats.tx_drop);
    let stopped = send(&dev, 3, 0);
    let drops_after = iface::lookup(&name).map_or(0, |d| d.stats.tx_drop);
    let (len, posted) = (q.qdisc_len(), nic.posted());
    iface::unregister(&name);
    kt_assert_eq!(r, 0);
    kt_assert_eq!(down, Err(()), "a down device sent through noqueue");
    kt_assert_eq!(up, Ok(()));
    kt_assert_eq!(stopped, Err(()));
    kt_assert_eq!(drops_after, drops + 1);
    kt_assert!(
        len == 0 && posted == alloc::vec![2],
        "noqueue queued a frame"
    );
    TestResult::Pass
}
kernel_test_in!("net/txq/tc", tc_noqueue_sends_or_drops);

/// `ip link set dev X txqueuelen 1` (`netif_change_tx_queue_len` →
/// `pfifo_fast_change_tx_queue_len`): each band keeps its oldest frame and
/// frees the rest; later frames see the new length.
fn tc_txqueuelen_resizes_pfifo_fast() -> TestResult {
    let _inline = InlineTxAction::new();
    let (nic, dev, name) = setup("tclen%d");
    let ifindex = iface::ifindex_of(&name).unwrap_or(0);
    let q = nic.q();
    q.stop();
    for tag in 1..=4u8 {
        let _ = send(&dev, tag, 0);
    }
    let held = q.qdisc_len();
    let mut p = alloc::vec![0u8; 16];
    p[4..8].copy_from_slice(&(ifindex as i32).to_ne_bytes());
    p.extend(nla(13, &1u32.to_ne_bytes()));
    let replies = crate::netlink_route::build_replies_with_options(
        &nl_msg(RTM_SETLINK, F_REQUEST | F_ACK, &p),
        None,
        crate::netlink_route::ReplyOptions {
            net_admin: true,
            ..Default::default()
        },
    )
    .unwrap_or_default();
    let ack = replies
        .iter()
        .any(|r| r.len() >= 20 && r[16..20] == [0, 0, 0, 0]);
    let len = iface::lookup(&name).map_or(0, |d| d.tx_queue_len);
    let trimmed = q.qdisc_len();
    let dev = iface::lookup(&name).expect("registered");
    let over = send(&dev, 5, 0);
    let _ = q.wake();
    q.run_wakeups();
    let order = nic.posted();
    iface::unregister(&name);
    kt_assert_eq!(held, 4, "one requeued frame and three in band 1");
    kt_assert!(ack && len == 1);
    kt_assert_eq!(trimmed, 2, "the band kept more than tx_queue_len");
    kt_assert_eq!(over, Err(()));
    kt_assert_eq!(order, alloc::vec![1, 2]);
    TestResult::Pass
}
kernel_test_in!("net/txq/tc", tc_txqueuelen_resizes_pfifo_fast);

// ── transmit pool growth (`net/txq/pool`) ──────────────────────────────

/// A zero-copy pool that runs dry grows (`txq::tx_pool_grow`) by
/// `TX_POOL_GROW_STEP` buffers from a work (its free list keeps at most its
/// cap): the frame that found it empty is built in memory, the next ones in
/// the pool again, and each dry spell grows it once.
fn txq_pool_grows_when_it_runs_dry() -> TestResult {
    let _inline = InlineTxAction::new();
    let name = iface::register("txpool%d", [2, 0, 0, 0, 0, 9], hook);
    let pool = TcbArc::new(narf_io::pool::DmaPool::new(
        2048,
        narf_lib::id::DomainId::DRIVER_0,
        12,
    ));
    let _ = pool.prefill(1);
    iface::enable_zero_copy_tx_pools(&name, no_owned, alloc::vec![pool.clone()], 0);
    let first = iface::tx_acquire(&name, 100);
    let dry = iface::tx_acquire(&name, 100);
    let twice = iface::tx_acquire(&name, 100);
    let grown = super::tx_pool_grow_run();
    let avail = pool.available();
    let next = iface::tx_acquire(&name, 100);
    // Drain it again.
    let mut held = alloc::vec![first, next];
    while let Some(f) = iface::tx_acquire(&name, 100) {
        held.push(Some(f));
    }
    let capped = super::tx_pool_grow_run();
    iface::unregister(&name);
    kt_assert!(held[0].is_some(), "the prefilled buffer was not used");
    kt_assert!(dry.is_none() && twice.is_none());
    kt_assert_eq!(
        grown,
        super::TX_POOL_GROW_STEP,
        "one growth step per dry pool"
    );
    kt_assert_eq!(avail, 8);
    kt_assert!(held[1].is_some(), "the grown pool gave no buffer");
    kt_assert_eq!(held.len(), 9);
    kt_assert_eq!(capped, 8, "a second dry spell did not grow the pool");
    drop(held);
    TestResult::Pass
}
kernel_test_in!("net/txq/pool", txq_pool_grows_when_it_runs_dry);

// ── skb fields reaching queue selection (`net/tx-skb`) ─────────────────

/// `rt_tos2priority` is `route.c`'s `ip_tos2prio[IPTOS_TOS(tos) >> 1]`:
/// `IPTOS_LOWDELAY` (0x10) is `TC_PRIO_INTERACTIVE` (6), `IPTOS_THROUGHPUT`
/// (0x08) `TC_PRIO_BULK` (2), both together `TC_PRIO_INTERACTIVE_BULK` (4),
/// `IPTOS_RELIABILITY` / `IPTOS_MINCOST` and the ECN bits best effort.
fn tx_skb_rt_tos2priority_follows_ip_tos2prio() -> TestResult {
    use super::rt_tos2priority;
    kt_assert_eq!(rt_tos2priority(0x00), 0);
    kt_assert_eq!(rt_tos2priority(0x10), 6);
    kt_assert_eq!(rt_tos2priority(0x08), 2);
    kt_assert_eq!(rt_tos2priority(0x18), 4);
    kt_assert_eq!(rt_tos2priority(0x04), 0);
    kt_assert_eq!(rt_tos2priority(0x02), 0);
    kt_assert_eq!(rt_tos2priority(0x13), 6, "ECN bits are not TOS");
    kt_assert_eq!(rt_tos2priority(0xB8), 4, "DSCP EF: TOS bits 0x18");
    TestResult::Pass
}
kernel_test_in!("net/tx-skb", tx_skb_rt_tos2priority_follows_ip_tos2prio);

const SKB_LOCAL: [u8; 4] = [10, 78, 0, 1];
const SKB_GW: [u8; 4] = [10, 78, 0, 2];
const SKB_PEER: [u8; 4] = [10, 78, 0, 5];
const SKB_SRC: [u8; 4] = [10, 78, 0, 99];

/// A clean stack with one transmit-queue device on 10.78.0.0/24 whose
/// gateway, peer and a transit sender are resolved.
fn skb_router() -> (TcbArc<QdiscNic>, alloc::string::String) {
    crate::tcp::core::__reset_for_test();
    crate::route::__reset_for_test();
    crate::arp_cache::__reset_for_test();
    crate::ifaddr::__reset_for_test();
    crate::netfilter::__reset_all_for_test();
    narf_lib::sysctl::ipv4::__reset_for_test();
    crate::ip_forward::__reset_redirect_log_for_test();
    let (nic, _, name) = setup("txskb%d");
    iface::set_link_state(&name, true);
    iface::set_iface_ipv4_fields(&name, SKB_LOCAL, SKB_GW);
    iface::add_addr(&name, SKB_LOCAL, 24);
    iface::set_gateway(&name, SKB_GW);
    for (ip, last) in [(SKB_GW, 1u8), (SKB_PEER, 5), (SKB_SRC, 0x63)] {
        let mac = [0x02, 0, 0, 0, 0x78, last];
        crate::arp_cache::insert(&name, ip, mac);
    }
    (nic, name)
}

/// `ip_setup_cork` / `__ip_make_skb`: a UDP datagram carries the
/// socket's `sk_priority` as `skb->priority` to queue selection, with no
/// RX queue recorded.
fn tx_skb_udp_carries_so_priority() -> TestResult {
    let (nic, name) = skb_router();
    let opts = crate::udp_sock::UdpOptions {
        priority: 5,
        ..crate::udp_sock::UdpOptions::default()
    };
    let sent = crate::udp_sock::udp_send_from(
        0,
        5000,
        crate::udp_sock::SocketAddrV4::new(SKB_PEER, 9),
        b"prio",
        &opts,
        None,
    );
    let picks = nic.picks.lock().clone();
    iface::unregister(&name);
    kt_assert_eq!(sent, Ok(4));
    kt_assert!(
        picks.iter().any(|&(proto, info)| proto == 17
            && info
                == TxSkbInfo {
                    priority: 5,
                    rx_queue: None,
                    edt_ns: 0,
                    ..Default::default()
                }),
        "the datagram's skb->priority did not reach netdev_core_pick_tx"
    );
    TestResult::Pass
}
kernel_test_in!("net/tx-skb", tx_skb_udp_carries_so_priority);

/// `SCM_TXTIME` on a UDP datagram: the launch time rides as
/// `skb->tstamp` EDT to queue selection (where the `fq` qdisc
/// holds it), not silently dropped at the socket layer.
fn tx_skb_udp_carries_txtime_edt() -> TestResult {
    let (nic, name) = skb_router();
    let edt_ns = narf_scheduler::narf_time::monotonic_ns() + 5_000_000;
    let opts = crate::udp_sock::UdpOptions {
        edt_ns,
        ..crate::udp_sock::UdpOptions::default()
    };
    let sent = crate::udp_sock::udp_send_from(
        0,
        5002,
        crate::udp_sock::SocketAddrV4::new(SKB_PEER, 9),
        b"txtime",
        &opts,
        None,
    );
    let picks = nic.picks.lock().clone();
    iface::unregister(&name);
    kt_assert_eq!(sent, Ok(6));
    kt_assert!(
        picks
            .iter()
            .any(|&(proto, info)| proto == 17 && info.edt_ns == edt_ns),
        "the datagram's SCM_TXTIME EDT did not reach queue selection"
    );
    TestResult::Pass
}
kernel_test_in!("net/tx-skb", tx_skb_udp_carries_txtime_edt);

/// A forwarded packet keeps the RX queue the driver recorded
/// (`skb_record_rx_queue` → `skb_tx_hash`'s `skb_get_rx_queue`) and gets
/// `skb->priority = rt_tos2priority(iph->tos)` (`ip_forward`): a TOS of
/// 0x10 is priority 6.
fn tx_skb_forward_keeps_rx_queue_and_tos_priority() -> TestResult {
    let (nic, name) = skb_router();
    narf_lib::sysctl::ipv4::set_device_forwarding(&name, true);
    let mut frame = alloc::vec![0u8; 14 + 20 + 8 + 4];
    frame[..6].copy_from_slice(&[2, 0, 0, 0, 0, 1]);
    frame[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0x78, 0x63]);
    frame[12..14].copy_from_slice(&[0x08, 0x00]);
    {
        let ip = &mut frame[14..34];
        ip[0] = 0x45;
        ip[1] = 0x10;
        ip[2..4].copy_from_slice(&32u16.to_be_bytes());
        ip[8] = 64;
        ip[9] = 17;
        ip[12..16].copy_from_slice(&SKB_SRC);
        ip[16..20].copy_from_slice(&[192, 0, 2, 77]);
        let cs = crate::pkt::ip_checksum(ip);
        ip[10..12].copy_from_slice(&cs.to_be_bytes());
    }
    frame[34..36].copy_from_slice(&40001u16.to_be_bytes());
    frame[36..38].copy_from_slice(&9u16.to_be_bytes());
    frame[38..40].copy_from_slice(&12u16.to_be_bytes());
    crate::tcp_stack::rx_handler_meta(
        None,
        &name,
        &mut frame,
        &crate::RxMeta::default(),
        Some(3),
        false,
    );
    let picks = nic.picks.lock().clone();
    let forwarded = HOOKED
        .lock()
        .iter()
        .any(|f| f.len() > 33 && f[23] == 17 && f[30..34] == [192, 0, 2, 77]);
    narf_lib::sysctl::ipv4::__reset_for_test();
    iface::unregister(&name);
    kt_assert!(forwarded, "the packet was not forwarded");
    kt_assert!(
        picks.iter().any(|&(proto, info)| proto == 17
            && info
                == TxSkbInfo {
                    priority: 6,
                    rx_queue: Some(3),
                    edt_ns: 0,
                    ..Default::default()
                }),
        "the forwarded frame lost its RX queue or TOS priority"
    );
    TestResult::Pass
}
kernel_test_in!("net/tx-skb", tx_skb_forward_keeps_rx_queue_and_tos_priority);

fn no_owned(_: crate::Frame, _: crate::TxMeta) -> Result<(), ()> {
    Err(())
}

/// A datagram that leaves as one frame is built in a buffer of its queue's
/// zero-copy pool and offered owned (Linux builds the skb and the driver
/// maps it), not lent for the driver to copy.
fn tx_skb_udp_datagram_built_in_the_pool() -> TestResult {
    let (nic, name) = skb_router();
    nic.picked.store(true, Ordering::SeqCst);
    let pool = TcbArc::new(narf_io::pool::DmaPool::new(
        4096,
        narf_lib::id::DomainId::DRIVER_0,
        4,
    ));
    let _ = pool.prefill(4);
    iface::enable_zero_copy_tx_pools(&name, no_owned, alloc::vec![pool.clone()], 0);
    let sent = crate::udp_sock::udp_send_from(
        0,
        5001,
        crate::udp_sock::SocketAddrV4::new(SKB_PEER, 9),
        &[0x77; 300],
        &crate::udp_sock::UdpOptions::default(),
        None,
    );
    let offered = nic.offered.lock().clone();
    let posted = nic.posted.lock().last().cloned();
    iface::unregister(&name);
    kt_assert_eq!(sent, Ok(300));
    kt_assert_eq!(
        offered,
        alloc::vec![(4096, false)],
        "not offered from the pool"
    );
    kt_assert!(
        posted.is_some_and(|f| f.len() == 14 + 20 + 8 + 300 && f[23] == 17),
        "the datagram did not reach the driver"
    );
    TestResult::Pass
}
kernel_test_in!("net/tx-skb", tx_skb_udp_datagram_built_in_the_pool);

/// What the info-carrying hook saw.
static INFO_SEEN: IrqSafeSpinLock<Vec<TxSkbInfo>> = IrqSafeSpinLock::new(Vec::new());

fn ctx_hook(_: u64, _: &[u8], _: crate::TxMeta) -> Result<(), ()> {
    Ok(())
}

fn info_hook(cookie: u64, _: &[u8], _: crate::TxMeta, info: TxSkbInfo) -> Result<(), ()> {
    if cookie == 0x5eed {
        INFO_SEEN.lock().push(info);
    }
    Ok(())
}

/// A device whose `ndo_start_xmit` reads the skb's fields (an upper device:
/// the VLAN egress map, MACsec) gets `skb->priority` and the recorded RX
/// queue with every frame through its info hook (`iface::set_send_info`);
/// a send without them carries the defaults.
fn tx_skb_info_reaches_the_send_hook() -> TestResult {
    INFO_SEEN.lock().clear();
    let name = iface::register_with_context("txinfo%d", [2, 0, 0, 0, 0, 4], 0x5eed, ctx_hook);
    let installed = iface::set_send_info(&name, 0x5eed, info_hook);
    let dev = iface::lookup(&name).expect("registered");
    let info = TxSkbInfo {
        priority: 5,
        rx_queue: Some(2),
        edt_ns: 0,
        ..Default::default()
    };
    let r = [
        dev.xmit_meta_info(&frame(1), crate::TxMeta::plain(), info),
        dev.xmit(&frame(2)),
    ];
    let seen = INFO_SEEN.lock().clone();
    iface::unregister(&name);
    kt_assert!(installed);
    kt_assert_eq!(r, [Ok(()), Ok(())]);
    kt_assert_eq!(seen, alloc::vec![info, TxSkbInfo::default()]);
    TestResult::Pass
}
kernel_test_in!("net/tx-skb", tx_skb_info_reaches_the_send_hook);

/// `ping_v4_sendmsg`: the echo request carries `ipc.sockc.priority` (the
/// socket's `sk_priority`, or the send's `SO_PRIORITY` cmsg) as
/// `skb->priority` to queue selection.
fn tx_skb_ping_carries_priority() -> TestResult {
    let (nic, name) = skb_router();
    let Some(sock) = crate::icmp_sock::icmp_echo_open_in(0) else {
        return TestResult::Fail("no free echo identifier");
    };
    let sent = crate::icmp_sock::icmp_echo_send_with(
        &sock,
        SKB_PEER,
        1,
        b"prio",
        0,
        None,
        crate::icmp_sock::EchoSendOpts {
            priority: 4,
            ..Default::default()
        },
    );
    let picks = nic.picks.lock().clone();
    crate::icmp_sock::icmp_echo_close(&sock);
    iface::unregister(&name);
    kt_assert!(sent.is_ok(), "the echo request was not sent");
    kt_assert!(
        picks
            .iter()
            .any(|&(proto, info)| proto == 1 && info.priority == 4),
        "the echo request's skb->priority did not reach netdev_core_pick_tx"
    );
    TestResult::Pass
}
kernel_test_in!("net/tx-skb", tx_skb_ping_carries_priority);

/// An ARP request and a forwarded packet are built straight in a buffer of
/// the egress queue's zero-copy pool and offered owned (Linux builds the
/// skb and the driver maps it), not lent for the driver to copy.
fn tx_skb_arp_and_forward_built_in_the_pool() -> TestResult {
    let (nic, name) = skb_router();
    nic.picked.store(true, Ordering::SeqCst);
    narf_lib::sysctl::ipv4::set_device_forwarding(&name, true);
    let pool = TcbArc::new(narf_io::pool::DmaPool::new(
        4096,
        narf_lib::id::DomainId::DRIVER_0,
        4,
    ));
    let _ = pool.prefill(4);
    iface::enable_zero_copy_tx_pools(&name, no_owned, alloc::vec![pool.clone()], 0);
    let arp = crate::tcp_stack::send_arp_request_on(0, &name, [10, 78, 0, 77]);
    let arp_offer = nic.offered.lock().last().copied();
    let mut frame = alloc::vec![0u8; 14 + 20 + 8 + 4];
    frame[..6].copy_from_slice(&[2, 0, 0, 0, 0, 1]);
    frame[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0x78, 0x63]);
    frame[12..14].copy_from_slice(&[0x08, 0x00]);
    {
        let ip = &mut frame[14..34];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&32u16.to_be_bytes());
        ip[8] = 64;
        ip[9] = 17;
        ip[12..16].copy_from_slice(&SKB_SRC);
        ip[16..20].copy_from_slice(&[192, 0, 2, 78]);
        let cs = crate::pkt::ip_checksum(ip);
        ip[10..12].copy_from_slice(&cs.to_be_bytes());
    }
    frame[38..40].copy_from_slice(&12u16.to_be_bytes());
    crate::tcp_stack::rx_handler_meta(
        None,
        &name,
        &mut frame,
        &crate::RxMeta::default(),
        Some(1),
        false,
    );
    let fwd_offer = nic.offered.lock().last().copied();
    let forwarded = nic
        .posted
        .lock()
        .iter()
        .any(|f| f.len() > 33 && f[30..34] == [192, 0, 2, 78] && f[22] == 63);
    narf_lib::sysctl::ipv4::__reset_for_test();
    iface::unregister(&name);
    kt_assert_eq!(arp, Ok(()));
    kt_assert_eq!(
        arp_offer,
        Some((4096, false)),
        "the ARP request was not built in the pool"
    );
    kt_assert!(
        forwarded,
        "the packet was not forwarded with its TTL decremented"
    );
    kt_assert_eq!(
        fwd_offer,
        Some((4096, false)),
        "the forwarded packet was not built in the pool"
    );
    TestResult::Pass
}
kernel_test_in!("net/tx-skb", tx_skb_arp_and_forward_built_in_the_pool);
