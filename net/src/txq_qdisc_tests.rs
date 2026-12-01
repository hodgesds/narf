//! The per-queue qdisc (`net/txq/qdisc`): Linux's `pfifo_fast` under `mq`
//! for a device with a transmit-queue contract. Expected values follow
//! `net/sched/sch_generic.c` (`prio2band`, `pfifo_fast_enqueue` /
//! `_dequeue`, `dev_requeue_skb`, `sch_direct_xmit`) and `net/core/dev.c`
//! (`__dev_xmit_skb`, `__dev_direct_xmit`).

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::{TxBackpressure, TxCharge, TxQueue, TxQueueGeometry, TxRefusal};
use crate::iface::{self, TxSkbInfo};

/// Frames the interface's ordinary copy hook was handed.
static HOOKED: IrqSafeSpinLock<Vec<Vec<u8>>> = IrqSafeSpinLock::new(Vec::new());
/// The ordinary hook refuses.
static HOOK_REFUSES: AtomicBool = AtomicBool::new(false);
/// The queue a refusing hook stops first (`netif_tx_stop_queue` before
/// `NETDEV_TX_BUSY`).
static STOP_ON_REFUSE: IrqSafeSpinLock<Option<Arc<TxQueue>>> = IrqSafeSpinLock::new(None);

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
    queue: IrqSafeSpinLock<Arc<TxQueue>>,
    posted: IrqSafeSpinLock<Vec<Vec<u8>>>,
    room: AtomicU32,
    hand_back: AtomicBool,
    picked: AtomicBool,
}

impl QdiscNic {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            queue: IrqSafeSpinLock::new(TxQueue::new(TxQueueGeometry {
                ring_len: 64,
                max_frame_descs: 2,
            })),
            posted: IrqSafeSpinLock::new(Vec::new()),
            room: AtomicU32::new(u32::MAX),
            hand_back: AtomicBool::new(true),
            picked: AtomicBool::new(false),
        })
    }
    fn q(&self) -> Arc<TxQueue> {
        self.queue.lock().clone()
    }
    fn take(&self, bytes: &[u8]) -> Result<(), TxRefusal> {
        if self.room.load(Ordering::SeqCst) == 0 {
            self.q().stop();
            return Err(TxRefusal::Busy);
        }
        self.room.fetch_sub(1, Ordering::SeqCst);
        self.posted.lock().push(bytes.to_vec());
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
    fn tx_queue(&self, q: u16) -> Option<Arc<TxQueue>> {
        (q == 0).then(|| self.q())
    }
    fn tx_select_queue(&self, _frame: &[u8]) -> u16 {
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
        self.take(frame)
    }
    fn try_xmit_requeue(
        &self,
        _q: u16,
        frame: crate::Frame,
        _: crate::TxMeta,
    ) -> Result<(), (TxRefusal, Option<crate::Frame>)> {
        match self.take(frame.payload()) {
            Ok(()) => Ok(()),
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

fn setup(
    name: &str,
) -> (
    Arc<QdiscNic>,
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
        },
    )
}

/// A stopped queue takes nothing from the driver path; its qdisc holds the
/// frames in `pfifo_fast` bands (`prio2band`: priority 6 and 7 → band 0,
/// 0 → band 1, 1 → band 2) and the wake pass sends band 0 first, each band
/// in arrival order. The ordinary hook is never used for them.
fn txq_qdisc_stopped_queue_sends_by_band_at_the_wake() -> TestResult {
    let (nic, dev, name) = setup("qdisc%d");
    let q = nic.q();
    q.stop();
    let sent: Vec<_> = [(1u8, 0u32), (2, 6), (3, 1), (4, 7), (5, 0)]
        .iter()
        .map(|&(tag, prio)| send(&dev, tag, prio))
        .collect();
    let held = q.qdisc_len();
    let early = nic.posted();
    kt_assert!(q.wake());
    q.run_wakeups();
    let order = nic.posted();
    let hooked = HOOKED.lock().len();
    iface::unregister(&name);
    kt_assert!(sent.iter().all(Result::is_ok), "a queued frame was refused");
    kt_assert_eq!(held, 5, "the stopped queue's qdisc did not hold the frames");
    kt_assert!(
        early.is_empty(),
        "the driver was offered a frame on a stopped queue"
    );
    kt_assert_eq!(
        order,
        alloc::vec![2, 4, 1, 5, 3],
        "not pfifo_fast band order"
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
/// (`qdisc_drop` → `NET_XMIT_DROP`) while another band still has room.
fn txq_qdisc_band_holds_tx_queue_len() -> TestResult {
    let (nic, _, name) = setup("qdisc%d");
    let _ = iface::with_features(&name, |e| e.tx_queue_len = 2);
    let dev = iface::lookup(&name).expect("registered");
    let q = nic.q();
    q.stop();
    let r = [
        send(&dev, 1, 0),
        send(&dev, 2, 0),
        send(&dev, 3, 0),
        send(&dev, 4, 6),
    ];
    let (len, drops) = (q.qdisc_len(), q.qdisc_drops());
    iface::unregister(&name);
    kt_assert_eq!(r, [Ok(()), Ok(()), Err(()), Ok(())]);
    kt_assert_eq!(len, 3);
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
