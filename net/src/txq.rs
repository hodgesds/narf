// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Transmit-queue backpressure: the contract between a multi-queue NIC
//! driver and the stack, and the per-connection limit built on it.
//!
//! Without it a full transmit ring refuses a frame the stack has already
//! accounted as sent, and the segment is silently lost. Linux never loses
//! one that way: the driver stops the queue before it can overflow
//! (`netif_txq_maybe_stop`), wakes it from its completion handler
//! (`netif_txq_completed_wake`), and TCP Small Queues bounds what one socket
//! may leave in the device (`tcp_small_queue_check`, released by `tcp_wfree`).
//!
//! Everything here is per transmit queue or per connection. The transmit and
//! completion fast paths touch only atomics on those objects; the one lock,
//! [`TxQueue`]'s waiter list, is taken when a queue is stopped, when a
//! throttled connection's bytes complete, and by the wake pass. Nothing is
//! allocated per frame.
//!
//! # Driver contract
//!
//! A driver implements [`TxBackpressure`], creates one [`TxQueue`] per
//! hardware queue from the [`TxQueueGeometry`] of the physical ring, and:
//!
//! * after posting a frame calls [`TxQueue::sent`] with the frame's bytes
//!   and the descriptors still free;
//! * when a frame that fits an empty ring finds no room calls
//!   [`TxQueue::refused`] and returns [`TxRefusal::Busy`];
//! * once per reclaim batch calls [`TxQueue::completed`];
//! * from its completion context, holding no queue lock, calls
//!   [`TxQueue::run_wakeups`];
//! * after a ring reset calls [`TxQueue::reset`].
//!
//! A driver whose Linux original stops and wakes its queues at its own
//! thresholds (`netif_tx_stop_queue` / `netif_tx_wake_queue` called
//! directly, e.g. Atlantic's `aq_ring_update_queue_state`) calls
//! [`TxQueue::stop`] and [`TxQueue::wake`] where Linux does instead of
//! `sent`/`completed`, and still runs the wake pass.
//!
//! A frame offered through [`TxBackpressure::try_xmit`] is refused while the
//! queue is stopped; the stack does not call the driver then
//! (`netif_xmit_frozen_or_stopped`).
//!
//! # Qdisc
//!
//! Every other frame for a device with this contract (pure ACKs, SYN/FIN/RST,
//! retransmissions, UDP, ICMP, ARP, packet sockets, forwarding) goes through
//! the queue's qdisc, Linux's default `pfifo_fast` under `mq`
//! (`net/sched/sch_generic.c`): `__dev_xmit_skb` sends a frame straight to
//! the driver when the queue runs and its qdisc is empty (`TCQ_F_CAN_BYPASS`),
//! and otherwise enqueues it in one of three bands by `skb->priority`
//! (`prio2band`, each band `tx_queue_len` deep, a full band drops:
//! `NET_XMIT_DROP`). A frame the driver refuses as busy is put back at the
//! head (`dev_requeue_skb`) and the queue scheduled (`__netif_schedule`).
//! The wake pass ([`TxQueue::run_wakeups`], `net_tx_action`) runs the qdisc
//! first (`qdisc_run` → `qdisc_restart` → `sch_direct_xmit`, stopping at a
//! stopped queue) and only then resumes waiting connections, so frames
//! leave in the order they were sent. Nothing reaches the driver while its
//! queue is stopped.
//!
//! `pfifo_fast` is a `TCQ_F_NOLOCK` qdisc: one runner at a time
//! (`qdisc_run_begin`, a trylock), and what a run could not finish goes to
//! the CPU's `NET_TX_SOFTIRQ` through `__QDISC_STATE_MISSED`: a contender
//! that found the qdisc running, a busy refusal (`dev_requeue_skb`) and a
//! run that spent its `dev_tx_weight` quota ([`DEV_TX_WEIGHT`], 64 frames)
//! set it, and `qdisc_run_end` then schedules the qdisc on this CPU's
//! output queue (`__netif_schedule`). [`net_tx_action`] — a work on the
//! CPU's high-priority workqueue pool, NARF's stand-in for the softirq —
//! runs every scheduled qdisc again, so a busy refusal on a queue the
//! driver did not stop is retried at once. A stopped queue is not
//! rescheduled (`qdisc_maybe_clear_missed` marks it draining); its
//! driver's wake pass runs it.
//!
//! [`stats`] counts the conditions that should not last: a queue stopped
//! for more than a second, a connection waiting that long, a sender refused
//! many times in a row, and a transmit pool with no buffer.
//!
//! # Byte queue limits
//!
//! Every queue has its `struct dql` ([`crate::dql::Dql`], `dql_init(HZ)`).
//! A driver whose Linux original reports its bytes to BQL creates the queue
//! with [`TxQueue::with_bql`]; then [`TxQueue::sent`] is
//! `netdev_tx_sent_queue` (`dql_queued`, and `__QUEUE_STATE_STACK_XOFF`
//! when `dql_avail` goes negative) and [`TxQueue::completed`]
//! `netdev_tx_completed_queue` (`dql_completed`, clearing `STACK_XOFF` and
//! scheduling the wake pass once the limit allows). The stack treats a
//! queue stopped either way as stopped ([`TxQueue::xmit_stopped`],
//! `netif_xmit_stopped`); the driver's own test stays
//! [`TxQueue::is_stopped`] (`netif_tx_queue_stopped`). The qdisc bulks
//! frames up to what BQL allows (`qdisc_avail_bulklimit`).

use alloc::boxed::Box;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use narf_lib::tcb_arena::TcbWeak;
use narf_lib::tcb_arena::{TcbBox, TcbDeque, TcbString};
use narf_lib::tcb_map::{TcbChunks, TcbQueue};

use narf_lib::percpu::MAX_CPUS;
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbArc;
use narf_scheduler::workqueue::{self, WorkFn, WorkRef, WorkStruct};

/// What the device reports for one transmit ring.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxQueueGeometry {
    /// Descriptors in the ring (`ethtool -g` TX).
    pub ring_len: u32,
    /// Most descriptors a single frame can consume, context descriptors
    /// included (Linux `DESC_NEEDED`).
    pub max_frame_descs: u32,
}

/// Why a frame offered with backpressure was not taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxRefusal {
    /// The queue is stopped or has no room (`NETDEV_TX_BUSY`). The frame was
    /// not transmitted and will not be; offer it again after a wake.
    Busy,
    /// The device cannot send this frame at all (down, malformed, larger
    /// than the ring). Retrying will not help.
    Dropped,
}

/// The transmit side of a multi-queue driver, as the stack sees it.
pub trait TxBackpressure: core::fmt::Debug + Send + Sync {
    /// Number of transmit queues.
    fn tx_queue_count(&self) -> u16;
    /// Shared state of queue `q`.
    fn tx_queue(&self, q: u16) -> Option<TcbArc<TxQueue>>;
    /// The queue this frame's flow maps to (`ndo_select_queue`). Must be a
    /// pure function of the flow so a connection stays on one queue.
    fn tx_select_queue(&self, frame: &[u8]) -> u16;
    /// Negotiated link speed in Mbit/s, 0 when unknown.
    fn tx_link_speed_mbps(&self) -> u32;
    /// Offer an owned frame to queue `q`. Refused with [`TxRefusal::Busy`]
    /// while the queue is stopped.
    fn try_xmit(&self, q: u16, frame: crate::Frame, meta: crate::TxMeta) -> Result<(), TxRefusal>;
    /// As [`Self::try_xmit`] for a frame the driver must copy. `charge` is
    /// the sending connection's byte charge: the driver attaches it to the
    /// frame it builds ([`crate::Frame::set_tx_charge`]) so it is returned
    /// when that frame completes, exactly as for an owned frame.
    fn try_xmit_copy(
        &self,
        q: u16,
        frame: &[u8],
        meta: crate::TxMeta,
        charge: Option<TxCharge>,
    ) -> Result<(), TxRefusal>;
    /// `netdev_core_pick_tx` for a frame with the skb fields the stack
    /// knows: `skb->priority` and the recorded RX queue of a forwarded
    /// frame (`skb_get_rx_queue`). The default ignores both.
    fn tx_select_queue_skb(&self, frame: &[u8], skb: TxSkbInfo) -> u16 {
        let _ = skb;
        self.tx_select_queue(frame)
    }
    /// `dev_hard_start_xmit` from the qdisc: as [`Self::try_xmit`], but a
    /// [`TxRefusal::Busy`] hands the frame back so the qdisc can requeue it
    /// (`dev_requeue_skb`). The default calls `try_xmit`, which consumes the
    /// frame on every outcome, so a busy frame is lost (`None`).
    // The refused frame is handed back by value (Linux keeps the skb for
    // `dev_requeue_skb`); boxing it would allocate on the busy path.
    #[allow(clippy::result_large_err)]
    fn try_xmit_requeue(
        &self,
        q: u16,
        frame: crate::Frame,
        meta: crate::TxMeta,
    ) -> Result<(), (TxRefusal, Option<crate::Frame>)> {
        self.try_xmit(q, frame, meta).map_err(|r| (r, None))
    }
    /// Whether every frame is sent on the queue the stack picks: the
    /// qdisc's direct path uses [`Self::try_xmit_requeue`] /
    /// [`Self::try_xmit_copy`] on the picked queue (Linux's
    /// `skb->queue_mapping` reaching `ndo_start_xmit`). `false` (the
    /// default) keeps the interface's ordinary send hooks for a frame that
    /// finds its queue running, and the driver picks the queue again.
    fn tx_uses_picked_queue(&self) -> bool {
        false
    }
    /// Whether XPS may steer a frame of `priority` onto queue `q`: a
    /// driver with traffic classes (`netdev_set_tc_queue`) confines a
    /// priority to its class's queue range, and `__get_xps_queue_idx`
    /// refuses a queue outside it, falling back to the hash. The
    /// default (no classes) allows every queue.
    fn tx_queue_valid_for_priority(&self, q: u16, priority: u32) -> bool {
        let _ = (q, priority);
        true
    }
    /// `ndo_set_tx_maxrate`: program queue `q`'s hardware rate limit
    /// of `mbps` Mbit/s (0 = unlimited), or refuse with the positive
    /// Linux errno. The default driver has no rate limiter, so the
    /// value is only stored (`txq->tx_maxrate`), as on Linux.
    fn tx_set_maxrate(&self, q: u16, mbps: u32) -> Result<(), i32> {
        let _ = (q, mbps);
        Ok(())
    }
}

/// The skb fields queue selection reads besides the frame.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TxSkbInfo {
    /// `skb->priority` (`SO_PRIORITY`, `IP_TOS` via `rt_tos2priority`).
    pub priority: u32,
    /// `skb_get_rx_queue`: the RX queue a forwarded frame was received on
    /// (`skb_record_rx_queue`), `None` when not recorded.
    pub rx_queue: Option<u16>,
    /// `skb->tstamp` as Earliest Departure Time (monotonic ns): the
    /// earliest time the `fq` qdisc may hand this frame to the driver.
    /// 0 = no pacing delay. Other qdiscs ignore it, as in Linux.
    pub edt_ns: u64,
    /// `skb->hash` that its connection gave it (`skb_set_hash_from_sk`), 0 for
    /// none: then the frame's addresses and ports count.
    pub hash: u32,
    /// `sk_tx_queue_get`: the queue that its connection is on, if there is one.
    pub queue: Option<u16>,
}

impl TxSkbInfo {
    /// Whether the frame goes to a queue that the driver cannot tell from it.
    pub(crate) fn picks_queue(&self) -> bool {
        self.hash != 0 || self.queue.is_some()
    }
}

/// `TC_PRIO_MAX`.
pub const TC_PRIO_MAX: u32 = 15;

/// `route.c` `ip_tos2prio`, indexed by `IPTOS_TOS(tos) >> 1`.
const IP_TOS2PRIO: [u8; 16] = [0, 0, 0, 0, 2, 2, 2, 2, 6, 6, 6, 6, 4, 4, 4, 4];

/// `rt_tos2priority`: the `skb->priority` an IPv4 TOS byte maps to
/// (`TC_PRIO_BESTEFFORT` 0, `_BULK` 2, `_INTERACTIVE_BULK` 4,
/// `_INTERACTIVE` 6). `IP_TOS` sets `sk_priority` from it
/// (`__ip_sock_set_tos`), and forwarding sets `skb->priority` from the
/// packet's TOS (`ip_forward`, `sysctl_ip_fwd_update_priority` = 1).
pub const fn rt_tos2priority(tos: u8) -> u32 {
    IP_TOS2PRIO[((tos & 0x1E) >> 1) as usize] as u32
}
/// `PFIFO_FAST_BANDS`.
pub const PFIFO_FAST_BANDS: usize = 3;
/// `sch_generic.c` `prio2band`: the `pfifo_fast` band of `skb->priority &
/// TC_PRIO_MAX`; band 0 is served first.
pub const PRIO2BAND: [u8; TC_PRIO_MAX as usize + 1] =
    [1, 2, 2, 2, 1, 2, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1];

/// A queue's qdisc (`Qdisc_ops`): what `tc qdisc` attaches to one transmit
/// queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum QdiscKind {
    /// `pfifo_fast` (`TCQ_F_NOLOCK`, three bands of `tx_queue_len` frames):
    /// the default.
    PfifoFast = 0,
    /// `pfifo` (`sch_fifo.c`): one FIFO of `limit` frames, requeued ones
    /// included.
    Pfifo = 1,
    /// `noqueue`: no enqueue; `__dev_queue_xmit` hands the frame to the
    /// driver or drops it.
    Noqueue = 2,
    /// `noop_qdisc` left by deleting a class's qdisc (`mq_graft` with no
    /// qdisc): every frame is dropped.
    Noop = 3,
    /// `fq_codel` (`sch_fq_codel.c`): flow-hashed DRR queues with
    /// per-flow CoDel AQM ([`crate::fq_codel`]). No `TCQ_F_CAN_BYPASS`:
    /// every frame is enqueued so it is classified and timestamped.
    FqCodel = 4,
    /// `fq` (`sch_fq.c`): per-flow DRR queues honouring EDT pacing
    /// ([`crate::fq`]). No `TCQ_F_CAN_BYPASS`: every frame is
    /// enqueued so it is classified and its EDT checked.
    Fq = 5,
    /// `pfifo_head_drop` (`sch_fifo.c`): one FIFO of `limit` frames; a
    /// frame arriving at a full queue drops the head instead of itself.
    PfifoHeadDrop = 6,
    /// `bfifo` (`sch_fifo.c`): one FIFO limited to `limit` bytes of
    /// backlog instead of a frame count.
    Bfifo = 7,
}

impl QdiscKind {
    fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Pfifo,
            2 => Self::Noqueue,
            3 => Self::Noop,
            4 => Self::FqCodel,
            5 => Self::Fq,
            6 => Self::PfifoHeadDrop,
            7 => Self::Bfifo,
            _ => Self::PfifoFast,
        }
    }
    /// `Qdisc_ops->id`.
    pub fn id(self) -> &'static str {
        match self {
            Self::PfifoFast => "pfifo_fast",
            Self::Pfifo => "pfifo",
            Self::Noqueue => "noqueue",
            Self::Noop => "noop",
            Self::FqCodel => "fq_codel",
            Self::Fq => "fq",
            Self::PfifoHeadDrop => "pfifo_head_drop",
            Self::Bfifo => "bfifo",
        }
    }
}

/// A queue qdisc's counters (`gnet_stats_basic` + `gnet_stats_queue`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QdiscStats {
    pub bytes: u64,
    pub packets: u64,
    pub qlen: u32,
    pub backlog: u64,
    pub drops: u64,
    pub requeues: u64,
    pub overlimits: u64,
}

impl QdiscStats {
    /// `gnet_stats_add_basic` + `gnet_stats_add_queue` (`mq_dump`).
    pub fn add(&mut self, o: &QdiscStats) {
        self.bytes += o.bytes;
        self.packets += o.packets;
        self.qlen += o.qlen;
        self.backlog += o.backlog;
        self.drops += o.drops;
        self.requeues += o.requeues;
        self.overlimits += o.overlimits;
    }
}

/// One frame in a queue's qdisc: the skb with what `dev_hard_start_xmit`
/// needs to send it later.
#[derive(Debug)]
pub(crate) struct QdiscSkb {
    pub(crate) frame: crate::Frame,
    pub(crate) meta: crate::TxMeta,
    /// `qdisc_skb_cb(skb)->pkt_len` and `pkt_segs`
    /// ([`qdisc_pkt_len_segs`]): what the qdisc's counters charge.
    pub(crate) pkt_len: u32,
    pub(crate) pkt_segs: u32,
    pub(crate) priority: u32,
    /// `skb->tstamp` EDT (monotonic ns, 0 = due now); read by `fq`.
    pub(crate) edt_ns: u64,
    /// `skb->protocol` for the taps.
    pub(crate) protocol: u16,
    /// The sending packet socket, skipped by its own tap (`skb_loop_sk`).
    pub(crate) origin: Option<TcbWeak<crate::raw_sock::PacketSock>>,
}

/// `qdisc_pkt_len_segs_init`: the bytes and packets a qdisc counts for a
/// frame. A frame that the device cuts, of TCP or of UDP, counts one packet per
/// segment (`gso_segs`), and each segment after the first adds the headers it
/// repeats on the wire.
pub(crate) fn qdisc_pkt_len_segs(frame: &[u8], meta: &crate::TxMeta) -> (u32, u32) {
    let len = frame.len() as u32;
    let gso = match meta.tso_mss {
        Some(_) => crate::gso::Offload::of_tx(frame, meta).ok(),
        None => None,
    };
    let Some(gso) = gso.and_then(|offload| offload.gso) else {
        return (len, 1);
    };
    let segs = (frame.len() - gso.hdr_len).div_ceil(usize::from(gso.size)) as u32;
    (len + (segs - 1) * gso.hdr_len as u32, segs)
}

/// `psched_mtu`: `dev->mtu + dev->hard_header_len`; the snapshot carries no
/// `hard_header_len`, so Ethernet's 14 stands in for it.
pub(crate) fn psched_mtu(dev: &crate::iface::NetIfaceSnapshot) -> u32 {
    dev.mtu.saturating_add(14)
}

/// The device a qdisc transmits on (`qdisc_dev`), looked up again on every
/// run so a device that went away or replaced the queue is noticed.
#[derive(Clone, Debug)]
struct QdiscDev {
    net_ns_id: u64,
    name: TcbString,
    queue: u16,
}

impl QdiscDev {
    // Keep the by-value temporary in the lookup path. A sender with
    // a snapshot needs no such space on its stack during transmission.
    #[inline(never)]
    fn lookup(&self) -> Option<Box<crate::iface::NetIfaceSnapshot>> {
        crate::iface::lookup_in(self.net_ns_id, &self.name).map(Box::new)
    }
}

#[derive(Debug, Default)]
struct QdiscState {
    /// `q->gso_skb`: frames the driver refused, sent first.
    requeued: TcbQueue<QdiscSkb>,
    bands: [TcbQueue<QdiscSkb>; PFIFO_FAST_BANDS],
    /// The `fq_codel` instance, allocated only while that qdisc is
    /// grafted (`fq_codel_init`'s flow table).
    fq: Option<TcbBox<crate::fq_codel::FqCodelQueue<QdiscSkb>>>,
    /// The `fq` pacing instance, allocated only while grafted
    /// (`fq_init`'s flow table).
    fq_pacing: Option<TcbBox<crate::fq::FqQueue<QdiscSkb>>>,
    dev: Option<QdiscDev>,
}

impl QdiscState {
    fn band_dequeue(&mut self) -> Option<QdiscSkb> {
        self.bands.iter_mut().find_map(TcbQueue::pop_front)
    }
    fn take_all(&mut self) -> TcbChunks<QdiscSkb> {
        let mut out = TcbChunks::new();
        while let Some(skb) = self.requeued.pop_front() {
            out.push(skb);
        }
        for band in &mut self.bands {
            while let Some(skb) = band.pop_front() {
                out.push(skb);
            }
        }
        if let Some(fq) = &mut self.fq {
            out.extend(fq.take_all());
        }
        if let Some(fq) = &mut self.fq_pacing {
            out.extend(fq.take_all());
        }
        out
    }
}

#[derive(Debug, Default)]
struct WakeLists {
    /// Connections refused by a stopped queue.
    waiters: TcbChunks<u32>,
    /// Throttled connections whose bytes have completed.
    tsq: TcbChunks<u32>,
}

/// Per-queue transmit state shared by a driver and the stack: Linux
/// `struct netdev_queue`.
#[derive(Debug)]
#[repr(align(64))]
pub struct TxQueue {
    geometry: TxQueueGeometry,
    stop_thrs: u32,
    wake_thrs: u32,
    stopped: AtomicBool,
    wake_pending: AtomicBool,
    restarts: AtomicU64,
    busy: AtomicU64,
    sent_bytes: AtomicU64,
    completed_bytes: AtomicU64,
    /// When the queue last stopped (cycles); meaningful while stopped.
    stopped_at: AtomicU64,
    long_stops: AtomicU64,
    long_stop_seen: AtomicU64,
    lists: IrqSafeSpinLock<WakeLists>,
    /// The queue's `pfifo_fast` qdisc.
    qdisc: IrqSafeSpinLock<QdiscState>,
    /// `dev_activate` / `dev_deactivate`: while deactivated the queue's qdisc
    /// is `noop_qdisc`.
    active: AtomicBool,
    /// `qdisc_qlen`, readable without the lock.
    qlen: AtomicU32,
    /// `qdisc_run_begin` / `qdisc_run_end`: one runner at a time
    /// (`qdisc->seqlock` of a `TCQ_F_NOLOCK` qdisc).
    qdisc_running: AtomicBool,
    /// `__QDISC_STATE_MISSED`: a run is owed; `qdisc_run_end` schedules it.
    qdisc_missed: AtomicBool,
    /// `__QDISC_STATE_DRAINING`: frames wait behind a stopped queue.
    qdisc_draining: AtomicBool,
    /// `__QDISC_STATE_SCHED`: on a CPU's output queue.
    qdisc_sched: AtomicBool,
    qdisc_drops: AtomicU64,
    qdisc_requeues: AtomicU64,
    /// `qstats.overlimits`: `fq` dequeues that found every flow
    /// throttled by EDT.
    qdisc_overlimits: AtomicU64,
    /// `qdisc_watchdog` (`fq`): re-runs the qdisc at the next EDT.
    /// Soft hrtimer on CLOCK_MONOTONIC, as Linux's
    /// `qdisc_watchdog_init_clockid`. Cancelled when `fq` is grafted
    /// away, the queue deactivated, and on drop, so the callback
    /// never outlives the queue.
    watchdog: narf_scheduler::narf_time::hrtimer::HrTimer,
    /// The attached qdisc's [`QdiscKind`], `tc` handle (0: the default one)
    /// and `pfifo` limit.
    qdisc_kind: core::sync::atomic::AtomicU8,
    qdisc_handle: AtomicU32,
    fifo_limit: AtomicU32,
    /// `TCQ_F_CAN_BYPASS` of a `sch_fifo` kind, as `__fifo_init` last set it.
    fifo_can_bypass: AtomicBool,
    /// `bstats` (frames that left the qdisc) and `qstats.backlog`.
    bstats_bytes: AtomicU64,
    bstats_packets: AtomicU64,
    backlog: AtomicU64,
    /// This queue, for `__netif_schedule` to list it.
    me: TcbWeak<TxQueue>,
    /// `dev_queue->dql`.
    dql: crate::dql::Dql,
    /// The driver reports its bytes (`netdev_tx_sent_queue` /
    /// `netdev_tx_completed_queue`).
    uses_bql: bool,
    /// `__QUEUE_STATE_STACK_XOFF`: BQL stopped the queue.
    stack_xoff: AtomicBool,
}

impl TxQueue {
    /// Thresholds follow the ring: stop when fewer than one worst-case frame
    /// of descriptors is free (igc `igc_maybe_stop_tx(ring, DESC_NEEDED)`),
    /// wake at twice that (`TX_WAKE_THRESHOLD`), both bounded by what an
    /// empty ring offers so a small ring still wakes.
    pub fn new(geometry: TxQueueGeometry) -> TcbArc<Self> {
        Self::build(geometry, false)
    }

    /// [`Self::new`] for a driver whose Linux original uses byte queue
    /// limits (igc: `netdev_tx_sent_queue` in `igc_tx_map`,
    /// `netdev_tx_completed_queue` in `igc_clean_tx_irq`,
    /// `netdev_tx_reset_queue` in `igc_clean_tx_ring`).
    pub fn with_bql(geometry: TxQueueGeometry) -> TcbArc<Self> {
        Self::build(geometry, true)
    }

    fn build(geometry: TxQueueGeometry, uses_bql: bool) -> TcbArc<Self> {
        let usable = geometry.ring_len.saturating_sub(1).max(1);
        let stop_thrs = geometry.max_frame_descs.clamp(1, usable);
        let wake_thrs = geometry
            .max_frame_descs
            .saturating_mul(2)
            .clamp(stop_thrs, usable);
        // A queue registered from a module/driver domain is locked
        // from syscall and DRIVER_0 TX alike; its lists/qdisc state
        // live in TCB-arena containers, and the queue itself is shared.
        let _stack = crate::crossing::into_stack();
        TcbArc::new_cyclic(|me| Self {
            geometry,
            stop_thrs,
            wake_thrs,
            stopped: AtomicBool::new(false),
            wake_pending: AtomicBool::new(false),
            restarts: AtomicU64::new(0),
            busy: AtomicU64::new(0),
            sent_bytes: AtomicU64::new(0),
            completed_bytes: AtomicU64::new(0),
            stopped_at: AtomicU64::new(0),
            long_stops: AtomicU64::new(0),
            long_stop_seen: AtomicU64::new(0),
            lists: IrqSafeSpinLock::new(WakeLists::default()),
            qdisc: IrqSafeSpinLock::new(QdiscState::default()),
            active: AtomicBool::new(true),
            qlen: AtomicU32::new(0),
            qdisc_running: AtomicBool::new(false),
            qdisc_missed: AtomicBool::new(false),
            qdisc_draining: AtomicBool::new(false),
            qdisc_sched: AtomicBool::new(false),
            qdisc_drops: AtomicU64::new(0),
            qdisc_requeues: AtomicU64::new(0),
            qdisc_overlimits: AtomicU64::new(0),
            watchdog: narf_scheduler::narf_time::hrtimer::HrTimer::new(
                fq_watchdog_fn,
                narf_scheduler::narf_time::hrtimer::ClockId::Monotonic,
                narf_scheduler::narf_time::hrtimer::HrtimerMode::ABS_SOFT,
            ),
            qdisc_kind: core::sync::atomic::AtomicU8::new(QdiscKind::PfifoFast as u8),
            qdisc_handle: AtomicU32::new(0),
            fifo_limit: AtomicU32::new(0),
            fifo_can_bypass: AtomicBool::new(false),
            bstats_bytes: AtomicU64::new(0),
            bstats_packets: AtomicU64::new(0),
            backlog: AtomicU64::new(0),
            me: me.clone(),
            dql: crate::dql::Dql::default(),
            uses_bql,
            stack_xoff: AtomicBool::new(false),
        })
    }

    pub fn geometry(&self) -> TxQueueGeometry {
        self.geometry
    }
    /// `(stop, wake)` thresholds in free descriptors.
    pub fn thresholds(&self) -> (u32, u32) {
        (self.stop_thrs, self.wake_thrs)
    }
    /// A frame needing more descriptors than an empty ring has can never be
    /// sent; refusing it as busy would wait forever.
    pub fn fits_empty_ring(&self, descs: u32) -> bool {
        descs < self.geometry.ring_len
    }
    /// `netif_tx_queue_stopped`.
    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
    }
    /// `netif_xmit_frozen_or_stopped` / `netif_xmit_stopped`: the driver
    /// (`__QUEUE_STATE_DRV_XOFF`) or BQL (`__QUEUE_STATE_STACK_XOFF`)
    /// stopped the queue, so the stack must not offer it a frame.
    pub fn xmit_stopped(&self) -> bool {
        self.is_stopped() || self.stack_xoff.load(Ordering::SeqCst)
    }
    /// Whether the queue reports its bytes to BQL ([`Self::with_bql`]).
    pub fn uses_bql(&self) -> bool {
        self.uses_bql
    }
    /// The queue's `struct dql` (`byte_queue_limits/`).
    pub fn dql(&self) -> &crate::dql::Dql {
        &self.dql
    }
    /// Times the queue was woken (`tx_queue_%u_restart`).
    pub fn restarts(&self) -> u64 {
        self.restarts.load(Ordering::Relaxed)
    }
    /// Frames refused as busy.
    pub fn busy(&self) -> u64 {
        self.busy.load(Ordering::Relaxed)
    }
    /// Bytes posted and not yet completed.
    pub fn inflight_bytes(&self) -> u64 {
        self.sent_bytes
            .load(Ordering::Relaxed)
            .saturating_sub(self.completed_bytes.load(Ordering::Relaxed))
    }

    /// Driver: a frame of `bytes` was posted. `free` re-reads the free
    /// descriptor count. `netdev_tx_sent_queue` + `netif_txq_maybe_stop`,
    /// including its re-check for a completion that ran in between.
    pub fn sent(&self, bytes: u32, free: impl Fn() -> u32) {
        self.sent_bytes
            .fetch_add(u64::from(bytes), Ordering::Relaxed);
        self.netdev_tx_sent_queue(bytes);
        if free() < self.stop_thrs {
            self.mark_stopped();
            if free() >= self.wake_thrs {
                self.stopped.store(false, Ordering::SeqCst);
            }
        }
    }

    /// Driver: `netdev_tx_sent_queue` alone, for a frame posted outside
    /// [`Self::sent`] (an XSK or launch-time filler frame Linux reports to
    /// BQL without its stop test): `dql_queued`, and BQL stops the queue
    /// (`__QUEUE_STATE_STACK_XOFF`) when `dql_avail` goes negative,
    /// re-checked for a completion that made room meanwhile. Nothing for a
    /// queue without BQL.
    pub fn netdev_tx_sent_queue(&self, bytes: u32) {
        if !self.uses_bql {
            return;
        }
        self.dql.queued(bytes);
        if self.dql.avail() >= 0 {
            return;
        }
        self.stack_xoff.store(true, Ordering::SeqCst);
        // "check again in case another CPU has just made room avail"
        if self.dql.avail() >= 0 {
            self.stack_xoff.store(false, Ordering::SeqCst);
        }
    }

    /// Driver: a frame that fits an empty ring found no room. The queue is
    /// stopped; the completion that makes room wakes it.
    pub fn refused(&self) {
        self.busy.fetch_add(1, Ordering::Relaxed);
        self.mark_stopped();
    }

    /// Driver: `netif_tx_stop_queue`, for a driver whose Linux original
    /// makes the stop decision itself (its own threshold, tested where it
    /// tests it) instead of through [`Self::sent`]. Idempotent; counts
    /// nothing. The wake must come from [`Self::wake`].
    pub fn stop(&self) {
        self.mark_stopped();
    }

    /// Driver: `netif_tx_wake_queue` — restart the queue and schedule the
    /// wake pass ([`Self::run_wakeups`]). Returns whether the queue was
    /// stopped (`__netif_subqueue_stopped` before the wake), which a Linux
    /// driver that counts its own restarts tests; only a stopped queue
    /// counts in [`Self::restarts`]. A running queue is left alone.
    pub fn wake(&self) -> bool {
        if !self.stopped.swap(false, Ordering::SeqCst) {
            return false;
        }
        self.restarts.fetch_add(1, Ordering::Relaxed);
        self.wake_pending.store(true, Ordering::SeqCst);
        true
    }

    fn mark_stopped(&self) {
        if !self.stopped.swap(true, Ordering::SeqCst) {
            self.stopped_at.store(
                narf_scheduler::narf_time::now_cycles().max(1),
                Ordering::Relaxed,
            );
        }
    }

    /// Driver's periodic task: `Some(cycles stopped)` when the queue has
    /// been stopped for at least `threshold` cycles, at most once per
    /// `threshold`. A healthy queue is stopped for a completion interval;
    /// one stopped for a second has frames that do not complete.
    pub fn stopped_too_long(&self, now: u64, threshold: u64) -> Option<u64> {
        if !self.is_stopped() {
            return None;
        }
        let stopped_for = now.saturating_sub(self.stopped_at.load(Ordering::Relaxed));
        if stopped_for < threshold
            || now.saturating_sub(self.long_stop_seen.load(Ordering::Relaxed)) < threshold
        {
            return None;
        }
        self.long_stop_seen.store(now, Ordering::Relaxed);
        self.long_stops.fetch_add(1, Ordering::Relaxed);
        stats::LONG_STOPS.fetch_add(1, Ordering::Relaxed);
        Some(stopped_for)
    }
    /// Times [`Self::stopped_too_long`] reported.
    pub fn long_stops(&self) -> u64 {
        self.long_stops.load(Ordering::Relaxed)
    }
    /// Connections listed as waiting for room.
    pub fn waiters(&self) -> usize {
        self.lists.lock().waiters.len()
    }

    /// Driver: one reclaim batch freed `pkts` frames of `bytes`, leaving
    /// `free` descriptors. `netif_txq_completed_wake`: at most one wake per
    /// batch, and only once the wake threshold is reached.
    pub fn completed(&self, pkts: u32, bytes: u64, free: u32) {
        self.completed_bytes.fetch_add(bytes, Ordering::Relaxed);
        self.netdev_tx_completed_queue(bytes);
        if pkts != 0 && free >= self.wake_thrs && self.stopped.load(Ordering::SeqCst) {
            self.stopped.store(false, Ordering::SeqCst);
            self.restarts.fetch_add(1, Ordering::Relaxed);
            self.wake_pending.store(true, Ordering::SeqCst);
        }
    }

    /// `netdev_tx_completed_queue`: `dql_completed` for the batch's bytes;
    /// once the new limit leaves room, a queue BQL stopped runs again
    /// (`test_and_clear_bit(__QUEUE_STATE_STACK_XOFF)` →
    /// `netif_schedule_queue`: the driver's wake pass).
    fn netdev_tx_completed_queue(&self, bytes: u64) {
        if !self.uses_bql || bytes == 0 {
            return;
        }
        self.dql.completed(bytes.min(u64::from(u32::MAX)) as u32);
        core::sync::atomic::fence(Ordering::SeqCst);
        if self.dql.avail() < 0 {
            return;
        }
        if self.stack_xoff.swap(false, Ordering::SeqCst) {
            self.wake_pending.store(true, Ordering::SeqCst);
        }
    }

    /// Driver: the ring was reset and everything in it discarded
    /// (`netdev_tx_reset_queue`: `STACK_XOFF` cleared, `dql_reset`). Every
    /// waiter is released; the frames it held are gone and their owners
    /// recover them as losses.
    pub fn reset(&self) {
        self.sent_bytes.store(0, Ordering::Relaxed);
        self.completed_bytes.store(0, Ordering::Relaxed);
        if self.uses_bql {
            self.stack_xoff.store(false, Ordering::SeqCst);
            self.dql.reset();
        }
        self.stopped.store(false, Ordering::SeqCst);
        self.wake_pending.store(true, Ordering::SeqCst);
    }

    /// Driver: the wake pass. Call from the completion context after a
    /// reclaim batch, and from a periodic task, with no queue lock held: it
    /// runs the qdisc (`net_tx_action` → `qdisc_run`), then resumes
    /// connections, which transmit. Returns the connections resumed.
    pub fn run_wakeups(&self) -> usize {
        let _stack = crate::crossing::into_stack();
        if !self.wake_pending.swap(false, Ordering::SeqCst) {
            return 0;
        }
        self.qdisc_run();
        let (tsq, waiters) = {
            let mut lists = self.lists.lock();
            let tsq = core::mem::take(&mut lists.tsq);
            // Waiters stay put if the queue stopped again; the next wake
            // sets `wake_pending` and takes them.
            let waiters = if self.xmit_stopped() {
                TcbChunks::new()
            } else {
                core::mem::take(&mut lists.waiters)
            };
            (tsq, waiters)
        };
        let woken = tsq.len() + waiters.len();
        for id in tsq.into_iter().chain(waiters) {
            crate::tcp::core::tx_resume(id);
        }
        woken
    }

    /// Stack: `account`'s connection was refused. Returns whether the queue
    /// is still stopped. The connection is listed before the flag is read
    /// and the waker clears the flag before it takes the list, so a wake
    /// between the refusal and this call is seen here as "not stopped" and
    /// the caller simply tries again.
    pub(crate) fn wait(&self, account: &TxAccount) -> bool {
        if !account.waiting.swap(true, Ordering::SeqCst) {
            self.lists.lock().waiters.push(account.id);
        }
        self.xmit_stopped()
    }

    // ── qdisc (`pfifo_fast`) ────────────────────────────────────────

    /// Driver / core: `dev_deactivate_queue` + `dev_reset_queue` (carrier
    /// lost, device closed): the queue's qdisc becomes `noop_qdisc`, which
    /// drops every frame offered (`noop_enqueue`: `tx_dropped`,
    /// `NET_XMIT_CN`), and what waited in it is dropped (`qdisc_reset`).
    pub fn deactivate(&self) {
        self.active.store(false, Ordering::SeqCst);
        self.watchdog_cancel();
        self.qdisc_purge(None);
    }
    /// Driver / core: `dev_activate` (carrier back on an open device): the
    /// queue's qdisc is attached again, empty.
    pub fn activate(&self) {
        self.active.store(true, Ordering::SeqCst);
    }
    /// Whether the queue has its qdisc (not `noop_qdisc`).
    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::SeqCst)
    }

    /// `qdisc_qlen`: frames waiting in the queue's qdisc, requeued ones
    /// included.
    pub fn qdisc_len(&self) -> u32 {
        self.qlen.load(Ordering::SeqCst)
    }
    /// Frames the qdisc dropped (`qdisc_qstats_drop`): a full band, or a
    /// device that went away or replaced the queue while they waited
    /// (`qdisc_reset`).
    pub fn qdisc_drops(&self) -> u64 {
        self.qdisc_drops.load(Ordering::Relaxed)
    }
    /// Frames the driver refused and the qdisc put back (`qstats.requeues`).
    pub fn qdisc_requeues(&self) -> u64 {
        self.qdisc_requeues.load(Ordering::Relaxed)
    }

    fn note_dev(state: &mut QdiscState, dev: &crate::iface::NetIfaceSnapshot, queue: u16) {
        let stale = state.dev.as_ref().is_none_or(|d| {
            d.queue != queue || d.net_ns_id != dev.net_ns_id || d.name.as_str() != dev.name.as_str()
        });
        if stale {
            state.dev = Some(QdiscDev {
                net_ns_id: dev.net_ns_id,
                name: TcbString::copy_from_str(&dev.name),
                queue,
            });
        }
    }

    /// `pfifo_fast_enqueue`: the frame joins band `prio2band[priority &
    /// TC_PRIO_MAX]`; a band already holding `limit` frames (the device's
    /// `tx_queue_len`) gives it back (`qdisc_drop`, `NET_XMIT_DROP`).
    // The refused frame comes back by value, as the caller owns the drop.
    #[allow(clippy::result_large_err)]
    pub(crate) fn qdisc_enqueue(
        &self,
        dev: &crate::iface::NetIfaceSnapshot,
        queue: u16,
        skb: QdiscSkb,
        limit: u32,
    ) -> Result<(), QdiscSkb> {
        let kind = self.qdisc_kind();
        if kind == QdiscKind::FqCodel {
            return self.fq_codel_enqueue(dev, queue, skb);
        }
        if kind == QdiscKind::Fq {
            return self.fq_enqueue(dev, queue, skb);
        }
        // `pfifo_enqueue` / `pfifo_tail_enqueue` / `bfifo_enqueue`
        // (`sch_fifo.c`): one FIFO (band 0) counted with the requeued
        // ones (`sch->q.qlen` / `sch->qstats.backlog`).
        let (band, full) = match kind {
            QdiscKind::PfifoFast => {
                let band = usize::from(PRIO2BAND[(skb.priority & TC_PRIO_MAX) as usize]);
                (band, None)
            }
            QdiscKind::Pfifo | QdiscKind::PfifoHeadDrop | QdiscKind::Bfifo => {
                (0, Some(self.fifo_limit.load(Ordering::SeqCst)))
            }
            // Handled above; unreachable here.
            QdiscKind::FqCodel | QdiscKind::Fq | QdiscKind::Noqueue | QdiscKind::Noop => {
                self.qdisc_drops.fetch_add(1, Ordering::Relaxed);
                return Err(skb);
            }
        };
        let len = u64::from(skb.pkt_len);
        let mut state = self.qdisc.lock();
        let over = match (kind, full) {
            // `bfifo_enqueue`: the byte backlog, this frame included,
            // must fit `sch->limit`.
            (QdiscKind::Bfifo, Some(limit)) => {
                self.backlog.load(Ordering::Relaxed).saturating_add(len) > u64::from(limit)
            }
            (_, Some(limit)) => self.qdisc_len() >= limit,
            (_, None) => state.bands[band].len() >= limit as usize,
        };
        let mut head_dropped = None;
        if over {
            // `pfifo_tail_enqueue`: at a full queue with a nonzero limit
            // the head of `sch->q` is dropped (`__qdisc_queue_drop_head`)
            // and the new frame queues (`NET_XMIT_CN`). A requeued frame
            // (`gso_skb`) is not on `sch->q`: it stays, and when nothing
            // else waits the new frame queues past the limit, still counted
            // as a drop. A zero limit drops the arriving frame, as `pfifo`
            // does.
            self.qdisc_drops.fetch_add(1, Ordering::Relaxed);
            if kind != QdiscKind::PfifoHeadDrop || full == Some(0) {
                drop(state);
                return Err(skb);
            }
            head_dropped = state.bands[0].pop_front();
        }
        Self::note_dev(&mut state, dev, queue);
        state.bands[band].push_back(skb);
        drop(state);
        if let Some(dropped) = head_dropped {
            self.qlen.fetch_sub(1, Ordering::SeqCst);
            self.backlog
                .fetch_sub(u64::from(dropped.pkt_len), Ordering::Relaxed);
            dev.tx_return(dropped.frame);
        }
        self.qlen.fetch_add(1, Ordering::SeqCst);
        self.backlog.fetch_add(len, Ordering::Relaxed);
        Ok(())
    }

    /// `fq_codel_enqueue`: classify by flow hash (`skb_get_hash`,
    /// symmetric so both directions share a flow queue as in
    /// `sch_fq.c`), timestamp, and queue; an overlimit episode's
    /// shed frames go back to their pools. The frame always queues
    /// (Linux drops from the longest flow instead), so this is
    /// `NET_XMIT_SUCCESS`/`CN`, never `NET_XMIT_DROP` for the sender.
    #[allow(clippy::result_large_err)]
    fn fq_codel_enqueue(
        &self,
        dev: &crate::iface::NetIfaceSnapshot,
        queue: u16,
        skb: QdiscSkb,
    ) -> Result<(), QdiscSkb> {
        let payload = skb.frame.payload();
        let ethertype = if payload.len() >= 14 {
            u16::from_be_bytes([payload[12], payload[13]])
        } else {
            0
        };
        let hash = crate::rps::skb_get_hash_symmetric(payload, 14, ethertype);
        let len = skb.pkt_len;
        let now_ms = narf_scheduler::narf_time::monotonic_ns() / 1_000_000;
        let dropped = {
            let mut state = self.qdisc.lock();
            Self::note_dev(&mut state, dev, queue);
            let Some(fq) = &mut state.fq else {
                // Kind says fq_codel but no instance (graft race):
                // drop rather than queue into nothing.
                drop(state);
                self.qdisc_drops.fetch_add(1, Ordering::Relaxed);
                return Err(skb);
            };
            fq.enqueue(hash, len, now_ms, skb).dropped
        };
        self.qlen.fetch_add(1, Ordering::SeqCst);
        self.backlog.fetch_add(u64::from(len), Ordering::Relaxed);
        if !dropped.is_empty() {
            let bytes: u64 = dropped.iter().map(|d| u64::from(d.pkt_len)).sum();
            self.qlen.fetch_sub(dropped.len() as u32, Ordering::SeqCst);
            self.backlog.fetch_sub(bytes, Ordering::Relaxed);
            self.qdisc_drops
                .fetch_add(dropped.len() as u64, Ordering::Relaxed);
            for d in dropped {
                dev.tx_return(d.frame);
            }
        }
        Ok(())
    }

    /// The grafted `fq_codel`'s parameters, when that is the kind.
    pub fn qdisc_fq_codel_params(&self) -> Option<crate::fq_codel::FqCodelParams> {
        self.qdisc.lock().fq.as_ref().map(|fq| fq.params())
    }
    /// The grafted `fq_codel`'s xstats and flow-list lengths.
    pub fn qdisc_fq_codel_stats(&self) -> Option<(crate::fq_codel::FqCodelStats, u32, u32, u32)> {
        self.qdisc.lock().fq.as_ref().map(|fq| {
            let (new, old) = fq.flow_list_lens();
            (fq.stats(), new, old, fq.backlog())
        })
    }
    /// `fq_codel_change` on the grafted instance.
    pub(crate) fn qdisc_fq_codel_set_params(&self, params: crate::fq_codel::FqCodelParams) {
        if let Some(fq) = &mut self.qdisc.lock().fq {
            fq.set_params(params);
        }
    }

    /// `fq_enqueue`: classify by flow hash (`skb_get_hash`, symmetric
    /// as in `sch_fq.c`) and queue with the frame's EDT. At `limit` /
    /// `flow_limit` / beyond the horizon the frame comes back
    /// (`qdisc_drop`, `NET_XMIT_DROP`).
    #[allow(clippy::result_large_err)]
    fn fq_enqueue(
        &self,
        dev: &crate::iface::NetIfaceSnapshot,
        queue: u16,
        skb: QdiscSkb,
    ) -> Result<(), QdiscSkb> {
        let payload = skb.frame.payload();
        let ethertype = if payload.len() >= 14 {
            u16::from_be_bytes([payload[12], payload[13]])
        } else {
            0
        };
        let hash = crate::rps::skb_get_hash_symmetric(payload, 14, ethertype);
        let len = skb.pkt_len;
        let (priority, edt_ns) = (skb.priority, skb.edt_ns);
        let now_ns = narf_scheduler::narf_time::monotonic_ns();
        let result = {
            let mut state = self.qdisc.lock();
            Self::note_dev(&mut state, dev, queue);
            match &mut state.fq_pacing {
                Some(fq) => fq.enqueue(hash, priority, len, edt_ns, now_ns, skb),
                // Kind says fq but no instance (graft race): drop
                // rather than queue into nothing.
                None => Err(skb),
            }
        };
        match result {
            Ok(()) => {
                self.qlen.fetch_add(1, Ordering::SeqCst);
                self.backlog.fetch_add(u64::from(len), Ordering::Relaxed);
                Ok(())
            }
            Err(skb) => {
                self.qdisc_drops.fetch_add(1, Ordering::Relaxed);
                Err(skb)
            }
        }
    }

    /// The grafted `fq`'s parameters, when that is the kind.
    pub fn qdisc_fq_params(&self) -> Option<crate::fq::FqParams> {
        self.qdisc.lock().fq_pacing.as_ref().map(|fq| fq.params())
    }
    /// The grafted `fq`'s xstats inputs: counters, `(active,
    /// throttled)` flow counts and the next EDT delay in ns
    /// (`time_next_delayed_flow`, 0 when nothing is delayed).
    pub fn qdisc_fq_stats(&self) -> Option<(crate::fq::FqStats, u32, u32, i64)> {
        let now_ns = narf_scheduler::narf_time::monotonic_ns();
        self.qdisc.lock().fq_pacing.as_ref().map(|fq| {
            let (active, throttled) = fq.flow_counts(now_ns);
            let delay = fq
                .next_edt(now_ns)
                .map_or(0, |e| e.saturating_sub(now_ns) as i64);
            (fq.stats(), active, throttled, delay)
        })
    }
    /// `fq_change` on the grafted instance.
    pub(crate) fn qdisc_fq_set_params(&self, params: crate::fq::FqParams) {
        if let Some(fq) = &mut self.qdisc.lock().fq_pacing {
            fq.set_params(params);
        }
    }

    /// `qdisc_watchdog_schedule_ns`: arm the watchdog for `edt_ns`
    /// (with the qdisc's timer slack), so a throttled `fq` is re-run
    /// when its next packet comes due even if nothing else transmits.
    fn watchdog_schedule(&self, edt_ns: u64, slack_ns: u32) {
        use narf_scheduler::narf_time::hrtimer::{hrtimer_start_range_ns, HrtimerMode};
        // SAFETY: the timer lives in this `TxQueue`, which is not
        // freed while armed: graft-away, deactivate and drop cancel
        // it, and the callback only upgrades the queue's weak self
        // reference. It never moves (the queue is `Arc`-allocated).
        unsafe {
            hrtimer_start_range_ns(
                &self.watchdog,
                edt_ns,
                u64::from(slack_ns),
                HrtimerMode::ABS_SOFT,
            );
        }
    }
    fn watchdog_cancel(&self) {
        narf_scheduler::narf_time::hrtimer::hrtimer_try_to_cancel(&self.watchdog);
    }

    /// The attached qdisc's kind.
    pub fn qdisc_kind(&self) -> QdiscKind {
        QdiscKind::from_u8(self.qdisc_kind.load(Ordering::SeqCst))
    }
    /// The attached qdisc's `tc` handle; 0 for the default qdisc.
    pub fn qdisc_handle(&self) -> u32 {
        self.qdisc_handle.load(Ordering::SeqCst)
    }
    /// `pfifo`'s `limit`.
    pub fn qdisc_limit(&self) -> u32 {
        self.fifo_limit.load(Ordering::SeqCst)
    }
    /// The qdisc's counters (`tc -s qdisc`).
    pub fn qdisc_stats(&self) -> QdiscStats {
        QdiscStats {
            bytes: self.bstats_bytes.load(Ordering::Relaxed),
            packets: self.bstats_packets.load(Ordering::Relaxed),
            qlen: self.qdisc_len(),
            backlog: self.backlog.load(Ordering::Relaxed),
            drops: self.qdisc_drops(),
            requeues: self.qdisc_requeues(),
            overlimits: self.qdisc_overlimits.load(Ordering::Relaxed),
        }
    }
    /// `qdisc_bstats_update` (`bstats_update`): a frame left the qdisc
    /// (bypass or dequeue); `pkt_len` and `pkt_segs` are
    /// [`qdisc_pkt_len_segs`]'s.
    pub(crate) fn bstats_update(&self, pkt_len: u32, pkt_segs: u32) {
        self.bstats_bytes
            .fetch_add(u64::from(pkt_len), Ordering::Relaxed);
        self.bstats_packets
            .fetch_add(u64::from(pkt_segs), Ordering::Relaxed);
    }
    /// `dev_graft_qdisc`: `kind` (handle, `pfifo` limit) replaces the
    /// queue's qdisc; the old one is reset (`qdisc_reset`, its frames
    /// dropped) and its counters go with it.
    pub(crate) fn qdisc_graft(
        &self,
        dev: Option<&crate::iface::NetIfaceSnapshot>,
        kind: QdiscKind,
        handle: u32,
        limit: u32,
    ) {
        self.watchdog_cancel();
        self.qdisc_purge(dev);
        self.qdisc_drops.store(0, Ordering::Relaxed);
        self.qdisc_requeues.store(0, Ordering::Relaxed);
        self.qdisc_overlimits.store(0, Ordering::Relaxed);
        self.bstats_bytes.store(0, Ordering::Relaxed);
        self.bstats_packets.store(0, Ordering::Relaxed);
        self.backlog.store(0, Ordering::Relaxed);
        self.fifo_init(dev, kind, limit);
        self.qdisc_handle.store(handle, Ordering::SeqCst);
        self.qdisc_kind.store(kind as u8, Ordering::SeqCst);
        if kind != QdiscKind::FqCodel {
            // `fq_codel_destroy`: the flow table goes with the qdisc.
            self.qdisc.lock().fq = None;
        }
        if kind != QdiscKind::Fq {
            // `fq_destroy`: likewise.
            self.qdisc.lock().fq_pacing = None;
        }
    }
    /// [`Self::qdisc_graft`] for `fq_codel`: allocate the flow table
    /// (`fq_codel_init`) with `params` and graft it.
    pub(crate) fn qdisc_graft_fq_codel(
        &self,
        dev: Option<&crate::iface::NetIfaceSnapshot>,
        handle: u32,
        params: crate::fq_codel::FqCodelParams,
    ) {
        // Purge/reset first (the old instance's frames are dropped
        // and counted), then install the fresh flow table; anything
        // enqueued into the old instance in between is dropped too.
        self.qdisc_graft(dev, QdiscKind::FqCodel, handle, params.limit);
        // `tc` says how many flows the table has room for: it is made, and the
        // old one freed, with the qdisc unlocked.
        let table = TcbBox::new(crate::fq_codel::FqCodelQueue::new(params));
        let old = self.qdisc.lock().fq.replace(table);
        let stale = old.map(|mut fq| fq.take_all()).unwrap_or_default();
        if !stale.is_empty() {
            let bytes: u64 = stale.iter().map(|d| u64::from(d.pkt_len)).sum();
            self.qlen.fetch_sub(stale.len() as u32, Ordering::SeqCst);
            self.backlog.fetch_sub(bytes, Ordering::Relaxed);
            self.qdisc_drops
                .fetch_add(stale.len() as u64, Ordering::Relaxed);
            for d in stale {
                match dev {
                    Some(dev) => dev.tx_return(d.frame),
                    None => drop(d),
                }
            }
        }
    }

    /// [`Self::qdisc_graft`] for `fq`: allocate the flow table
    /// (`fq_init`) with `params` and graft it.
    pub(crate) fn qdisc_graft_fq(
        &self,
        dev: Option<&crate::iface::NetIfaceSnapshot>,
        handle: u32,
        params: crate::fq::FqParams,
    ) {
        self.qdisc_graft(dev, QdiscKind::Fq, handle, params.limit);
        // `tc` says how many flows the table has room for: it is made, and the
        // old one freed, with the qdisc unlocked.
        let table = TcbBox::new(crate::fq::FqQueue::new(params));
        let old = self.qdisc.lock().fq_pacing.replace(table);
        let stale = old.map(|mut fq| fq.take_all()).unwrap_or_default();
        if !stale.is_empty() {
            let bytes: u64 = stale.iter().map(|d| u64::from(d.pkt_len)).sum();
            self.qlen.fetch_sub(stale.len() as u32, Ordering::SeqCst);
            self.backlog.fetch_sub(bytes, Ordering::Relaxed);
            self.qdisc_drops
                .fetch_add(stale.len() as u64, Ordering::Relaxed);
            for d in stale {
                match dev {
                    Some(dev) => dev.tx_return(d.frame),
                    None => drop(d),
                }
            }
        }
    }

    /// `attach_default_qdiscs` for one queue (`net/sched/sch_generic.c`):
    /// graft the `net/core/default_qdisc` sysctl's qdisc at handle 0 —
    /// `fq_codel` with Linux `fq_codel_init` defaults (its flow table
    /// allocated here, at graft, never at boot), `pfifo` limited to the
    /// device's `tx_queue_len` (`__fifo_init`), or `pfifo_fast`. A queue
    /// already carrying that kind at handle 0 keeps it (counters and
    /// queued frames survive a carrier flap, as `transition_one_qdisc`
    /// restores the same qdisc); a `tc`-grafted qdisc (handle != 0) is
    /// never replaced here.
    pub(crate) fn qdisc_graft_default(
        &self,
        dev: Option<&crate::iface::NetIfaceSnapshot>,
        tx_queue_len: u32,
    ) {
        self.qdisc_attach_default(dev, tx_queue_len, false);
    }

    /// [`Self::qdisc_graft_default`] for the `tc` root-delete / `mq`
    /// replace paths, where `attach_default_qdiscs` replaces whatever
    /// root graft was there (handle and parameters reset to defaults).
    pub(crate) fn qdisc_graft_default_force(
        &self,
        dev: Option<&crate::iface::NetIfaceSnapshot>,
        tx_queue_len: u32,
    ) {
        self.qdisc_attach_default(dev, tx_queue_len, true);
    }

    fn qdisc_attach_default(
        &self,
        dev: Option<&crate::iface::NetIfaceSnapshot>,
        tx_queue_len: u32,
        force: bool,
    ) {
        if !force && self.qdisc_handle() != 0 {
            return;
        }
        let kind =
            QdiscKind::from_u8(narf_lib::sysctl::core::DEFAULT_QDISC.load(Ordering::Relaxed) as u8);
        if !force && self.qdisc_kind() == kind {
            // `pfifo`'s limit follows the device's current tx_queue_len.
            if matches!(kind, QdiscKind::Pfifo | QdiscKind::PfifoHeadDrop) {
                self.fifo_init(dev, kind, tx_queue_len);
            }
            return;
        }
        match kind {
            QdiscKind::FqCodel => {
                self.qdisc_graft_fq_codel(dev, 0, crate::fq_codel::FqCodelParams::default())
            }
            QdiscKind::Fq => self.qdisc_graft_fq(dev, 0, crate::fq::FqParams::default()),
            QdiscKind::Pfifo | QdiscKind::PfifoHeadDrop => {
                self.qdisc_graft(dev, kind, 0, tx_queue_len)
            }
            // `__fifo_init` for `bfifo`: `tx_queue_len * psched_mtu(dev)`.
            QdiscKind::Bfifo => {
                let psched_mtu = dev.map_or(1514, psched_mtu);
                self.qdisc_graft(dev, kind, 0, tx_queue_len.saturating_mul(psched_mtu))
            }
            _ => self.qdisc_graft(dev, QdiscKind::PfifoFast, 0, 0),
        }
    }

    /// `fifo_init` as the `sch_fifo` kinds' `change`: a new `limit`.
    pub(crate) fn qdisc_set_limit(&self, dev: &crate::iface::NetIfaceSnapshot, limit: u32) {
        self.fifo_init(Some(dev), self.qdisc_kind(), limit);
    }

    /// `__fifo_init`: the limit, and `TCQ_F_CAN_BYPASS` when it admits one
    /// frame: a full-sized one for `bfifo`, any for the other kinds.
    fn fifo_init(&self, dev: Option<&crate::iface::NetIfaceSnapshot>, kind: QdiscKind, limit: u32) {
        let one_frame = match kind {
            QdiscKind::Bfifo => dev.map_or(1514, psched_mtu),
            _ => 1,
        };
        self.fifo_limit.store(limit, Ordering::SeqCst);
        self.fifo_can_bypass
            .store(limit >= one_frame, Ordering::SeqCst);
    }

    /// `TCQ_F_CAN_BYPASS` of a `sch_fifo` kind.
    pub(crate) fn fifo_can_bypass(&self) -> bool {
        self.fifo_can_bypass.load(Ordering::SeqCst)
    }

    /// `dev_requeue_skb`: a frame the driver refused goes back ahead of the
    /// bands (`q->gso_skb`, at its head) and a run is owed
    /// (`__QDISC_STATE_MISSED`, `TCQ_F_NOLOCK`'s `__netif_schedule`):
    /// `qdisc_run_end` schedules the qdisc on this CPU's output queue.
    pub(crate) fn qdisc_requeue(
        &self,
        dev: &crate::iface::NetIfaceSnapshot,
        queue: u16,
        skb: QdiscSkb,
    ) {
        let len = u64::from(skb.pkt_len);
        {
            let mut state = self.qdisc.lock();
            Self::note_dev(&mut state, dev, queue);
            state.requeued.push_front(skb);
        }
        self.qlen.fetch_add(1, Ordering::SeqCst);
        self.backlog.fetch_add(len, Ordering::Relaxed);
        self.qdisc_requeues.fetch_add(1, Ordering::Relaxed);
        self.wake_pending.store(true, Ordering::SeqCst);
        self.qdisc_missed.store(true, Ordering::SeqCst);
    }

    /// [`Self::qdisc_requeue`] for what is left of a dequeued list: the
    /// frames go back at the head in their order ("appending them would let
    /// the ones still parked overtake them").
    fn qdisc_requeue_list(&self, mut list: TcbDeque<QdiscSkb>) {
        let n = list.len();
        if n != 0 {
            let bytes: u64 = list.iter().map(|s| u64::from(s.pkt_len)).sum();
            self.backlog.fetch_add(bytes, Ordering::Relaxed);
            let mut state = self.qdisc.lock();
            while let Some(skb) = list.pop_back() {
                state.requeued.push_front(skb);
            }
            drop(state);
            self.qlen.fetch_add(n as u32, Ordering::SeqCst);
            self.qdisc_requeues.fetch_add(n as u64, Ordering::Relaxed);
        }
        self.wake_pending.store(true, Ordering::SeqCst);
        self.qdisc_missed.store(true, Ordering::SeqCst);
    }

    /// `qdisc_reset` (with `dev_reset_queue`'s clearing of `MISSED` and
    /// `DRAINING`): every waiting frame is dropped; pool buffers go back to
    /// the pools they came from when the device is still there.
    fn qdisc_purge(&self, dev: Option<&crate::iface::NetIfaceSnapshot>) {
        self.qdisc_missed.store(false, Ordering::SeqCst);
        self.qdisc_draining.store(false, Ordering::SeqCst);
        let frames = self.qdisc.lock().take_all();
        if frames.is_empty() {
            return;
        }
        self.backlog.store(0, Ordering::Relaxed);
        self.qlen.fetch_sub(frames.len() as u32, Ordering::SeqCst);
        self.qdisc_drops
            .fetch_add(frames.len() as u64, Ordering::Relaxed);
        for skb in frames {
            match dev {
                Some(dev) => dev.tx_return(skb.frame),
                None => drop(skb),
            }
        }
    }

    /// `qdisc_maybe_clear_missed`: a run that found the queue stopped owes
    /// nothing (the driver's wake runs the qdisc), unless the queue woke
    /// meanwhile; a still-stopped queue is marked draining, so senders
    /// queue behind it instead of bypassing.
    pub(crate) fn qdisc_maybe_clear_missed(&self) {
        self.qdisc_missed.store(false, Ordering::SeqCst);
        if !self.xmit_stopped() {
            self.qdisc_missed.store(true, Ordering::SeqCst);
        } else {
            self.qdisc_draining.store(true, Ordering::SeqCst);
        }
    }

    /// `nolock_qdisc_is_empty`: no run owed and nothing draining. NARF also
    /// reads `qlen`, closing the window between another sender's enqueue
    /// and its run that Linux's re-test in `__dev_xmit_skb` narrows.
    pub(crate) fn nolock_qdisc_is_empty(&self) -> bool {
        !self.qdisc_missed.load(Ordering::SeqCst)
            && !self.qdisc_draining.load(Ordering::SeqCst)
            && self.qdisc_len() == 0
    }

    /// `qdisc_run_begin` of a `TCQ_F_NOLOCK` qdisc: take the run, or mark
    /// it owed (`MISSED`) and try once more, so that either this caller
    /// runs or the runner sees `MISSED` in `qdisc_run_end`.
    pub(crate) fn qdisc_run_begin(&self) -> bool {
        if !self.qdisc_running.swap(true, Ordering::SeqCst) {
            return true;
        }
        if self.qdisc_missed.swap(true, Ordering::SeqCst) {
            return false;
        }
        !self.qdisc_running.swap(true, Ordering::SeqCst)
    }

    /// `qdisc_run_end`: release the run; a run owed meanwhile is scheduled
    /// (`__netif_schedule`).
    pub(crate) fn qdisc_run_end(&self) {
        self.qdisc_running.store(false, Ordering::SeqCst);
        core::sync::atomic::fence(Ordering::SeqCst);
        if self.qdisc_missed.load(Ordering::SeqCst) {
            self.netif_schedule();
        }
    }

    /// `__netif_schedule`: put the qdisc on this CPU's output queue and
    /// raise `NET_TX_SOFTIRQ` ([`net_tx_action`]), once until it runs
    /// (`__QDISC_STATE_SCHED`). A deactivated qdisc (`noop_qdisc`) is not
    /// scheduled.
    pub fn netif_schedule(&self) {
        if !self.is_active() || self.qdisc_sched.swap(true, Ordering::SeqCst) {
            return;
        }
        let Some(me) = self.me.upgrade() else {
            self.qdisc_sched.store(false, Ordering::SeqCst);
            return;
        };
        let cpu = narf_lib::percpu::current_cpu().min(MAX_CPUS - 1);
        OUTPUT_QUEUES[cpu].list.lock().push(me);
        raise_net_tx_softirq(cpu);
    }

    /// Whether the qdisc is listed for [`net_tx_action`]
    /// (`__QDISC_STATE_SCHED`).
    pub fn qdisc_scheduled(&self) -> bool {
        self.qdisc_sched.load(Ordering::SeqCst)
    }

    /// `qdisc_run` → `qdisc_run_begin`, `__qdisc_run`, `qdisc_run_end`:
    /// hand the qdisc's frames to the driver while the queue runs. A run
    /// that could not finish is rescheduled (`MISSED`). A device that went
    /// away, or no longer uses this queue, has the qdisc reset.
    pub(crate) fn qdisc_run(&self) {
        self.qdisc_run_with(None);
    }

    /// [`Self::qdisc_run`] from a sender that holds the device's snapshot
    /// (no registry lookup).
    pub(crate) fn qdisc_run_on(&self, dev: &crate::iface::NetIfaceSnapshot) {
        self.qdisc_run_with(Some(dev));
    }

    fn qdisc_run_with(&self, dev: Option<&crate::iface::NetIfaceSnapshot>) {
        if self.qdisc_run_begin() {
            self.qdisc_run_locked(dev);
            self.qdisc_run_end();
        }
    }

    /// `__qdisc_run`, between `qdisc_run_begin` and `qdisc_run_end`:
    /// `qdisc_restart` while it sends, at most `dev_tx_weight` frames; a
    /// spent quota leaves the rest to [`net_tx_action`]
    /// (`set_bit(__QDISC_STATE_MISSED)`).
    pub(crate) fn qdisc_run_locked(&self, held: Option<&crate::iface::NetIfaceSnapshot>) {
        if self.qdisc_len() == 0 {
            // `pfifo_fast_dequeue` on empty bands: nothing is owed.
            self.qdisc_missed.store(false, Ordering::SeqCst);
            self.qdisc_draining.store(false, Ordering::SeqCst);
            return;
        }
        let Some(dev) = self.qdisc.lock().dev.clone() else {
            return;
        };
        let looked_up;
        let snap = match held {
            Some(s) if s.net_ns_id == dev.net_ns_id && s.name.as_str() == dev.name.as_str() => {
                Some(s)
            }
            _ => {
                looked_up = dev.lookup();
                looked_up.as_deref()
            }
        };
        let driver = snap.and_then(|s| s.tx_backpressure().cloned());
        let current = driver
            .as_ref()
            .and_then(|d| d.tx_queue(dev.queue))
            .is_some_and(|q| core::ptr::eq(TcbArc::as_ptr(&q), self));
        let (Some(snap), Some(driver), true) = (snap, driver, current) else {
            self.qdisc_purge(snap);
            return;
        };
        // `int quota = READ_ONCE(net_hotdata.dev_tx_weight)`.
        let mut quota = i64::from(DEV_TX_WEIGHT.load(Ordering::Relaxed) as i32);
        loop {
            let mut packets = 0u32;
            if !self.qdisc_restart(snap, &*driver, dev.queue, &mut packets, quota) {
                return;
            }
            quota -= i64::from(packets);
            if quota <= 0 {
                self.qdisc_missed.store(true, Ordering::SeqCst);
                return;
            }
        }
    }

    /// `qdisc_restart`: `dequeue_skb`, then `sch_direct_xmit`. False when
    /// nothing more should be sent now: the qdisc is empty, the queue
    /// stopped, or the driver refused a frame as busy.
    fn qdisc_restart(
        &self,
        snap: &crate::iface::NetIfaceSnapshot,
        driver: &dyn TxBackpressure,
        queue: u16,
        packets: &mut u32,
        budget: i64,
    ) -> bool {
        let Some((first, rest)) = self.dequeue_skb(packets, budget) else {
            return false;
        };
        self.sch_direct_xmit(snap, driver, queue, first, rest)
    }

    /// `dequeue_skb`: a requeued frame first if the queue runs; otherwise,
    /// unless the queue is stopped (`TCQ_F_ONETXQUEUE`), the next band frame
    /// and, while the byte budget lasts (`try_bulk_dequeue_skb` with
    /// `qdisc_avail_bulklimit`), up to `budget` more. A stopped queue yields
    /// nothing (`qdisc_maybe_clear_missed`).
    fn dequeue_skb(
        &self,
        packets: &mut u32,
        budget: i64,
    ) -> Option<(QdiscSkb, TcbDeque<QdiscSkb>)> {
        *packets = 1;
        let mut state = self.qdisc.lock();
        if !state.requeued.is_empty() {
            if self.xmit_stopped() {
                drop(state);
                self.qdisc_maybe_clear_missed();
                return None;
            }
            let skb = state.requeued.pop_front()?;
            drop(state);
            self.qlen.fetch_sub(1, Ordering::SeqCst);
            self.backlog
                .fetch_sub(u64::from(skb.pkt_len), Ordering::Relaxed);
            return Some((skb, TcbDeque::new()));
        }
        if self.xmit_stopped() {
            drop(state);
            self.qdisc_maybe_clear_missed();
            return None;
        }
        let first = self.qdisc_dequeue_one(&mut state)?;
        let mut rest = TcbDeque::new();
        let mut bytelimit = i64::from(self.qdisc_avail_bulklimit()) - i64::from(first.frame.len());
        let mut cnt = 0i64;
        while bytelimit > 0 {
            let Some(next) = self.qdisc_dequeue_one(&mut state) else {
                break;
            };
            bytelimit -= i64::from(next.frame.len());
            rest.push_back(next);
            cnt += 1;
            if cnt >= budget {
                break;
            }
        }
        *packets += cnt as u32;
        Some((first, rest))
    }

    /// One frame from the attached qdisc (`pfifo_fast_dequeue` /
    /// `fq_codel_dequeue`), with `qlen`/`backlog`/bstats accounted.
    /// CoDel-dropped frames are counted in `qstats.drops` and freed
    /// (their pool buffers are not recycled on this path).
    fn qdisc_dequeue_one(&self, state: &mut QdiscState) -> Option<QdiscSkb> {
        if self.qdisc_kind() == QdiscKind::FqCodel {
            let now_ms = narf_scheduler::narf_time::monotonic_ns() / 1_000_000;
            let fq = state.fq.as_mut()?;
            let out = fq.dequeue(now_ms, &mut |skb: &mut QdiscSkb| {
                crate::fq_codel::ecn_mark_ce(skb.frame.payload_mut())
            });
            if !out.dropped.is_empty() {
                let bytes: u64 = out.dropped.iter().map(|d| u64::from(d.pkt_len)).sum();
                self.qlen
                    .fetch_sub(out.dropped.len() as u32, Ordering::SeqCst);
                self.backlog.fetch_sub(bytes, Ordering::Relaxed);
                self.qdisc_drops
                    .fetch_add(out.dropped.len() as u64, Ordering::Relaxed);
                drop(out.dropped);
            }
            let skb = out.pkt?;
            self.qlen.fetch_sub(1, Ordering::SeqCst);
            self.backlog
                .fetch_sub(u64::from(skb.pkt_len), Ordering::Relaxed);
            self.bstats_update(skb.pkt_len, skb.pkt_segs);
            return Some(skb);
        }
        if self.qdisc_kind() == QdiscKind::Fq {
            let now_ns = narf_scheduler::narf_time::monotonic_ns();
            let fq = state.fq_pacing.as_mut()?;
            let slack_ns = fq.params().timer_slack_ns;
            let out = fq.dequeue(now_ns);
            if let Some(edt_ns) = out.next_edt_ns {
                // `fq_dequeue` throttled: arm the watchdog for the
                // next EDT. Arming while holding the qdisc lock is
                // safe: the callback only schedules a run.
                self.watchdog_schedule(edt_ns, slack_ns);
                if out.pkt.is_none() {
                    self.qdisc_overlimits.fetch_add(1, Ordering::Relaxed);
                }
            }
            let skb = out.pkt?;
            self.qlen.fetch_sub(1, Ordering::SeqCst);
            self.backlog
                .fetch_sub(u64::from(skb.pkt_len), Ordering::Relaxed);
            self.bstats_update(skb.pkt_len, skb.pkt_segs);
            return Some(skb);
        }
        self.pfifo_fast_dequeue(state)
    }

    /// `pfifo_fast_dequeue`: band 0 first. Empty bands with a run owed or
    /// draining clear both and look once more.
    fn pfifo_fast_dequeue(&self, state: &mut QdiscState) -> Option<QdiscSkb> {
        let mut need_retry = true;
        loop {
            if let Some(skb) = state.band_dequeue() {
                self.qlen.fetch_sub(1, Ordering::SeqCst);
                // `qdisc_update_stats_at_dequeue`.
                self.backlog
                    .fetch_sub(u64::from(skb.pkt_len), Ordering::Relaxed);
                self.bstats_update(skb.pkt_len, skb.pkt_segs);
                return Some(skb);
            }
            if need_retry
                && (self.qdisc_missed.load(Ordering::SeqCst)
                    || self.qdisc_draining.load(Ordering::SeqCst))
            {
                self.qdisc_missed.store(false, Ordering::SeqCst);
                self.qdisc_draining.store(false, Ordering::SeqCst);
                need_retry = false;
                continue;
            }
            return None;
        }
    }

    /// `qdisc_avail_bulklimit`: the bytes BQL lets the queue take now
    /// (`dql_avail`); 0 for a queue without byte limits ("Non-BQL migrated
    /// drivers will return 0, too"), which dequeues one frame at a time.
    fn qdisc_avail_bulklimit(&self) -> i32 {
        self.dql.avail()
    }

    /// `sch_direct_xmit` → `dev_hard_start_xmit`: the frames go to the
    /// driver in order, each but the last with `xmit_more`; a stopped queue
    /// takes none (`qdisc_maybe_clear_missed`), and one that stops after a
    /// frame takes no more (`NETDEV_TX_BUSY`). What was not sent is
    /// requeued at the head (`dev_requeue_skb`) and the run ends.
    fn sch_direct_xmit(
        &self,
        snap: &crate::iface::NetIfaceSnapshot,
        driver: &dyn TxBackpressure,
        queue: u16,
        first: QdiscSkb,
        mut rest: TcbDeque<QdiscSkb>,
    ) -> bool {
        if self.xmit_stopped() {
            self.qdisc_maybe_clear_missed();
            rest.push_front(first);
            self.qdisc_requeue_list(rest);
            return false;
        }
        let mut skb = first;
        loop {
            skb.meta.more = !rest.is_empty();
            match snap.qdisc_xmit(driver, queue, skb) {
                QdiscXmit::Sent | QdiscXmit::Dropped => {}
                QdiscXmit::Busy(Some(skb)) => {
                    rest.push_front(skb);
                    self.qdisc_requeue_list(rest);
                    return false;
                }
                QdiscXmit::Busy(None) => {
                    self.qdisc_requeue_list(rest);
                    return false;
                }
            }
            let Some(next) = rest.pop_front() else {
                return true;
            };
            if self.is_stopped() {
                rest.push_front(next);
                self.qdisc_requeue_list(rest);
                return false;
            }
            skb = next;
        }
    }

    fn tsq_ready(&self, id: u32) {
        self.lists.lock().tsq.push(id);
        self.wake_pending.store(true, Ordering::SeqCst);
    }

    #[cfg(any(test, feature = "kernel-test"))]
    pub(crate) fn waiter_count(&self) -> usize {
        self.lists.lock().waiters.len()
    }
}

impl Drop for TxQueue {
    fn drop(&mut self) {
        // The watchdog callback dereferences this queue; it must not
        // be armed (or running) once the queue is freed.
        narf_scheduler::narf_time::hrtimer::hrtimer_cancel(&self.watchdog);
    }
}

/// `qdisc_watchdog` expiry (`fq`): schedule the qdisc run that
/// releases packets whose EDT has come due.
fn fq_watchdog_fn(
    timer: &narf_scheduler::narf_time::hrtimer::HrTimer,
) -> narf_scheduler::narf_time::hrtimer::HrtimerRestart {
    // SAFETY: `watchdog` is a field of the `Arc`-allocated `TxQueue`
    // and the timer is cancelled before that queue is freed
    // (graft-away, deactivate, drop), so stepping back to the queue
    // is valid while the callback runs.
    let queue = unsafe {
        &*((timer as *const _ as *const u8).sub(core::mem::offset_of!(TxQueue, watchdog))
            as *const TxQueue)
    };
    if let Some(me) = queue.me.upgrade() {
        me.netif_schedule();
    }
    narf_scheduler::narf_time::hrtimer::HrtimerRestart::NoRestart
}

/// `net_hotdata.dev_tx_weight`: `weight_p` (64) × `dev_weight_tx_bias` (1),
/// the frames one `__qdisc_run` sends before it hands the qdisc to
/// [`net_tx_action`] (`proc_do_dev_weight` keeps it in step with
/// `net.core.dev_weight` and `net.core.dev_weight_tx_bias`).
pub static DEV_TX_WEIGHT: AtomicU32 = AtomicU32::new(64);

/// `weight_p`, `dev_weight_rx_bias`, `dev_weight_tx_bias`.
static DEV_WEIGHT: IrqSafeSpinLock<(u32, u32, u32)> = IrqSafeSpinLock::new((64, 1, 1));

/// `(weight_p, dev_weight_rx_bias, dev_weight_tx_bias)`
/// (`net.core.dev_weight`, `dev_weight_rx_bias`, `dev_weight_tx_bias`).
pub fn dev_weight() -> (u32, u32, u32) {
    *DEV_WEIGHT.lock()
}

/// `proc_do_dev_weight`: store the given values, then `dev_tx_weight =
/// weight_p * dev_weight_tx_bias` (C `int` arithmetic). NARF's backlog
/// polls with the NAPI budget, so `dev_rx_weight` is kept but not used.
pub fn set_dev_weight(weight: Option<u32>, rx_bias: Option<u32>, tx_bias: Option<u32>) {
    let mut w = DEV_WEIGHT.lock();
    if let Some(v) = weight {
        w.0 = v;
    }
    if let Some(v) = rx_bias {
        w.1 = v;
    }
    if let Some(v) = tx_bias {
        w.2 = v;
    }
    DEV_TX_WEIGHT.store(w.0.wrapping_mul(w.2), Ordering::Relaxed);
}

/// `softnet_data.output_queue` of one CPU and its `NET_TX_SOFTIRQ`: a work
/// on that CPU's high-priority workqueue pool. Raising is one queued work
/// (`raise_softirq_irqoff`); running it takes the whole list.
struct OutputQueue {
    list: IrqSafeSpinLock<TcbChunks<TcbArc<TxQueue>>>,
    work: WorkStruct,
}

static OUTPUT_QUEUES: [OutputQueue; MAX_CPUS] = [const {
    OutputQueue {
        list: IrqSafeSpinLock::new(TcbChunks::new()),
        // Built-in domain scoping (#4011 S4, census in
        // `docs/BUILTIN_DOMAIN_SCOPING.md`): `net_tx_action` runs in
        // DRIVER_0 ("net"). Audit: the path is qdisc dequeue (FRAME
        // heap frames) -> packet taps -> driver `try_xmit_requeue`.
        // No XDP/TC hook runs on this path (XDP is ingress; its
        // TX/redirect egress goes through `iface::send_on`, not this
        // work); the taps' eBPF socket filters nest the BPF domain
        // (`SkFilterProg::run` -> `bpf::domain::enter`), classic BPF
        // is a FRAME interpreter over the frame bytes, and a module
        // netdev's `try_xmit*` nests its module domain through
        // `call_in_module_context` (`modules::kabi_data`). Built-in
        // drivers are FRAME code posting to their own rings; nothing
        // here touches another domain's tagged heap or private slot,
        // and the softirq stand-in must not sleep.
        work: WorkStruct::new_in_domain(
            WorkFn::Sync(net_tx_action_work),
            narf_lib::id::DomainId::DRIVER_0,
        ),
    }
}; MAX_CPUS];

/// Tests run [`net_tx_action`] themselves (`__net_tx_action_for_test`).
static TX_ACTION_INLINE_FOR_TEST: AtomicBool = AtomicBool::new(false);

/// `raise_softirq_irqoff(NET_TX_SOFTIRQ)` on `cpu`.
fn raise_net_tx_softirq(cpu: usize) {
    if TX_ACTION_INLINE_FOR_TEST.load(Ordering::Acquire) {
        return;
    }
    // SAFETY: the work is a static; it is never moved or freed.
    let _ = unsafe {
        workqueue::queue_work_on(
            cpu,
            workqueue::system_highpri_wq(),
            &OUTPUT_QUEUES[cpu].work,
        )
    };
}

fn net_tx_action_work(r: WorkRef) {
    if let Some(cpu) = OUTPUT_QUEUES
        .iter()
        .position(|o| core::ptr::eq(&o.work, r.as_ptr()))
    {
        // Packet taps queue copies on sockets, and a software device hands the
        // frame back to the stack: it opens the window for shared memory.
        net_tx_action(cpu);
    }
}

/// `net_tx_action`'s output-queue half for `cpu`: every qdisc scheduled
/// there is taken off the list, its `__QDISC_STATE_SCHED` cleared, and run
/// (`qdisc_run`); a deactivated one is only unlisted. A qdisc that cannot
/// finish schedules itself again (`qdisc_run_end`).
pub fn net_tx_action(cpu: usize) {
    let _stack = crate::crossing::into_stack();
    let Some(out) = OUTPUT_QUEUES.get(cpu) else {
        return;
    };
    let head = core::mem::take(&mut *out.list.lock());
    for q in head {
        q.qdisc_sched.store(false, Ordering::SeqCst);
        if q.is_active() {
            q.qdisc_run();
        }
    }
}

/// Tests: `on` keeps `__netif_schedule` from raising the softirq; the test
/// runs [`__net_tx_action_for_test`] where the softirq would have run.
#[cfg(any(test, feature = "kernel-test"))]
pub fn __set_tx_action_inline_for_test(on: bool) {
    TX_ACTION_INLINE_FOR_TEST.store(on, Ordering::Release);
}

/// Tests: run every CPU's output queue now; how many qdiscs ran.
#[cfg(any(test, feature = "kernel-test"))]
pub fn __net_tx_action_for_test() -> usize {
    let mut ran = 0;
    for (cpu, queue) in OUTPUT_QUEUES.iter().enumerate().take(MAX_CPUS) {
        ran += queue.list.lock().len();
        net_tx_action(cpu);
    }
    ran
}

// ── link watch (`net/core/link_watch.c`, `sch_generic.c` `dev_activate` /
// `dev_deactivate`) for every device with a transmit-queue contract ──────

/// `netif_carrier_ok` as the link watch reads it: the carrier the driver
/// last reported, or on for a driver that never reported one (Linux's
/// `__LINK_STATE_NOCARRIER` starts clear; `netif_carrier_off` sets it).
fn carrier_ok(dev: &crate::iface::NetIfaceSnapshot) -> bool {
    dev.carrier || !dev.carrier_known
}

fn for_each_tx_queue(dev: &crate::iface::NetIfaceSnapshot, f: impl Fn(&TcbArc<TxQueue>)) {
    let Some(driver) = dev.tx_backpressure() else {
        return;
    };
    for q in 0..driver.tx_queue_count() {
        if let Some(txq) = driver.tx_queue(q) {
            f(&txq);
        }
    }
}

/// `dev_activate`: with carrier, every queue gets its qdisc back
/// (`transition_one_qdisc`); without, "Delay activation until next
/// carrier-on event".
pub fn dev_activate(dev: &crate::iface::NetIfaceSnapshot) {
    if !carrier_ok(dev) {
        return;
    }
    // `attach_default_qdiscs`: a queue with no `tc`-chosen qdisc takes
    // the `default_qdisc` sysctl's kind (handle 0); one already carrying
    // it, or a `tc` graft, is left as it is.
    for_each_tx_queue(dev, |q| {
        q.qdisc_graft_default(Some(dev), dev.tx_queue_len);
        q.activate();
    });
}

/// `dev_deactivate`: every queue's qdisc becomes `noop_qdisc`
/// (`dev_deactivate_queue`) and what waited in it is dropped
/// (`dev_reset_queue`), pool buffers back to their pools.
pub fn dev_deactivate(dev: &crate::iface::NetIfaceSnapshot) {
    for_each_tx_queue(dev, |q| {
        q.active.store(false, Ordering::SeqCst);
        q.qdisc_purge(Some(dev));
    });
}

/// `linkwatch_do_dev` for a carrier change: an up device (`IFF_UP`) is
/// activated with carrier and deactivated without. `iface::linkwatch` says when.
pub fn linkwatch_do_dev(dev: &crate::iface::NetIfaceSnapshot) {
    if !dev.link_up {
        return;
    }
    if carrier_ok(dev) {
        dev_activate(dev);
    } else {
        dev_deactivate(dev);
    }
}

/// A driver installed or replaced its transmit-queue contract: an up
/// device's new queues take the state the link watch gave the device.
pub fn linkwatch_attach(dev: &crate::iface::NetIfaceSnapshot) {
    let _stack = crate::crossing::into_stack();
    linkwatch_do_dev(dev);
}

// ── the device's root qdisc (`dev->qdisc`) and `tc` handles ────────────

/// What `dev->qdisc` is for a device with a transmit-queue contract.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RootQdisc {
    /// `mq` with this handle; each queue's qdisc is the leaf of class
    /// `<handle>:<queue + 1>`.
    Mq { handle: u32 },
    /// The queues' own qdisc (`dev_graft_qdisc` on every queue): a
    /// single-queue device's default, or one kind grafted at the root.
    Queues,
}

struct RootEntry {
    driver: TcbWeak<dyn TxBackpressure>,
    root: RootQdisc,
}

/// Root-qdisc records, one per transmit contract. Fixed storage,
/// never a heap buffer: `set_root_qdisc` runs on the `tc` /
/// link-watch path and `root_qdisc` on the DRIVER_0 TX action, so
/// a buffer first grown by either side would sit in that domain's
/// keyed slab for the other to fault on (the shared-allocation
/// sweep). Past the cap the record is dropped and the device
/// reads as its default root, as an unrecorded device does.
pub const MAX_ROOT_QDISCS: usize = 256;
static ROOTS: IrqSafeSpinLock<[Option<RootEntry>; MAX_ROOT_QDISCS]> =
    IrqSafeSpinLock::new([const { None }; MAX_ROOT_QDISCS]);

/// `dev->qdisc` of the device `driver` serves. `attach_default_qdiscs`
/// gives a multi-queue device `mq` (handle 0) and a single-queue one its
/// queue's qdisc.
pub fn root_qdisc(driver: &TcbArc<dyn TxBackpressure>) -> RootQdisc {
    ROOTS
        .lock()
        .iter()
        .flatten()
        .find(|e| core::ptr::addr_eq(e.driver.as_ptr(), TcbArc::as_ptr(driver)))
        .map(|e| e.root)
        .unwrap_or(if driver.tx_queue_count() > 1 {
            RootQdisc::Mq { handle: 0 }
        } else {
            RootQdisc::Queues
        })
}

/// Record `dev->qdisc` for `driver`'s device; entries of contracts that
/// went away are dropped.
pub(crate) fn set_root_qdisc(driver: &TcbArc<dyn TxBackpressure>, root: RootQdisc) {
    let mut roots = ROOTS.lock();
    for slot in roots.iter_mut() {
        if slot.as_ref().is_some_and(|e| e.driver.strong_count() == 0) {
            *slot = None;
        }
    }
    if let Some(e) = roots
        .iter_mut()
        .flatten()
        .find(|e| core::ptr::addr_eq(e.driver.as_ptr(), TcbArc::as_ptr(driver)))
    {
        e.root = root;
    } else if let Some(slot) = roots.iter_mut().find(|slot| slot.is_none()) {
        *slot = Some(RootEntry {
            driver: TcbArc::downgrade(driver),
            root,
        });
    }
}

/// `dev->qdisc->ops->id` (`IFLA_QDISC`).
pub fn root_qdisc_id(driver: &TcbArc<dyn TxBackpressure>) -> &'static str {
    match root_qdisc(driver) {
        RootQdisc::Mq { .. } => "mq",
        RootQdisc::Queues => driver
            .tx_queue(0)
            .map_or("noqueue", |q| q.qdisc_kind().id()),
    }
}

/// `dev_qdisc_change_tx_queue_len`: every `pfifo_fast` (the only kind with
/// `change_tx_queue_len`) resizes its bands to the device's new
/// `tx_queue_len`; frames past the new length are freed, the newest first
/// (`ptr_ring_resize`).
pub fn dev_qdisc_change_tx_queue_len(dev: &crate::iface::NetIfaceSnapshot) {
    let _stack = crate::crossing::into_stack();
    for_each_tx_queue(dev, |q| {
        if q.qdisc_kind() != QdiscKind::PfifoFast {
            return;
        }
        let mut freed = TcbChunks::new();
        {
            let mut state = q.qdisc.lock();
            for band in &mut state.bands {
                while band.len() > dev.tx_queue_len as usize {
                    if let Some(skb) = band.pop_back() {
                        freed.push(skb);
                    }
                }
            }
        }
        let bytes: u64 = freed.iter().map(|s| u64::from(s.pkt_len)).sum();
        q.qlen.fetch_sub(freed.len() as u32, Ordering::SeqCst);
        q.backlog.fetch_sub(bytes, Ordering::Relaxed);
        for skb in freed {
            dev.tx_return(skb.frame);
        }
    });
}

/// `qdisc_alloc_handle`'s cursor (`autohandle`), shared by every device.
static AUTOHANDLE: AtomicU32 = AtomicU32::new(0x8000_0000);

/// `qdisc_alloc_handle`: the first auto-handle major (`8000:`..`fffe:`)
/// after the last one handed out that `in_use` does not report, wrapping
/// once; `None` (`-ENOSPC`) when all are taken.
pub(crate) fn qdisc_alloc_handle(in_use: impl Fn(u32) -> bool) -> Option<u32> {
    const BASE: u32 = 0x8000;
    const END: u32 = 0xFFFE;
    const COUNT: u32 = END - BASE + 1;
    let auto = AUTOHANDLE.load(Ordering::SeqCst);
    let start = ((auto >> 16).wrapping_sub(BASE).wrapping_add(1)) % COUNT;
    for i in 0..COUNT {
        let handle = (((start + i) % COUNT) + BASE) << 16;
        if !in_use(handle) {
            AUTOHANDLE.store(handle, Ordering::SeqCst);
            return Some(handle);
        }
    }
    None
}

/// What `dev_hard_start_xmit` did with a frame from the qdisc.
// `Busy` carries the frame back by value for the requeue (no allocation on
// the busy path).
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub(crate) enum QdiscXmit {
    Sent,
    Dropped,
    /// `NETDEV_TX_BUSY`; the frame when the driver handed it back.
    Busy(Option<QdiscSkb>),
}

/// One connection's bytes in a device queue: Linux `sk->sk_wmem_alloc` as
/// TCP Small Queues uses it.
#[derive(Debug)]
pub struct TxAccount {
    id: u32,
    queue: TcbArc<TxQueue>,
    queued: AtomicU32,
    throttled: AtomicBool,
    waiting: AtomicBool,
}

impl TxAccount {
    pub fn new(id: u32, queue: TcbArc<TxQueue>) -> Arc<Self> {
        Arc::new(Self {
            id,
            queue,
            queued: AtomicU32::new(0),
            throttled: AtomicBool::new(false),
            waiting: AtomicBool::new(false),
        })
    }
    pub fn queue(&self) -> &TcbArc<TxQueue> {
        &self.queue
    }
    /// Bytes handed to the device and not yet completed.
    pub fn queued(&self) -> u32 {
        self.queued.load(Ordering::SeqCst)
    }
    /// Charge a frame to the connection. The charge travels inside the
    /// frame and is returned when the frame is destroyed, wherever that
    /// happens: completion, a refused post or a ring reset.
    pub fn charge(self: &Arc<Self>, bytes: u32) -> TxCharge {
        self.queued.fetch_add(bytes, Ordering::SeqCst);
        TxCharge {
            account: self.clone(),
            bytes,
        }
    }
    /// `tcp_small_queue_check`: true when the connection must wait for its
    /// own completions. The flag is set before the second read so that a
    /// completion racing with it either lowers the count seen here or finds
    /// the flag and schedules the wake.
    pub fn throttle(&self, limit: u32) -> bool {
        if self.queued() > limit {
            self.throttled.store(true, Ordering::SeqCst);
            if self.queued() > limit {
                return true;
            }
        }
        false
    }
    /// The wake pass is about to resume the connection.
    pub(crate) fn resumed(&self) {
        self.waiting.store(false, Ordering::SeqCst);
    }
}

/// A frame's share of its connection's device-queue bytes (`tcp_wfree`).
#[derive(Debug)]
pub struct TxCharge {
    account: Arc<TxAccount>,
    bytes: u32,
}

impl Drop for TxCharge {
    fn drop(&mut self) {
        let account = &self.account;
        account.queued.fetch_sub(self.bytes, Ordering::SeqCst);
        // Runs under the driver's queue lock: atomics, and the waiter-list
        // lock only for a connection that is actually throttled.
        if account.throttled.swap(false, Ordering::SeqCst) {
            account.queue.tsq_ready(account.id);
        }
    }
}

/// `tcp_small_queue_check`'s limit: the larger of two segments and about a
/// millisecond at the pacing `rate` (`sk_pacing_rate >> sk_pacing_shift`, shift
/// 10), capped by `tcp_limit_output_bytes`.
pub fn tsq_limit(segment: u32, rate: u64, cap: u32) -> u32 {
    (u64::from(segment) * 2).max(rate >> 10).min(u64::from(cap)) as u32
}

/// `tcp_update_pacing_rate`: the connection's pacing rate in bytes/s,
/// `percent` of `window / srtt` (`tcp_pacing_ss_ratio`, `tcp_pacing_ca_ratio`),
/// for `window` bytes in the segments of the congestion window,
/// unlimited (`u64::MAX`) before the first RTT sample, and never above
/// `max_pacing_rate` (`SO_MAX_PACING_RATE`, `sk_max_pacing_rate`).
/// This is the rate EDT stamps are spaced by for the AIMD algorithms;
/// BBR overrides it from its bottleneck-bandwidth model
/// (`CongestionControl::pacing_rate`).
pub fn pacing_rate(window: u64, percent: u32, srtt_us: u64, max_pacing_rate: u64) -> u64 {
    let rate = if srtt_us == 0 {
        u64::MAX
    } else {
        (window.saturating_mul(percent.into()) / 100).saturating_mul(1_000_000) / srtt_us
    };
    rate.min(max_pacing_rate)
}

/// Stamp one segment's EDT (`tcp_set_skb_tstamp` + the
/// `tcp_wstamp_ns` advance): the segment may leave at
/// `max(now, wstamp)`, and `wstamp` then advances by the segment's
/// transmission time at `rate`. An unlimited rate stamps `now` and
/// leaves no debt, so an idle or unpaced flow is never delayed.
/// Returns the EDT to carry in [`TxSkbInfo::edt_ns`].
pub fn edt_stamp(wstamp_ns: &mut u64, now_ns: u64, len: u32, rate: u64) -> u64 {
    if rate == u64::MAX || rate == 0 {
        *wstamp_ns = now_ns;
        return now_ns;
    }
    let edt = (*wstamp_ns).max(now_ns);
    let tx_ns = (u64::from(len) * 1_000_000_000).div_ceil(rate);
    *wstamp_ns = edt.saturating_add(tx_ns);
    edt
}

/// Counts of transmit conditions that should not last, for `ethtool -S`.
/// Written only when the condition occurs, never per healthy frame.
pub mod stats {
    use core::sync::atomic::AtomicU64;

    /// A connection was refused 64 more times in a row without sending.
    pub static REOFFER_STORMS: AtomicU64 = AtomicU64::new(0);
    /// A connection had waited another second for its queue.
    pub static LONG_WAITS: AtomicU64 = AtomicU64::new(0);
    /// A queue had been stopped for another second.
    pub static LONG_STOPS: AtomicU64 = AtomicU64::new(0);
    /// A frame was copied because its queue's zero-copy pool was empty.
    pub static POOL_EMPTY: AtomicU64 = AtomicU64::new(0);
    /// Buffers growth added to transmit pools that ran dry.
    pub static POOL_GROWN: AtomicU64 = AtomicU64::new(0);
}

// ── transmit pool growth ────────────────────────────────────────────────

/// Buffers one growth step adds to a transmit pool that ran dry, up to the
/// pool's cap.
pub const TX_POOL_GROW_STEP: usize = 8;

/// Pools waiting to grow, and the work that grows them. Fixed
/// storage, never a heap buffer: `tx_pool_grow` is called from
/// whichever domain found the pool dry and the grow work runs in
/// DRIVER_0, so a buffer grown by the caller would sit in its
/// keyed slab for the work to fault on — and the work's
/// `mem::take` would hand the next caller an empty buffer to grow
/// in DRIVER_0 for a syscall caller to fault on (the
/// shared-allocation sweep). Past the cap a pool simply does not
/// grow this round; the next dry frame re-queues it.
pub const MAX_POOL_GROW: usize = 256;
static POOL_GROW: IrqSafeSpinLock<[Option<TcbArc<narf_io::pool::DmaPool>>; MAX_POOL_GROW]> =
    IrqSafeSpinLock::new([const { None }; MAX_POOL_GROW]);
// Built-in domain scoping (#4011 S4): pool growth runs in DRIVER_0
// ("net") with the TX action it feeds. Audit: `prefill` allocates
// coherent DMA buffers in each pool's own declared domain and parks
// them on the pool free-list; it touches no other domain's tagged
// heap or private slot, runs no BPF/module callback, and the buffers
// it hands out are DMA memory the stack/driver already share.
static POOL_GROW_WORK: WorkStruct = WorkStruct::new_in_domain(
    WorkFn::Sync(tx_pool_grow_work),
    narf_lib::id::DomainId::DRIVER_0,
);

/// A zero-copy transmit pool had no buffer for a frame the stack wanted to
/// build in it: grow it by [`TX_POOL_GROW_STEP`] buffers, up to its cap,
/// from a `system_wq` work (allocation stays off the packet path; the
/// frame that found the pool empty is built in memory). Linux allocates
/// each skb as it is built; a pool that starts small and grows when the
/// traffic needs it is NARF's equivalent, without the up-front reservation
/// of a pool sized for the ring's worst case.
pub fn tx_pool_grow(pool: &TcbArc<narf_io::pool::DmaPool>) {
    {
        let mut list = POOL_GROW.lock();
        if list.iter().flatten().any(|p| TcbArc::ptr_eq(p, pool)) {
            return;
        }
        match list.iter_mut().find(|slot| slot.is_none()) {
            Some(slot) => *slot = Some(pool.clone()),
            None => return,
        }
    }
    if TX_ACTION_INLINE_FOR_TEST.load(Ordering::Acquire) {
        return;
    }
    // SAFETY: the work is a static; it is never moved or freed.
    let _ = unsafe { workqueue::queue_work(workqueue::system_wq(), &POOL_GROW_WORK) };
}

fn tx_pool_grow_work(_: WorkRef) {
    tx_pool_grow_run();
}

/// Grow every pool waiting; the buffers added.
pub fn tx_pool_grow_run() -> usize {
    let _stack = crate::crossing::into_stack();
    let pools = core::mem::replace(&mut *POOL_GROW.lock(), [const { None }; MAX_POOL_GROW]);
    let mut added = 0;
    for pool in pools.into_iter().flatten() {
        let n = pool.prefill(TX_POOL_GROW_STEP);
        stats::POOL_GROWN.fetch_add(n as u64, Ordering::Relaxed);
        added += n;
    }
    added
}

static LAST_REPORT: AtomicU64 = AtomicU64::new(0);

/// Whether a diagnostic line may be logged now: one per second for all of
/// the conditions in [`stats`] together. The counters carry the totals.
pub fn report_allowed() -> bool {
    let now = narf_scheduler::narf_time::now_cycles().max(1);
    let last = LAST_REPORT.load(Ordering::Relaxed);
    if last != 0
        && now.saturating_sub(last) < narf_scheduler::narf_time::ns_to_cycles(1_000_000_000)
    {
        return false;
    }
    LAST_REPORT
        .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
        .is_ok()
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};

    /// #4011 S4: the net family's work declares DRIVER_0 ("net");
    /// the pool enters that domain around each work function.
    fn txq_work_declares_net_domain() -> TestResult {
        kt_assert_eq!(
            OUTPUT_QUEUES[0].work.domain(),
            narf_lib::id::DomainId::DRIVER_0
        );
        kt_assert_eq!(POOL_GROW_WORK.domain(), narf_lib::id::DomainId::DRIVER_0);
        TestResult::Pass
    }
    kernel_test_in!("net/txq", txq_work_declares_net_domain);

    fn txq_reports_a_long_stop_once_per_interval() -> TestResult {
        const T: u64 = 1_000_000;
        let q = TxQueue::new(TxQueueGeometry {
            ring_len: 256,
            max_frame_descs: 20,
        });
        let before = narf_scheduler::narf_time::now_cycles();
        kt_assert_eq!(
            q.stopped_too_long(before + 10 * T, T),
            None,
            "running queue"
        );
        q.refused();
        let after = narf_scheduler::narf_time::now_cycles();
        kt_assert_eq!(q.stopped_too_long(after, T + (after - before)), None);
        kt_assert!(q
            .stopped_too_long(after + 2 * T, T)
            .is_some_and(|c| c >= 2 * T));
        kt_assert_eq!(
            q.stopped_too_long(after + 2 * T + 1, T),
            None,
            "reported twice"
        );
        kt_assert!(q.stopped_too_long(after + 4 * T, T).is_some());
        kt_assert_eq!(q.long_stops(), 2);
        q.completed(1, 0, 255);
        kt_assert_eq!(q.stopped_too_long(after + 9 * T, T), None, "woken queue");
        // A later stop is timed from when it happened.
        q.refused();
        kt_assert_eq!(q.waiters(), 0);
        TestResult::Pass
    }
    kernel_test_in!("net/txq", txq_reports_a_long_stop_once_per_interval);

    fn geometry(ring_len: u32, max_frame_descs: u32) -> TxQueueGeometry {
        TxQueueGeometry {
            ring_len,
            max_frame_descs,
        }
    }

    /// Thresholds come from the ring the device reports, for an I225-sized
    /// ring, a 100G-class ring and a ring too small for the usual margins.
    fn txq_thresholds_follow_ring_geometry() -> TestResult {
        kt_assert_eq!(TxQueue::new(geometry(256, 20)).thresholds(), (20, 40));
        kt_assert_eq!(TxQueue::new(geometry(8192, 45)).thresholds(), (45, 90));
        // Wake is bounded by an empty ring, or the queue could never wake.
        kt_assert_eq!(TxQueue::new(geometry(32, 20)).thresholds(), (20, 31));
        kt_assert_eq!(TxQueue::new(geometry(16, 20)).thresholds(), (15, 15));
        let q = TxQueue::new(geometry(16, 20));
        kt_assert!(q.fits_empty_ring(15) && !q.fits_empty_ring(16));
        TestResult::Pass
    }
    kernel_test_in!("net/txq", txq_thresholds_follow_ring_geometry);

    fn txq_stops_below_one_frame_and_wakes_once_per_batch() -> TestResult {
        let q = TxQueue::new(geometry(256, 20));
        q.sent(1500, || 20);
        kt_assert!(!q.is_stopped(), "stopped with a full frame of room");
        q.sent(1500, || 19);
        kt_assert!(q.is_stopped(), "not stopped below one frame of room");
        kt_assert_eq!(q.inflight_bytes(), 3000);
        // Below the wake threshold, or with nothing completed: stay stopped.
        q.completed(4, 1500, 39);
        q.completed(0, 0, 255);
        kt_assert!(q.is_stopped() && q.restarts() == 0);
        q.completed(8, 1500, 40);
        kt_assert!(!q.is_stopped() && q.restarts() == 1);
        // A second batch on a running queue is not another wake.
        q.completed(8, 0, 200);
        kt_assert_eq!(q.restarts(), 1);
        kt_assert_eq!(q.inflight_bytes(), 0);
        // A completion that lands between the stop and its re-check.
        let reads = core::sync::atomic::AtomicU32::new(0);
        q.sent(1500, || {
            if reads.fetch_add(1, Ordering::Relaxed) == 0 {
                5
            } else {
                200
            }
        });
        kt_assert!(!q.is_stopped(), "stop was not undone by the re-check");
        TestResult::Pass
    }
    kernel_test_in!(
        "net/txq",
        txq_stops_below_one_frame_and_wakes_once_per_batch
    );

    /// The waiter protocol: a connection listed while the queue is stopped is
    /// taken by the next wake; one that registers after the wake sees "not
    /// stopped" and is told to retry; a queue that stopped again keeps its
    /// waiters for the following wake.
    fn txq_waiters_survive_every_wake_interleaving() -> TestResult {
        let q = TxQueue::new(geometry(256, 20));
        // Ids that name no connection: the wake pass skips them.
        let a = TxAccount::new(0xfff0_0001, q.clone());
        let b = TxAccount::new(0xfff0_0002, q.clone());
        q.refused();
        kt_assert!(q.wait(&a), "a stopped queue told its waiter to retry");
        kt_assert!(q.wait(&a), "second refusal");
        kt_assert_eq!(q.waiter_count(), 1, "one connection listed twice");
        kt_assert_eq!(q.busy(), 1);
        // Wake between b's refusal and its registration.
        q.completed(1, 0, 255);
        kt_assert_eq!(q.run_wakeups(), 1);
        kt_assert!(!q.wait(&b), "a missed wake left the waiter asleep");
        // Woken, then stopped again before the pass runs: waiters are kept
        // for the next wake, not lost and not resumed into a full ring.
        q.refused();
        q.completed(1, 0, 255);
        q.refused();
        kt_assert_eq!(q.run_wakeups(), 0);
        kt_assert_eq!(q.waiter_count(), 1);
        q.completed(1, 0, 255);
        kt_assert_eq!(q.run_wakeups(), 1);
        kt_assert_eq!(q.waiter_count(), 0);
        // A reset releases whoever is waiting.
        q.refused();
        a.resumed();
        kt_assert!(q.wait(&a));
        q.reset();
        kt_assert!(!q.is_stopped());
        kt_assert_eq!(q.run_wakeups(), 1);
        TestResult::Pass
    }
    kernel_test_in!("net/txq", txq_waiters_survive_every_wake_interleaving);

    /// A driver that decides its own stops (`netif_tx_stop_queue` /
    /// `netif_tx_wake_queue`): `stop` counts neither a refusal nor a
    /// restart, `wake` restarts only a stopped queue, counts it once and
    /// hands the waiters to the wake pass; a waiter that registers after
    /// the wake is told to retry.
    fn txq_driver_stop_and_wake() -> TestResult {
        let q = TxQueue::new(geometry(512, 33));
        let a = TxAccount::new(0xfff0_0004, q.clone());
        let b = TxAccount::new(0xfff0_0005, q.clone());
        kt_assert!(!q.wake(), "a running queue reported a wake");
        kt_assert_eq!(q.restarts(), 0);
        kt_assert_eq!(q.run_wakeups(), 0, "a no-op wake scheduled the pass");
        q.stop();
        q.stop();
        kt_assert!(q.is_stopped());
        kt_assert_eq!(q.busy(), 0, "a driver stop counted as a refusal");
        kt_assert!(q.wait(&a), "stopped queue told its waiter to retry");
        kt_assert!(q.wake(), "a stopped queue's wake not reported");
        kt_assert!(!q.is_stopped());
        kt_assert_eq!(q.restarts(), 1);
        kt_assert!(!q.wake(), "second wake counted");
        kt_assert_eq!(q.restarts(), 1);
        kt_assert!(!q.wait(&b), "a waiter after the wake was parked");
        kt_assert_eq!(q.run_wakeups(), 2);
        kt_assert_eq!(q.waiter_count(), 0);
        // Byte accounting is untouched by stop/wake.
        kt_assert_eq!(q.inflight_bytes(), 0);
        TestResult::Pass
    }
    kernel_test_in!("net/txq", txq_driver_stop_and_wake);

    fn tsq_charge_returns_on_drop_and_wakes_only_the_throttled() -> TestResult {
        let q = TxQueue::new(geometry(256, 20));
        let account = TxAccount::new(0xfff0_0003, q.clone());
        let first = account.charge(60_000);
        let second = account.charge(60_000);
        kt_assert_eq!(account.queued(), 120_000);
        kt_assert!(!account.throttle(120_000), "throttled at the limit");
        // Not throttled: a completion costs no list work and no wake.
        drop(first);
        kt_assert_eq!(account.queued(), 60_000);
        kt_assert_eq!(q.run_wakeups(), 0);
        let third = account.charge(60_000);
        kt_assert!(account.throttle(100_000), "not throttled over the limit");
        drop(second);
        kt_assert_eq!(q.run_wakeups(), 1, "completion did not schedule the wake");
        // One wake per throttle episode.
        drop(third);
        kt_assert_eq!(q.run_wakeups(), 0);
        kt_assert_eq!(account.queued(), 0);
        TestResult::Pass
    }
    kernel_test_in!(
        "net/txq",
        tsq_charge_returns_on_drop_and_wakes_only_the_throttled
    );

    /// Linux's rule scales with the connection's rate, not with a link speed
    /// baked in: 1 ms at 1, 25 and 100 Gbit/s, two segments as the floor,
    /// `tcp_limit_output_bytes` as the ceiling.
    fn tsq_limit_follows_linux_rule() -> TestResult {
        const CAP: u32 = 4 << 20;
        let rate = |cwnd, percent, srtt_us| pacing_rate(cwnd, percent, srtt_us, u64::MAX);
        // No RTT sample: unlimited pacing rate, so the cap.
        kt_assert_eq!(tsq_limit(65_536, rate(14_600, 200, 0), CAP), CAP);
        // Slow start, cwnd 1 MiB, srtt 10 ms: 200% of 104.8 MB/s >> 10.
        let expected = 1_048_576u64 * 2 * 1_000_000 / 10_000;
        kt_assert_eq!(
            tsq_limit(1448, rate(1 << 20, 200, 10_000), CAP),
            (expected >> 10) as u32
        );
        // A slow flow is still allowed two segments.
        kt_assert_eq!(tsq_limit(65_536, rate(14_600, 120, 200_000), CAP), 131_072);
        // A 100 Gbit/s flow (cwnd 125 MB at 10 ms) hits the cap, not a
        // figure sized for a slower link.
        kt_assert_eq!(tsq_limit(65_536, rate(125_000_000, 120, 10_000), CAP), CAP);
        // About 1 ms of a 25 Gbit/s flow: 3.125 MB/ms * 1.2 * 1000/1024.
        let limit = tsq_limit(65_536, rate(31_250_000, 120, 10_000), 64 << 20);
        kt_assert!((3_500_000..3_800_000).contains(&limit));
        TestResult::Pass
    }
    kernel_test_in!("net/txq", tsq_limit_follows_linux_rule);

    /// `tcp_update_pacing_rate` + EDT stamping: the rate is a percentage
    /// of cwnd/srtt, `SO_MAX_PACING_RATE` caps it, no RTT sample is unlimited, and
    /// consecutive stamps are spaced by len/rate from the first.
    fn pacing_rate_and_edt_stamp_follow_linux() -> TestResult {
        // cwnd 146000, srtt 10 ms: 14.6 MB/s.
        kt_assert_eq!(pacing_rate(146_000, 200, 10_000, u64::MAX), 29_200_000);
        kt_assert_eq!(pacing_rate(146_000, 120, 10_000, u64::MAX), 17_520_000);
        kt_assert_eq!(pacing_rate(146_000, 200, 10_000, 1_000_000), 1_000_000);
        kt_assert_eq!(pacing_rate(146_000, 200, 0, u64::MAX), u64::MAX);
        // 1500 bytes at 1.5 MB/s is 1 ms of transmission time.
        let mut wstamp = 0;
        kt_assert_eq!(edt_stamp(&mut wstamp, 5_000, 1_500, 1_500_000), 5_000);
        kt_assert_eq!(edt_stamp(&mut wstamp, 5_100, 1_500, 1_500_000), 1_005_000);
        kt_assert_eq!(edt_stamp(&mut wstamp, 5_200, 1_500, 1_500_000), 2_005_000);
        // After an idle gap the stamp is now again, no debt carried.
        kt_assert_eq!(
            edt_stamp(&mut wstamp, 10_000_000, 1_500, 1_500_000),
            10_000_000
        );
        // Unlimited: always now.
        kt_assert_eq!(edt_stamp(&mut wstamp, 42, 65_536, u64::MAX), 42);
        TestResult::Pass
    }
    kernel_test_in!("net/txq", pacing_rate_and_edt_stamp_follow_linux);
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "txq_qdisc_tests.rs"]
mod qdisc_tests;
