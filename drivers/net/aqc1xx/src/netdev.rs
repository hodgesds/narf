// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.
// Modified 2026-12-26: requester-scoped DMA and CPU/device address separation.

//! The network-device surface — Linux `atlantic/aq_main.c` (the
//! `ndo_*` ops) over NARF's `narf_net` interface registry.
//!
//! [`AqNdev`] is the part of `struct net_device` the stack and the
//! datapath share (name, carrier, running, TX queue state, the IPC frame
//! rings, `ndev->stats`); [`AqNdevCfg`] is the part the driver programs
//! (addresses, MTU, features, rx-mode flags and address lists, TC
//! queues) and lives under the NIC lock. [`AqNetIf`] is the registry
//! adapter (`narf_net::Interface`, `HwNic`, `DeviceControl`).
//!
//! NARF maps Linux's ndo surface as follows: `register_netdev` →
//! `publish_netdev_with_context` + registry registration + device
//! control + the admin open/stop target; the interface registers down
//! and `ndo_open` / `ndo_stop` (`aq_ndev_open` / `aq_ndev_close`) run on
//! admin up / down ([`AqAdminTarget`]); `ndo_start_xmit` is the kernel
//! stack's copy send hook, its owned-frame send hook, the transmit-queue
//! contract's `try_xmit` (`narf_net::txq::TxBackpressure`, one
//! `TxQueue` per `netdev_queue`) and the IPC TX ring's pump;
//! `ndo_set_rx_mode` /
//! `ndo_set_mac_address` / `ndo_change_mtu` arrive through
//! `DeviceControl::configure`.

#![allow(dead_code)]

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

use narf_driver_runtime::{DomainId, Lock as IrqSafeSpinLock};
use narf_ipc::{channel, Consumer, Producer};
use narf_lib::sync::OnceLock;
use narf_net::txq::{TxQueue, TxQueueGeometry, TxRefusal};
use narf_net::{Frame, TxMeta, RX_RING_N, TX_RING_N};

// The kernel services, through the OS facade (`crate::os`).
use crate::os::{
    narf_driver_runtime, narf_interrupts, narf_io, narf_ipc, narf_lib, narf_net, narf_scheduler,
};

use crate::hw::{
    netif_f, AqResult, AqStats, NicError, AQ_CFG_RX_FRAME_MAX, AQ_CFG_SKB_FRAGS_MAX,
    AQ_CFG_TXDS_DEF, AQ_HW_QUEUES, AQ_NIC_PTP_DPATH_UP, ETH_FCS_LEN, ETH_HLEN, IFF_ALLMULTI,
    IFF_PROMISC,
};
use crate::nic::{AqNic, AqSkb, CarrierEvent};
use crate::os::narf_lib::tcb_arena::TcbArc;
use crate::os::narf_lib::tcb_arena::TcbWeak;
use crate::ring::AqRxFrame;

/// `NETIF_MSG_DRV` / `NETIF_MSG_LINK`.
pub const NETIF_MSG_DRV: u32 = 0x0001;
pub const NETIF_MSG_LINK: u32 = 0x0004;

/// One TX queue's zero-copy pool: its buffer size and the pool.
type TxPoolSlot = (u32, TcbArc<narf_io::pool::DmaPool>);

/// The `net_device` fields the driver programs.
#[derive(Clone, Debug, Default)]
pub struct AqNdevCfg {
    pub dev_addr: [u8; 6],
    pub perm_addr: [u8; 6],
    pub mtu: u32,
    pub max_mtu: u32,
    pub features: u64,
    pub hw_features: u64,
    pub vlan_features: u64,
    pub gso_partial_features: u64,
    pub priv_flags: u32,
    /// `IFF_*` rx-mode flags.
    pub flags: u32,
    /// `netdev_for_each_uc_addr`.
    pub uc: Vec<[u8; 6]>,
    /// `netdev_for_each_mc_addr`.
    pub mc: Vec<[u8; 6]>,
    pub num_tc: u8,
    pub real_num_tx_queues: u32,
    pub real_num_rx_queues: u32,
    /// `netdev_set_tc_queue(tc, count, offset)`.
    pub tc_queue: [(u16, u16); 8],
    /// `xdp_features` (`NETDEV_XDP_ACT_*`, `aq_nic_ndev_init`).
    pub xdp_features: u64,
}

/// `ndev->stats` (`aq_nic_update_ndev_stats`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct AqNdevStats {
    pub rx_packets: u64,
    pub rx_bytes: u64,
    pub rx_errors: u64,
    pub rx_dropped: u64,
    pub tx_packets: u64,
    pub tx_bytes: u64,
    pub tx_errors: u64,
    pub multicast: u64,
}

/// The shared part of `struct net_device`.
pub struct AqNdev {
    /// The published `eth%d` name (shared with `AqNicInner::ifname`, so
    /// the messages under the NIC lock name the interface).
    pub ifname: Arc<crate::publish::IfName>,
    /// `netif_carrier_ok`; the lock also serialises publication.
    carrier: IrqSafeSpinLock<bool>,
    /// `netif_running`.
    running: AtomicBool,
    /// The device-wide TX gate `netif_tx_disable` / `netif_tx_*_all_queues`
    /// move (the core's `dev_deactivate` while carrier is off).
    tx_enabled: AtomicBool,
    /// The `AQ_HW_QUEUES_MAX` `netdev_queue`s (`alloc_etherdev_mq`): queue
    /// `q`'s `__QUEUE_STATE_DRV_XOFF` is `txq[q].is_stopped()`.
    txq: IrqSafeSpinLock<Vec<TcbArc<TxQueue>>>,
    /// Each `netdev_queue`'s zero-copy TX pool and the ring length it was
    /// sized for ([`aq_tx_pool_bufs`]), made when a registered device's
    /// queues start.
    tx_pools: IrqSafeSpinLock<Vec<Option<TxPoolSlot>>>,
    /// `netif_device_present` (`netif_device_detach` clears it).
    present: AtomicBool,
    /// `reg_state == NETREG_REGISTERED`.
    registered: AtomicBool,
    /// The send-path cookie (index in the PCI controller table).
    pub cookie: AtomicUsize,
    /// The registry's RX ring (consumer half).
    pub rx_ipc_ring: IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>>,
    /// The registry's TX ring (producer half).
    pub tx_ipc_ring: IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>>,
    rx_mirror: IrqSafeSpinLock<Option<Producer<Frame, RX_RING_N>>>,
    tx_pump: IrqSafeSpinLock<Option<Consumer<Frame, TX_RING_N>>>,
    /// Each stack RX queue's own ring, made on first request
    /// (`narf_net::Interface::rx_queue_ring`).
    rx_queue_rings: [OnceLock<AqRxQueueRing>; AQ_HW_QUEUES],
    /// `ndev->stats`.
    pub stats: IrqSafeSpinLock<AqNdevStats>,
}

/// One stack RX queue's own frame ring: Linux's per-vector NAPI delivery
/// (each skb tagged by `skb_record_rx_queue`) as a NARF ring consumers can
/// take queue by queue.
pub(crate) struct AqRxQueueRing {
    prod: IrqSafeSpinLock<Option<Producer<Frame, RX_RING_N>>>,
    cons: IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>>,
    /// A consumer asked for this ring: the queue's frames go here and no
    /// longer to the interface's aggregate ring.
    attached: AtomicBool,
}

impl core::fmt::Debug for AqNdev {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AqNdev")
            .field("name", &self.ifname.get())
            .field("carrier", &*self.carrier.lock())
            .field("running", &self.running.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl AqNdev {
    /// `alloc_etherdev_mq`: carrier off, not running, the IPC rings.
    pub fn new() -> Self {
        let (rx_prod, rx_cons) = channel::<Frame, RX_RING_N>();
        let (tx_prod, tx_cons) = channel::<Frame, TX_RING_N>();
        Self {
            ifname: Arc::new(crate::publish::IfName::new()),
            carrier: IrqSafeSpinLock::new(false),
            running: AtomicBool::new(false),
            tx_enabled: AtomicBool::new(false),
            // `noop_qdisc` until the carrier comes up (`dev_activate`).
            txq: IrqSafeSpinLock::new(
                (0..AQ_HW_QUEUES)
                    .map(|_| {
                        let q = TxQueue::new(aq_txq_geometry(AQ_CFG_TXDS_DEF));
                        q.deactivate();
                        q
                    })
                    .collect(),
            ),
            tx_pools: IrqSafeSpinLock::new((0..AQ_HW_QUEUES).map(|_| None).collect()),
            present: AtomicBool::new(true),
            registered: AtomicBool::new(false),
            cookie: AtomicUsize::new(usize::MAX),
            rx_ipc_ring: IrqSafeSpinLock::new(Some(rx_cons)),
            tx_ipc_ring: IrqSafeSpinLock::new(Some(tx_prod)),
            rx_mirror: IrqSafeSpinLock::new(Some(rx_prod)),
            tx_pump: IrqSafeSpinLock::new(Some(tx_cons)),
            rx_queue_rings: [const { OnceLock::new() }; AQ_HW_QUEUES],
            stats: IrqSafeSpinLock::new(AqNdevStats::default()),
        }
    }

    /// Queue `q`'s own ring (consumer half), made on first request; the
    /// request attaches it.
    fn rx_queue_ring(
        &self,
        q: u16,
    ) -> Option<&IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>>> {
        let ring = self.rx_queue_rings.get(usize::from(q))?.get_or_init(|| {
            let (prod, cons) = channel::<Frame, RX_RING_N>();
            AqRxQueueRing {
                prod: IrqSafeSpinLock::new(Some(prod)),
                cons: IrqSafeSpinLock::new(Some(cons)),
                attached: AtomicBool::new(false),
            }
        });
        ring.attached.store(true, Ordering::Release);
        Some(&ring.cons)
    }

    /// Queue `q`'s ring when a consumer attached it.
    fn attached_queue_ring(&self, q: u16) -> Option<&AqRxQueueRing> {
        self.rx_queue_rings
            .get(usize::from(q))?
            .get()
            .filter(|r| r.attached.load(Ordering::Acquire))
    }
}

impl Default for AqNdev {
    fn default() -> Self {
        Self::new()
    }
}

impl AqNdev {
    /// `netdev_get_tx_queue(ndev, q)`.
    pub fn tx_queue(&self, q: u16) -> Option<TcbArc<TxQueue>> {
        self.txq.lock().get(usize::from(q)).cloned()
    }

    fn tx_queues(&self) -> Vec<TcbArc<TxQueue>> {
        self.txq.lock().clone()
    }

    /// Queue `q`'s zero-copy TX pool.
    pub(crate) fn tx_pool(&self, q: u16) -> Option<TcbArc<narf_io::pool::DmaPool>> {
        self.tx_pools
            .lock()
            .get(usize::from(q))
            .and_then(|p| p.as_ref().map(|(_, pool)| pool.clone()))
    }
}

/// The zero-copy TX buffers of queue with a `txds`-descriptor ring: one per
/// worst-case frame the ring holds (`txds / (AQ_CFG_SKB_FRAGS_MAX + 1)`,
/// igc's `ring / DESC_NEEDED`), each [`AQ_GSO_MAX_SIZE`] bytes so a TSO
/// frame fits. The stack builds the frames Linux allocates as skbs in them
/// (TCP segments, UDP datagrams, the qdisc's copies) and `aq_nic_map_skb`
/// maps them in place; with all of them in flight it builds in memory and
/// the driver copies (`try_xmit_copy`).
/// Buffers a TX queue's zero-copy pool starts with; it grows to
/// [`aq_tx_pool_bufs`] on demand.
pub const AQ_TX_POOL_INITIAL: usize = 8;

pub fn aq_tx_pool_bufs(txds: u32) -> usize {
    ((txds / (AQ_CFG_SKB_FRAGS_MAX + 1)) as usize).max(1)
}

/// The geometry of a `txds`-descriptor Atlantic TX ring: a frame takes at
/// most `AQ_CFG_SKB_FRAGS_MAX` data descriptors plus one context
/// descriptor. Atlantic stops and wakes its queues itself
/// (`aq_ring_update_queue_state`), so the geometry's thresholds are not
/// used.
pub fn aq_txq_geometry(txds: u32) -> TxQueueGeometry {
    TxQueueGeometry {
        ring_len: txds,
        max_frame_descs: AQ_CFG_SKB_FRAGS_MAX + 1,
    }
}

// ── netif_* state ───────────────────────────────────────────────────

/// The publication sample for the current link status.
pub fn link_sample(mbps: u32, full_duplex: bool) -> crate::publish::LinkSample {
    if mbps == 0 {
        return crate::publish::LinkSample::DOWN;
    }
    crate::publish::LinkSample::up(
        Some(mbps),
        Some(if full_duplex {
            narf_net::iface::LinkDuplex::Full
        } else {
            narf_net::iface::LinkDuplex::Half
        }),
    )
}

/// `netif_carrier_ok`.
pub fn netif_carrier_ok(nic: &AqNic) -> bool {
    *nic.ndev.carrier.lock()
}

fn publish(nic: &AqNic, sample: crate::publish::LinkSample) {
    let name = nic.ndev.ifname.get();
    if nic.ndev.registered.load(Ordering::Acquire) && !name.is_empty() {
        crate::publish::publish_link(name, sample);
    }
}

/// `netif_carrier_on` (publishes the link up with speed / duplex); the
/// core's link watch then attaches the queues' qdiscs (`dev_activate`).
pub fn netif_carrier_on(nic: &AqNic) {
    // Lock order: the NIC lock is never taken under the carrier lock.
    let ls = nic.lock().link_status;
    let mut c = nic.ndev.carrier.lock();
    *c = true;
    publish(nic, link_sample(ls.mbps, ls.full_duplex));
    drop(c);
    dev_activate(nic);
}

/// `netif_carrier_off`; the core's link watch then puts `noop_qdisc` on
/// every queue and drops what waited (`dev_deactivate`).
pub fn netif_carrier_off(nic: &AqNic) {
    let mut c = nic.ndev.carrier.lock();
    if *c {
        *c = false;
        publish(nic, crate::publish::LinkSample::DOWN);
        drop(c);
        dev_deactivate(nic);
    }
}

/// `dev_activate`: every queue's qdisc attached.
fn dev_activate(nic: &AqNic) {
    for q in nic.ndev.tx_queues() {
        q.activate();
    }
}

/// `dev_deactivate`: `noop_qdisc` on every queue, its frames dropped.
fn dev_deactivate(nic: &AqNic) {
    for q in nic.ndev.tx_queues() {
        q.deactivate();
    }
}

/// Apply an `aq_nic_update_link_status` decision when `current()` still
/// holds (the service timer was not deleted meanwhile).
pub fn apply_carrier_event(nic: &AqNic, ev: CarrierEvent, current: impl Fn() -> bool) {
    match ev {
        CarrierEvent::None => {}
        CarrierEvent::On => {
            let ls = nic.lock().link_status;
            let mut c = nic.ndev.carrier.lock();
            if !current() {
                return;
            }
            *c = true;
            publish(nic, link_sample(ls.mbps, ls.full_duplex));
            drop(c);
            dev_activate(nic);
            netif_tx_wake_all_queues(nic);
        }
        CarrierEvent::Off => {
            let mut c = nic.ndev.carrier.lock();
            if !current() {
                return;
            }
            *c = false;
            publish(nic, crate::publish::LinkSample::DOWN);
            drop(c);
            netif_tx_disable(nic);
            dev_deactivate(nic);
        }
    }
}

/// `netif_tx_disable`: every queue stopped (`netif_tx_stop_queue` under
/// its TX lock; here the NIC lock serialises the transmit paths).
pub fn netif_tx_disable(nic: &AqNic) {
    nic.ndev.tx_enabled.store(false, Ordering::Release);
    for q in nic.ndev.tx_queues() {
        q.stop();
    }
}

/// `netif_tx_wake_all_queues`: every queue woken (`netif_tx_wake_queue`)
/// and the stack's wake pass run. Not under the NIC lock.
pub fn netif_tx_wake_all_queues(nic: &AqNic) {
    nic.ndev.tx_enabled.store(true, Ordering::Release);
    for q in nic.ndev.tx_queues() {
        q.wake();
        q.run_wakeups();
    }
}

/// `netif_tx_stop_all_queues`.
pub fn netif_tx_stop_all_queues(nic: &AqNic) {
    nic.ndev.tx_enabled.store(false, Ordering::Release);
    for q in nic.ndev.tx_queues() {
        q.stop();
    }
}

/// `netif_tx_start_all_queues`: the TX rings `aq_nic_init` allocated are
/// bound to their `netdev_queue`s ([`aq_ndev_bind_tx_queues`]), then every
/// queue is started (its XOFF cleared) and the stack's wake pass run. Not
/// under the NIC lock.
pub fn netif_tx_start_all_queues(nic: &AqNic) {
    aq_ndev_bind_tx_queues(nic);
    nic.ndev.tx_enabled.store(true, Ordering::Release);
    for q in nic.ndev.tx_queues() {
        q.wake();
        q.run_wakeups();
    }
}

/// Bind each TX ring to queue `AQ_NIC_RING2QMAP(ring->idx)` (`idx /
/// ring_per_tc * aq_vecs + idx % ring_per_tc`), whose state
/// `aq_ring_update_queue_state` moves. A queue whose geometry no longer
/// matches the ring (`ethtool -G`) is replaced; the old one's waiters are
/// released to rebind (`TxQueue::reset` + the wake pass).
pub fn aq_ndev_bind_tx_queues(nic: &AqNic) {
    let registered = nic.ndev.registered.load(Ordering::Acquire);
    if registered {
        aq_ndev_alloc_tx_pools(nic);
    }
    let mut replaced = Vec::new();
    {
        let mut g = nic.lock();
        let rpt = g.hw.cfg.ring_per_tc().max(1);
        let vecs = g.aq_vecs();
        let mut txq = nic.ndev.txq.lock();
        let pools = nic.ndev.tx_pools.lock();
        for v in g.aq_vec.iter_mut() {
            for ring in v.tx.iter_mut() {
                let q = (ring.idx / rpt * vecs + ring.idx % rpt) as usize;
                let Some(slot) = txq.get_mut(q) else {
                    continue;
                };
                if slot.geometry().ring_len != ring.size {
                    let new = TxQueue::new(aq_txq_geometry(ring.size));
                    if slot.is_stopped() {
                        new.stop();
                    }
                    if !slot.is_active() {
                        new.deactivate();
                    }
                    replaced.push(core::mem::replace(slot, new));
                }
                ring.txq = Some(slot.clone());
                ring.tx_pool = pools
                    .get(q)
                    .and_then(Option::as_ref)
                    .filter(|(len, _)| *len == ring.size)
                    .map(|(_, pool)| pool.clone());
            }
        }
    }
    for old in replaced {
        old.reset();
        old.run_wakeups();
    }
    if registered {
        aq_ndev_publish_tx_pools(nic);
    }
}

/// A zero-copy pool for every TX ring's queue whose pool is missing or was
/// sized for another ring length ([`aq_tx_pool_bufs`]), allocated and
/// filled outside the NIC lock.
pub(crate) fn aq_ndev_alloc_tx_pools(nic: &AqNic) {
    let (wanted, dev): (Vec<(usize, u32)>, _) = {
        let g = nic.lock();
        let rpt = g.hw.cfg.ring_per_tc().max(1);
        let vecs = g.aq_vecs();
        let wanted = g
            .aq_vec
            .iter()
            .flat_map(|v| v.tx.iter())
            .map(|r| ((r.idx / rpt * vecs + r.idx % rpt) as usize, r.size))
            .collect();
        // The pool buffers are DMA buffers of the PCI function
        // (dma_alloc_coherent(aq_nic_get_dev(aq_nic), ..)).
        (wanted, crate::ring::ring_dev(&g.hw.cfg).clone())
    };
    for (q, size) in wanted {
        let current = nic.ndev.tx_pools.lock().get(q).cloned().flatten();
        if current.is_some_and(|(len, _)| len == size) {
            continue;
        }
        let n = aq_tx_pool_bufs(size);
        let pool = TcbArc::new(narf_io::pool::DmaPool::new_for(
            dev.clone(),
            AQ_GSO_MAX_SIZE as usize,
            DomainId::DRIVER_0,
            n,
        ));
        // The pool starts small and the stack grows it up to `n` when the
        // traffic needs it (`narf_net::txq::tx_pool_grow`), as Linux
        // allocates skbs only when frames are built.
        let _ = pool.prefill(n.min(AQ_TX_POOL_INITIAL));
        if let Some(slot) = nic.ndev.tx_pools.lock().get_mut(q) {
            *slot = Some((size, pool));
        }
    }
}

/// Hand the real TX queues' pools to the stack (one per queue, in queue
/// order: a frame is built in the pool of the queue `netdev_pick_tx` maps
/// its flow to), with the owned-frame send hook.
fn aq_ndev_publish_tx_pools(nic: &AqNic) {
    let real = aq_ndev_real_tx_queues(nic) as usize;
    let pools: Option<Vec<_>> = {
        let p = nic.ndev.tx_pools.lock();
        (0..real)
            .map(|q| {
                p.get(q)
                    .and_then(|s| s.as_ref().map(|(_, pool)| pool.clone()))
            })
            .collect()
    };
    let Some(pools) = pools else {
        return;
    };
    narf_net::iface::enable_zero_copy_tx_context(
        nic.ndev.ifname.get(),
        nic.ndev.cookie.load(Ordering::Acquire) as u64,
        aq_ndev_send_owned,
        pools,
        0,
        false,
    );
}

/// The wake pass for vector `idx`'s queues (`__netif_schedule` →
/// `net_tx_action`; the TSQ handler for connections whose bytes the clean
/// just completed), after its NAPI poll and with the NIC lock released.
pub fn aq_ndev_tx_wakeups(nic: &AqNic, idx: usize) {
    let queues: Vec<TcbArc<TxQueue>> = {
        let g = nic.lock();
        g.aq_vec.get(idx).map_or_else(Vec::new, |v| {
            v.tx.iter().filter_map(|r| r.txq.clone()).collect()
        })
    };
    for q in queues {
        q.run_wakeups();
    }
}

/// `netif_running`.
pub fn netif_running(nic: &AqNic) -> bool {
    nic.ndev.running.load(Ordering::Acquire)
}

/// `netif_device_detach`.
pub fn netif_device_detach(nic: &AqNic) {
    nic.ndev.present.store(false, Ordering::Release);
    netif_tx_disable(nic);
}

/// `netif_device_attach`.
pub fn netif_device_attach(nic: &AqNic) {
    nic.ndev.present.store(true, Ordering::Release);
}

/// `netif_device_present`.
pub fn netif_device_present(nic: &AqNic) -> bool {
    nic.ndev.present.load(Ordering::Acquire)
}

/// `aq_nic_update_ndev_stats`.
pub fn aq_nic_update_ndev_stats(nic: &AqNic, s: &AqStats) {
    let mut st = nic.ndev.stats.lock();
    st.rx_packets = s.dma_pkt_rc;
    st.rx_bytes = s.dma_oct_rc;
    st.rx_errors = s.erpr;
    st.rx_dropped = s.dpc;
    st.tx_packets = s.dma_pkt_tc;
    st.tx_bytes = s.dma_oct_tc;
    st.tx_errors = s.erpt;
    st.multicast = s.mprc;
}

// ── registration ────────────────────────────────────────────────────

/// `register_netdev`: publish `eth%d` (carrier down) with the
/// controller's send cookie, register the stack adapter, the device
/// control hook, the owned-frame send hook and the transmit-queue
/// contract, and start the IPC TX pump.
pub fn register_netdev(nic: &TcbArc<AqNic>) -> AqResult {
    let cookie = nic.ndev.cookie.load(Ordering::Acquire);
    if cookie == usize::MAX {
        return Err(NicError::Invalid);
    }
    let mac = nic.lock().ndev.dev_addr;
    let _setup = narf_net::iface::DriverSetup::begin();
    let name = crate::publish::publish_netdev_with_context(
        mac,
        cookie as u64,
        aq_ndev_send_frame,
        crate::publish::LinkSample::DOWN,
    );
    nic.ndev.ifname.set(name);
    nic.ndev.registered.store(true, Ordering::Release);
    // ndev->hw_features / ->features: the frame-contract offloads through
    // set_offloads, the driver-only bits through set_hw_features.
    let (hw_features, features) = {
        let g = nic.lock();
        (g.ndev.hw_features, g.ndev.features)
    };
    let name = nic.ndev.ifname.get();
    narf_net::iface::set_offloads(name, aq_ndev_offloads(hw_features));
    // `ndev->vlan_features` (`aq_nic_ndev_init`): the offloads for tagged
    // frames; `aq_nic_map_skb` finds the network header past an in-frame
    // tag (`skb_network_offset`).
    let vlan_features = nic.lock().ndev.vlan_features;
    narf_net::vlan::set_vlan_features(name, crate::ethtool::netif_features_from_aq(vlan_features));
    let _ = narf_net::iface::set_hw_features(
        name,
        hw_features & !AQ_CONTRACT_FEATURES,
        features & !AQ_CONTRACT_FEATURES,
    );
    let auth = narf_net::trusted_net_authority().and_then(|a| a.derive().ok());
    if let Some(auth) = auth {
        let _ = narf_net::registry().register(&auth, AqNetIf { nic: nic.clone() });
    }
    let _ = narf_net::iface::set_device_control(
        nic.ndev.ifname.get(),
        TcbArc::new(AqNetIf { nic: nic.clone() }),
    );
    // The owned-frame send hook (no zero-copy pools: the stack builds its
    // own frames in memory and the driver copies them) and the per-queue
    // transmit contract.
    narf_net::iface::enable_zero_copy_tx_context(
        name,
        cookie as u64,
        aq_ndev_send_owned,
        Vec::new(),
        0,
        false,
    );
    let _ = narf_net::iface::set_tx_backpressure(name, TcbArc::new(AqNetIf { nic: nic.clone() }));
    aq_ndev_install_admin_target(nic);
    // netdev_ops->ndo_bpf / ndo_xdp_xmit.
    aq_xdp_register(nic);
    let tx_cons = nic.ndev.tx_pump.lock().take();
    if let Some(tx_cons) = tx_cons {
        let n = nic.clone();
        narf_scheduler::spawn(async move {
            aq_ndev_tx_pump(n, tx_cons).await;
        });
    }
    Ok(())
}

/// `unregister_netdev`: close a running device, publish the link
/// down, clear the RX-mirror note and unregister the name.
pub fn unregister_netdev(nic: &TcbArc<AqNic>) {
    if !nic.ndev.registered.load(Ordering::Acquire) {
        return;
    }
    {
        // `unregister_netdevice` → `dev_close`, under rtnl.
        let _rtnl = nic.rtnl_lock();
        nic.admin_up.store(false, Ordering::Release);
        if netif_running(nic) {
            let _ = __dev_close(nic);
        }
    }
    let name = nic.ndev.ifname.get();
    // dev_xdp_uninstall: an attached program comes off the device.
    narf_net::bypass::classifier::unregister_xdp_device(name);
    crate::publish::publish_link(name, crate::publish::LinkSample::DOWN);
    crate::publish::clear_rx_mirror_attached(name);
    let _ = narf_net::registry().unregister(name);
    let _ = narf_net::iface::unregister(name);
    nic.ndev.registered.store(false, Ordering::Release);
}

/// Drop every queue's zero-copy TX pool (close/remove): pools are
/// allocated when the queues start, so a closed or removed device
/// must not retain them (lazy allocation); a reopen reallocates and
/// republishes them.
pub fn aq_ndev_free_tx_pools(nic: &AqNic) {
    for slot in nic.ndev.tx_pools.lock().iter_mut() {
        *slot = None;
    }
}

/// `free_netdev`: drop the driver's halves of the IPC frame rings, so
/// the TX pump and any ring consumer see the device closed.
pub fn free_netdev(nic: &AqNic) {
    aq_ndev_free_tx_pools(nic);
    drop(nic.ndev.tx_ipc_ring.lock().take());
    drop(nic.ndev.rx_mirror.lock().take());
    drop(nic.ndev.tx_pump.lock().take());
    for r in nic.ndev.rx_queue_rings.iter().filter_map(OnceLock::get) {
        drop(r.prod.lock().take());
    }
}

// ── ndo_* ───────────────────────────────────────────────────────────

/// `aq_ndev_open`: `aq_nic_init` + `aq_nic_start`; a failed start is
/// stopped, and any failure deinitialises with the link down.
pub fn aq_ndev_open(nic: &TcbArc<AqNic>) -> AqResult {
    let mut err = nic.aq_nic_init();
    if err.is_ok() {
        err = nic.aq_nic_start();
        if err.is_err() {
            let _ = nic.aq_nic_stop();
        }
    }
    if err.is_err() {
        nic.aq_nic_deinit(true);
        return err;
    }
    nic.ndev.running.store(true, Ordering::Release);
    Ok(())
}

/// `aq_ndev_close`: `aq_nic_stop` + `aq_nic_deinit(link down)`.
pub fn aq_ndev_close(nic: &TcbArc<AqNic>) -> AqResult {
    nic.ndev.running.store(false, Ordering::Release);
    let err = nic.aq_nic_stop();
    nic.aq_nic_deinit(true);
    aq_ndev_free_tx_pools(nic);
    err
}

/// Whether `frame` is a PTP event/general frame the hardware must
/// timestamp (`aq_ndev_start_xmit`: UDP 319/320 over IPv4/IPv6, or
/// ethertype `ETH_P_1588`).
pub fn is_ptp_frame(frame: &[u8]) -> bool {
    if frame.len() < 14 {
        return false;
    }
    let proto = u16::from_be_bytes([frame[12], frame[13]]);
    let udp_port_ok = |off: usize| {
        frame.len() >= off + 4 && {
            let dest = u16::from_be_bytes([frame[off + 2], frame[off + 3]]);
            dest == 319 || dest == 320
        }
    };
    match proto {
        0x88F7 => true,
        0x0800 if frame.len() >= 34 => {
            let ihl = usize::from(frame[14] & 0xF) * 4;
            frame[23] == 17 && udp_port_ok(14 + ihl)
        }
        0x86DD if frame.len() >= 58 => frame[20] == 17 && udp_port_ok(54),
        _ => false,
    }
}

/// `aq_ndev_start_xmit` for a frame the copy send hook lends: PTP frames
/// go to the PTP ring while the PTP datapath is up, everything else
/// through `aq_nic_xmit`. A lent frame carries no `TxTiming`, so it never
/// asks for a hardware timestamp.
pub fn aq_ndev_start_xmit(nic: &AqNic, frame: &[u8], meta: &TxMeta) -> AqResult {
    aq_ndev_xmit(nic, AqSkb::Lent(frame), meta, None)
}

/// `aq_ndev_start_xmit` for an owned frame (the owned-frame send hook, the
/// IPC TX ring's pump), mapped in place. Its `TxTiming::timestamp_cookie`
/// is `SKBTX_HW_TSTAMP`: `aq_ptp_xmit` keeps it with the frame on the PTP
/// skb ring and `aq_ptp_tx_hwtstamp` delivers the timestamp to it.
pub fn aq_ndev_start_xmit_frame(nic: &AqNic, frame: Frame, meta: &TxMeta) -> AqResult {
    aq_ndev_xmit(
        nic,
        AqSkb::Owned(crate::os::narf_lib::tcb_arena::TcbBox::new(frame)),
        meta,
        None,
    )
}

/// `dev_hard_start_xmit` → `aq_ndev_start_xmit`. The device-wide gate
/// (`netif_tx_disable`, a detached device) refuses first; while the PTP
/// datapath is up, UDP to `PTP_EV_PORT` / `PTP_GEN_PORT` and
/// `ETH_P_1588` frames go to `aq_ptp_xmit` with the frame's
/// `SKBTX_HW_TSTAMP` request; everything else to `aq_nic_xmit` on
/// `queue` (the stack's `skb->queue_mapping` from `try_xmit`), else on
/// the queue `netdev_pick_tx` picks.
fn aq_ndev_xmit(nic: &AqNic, skb: AqSkb<'_>, meta: &TxMeta, queue: Option<u16>) -> AqResult {
    aq_ndev_xmit_skb(nic, skb, meta, queue).map_err(|(e, _)| e)
}

/// [`aq_ndev_xmit`] handing the skb back with `NETDEV_TX_BUSY`
/// (`Err((TxRingFull, Some(skb)))`) for the qdisc to requeue.
// NETDEV_TX_BUSY hands the skb back by value for the qdisc's requeue
// (`dev_requeue_skb`); boxing it would allocate on the busy path.
#[allow(clippy::result_large_err)]
fn aq_ndev_xmit_skb<'a>(
    nic: &AqNic,
    mut skb: AqSkb<'a>,
    meta: &TxMeta,
    queue: Option<u16>,
) -> Result<(), (NicError, Option<AqSkb<'a>>)> {
    if !nic.ndev.tx_enabled.load(Ordering::Acquire) || !netif_device_present(nic) {
        return Err((NicError::TxRingFull, Some(skb)));
    }
    #[cfg(feature = "builtin")]
    if let AqSkb::Owned(frame) = &mut skb {
        let dma = crate::ring::ring_dev(&nic.lock().hw.cfg).clone();
        if frame.prepare_dma(&dma).is_err() {
            return Err((NicError::NoMemory, Some(skb)));
        }
    }
    if nic.flags_test(AQ_NIC_PTP_DPATH_UP) && is_ptp_frame(skb.bytes()) {
        return crate::ptp::aq_ptp_xmit_skb(&mut nic.lock(), skb);
    }
    let queue_mapping = match queue {
        Some(q) => u32::from(q),
        None => netdev_pick_tx_prio(&nic.lock(), skb.bytes(), skb.priority()),
    };
    nic.aq_nic_xmit_skb(skb, meta, queue_mapping)
}

/// [`netdev_pick_tx_prio`] for `skb->priority` 0 (every frame the stack
/// builds itself).
pub fn netdev_pick_tx(g: &crate::nic::AqNicInner, frame: &[u8]) -> u32 {
    netdev_pick_tx_prio(g, frame, 0)
}

/// `netdev_pick_tx` → `skb_tx_hash` (Atlantic has no
/// `ndo_select_queue`): with TCs, the flow hash over `skb->priority`'s TC
/// queue range (`netdev_get_prio_tc_map(dev, priority & TC_BITMASK)`,
/// `netdev_set_tc_queue`; all real queues when that range is empty),
/// else over every real TX queue. The stack's flow hash
/// (`narf_net::rss::tx_queue_for_frame`) stands in for `skb_get_hash`.
pub fn netdev_pick_tx_prio(g: &crate::nic::AqNicInner, frame: &[u8], priority: u32) -> u32 {
    netdev_pick_tx_skb(g, frame, priority, None)
}

/// The queue range of `priority`'s traffic class
/// (`netdev_get_prio_tc_map` + `netdev_set_tc_queue`): `(qoffset,
/// qcount)`, every real TX queue when there are no classes or the
/// class's range is empty.
fn tc_queue_range(g: &crate::nic::AqNicInner, priority: u32) -> (u32, u32) {
    let n = &g.ndev;
    let (mut qoffset, mut qcount) = (0u32, n.real_num_tx_queues);
    if n.num_tc > 0 {
        // TC_BITMASK.
        let prio = (priority & 0xF) as usize;
        let tc = usize::from(g.hw.cfg.prio_tc_map.get(prio).copied().unwrap_or(0) & 0xF);
        let (count, offset) = n.tc_queue.get(tc).copied().unwrap_or((0, 0));
        qoffset = u32::from(offset);
        qcount = u32::from(count);
        if qcount == 0 {
            qoffset = 0;
            qcount = n.real_num_tx_queues;
        }
    }
    (qoffset, qcount)
}

/// [`netdev_pick_tx_prio`] for an skb whose RX queue was recorded (a
/// forwarded frame, `skb_rx_queue_recorded`): `skb_tx_hash` then takes
/// `skb_get_rx_queue`, less `qoffset` when at least that, folded into the
/// TC's `qcount` queues by repeated subtraction, plus `qoffset`.
pub fn netdev_pick_tx_skb(
    g: &crate::nic::AqNicInner,
    frame: &[u8],
    priority: u32,
    rx_queue: Option<u16>,
) -> u32 {
    let (qoffset, qcount) = tc_queue_range(g, priority);
    if let Some(rxq) = rx_queue {
        let mut hash = u32::from(rxq);
        if hash >= qoffset {
            hash -= qoffset;
        }
        if qcount == 0 {
            return qoffset;
        }
        while hash >= qcount {
            hash -= qcount;
        }
        return hash + qoffset;
    }
    if qcount <= 1 {
        return qoffset;
    }
    qoffset + narf_net::rss::tx_queue_for_frame(frame, qcount as usize) as u32
}

/// `ETH_MIN_MTU` (the core's `dev_validate_mtu` lower bound).
pub const ETH_MIN_MTU: u32 = 68;

/// `aq_ndev_change_mtu`: refused (`-EOPNOTSUPP`) when a single-buffer
/// XDP program is attached and the frame would not fit one RX buffer;
/// else the frame size (`new_mtu + ETH_HLEN`) to the config
/// (`aq_nic_set_mtu`) and `ndev->mtu`. The range check is the core's
/// (`dev_validate_mtu`: `ETH_MIN_MTU..=max_mtu`, `-EINVAL`).
pub fn aq_ndev_change_mtu(nic: &AqNic, new_mtu: u32) -> AqResult {
    let new_frame_size = new_mtu + ETH_HLEN + ETH_FCS_LEN;
    let mut g = nic.lock();
    if new_mtu < ETH_MIN_MTU || new_mtu > g.ndev.max_mtu {
        return Err(NicError::Invalid);
    }
    if g.xdp_prog.as_ref().is_some_and(|p| !p.xdp_has_frags())
        && new_frame_size > AQ_CFG_RX_FRAME_MAX
    {
        // "Illegal MTU for XDP prog without frags".
        return Err(NicError::NotSupported);
    }
    g.aq_nic_set_mtu(new_mtu + ETH_HLEN)?;
    g.ndev.mtu = new_mtu;
    Ok(())
}

/// `aq_ndev_fix_features`: no LRO without RX checksum, and none under a
/// single-buffer XDP program.
pub fn aq_ndev_fix_features(nic: &AqNic, mut features: u64) -> u64 {
    if features & netif_f::RXCSUM == 0 {
        features &= !netif_f::LRO;
    }
    let single_buffer = nic
        .lock()
        .xdp_prog
        .as_ref()
        .is_some_and(|p| !p.xdp_has_frags());
    if single_buffer && features & netif_f::LRO != 0 {
        // "LRO is not supported with single buffer XDP, disabling".
        features &= !netif_f::LRO;
    }
    features
}

/// `aq_ndev_set_features`: drop the RX flow rules / VLAN filter offload
/// when those features go away, record the features, track LRO (when
/// the chip has it), re-program the checksum offloads on an RXCSUM
/// change (`hw_set_offload`), track VLAN strip / insert, and restart a
/// running device when LRO or a VLAN offload changed (close + open,
/// their results ignored as in Linux).
pub fn aq_ndev_set_features(nic: &TcbArc<AqNic>, features: u64) -> AqResult {
    let need_restart = {
        let mut g = nic.lock();
        let old = g.ndev.features;
        if features & netif_f::NTUPLE == 0 && old & netif_f::NTUPLE != 0 {
            crate::filters::aq_clear_rxnfc_all_rules(&mut g)?;
        }
        if features & netif_f::HW_VLAN_CTAG_FILTER == 0 && old & netif_f::HW_VLAN_CTAG_FILTER != 0 {
            crate::filters::aq_filters_vlan_offload_off(&mut g)?;
        }
        g.hw.cfg.features = features;
        let mut need_restart = false;
        if g.hw.caps().hw_features & netif_f::LRO != 0 {
            let is_lro = features & netif_f::LRO != 0;
            if g.hw.cfg.is_lro != is_lro {
                g.hw.cfg.is_lro = is_lro;
                need_restart = true;
            }
        }
        if (old ^ features) & netif_f::RXCSUM != 0 {
            let ops = g.aq_hw_ops;
            ops.hw_set_offload(&mut g.hw)?;
        }
        let strip = features & netif_f::HW_VLAN_CTAG_RX != 0;
        let insert = features & netif_f::HW_VLAN_CTAG_TX != 0;
        if g.hw.cfg.is_vlan_rx_strip != strip {
            g.hw.cfg.is_vlan_rx_strip = strip;
            need_restart = true;
        }
        if g.hw.cfg.is_vlan_tx_insert != insert {
            g.hw.cfg.is_vlan_tx_insert = insert;
            need_restart = true;
        }
        // The core commits dev->features once ndo_set_features succeeds.
        g.ndev.features = features;
        need_restart
    };
    if need_restart && netif_running(nic) {
        let _ = aq_ndev_close(nic);
        let _ = aq_ndev_open(nic);
    }
    Ok(())
}

/// `aq_xdp_locking_key`: the number of Atlantic devices with an XDP
/// program. While nonzero every Atlantic RX ring takes the XDP receive
/// path (`__aq_ring_xdp_clean`), whether or not its own device has a
/// program — Linux's static key is global.
static AQ_XDP_LOCKING_KEY: AtomicU32 = AtomicU32::new(0);

/// `static_branch_unlikely(&aq_xdp_locking_key)`.
pub fn aq_xdp_locking_key() -> bool {
    AQ_XDP_LOCKING_KEY.load(Ordering::Acquire) != 0
}

/// The key's count (fixtures).
pub(crate) fn aq_xdp_locking_count() -> u32 {
    AQ_XDP_LOCKING_KEY.load(Ordering::Acquire)
}

/// `aq_xdp_setup` (`ndo_bpf` `XDP_SETUP_PROG`, under rtnl): a
/// single-buffer program is refused (`-EOPNOTSUPP`, "prog does not support
/// XDP frags") while the MTU exceeds one RX buffer, and turns LRO off in
/// `ndev->features` ("LRO is not supported with single buffer XDP,
/// disabling"; the hardware's `is_lro` is left, as in Linux). Attaching or
/// detaching on a running device closes it, swaps the program in
/// (`aq_xdp_locking_key` up on the first program, down on the last) and
/// reopens it so the RX rings are reallocated with or without the XDP page
/// layout; replacing one program with another swaps without a restart —
/// the running rings keep the program they were allocated with
/// (`rx_ring->xdp_prog`) until they are reallocated.
pub fn aq_xdp_setup(nic: &TcbArc<AqNic>, prog: Option<crate::nic::AqXdpProg>) -> AqResult {
    let running = netif_running(nic);
    let (need_update, lro_off) = {
        let mut g = nic.lock();
        let mut lro_off = false;
        if let Some(p) = prog.as_ref() {
            if !p.xdp_has_frags() {
                if g.ndev.mtu > AQ_CFG_RX_FRAME_MAX {
                    // "prog does not support XDP frags".
                    return Err(NicError::NotSupported);
                }
                if g.ndev.features & netif_f::LRO != 0 {
                    // "LRO is not supported with single buffer XDP,
                    // disabling".
                    g.ndev.features &= !netif_f::LRO;
                    lro_off = true;
                }
            }
        }
        (g.xdp_prog.is_some() != prog.is_some(), lro_off)
    };
    if lro_off {
        // ndev->features is the core's: publish the change.
        let (hw, features) = {
            let g = nic.lock();
            (g.ndev.hw_features, g.ndev.features)
        };
        let name = nic.ifname();
        if !name.is_empty() {
            let _ = narf_net::iface::set_hw_features(
                name,
                hw & !AQ_CONTRACT_FEATURES,
                features & !AQ_CONTRACT_FEATURES,
            );
        }
    }
    if running && need_update {
        let _ = aq_ndev_close(nic);
    }
    // old_prog = xchg(&aq_nic->xdp_prog, prog); bpf_prog_put(old_prog).
    let attach = prog.is_some();
    let old = core::mem::replace(&mut nic.lock().xdp_prog, prog);
    if old.is_none() && attach {
        AQ_XDP_LOCKING_KEY.fetch_add(1, Ordering::AcqRel);
    } else if old.is_some() && !attach {
        AQ_XDP_LOCKING_KEY.fetch_sub(1, Ordering::AcqRel);
    }
    drop(old);
    if running && need_update {
        return aq_ndev_open(nic);
    }
    Ok(())
}

/// The device's `ndo_bpf` / `ndo_xdp_xmit`, registered with the bypass
/// classifier (`narf_net::bypass::classifier::register_xdp_device`).
/// Holds the NIC weakly, as the registry outlives a removed device until
/// `unregister_netdev` drops the entry, and `xdp_features` as
/// `aq_nic_ndev_init` set them: `__xdp_enqueue` reads them for a redirect
/// the RX clean makes under the NIC lock, so reading them must not take it.
pub struct AqXdpDev(TcbWeak<AqNic>, u64);

impl narf_net::bypass::classifier::XdpDevice for AqXdpDev {
    /// `aq_xdp` → `aq_xdp_setup` for `XDP_SETUP_PROG`, under rtnl
    /// (`dev_xdp_attach`); `-ENODEV` once the NIC is gone.
    fn xdp_setup(
        &self,
        prog: Option<narf_net::bypass::classifier::XdpProgInfo>,
    ) -> Result<(), i32> {
        let nic = self.0.upgrade().ok_or(NicError::NoDevice.errno())?;
        let _rtnl = nic.rtnl_lock();
        aq_xdp_setup(&nic, prog.map(|p| p.prog)).map_err(NicError::errno)
    }

    /// `aq_xdp_xmit`: the frames on the TC-0 ring of vector `cpu % vecs`;
    /// the count taken. The flags are ignored, as Linux's driver does.
    fn xdp_xmit(
        &self,
        frames: &[narf_net::bypass::classifier::XdpFrame<'_>],
        _flags: u32,
    ) -> Result<u32, i32> {
        let nic = self.0.upgrade().ok_or(NicError::NoDevice.errno())?;
        Ok(nic.aq_xdp_xmit(frames))
    }

    /// `aq_xdp_xmit` with the frames handed over: each is mapped in place
    /// (`aq_nic_map_xdp`) and held by its TX ring until the clean returns
    /// it; a busy one is returned here. The count taken (`num_frames -
    /// drop`).
    fn xdp_xmit_frames(
        &self,
        frames: Vec<narf_net::bypass::classifier::XdpFrameBuf>,
        _flags: u32,
    ) -> Result<u32, i32> {
        let nic = self.0.upgrade().ok_or(NicError::NoDevice.errno())?;
        Ok(nic.aq_xdp_xmit_frames(frames))
    }

    /// `ndev->xdp_features` (`aq_nic_ndev_init`).
    fn xdp_features(&self) -> u64 {
        self.1
    }
}

/// Register the device's `ndo_bpf` / `ndo_xdp_xmit` under its name (a
/// program already attached to the name is handed to `aq_xdp_setup`).
pub fn aq_xdp_register(nic: &TcbArc<AqNic>) {
    let name = nic.ifname();
    if name.is_empty() {
        return;
    }
    let features = nic.lock().ndev.xdp_features;
    let dev = Arc::new(AqXdpDev(TcbArc::downgrade(nic), features));
    let _ = narf_net::bypass::classifier::register_xdp_device(name, dev);
}

/// `aq_ndev_set_mac_address`: `eth_mac_addr` (valid unicast only),
/// then `aq_nic_set_mac`.
pub fn aq_ndev_set_mac_address(nic: &AqNic, mac: [u8; 6]) -> AqResult {
    if !crate::nic::is_valid_ether_addr(&mac) {
        return Err(NicError::Other("address not valid"));
    }
    let mut g = nic.lock();
    g.ndev.dev_addr = mac;
    g.aq_nic_set_mac()
}

/// `aq_ndev_set_multicast_settings` (`ndo_set_rx_mode`).
pub fn aq_ndev_set_multicast_settings(nic: &AqNic) {
    let _ = nic.lock().aq_nic_set_multicast_list();
}

/// `aq_ndo_vlan_rx_add_vid` under the NIC lock (the body is
/// [`crate::filters::aq_ndo_vlan_rx_add_vid`]).
pub fn aq_ndo_vlan_rx_add_vid(nic: &AqNic, proto: u16, vid: u16) -> AqResult {
    crate::filters::aq_ndo_vlan_rx_add_vid(&mut nic.lock(), proto, vid)
}

/// `aq_ndo_vlan_rx_kill_vid` under the NIC lock (the body is
/// [`crate::filters::aq_ndo_vlan_rx_kill_vid`]).
pub fn aq_ndo_vlan_rx_kill_vid(nic: &AqNic, proto: u16, vid: u16) -> AqResult {
    crate::filters::aq_ndo_vlan_rx_kill_vid(&mut nic.lock(), proto, vid)
}

// ── admin up / down (dev_open / dev_close) ──────────────────────────

/// The registration-owned `narf_net::iface::OpenStopTarget`: an
/// administrative UP / DOWN of this interface (`ip link set up|down`,
/// `SIOCSIFFLAGS`) is Linux's `dev_open` / `dev_close`, which run
/// `ndo_open` (`aq_ndev_open`) / `ndo_stop` (`aq_ndev_close`) under
/// rtnl. NARF delivers the transition after committing `IFF_UP` and
/// with the registry locks released; the target records the requested
/// state and the admin worker ([`aq_ndev_admin_work`]) brings the
/// hardware there in the driver's own task (the hook must not block
/// its caller). A failed open takes the interface back down
/// (`set_link_state(name, false)`), since Linux's `dev_open` fails
/// without setting `IFF_UP`.
///
/// Holds the original NIC weakly: a stale UP (a later registration of
/// the name) is ignored, a stale DOWN may still stop this device.
pub struct AqAdminTarget(TcbWeak<AqNic>);

impl core::fmt::Debug for AqAdminTarget {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AqAdminTarget").finish_non_exhaustive()
    }
}

impl narf_net::iface::OpenStopTarget for AqAdminTarget {
    fn transition(&self, event: narf_net::iface::OpenStopEvent) {
        let Some(nic) = self.0.upgrade() else {
            return;
        };
        if nic.ifname() != event.name() || (event.up() && !event.current()) {
            return;
        }
        aq_ndev_admin_request(&nic, event.up());
    }
}

/// Install [`AqAdminTarget`] on this registration (`register_netdev`'s
/// `netdev_ops` binding). A re-registered name may keep an earlier
/// `IFF_UP` without a transition; that preserved state is observed and
/// applied once.
pub fn aq_ndev_install_admin_target(nic: &TcbArc<AqNic>) {
    let Some(registration) = narf_net::iface::lookup(nic.ifname()) else {
        return;
    };
    let target = Arc::new(AqAdminTarget(TcbArc::downgrade(nic)));
    if !narf_net::iface::set_open_stop_target(&registration, target.clone()) {
        return;
    }
    if registration.link_up {
        if let Some(event) = narf_net::iface::OpenStopEvent::observe(&registration) {
            narf_net::iface::OpenStopTarget::transition(&*target, event);
        }
    }
}

/// Record the requested `IFF_UP` and schedule the admin worker.
pub fn aq_ndev_admin_request(nic: &TcbArc<AqNic>, up: bool) {
    nic.admin_up.store(up, Ordering::Release);
    // SeqCst on both flags here and in the worker below: either this sees the
    // worker gone, or the worker sees the request before it goes.
    nic.admin_pending.store(true, Ordering::SeqCst);
    // Fixtures (no tasks) run `aq_ndev_admin_work` by hand.
    if !nic.tasks_enabled() || nic.admin_busy.swap(true, Ordering::SeqCst) {
        return;
    }
    let n = nic.clone();
    narf_scheduler::spawn(async move {
        loop {
            n.admin_pending.store(false, Ordering::SeqCst);
            let _ = aq_ndev_admin_work(&n);
            n.admin_busy.store(false, Ordering::SeqCst);
            // A request that arrived while this pass ran gets another.
            if !n.admin_pending.load(Ordering::SeqCst) || n.admin_busy.swap(true, Ordering::SeqCst)
            {
                break;
            }
        }
    });
}

/// `__dev_open` after the `-ENODEV` check (rtnl held): `ndo_open`, then
/// `IFF_UP` and `dev_set_rx_mode` (→ `ndo_set_rx_mode`,
/// `aq_ndev_set_multicast_settings`), which programs the first real
/// packet filter.
fn __dev_open(nic: &TcbArc<AqNic>) -> AqResult {
    aq_ndev_open(nic)?;
    nic.lock().ndev.flags |= crate::hw::IFF_UP;
    aq_ndev_set_multicast_settings(nic);
    Ok(())
}

/// `__dev_close` (rtnl held): `ndo_stop`, then `IFF_UP` off.
fn __dev_close(nic: &TcbArc<AqNic>) -> AqResult {
    let r = aq_ndev_close(nic);
    nic.lock().ndev.flags &= !crate::hw::IFF_UP;
    r
}

/// `dev_close` from inside the driver (rtnl held): `ndo_stop` on a
/// running device, then `IFF_UP` off and the DOWN transition published
/// (the admin target's own pass then finds nothing to do).
pub fn dev_close(nic: &TcbArc<AqNic>) {
    nic.admin_up.store(false, Ordering::Release);
    if netif_running(nic) {
        let _ = __dev_close(nic);
    }
    let name = nic.ifname();
    if !name.is_empty() {
        narf_net::iface::set_link_state(name, false);
    }
}

/// `dev_open` from inside the driver (rtnl held): `-ENODEV` on a
/// detached device, `ndo_open`, and only on success `IFF_UP` and the UP
/// transition.
pub fn dev_open(nic: &TcbArc<AqNic>) -> AqResult {
    if !netif_device_present(nic) {
        return Err(NicError::NoDevice);
    }
    if !netif_running(nic) {
        __dev_open(nic)?;
    }
    nic.admin_up.store(true, Ordering::Release);
    let name = nic.ifname();
    if !name.is_empty() {
        narf_net::iface::set_link_state(name, true);
    }
    Ok(())
}

/// One admin pass under rtnl: `dev_open` (refused with `-ENODEV` while
/// the device is detached, as `__dev_open` does) when `IFF_UP` is
/// requested and the device is not running, `dev_close` when it is
/// running and `IFF_UP` was dropped. A failed open clears the request
/// and takes the interface back down.
pub fn aq_ndev_admin_work(nic: &TcbArc<AqNic>) -> AqResult {
    let rtnl = nic.rtnl_lock();
    let up = nic.admin_up.load(Ordering::Acquire);
    let running = netif_running(nic);
    let r = if up && !running {
        let r = if netif_device_present(nic) {
            __dev_open(nic)
        } else {
            Err(NicError::NoDevice)
        };
        if r.is_err() {
            nic.admin_up.store(false, Ordering::Release);
        }
        r
    } else if !up && running {
        return __dev_close(nic);
    } else {
        return Ok(());
    };
    drop(rtnl);
    if r.is_err() {
        let name = nic.ifname();
        if !name.is_empty() {
            narf_net::iface::set_link_state(name, false);
        }
    }
    r
}

// ── datapath glue ───────────────────────────────────────────────────

/// The kernel stack's copy send hook; the cookie is the controller index.
fn aq_ndev_send_frame(cookie: u64, frame: &[u8], meta: TxMeta) -> Result<(), ()> {
    let nic = crate::pci::controller(cookie as usize).ok_or(())?;
    aq_ndev_start_xmit(&nic, frame, &meta).map_err(|_| ())
}

/// The kernel stack's owned-frame send hook (packet sockets with a
/// hardware timestamp request, forwarded frames); the cookie is the
/// controller index.
fn aq_ndev_send_owned(cookie: u64, frame: Frame, meta: TxMeta) -> Result<(), ()> {
    let nic = crate::pci::controller(cookie as usize).ok_or(())?;
    aq_ndev_start_xmit_frame(&nic, frame, &meta).map_err(|_| ())
}

/// `try_xmit` (`narf_net::txq`): the core's `netif_xmit_frozen_or_stopped`
/// test (a stopped queue takes nothing: `NETDEV_TX_BUSY`, the frame
/// requeued), then `aq_ndev_start_xmit` on queue `q`. `NETDEV_TX_BUSY`
/// from the driver is `Busy`; a closed device-wide gate also stops the
/// queue (`netif_tx_disable` did in Linux) so the sender waits for
/// `netif_tx_wake_all_queues`; any other error is `Dropped`.
pub fn aq_ndev_try_xmit(nic: &AqNic, q: u16, frame: Frame, meta: TxMeta) -> Result<(), TxRefusal> {
    aq_ndev_try_xmit_requeue(nic, q, frame, meta).map_err(|(r, _)| r)
}

/// `try_xmit_requeue` (the qdisc's `dev_hard_start_xmit`): as
/// [`aq_ndev_try_xmit`], with the frame handed back on `NETDEV_TX_BUSY`
/// so the qdisc requeues it (`dev_requeue_skb`) instead of losing it.
// NETDEV_TX_BUSY hands the skb back by value for the qdisc's requeue
// (`dev_requeue_skb`); boxing it would allocate on the busy path.
#[allow(clippy::result_large_err)]
pub fn aq_ndev_try_xmit_requeue(
    nic: &AqNic,
    q: u16,
    frame: Frame,
    meta: TxMeta,
) -> Result<(), (TxRefusal, Option<Frame>)> {
    let Some(txq) = aq_ndev_backpressure_queue(nic, q) else {
        return Err((TxRefusal::Dropped, Some(frame)));
    };
    if txq.is_stopped() {
        return Err((TxRefusal::Busy, Some(frame)));
    }
    let owned = |skb: Option<AqSkb<'_>>| match skb {
        Some(AqSkb::Owned(f)) => Some(f.into_inner()),
        _ => None,
    };
    match aq_ndev_xmit_skb(
        nic,
        AqSkb::Owned(crate::os::narf_lib::tcb_arena::TcbBox::new(frame)),
        &meta,
        Some(q),
    ) {
        Ok(()) => Ok(()),
        Err((NicError::TxRingFull, skb)) => {
            if !nic.ndev.tx_enabled.load(Ordering::Acquire) || !netif_device_present(nic) {
                txq.refused();
            }
            Err((TxRefusal::Busy, owned(skb)))
        }
        Err((_, skb)) => Err((TxRefusal::Dropped, owned(skb))),
    }
}

/// `try_xmit_copy`: as [`aq_ndev_try_xmit`] for a frame the stack lends.
/// The copy is the skb (one coherent buffer, as the copy send hook
/// makes) and carries the sender's byte charge until the clean frees it.
/// No buffer is `Busy` (`aq_nic_map_skb`'s DMA mapping error).
pub fn aq_ndev_try_xmit_copy(
    nic: &AqNic,
    q: u16,
    bytes: &[u8],
    meta: TxMeta,
    charge: Option<narf_net::txq::TxCharge>,
) -> Result<(), TxRefusal> {
    let Some(txq) = aq_ndev_backpressure_queue(nic, q) else {
        return Err(TxRefusal::Dropped);
    };
    if txq.is_stopped() {
        return Err(TxRefusal::Busy);
    }
    if bytes.is_empty() {
        return Err(TxRefusal::Dropped);
    }
    // The queue's zero-copy pool when it has a buffer, so the clean
    // returns it there; else a coherent buffer of the frame's size.
    let pooled = nic
        .ndev
        .tx_pool(q)
        .filter(|pool| bytes.len() <= pool.buf_len())
        .and_then(|pool| pool.try_acquire());
    let mut frame = match pooled {
        Some(mut buf) => {
            buf.as_mut_slice()[..bytes.len()].copy_from_slice(bytes);
            Frame::with_offset_on_queue(buf, 0, bytes.len() as u32, q)
        }
        None => {
            let dma = crate::ring::ring_dev(&nic.lock().hw.cfg).clone();
            let Ok(mut buf) =
                crate::os::narf_io::dma_alloc_coherent(&dma, bytes.len(), DomainId::DRIVER_0)
            else {
                return Err(TxRefusal::Busy);
            };
            buf.as_mut_slice()[..bytes.len()].copy_from_slice(bytes);
            Frame::new(buf, bytes.len() as u32)
        }
    };
    if let Some(charge) = charge {
        frame.set_tx_charge(charge);
    }
    aq_ndev_try_xmit(nic, q, frame, meta)
}

/// Queue `q` of the real TX queues (`dev->real_num_tx_queues`, at least
/// one while the device has not started).
fn aq_ndev_backpressure_queue(nic: &AqNic, q: u16) -> Option<TcbArc<TxQueue>> {
    if u32::from(q) >= aq_ndev_real_tx_queues(nic) {
        return None;
    }
    nic.ndev.tx_queue(q)
}

fn aq_ndev_real_tx_queues(nic: &AqNic) -> u32 {
    nic.lock().ndev.real_num_tx_queues.max(1)
}

/// The ring consumer's copy (NARF): a pristine frame with its metadata,
/// before the stack or an XDP program sees it, on its queue's own ring
/// when a consumer took that (`own`), else on the aggregate ring.
fn aq_ndev_rx_mirror(nic: &AqNic, bytes: &[u8], meta: narf_net::RxMeta, queue: u16) {
    let own = nic.ndev.attached_queue_ring(queue);
    let dma = crate::ring::ring_dev(&nic.lock().hw.cfg).clone();
    let Ok(dma_buf) =
        crate::os::narf_io::dma_alloc_coherent(&dma, bytes.len().max(1), DomainId::DRIVER_0)
    else {
        return;
    };
    let mut frame = Frame::with_offset_on_queue(dma_buf, 0, bytes.len() as u32, queue);
    frame.payload_mut().copy_from_slice(bytes);
    frame.set_rx_meta(meta);
    let ring = match own {
        Some(r) => &r.prod,
        None => &nic.ndev.rx_mirror,
    };
    if let Some(p) = ring.lock().as_mut() {
        let _ = p.try_send(frame);
    }
}

/// Which frames the ring consumers copy: every frame for an attached
/// aggregate consumer, and (bit per queue) those of queues whose own ring a
/// consumer took. Read before the NIC lock for the XDP receive path.
pub(crate) fn aq_ndev_mirror_mask(nic: &AqNic) -> (bool, u64) {
    let all = crate::publish::rx_mirror_attached(nic.ndev.ifname.get());
    let mut queues = 0u64;
    for q in 0..64u16 {
        if nic.ndev.attached_queue_ring(q).is_some() {
            queues |= 1 << q;
        }
    }
    (all, queues)
}

/// Run `body` over the frame's bytes: the page window itself for a
/// one-buffer frame, a linear copy for a chain.
fn with_frame_bytes<R>(f: &AqRxFrame, body: impl FnOnce(&mut [u8]) -> R) -> R {
    if f.is_linear() {
        // SAFETY: `f.head` holds a reference on the page covering this
        // window, so the ring does not repost it (see
        // `AqPage::bytes_mut`); nothing else aliases it.
        let bytes = unsafe { f.head.page.bytes_mut(f.head.off, f.head.len) };
        body(bytes)
    } else {
        let mut v = f.to_vec();
        body(&mut v)
    }
}

/// `napi_gro_receive`: the frame to the stack with the skb fields the
/// clean loop set — the stripped tag (`__vlan_hwaccel_put_tag`), the
/// checksum verdict (`aq_rx_checksum`), the hash (`skb_set_hash`), the
/// hardware timestamp — and the recorded queue (`skb_record_rx_queue`).
/// The stack's `__netif_receive_skb_core` runs a generic (`XDP_MODE_SKB`)
/// program if one is attached instead of the driver's native one; the
/// native program already ran in the clean loop.
fn aq_ndev_rx_stack(name: &str, bytes: &mut [u8], meta: &narf_net::RxMeta, queue: u16) {
    narf_net::iface::on_rx_frame_meta(name, bytes, meta, Some(queue));
}

/// What the XDP receive path queued under the NIC lock, now that it is
/// released: the ring consumers' copies, then `xdp_do_flush` for each
/// redirected frame (`bq_xmit_all` → the target's `ndo_xdp_xmit`), which
/// takes the `xdp_frame` and its page references; a frame the target did
/// not take is returned (`xdp_return_frame_rx_napi`).
pub(crate) fn aq_ndev_xdp_finish(nic: &AqNic, out: crate::ring::AqXdpOut) {
    for m in out.mirrors {
        aq_ndev_rx_mirror(nic, &m.bytes, m.meta, m.queue);
    }
    for r in out.redirects {
        narf_net::bypass::classifier::xdp_do_flush_frames(&r.target, alloc::vec![r.frame]);
    }
}

/// The frames one NAPI pass took off the rings for the stack, in order
/// (`napi_gro_receive`): the ring consumer's copy first when one is
/// attached and the XDP path did not already take it. Each frame releases
/// its page references as it goes. (XDP verdicts ran in the clean loop.)
pub fn aq_ndev_rx(nic: &AqNic, frames: Vec<AqRxFrame>) {
    if frames.is_empty() {
        return;
    }
    let name = nic.ndev.ifname.get();
    let mirrored = crate::publish::rx_mirror_attached(name);
    for f in frames {
        if !f.xdp && (mirrored || nic.ndev.attached_queue_ring(f.queue).is_some()) {
            aq_ndev_rx_mirror(nic, &f.to_vec(), f.meta, f.queue);
        }
        with_frame_bytes(&f, |bytes| aq_ndev_rx_stack(name, bytes, &f.meta, f.queue));
    }
}

/// The IPC TX ring's consumer: `ndo_start_xmit` for frames a ring
/// producer posted, each owned frame mapped in place with the offloads
/// and timing its producer attached.
async fn aq_ndev_tx_pump(nic: TcbArc<AqNic>, mut tx_cons: Consumer<Frame, TX_RING_N>) {
    while let Ok(frame) = tx_cons.recv().await {
        if !nic.ndev.registered.load(Ordering::Acquire) {
            break;
        }
        let meta = frame.tx_meta();
        let _ = aq_ndev_start_xmit_frame(&nic, frame, &meta);
    }
}

// ── registry adapter ────────────────────────────────────────────────

/// `GSO_LEGACY_MAX_SIZE`: Atlantic sets no `tso_max_size`, so the core's
/// 64 KiB GSO limit applies.
pub const AQ_GSO_MAX_SIZE: u32 = 65536;

/// The feature bits NARF carries in the frame contract
/// (`OffloadCapabilities` + software GRO) rather than as driver bits.
pub const AQ_CONTRACT_FEATURES: u64 = netif_f::HW_CSUM
    | netif_f::RXCSUM
    | netif_f::HW_VLAN_CTAG_TX
    | netif_f::TSO
    | netif_f::TSO6
    | netif_f::GRO;

/// The frame-contract offloads `features` allow: TX checksum
/// (`NETIF_F_HW_CSUM`), RX checksum (`NETIF_F_RXCSUM`), TSO up to the GSO
/// limit (the contract has one IPv4+IPv6 capability, so it needs both
/// `NETIF_F_TSO` and `NETIF_F_TSO6`; A0 has no TSO6), VLAN insertion
/// (`NETIF_F_HW_VLAN_CTAG_TX`).
pub fn aq_ndev_offloads(features: u64) -> narf_net::OffloadCapabilities {
    let tso = netif_f::TSO | netif_f::TSO6;
    narf_net::OffloadCapabilities {
        tx_checksum: features & netif_f::HW_CSUM != 0,
        rx_checksum: features & netif_f::RXCSUM != 0,
        max_tso_bytes: if features & tso == tso {
            AQ_GSO_MAX_SIZE
        } else {
            0
        },
        vlan_insert: features & netif_f::HW_VLAN_CTAG_TX != 0,
        ..narf_net::OffloadCapabilities::NONE
    }
}

impl AqNetIf {
    /// `real_num_rx_queues` / `real_num_tx_queues` (`aq_vecs * tcs`).
    fn queues(&self) -> (u16, u16) {
        let g = self.nic.lock();
        (
            g.ndev.real_num_rx_queues.max(1) as u16,
            g.ndev.real_num_tx_queues.max(1) as u16,
        )
    }

    /// The RSS configuration the hardware runs (`aq_nic_cfg->aq_rss`):
    /// the 40-byte Toeplitz key and the 64-entry table, each entry the
    /// stack queue of TC 0's ring (`AQ_NIC_RING2QMAP`).
    fn rss_config(&self) -> Option<narf_net::rss::RssConfig> {
        let g = self.nic.lock();
        let cfg = &g.hw.cfg;
        if !cfg.is_rss {
            return None;
        }
        let rss = &cfg.aq_rss;
        let mut key = Vec::with_capacity(usize::from(rss.hash_secret_key_size));
        for w in rss.hash_secret_key.iter() {
            key.extend_from_slice(&w.to_le_bytes());
        }
        key.truncate(usize::from(rss.hash_secret_key_size));
        let (rpt, vecs) = (cfg.ring_per_tc(), cfg.vecs.max(1));
        let indirection = rss.indirection_table[..usize::from(rss.indirection_table_size)]
            .iter()
            .map(|&e| {
                let ring = u32::from(e);
                (ring / rpt * vecs + ring % rpt) as u8
            })
            .collect();
        Some(narf_net::rss::RssConfig { key, indirection })
    }

    /// Queue `q`'s vector: with interrupts, its MSI-X / MSI vector and
    /// the CPU the interrupt core delivers it to; polled, its CPU
    /// (`aq_ring_param.cpu`).
    fn affinity(&self, q: u16) -> narf_net::rss::QueueAffinity {
        let g = self.nic.lock();
        let aq_vecs = g.aq_vecs().max(1);
        let v = u32::from(q) % aq_vecs;
        let irq = if g.hw.cfg.is_polling {
            None
        } else {
            self.nic.pdev.as_ref().and_then(|p| p.pci_irq_vector(v))
        };
        let core = irq
            .and_then(narf_interrupts::affinity::irq_effective_cpu)
            .map(|cpu| cpu as u32)
            .or_else(|| g.aq_vec.get(v as usize).map(|vec| vec.aq_ring_param.cpu))
            .unwrap_or(0);
        narf_net::rss::QueueAffinity { core, irq }
    }

    /// `NicCaps` from the active features.
    fn nic_caps(&self) -> crate::NicCaps {
        let g = self.nic.lock();
        let cfg = &g.hw.cfg;
        let f = cfg.features;
        let mut c = crate::NicCaps::PROMISC;
        if f & netif_f::HW_CSUM != 0 {
            c = c | crate::NicCaps::TX_CSUM;
        }
        if f & netif_f::RXCSUM != 0 {
            c = c | crate::NicCaps::RX_CSUM;
        }
        if f & netif_f::TSO != 0 {
            c = c | crate::NicCaps::TSO;
        }
        if cfg.is_lro {
            c = c | crate::NicCaps::LRO;
        }
        if cfg.is_rss {
            c = c | crate::NicCaps::RSS;
        }
        if f & (netif_f::HW_VLAN_CTAG_RX | netif_f::HW_VLAN_CTAG_TX) != 0 {
            c = c | crate::NicCaps::VLAN_TAGGING;
        }
        c
    }
}

/// The stack-facing adapter for one Atlantic port.
#[derive(Debug)]
pub struct AqNetIf {
    pub nic: TcbArc<AqNic>,
}

impl narf_net::Interface for AqNetIf {
    fn name(&self) -> &str {
        self.nic.ndev.ifname.get()
    }
    fn mac(&self) -> [u8; 6] {
        self.nic.lock().ndev.dev_addr
    }
    fn mtu(&self) -> u32 {
        self.nic.lock().ndev.mtu
    }
    fn link_up(&self) -> bool {
        netif_carrier_ok(&self.nic) && netif_device_present(&self.nic)
    }
    fn offloads(&self) -> narf_net::OffloadCapabilities {
        aq_ndev_offloads(self.nic.lock().hw.cfg.features)
    }
    fn num_rx_queues(&self) -> u16 {
        self.queues().0
    }
    fn num_tx_queues(&self) -> u16 {
        self.queues().1
    }
    fn rss(&self) -> Option<narf_net::rss::RssConfig> {
        self.rss_config()
    }
    fn queue_affinity(&self, q: u16) -> narf_net::rss::QueueAffinity {
        self.affinity(q)
    }
    fn rx_ring(&self) -> &IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>> {
        crate::publish::note_rx_mirror_attached(self.nic.ndev.ifname.get());
        &self.nic.ndev.rx_ipc_ring
    }
    fn tx_ring(&self) -> &IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>> {
        &self.nic.ndev.tx_ipc_ring
    }
    /// Queue `q`'s own ring (one per RX queue, as Linux has one NAPI
    /// context per vector); `None` past `real_num_rx_queues`.
    fn rx_queue_ring(
        &self,
        q: u16,
    ) -> Option<&IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>>> {
        if q >= self.queues().0 {
            return None;
        }
        self.nic.ndev.rx_queue_ring(q)
    }
}

impl crate::HwNic for AqNetIf {
    fn name(&self) -> &'static str {
        self.nic.ndev.ifname.get()
    }
    fn mac(&self) -> [u8; 6] {
        self.nic.lock().ndev.dev_addr
    }
    fn mtu(&self) -> u32 {
        self.nic.lock().ndev.mtu
    }
    fn link_up(&self) -> bool {
        <Self as narf_net::Interface>::link_up(self)
    }
    fn model(&self) -> crate::NicModel {
        match self.nic.board.family {
            crate::pci::AqFamily::Atl2 => crate::NicModel::MarvellAqc113,
            crate::pci::AqFamily::Atl => crate::NicModel::MarvellAqc100,
        }
    }
    fn caps(&self) -> crate::NicCaps {
        self.nic_caps()
    }
    fn ring_capacity(&self) -> usize {
        self.nic.lock().hw.cfg.txds as usize
    }
    fn rx_ring(&self) -> &IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>> {
        <Self as narf_net::Interface>::rx_ring(self)
    }
    fn tx_ring(&self) -> &IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>> {
        <Self as narf_net::Interface>::tx_ring(self)
    }
    fn num_rx_queues(&self) -> u16 {
        self.queues().0
    }
    fn num_tx_queues(&self) -> u16 {
        self.queues().1
    }
    fn rss(&self) -> Option<narf_net::rss::RssConfig> {
        self.rss_config()
    }
    fn queue_affinity(&self, q: u16) -> narf_net::rss::QueueAffinity {
        self.affinity(q)
    }
}

/// The transmit-queue contract (`narf_net::txq`): one `TxQueue` per
/// `netdev_queue`, stopped and woken where Linux's Atlantic does
/// (`aq_ring_update_queue_state` from `aq_nic_xmit` and after
/// `aq_ring_tx_clean`), flows mapped by `netdev_pick_tx`.
impl narf_net::txq::TxBackpressure for AqNetIf {
    fn tx_queue_count(&self) -> u16 {
        aq_ndev_real_tx_queues(&self.nic) as u16
    }
    fn tx_queue(&self, q: u16) -> Option<TcbArc<TxQueue>> {
        aq_ndev_backpressure_queue(&self.nic, q)
    }
    fn tx_select_queue(&self, frame: &[u8]) -> u16 {
        netdev_pick_tx(&self.nic.lock(), frame) as u16
    }
    fn tx_select_queue_skb(&self, frame: &[u8], skb: narf_net::txq::TxSkbInfo) -> u16 {
        netdev_pick_tx_skb(&self.nic.lock(), frame, skb.priority, skb.rx_queue) as u16
    }
    /// XPS may only steer within the priority's traffic class
    /// (`__get_xps_queue_idx`'s TC check).
    fn tx_queue_valid_for_priority(&self, q: u16, priority: u32) -> bool {
        let (qoffset, qcount) = tc_queue_range(&self.nic.lock(), priority);
        let q = u32::from(q);
        q >= qoffset && q < qoffset + qcount
    }
    fn try_xmit_requeue(
        &self,
        q: u16,
        frame: Frame,
        meta: TxMeta,
    ) -> Result<(), (TxRefusal, Option<Frame>)> {
        aq_ndev_try_xmit_requeue(&self.nic, q, frame, meta)
    }
    /// Linux maps every skb on `skb->queue_mapping`, the queue the core
    /// picked (`netdev_core_pick_tx`).
    fn tx_uses_picked_queue(&self) -> bool {
        true
    }
    fn tx_link_speed_mbps(&self) -> u32 {
        if netif_carrier_ok(&self.nic) {
            self.nic.lock().link_status.mbps
        } else {
            0
        }
    }
    fn try_xmit(&self, q: u16, frame: Frame, meta: TxMeta) -> Result<(), TxRefusal> {
        aq_ndev_try_xmit(&self.nic, q, frame, meta)
    }
    fn try_xmit_copy(
        &self,
        q: u16,
        frame: &[u8],
        meta: TxMeta,
        charge: Option<narf_net::txq::TxCharge>,
    ) -> Result<(), TxRefusal> {
        aq_ndev_try_xmit_copy(&self.nic, q, frame, meta, charge)
    }
}

impl narf_net::iface::DeviceControl for AqNetIf {
    fn unicast_filter(&self) -> bool {
        true
    }

    /// `ndo_set_mac_address` + `ndo_change_mtu` + `ndo_set_rx_mode`.
    fn configure(&self, config: &narf_net::iface::DeviceConfig) -> Result<(), i32> {
        let (mac, mtu) = {
            let g = self.nic.lock();
            (g.ndev.dev_addr, g.ndev.mtu)
        };
        if config.mac != mac {
            aq_ndev_set_mac_address(&self.nic, config.mac).map_err(NicError::errno)?;
        }
        if config.mtu != mtu {
            aq_ndev_change_mtu(&self.nic, config.mtu).map_err(NicError::errno)?;
        }
        {
            let mut g = self.nic.lock();
            // Only the rx-mode bits change; IFF_BROADCAST / IFF_MULTICAST
            // (`ether_setup`) and IFF_UP stay.
            let mut flags = g.ndev.flags & !(IFF_PROMISC | IFF_ALLMULTI);
            if config.promiscuous {
                flags |= IFF_PROMISC;
            }
            if config.all_multicast {
                flags |= IFF_ALLMULTI;
            }
            g.ndev.flags = flags;
            g.ndev.uc = config
                .addresses
                .iter()
                .filter(|a| a.unicast)
                .map(|a| a.addr)
                .collect();
            g.ndev.mc = config
                .addresses
                .iter()
                .filter(|a| !a.unicast)
                .map(|a| a.addr)
                .collect();
        }
        aq_ndev_set_multicast_settings(&self.nic);
        Ok(())
    }

    fn nic(&self) -> Option<&dyn narf_net::nic::NicControl> {
        Some(self)
    }
}
