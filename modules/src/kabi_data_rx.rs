// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Kernel side of the module registry adapter (`narf_netif_publish_rings`
//! and the queue-info / ring exports, `kabi.rs`): a module interface's
//! `narf_net::Interface` with its frame rings, like built-in Atlantic's
//! `AqNetIf` (`register_netdev` → `narf_net::registry().register`).
//!
//! The adapter lives here because an `Interface` is a trait object and its
//! rings are kernel `narf_ipc` channels. What it answers comes from three
//! places, none of them an upcall (registry consumers call it under the
//! registry lock, which an upcall into module code must never run under):
//!
//! - name, MAC, MTU, carrier and offloads: the kernel's own interface entry,
//!   which the module already keeps current (`narf_netif_set_link_info`,
//!   `_set_offloads`, the stack's configuration);
//! - queue counts, RSS and per-queue affinity: pushed by the module
//!   ([`set_queue_info`], [`set_rss`], [`set_queue_affinity`]);
//! - frames: the module pushes each ring consumer's copy ([`ring_rx`], or
//!   [`ring_rx_dma`] handing over the coherent buffer it copied into, so
//!   the mirror is copied once, as built in) into
//!   the aggregate ring (`Interface::rx_ring`) or, once a consumer took it,
//!   its queue's own ring (`Interface::rx_queue_ring`, Linux's per-vector
//!   NAPI delivery tagged by `skb_record_rx_queue`). Which rings consumers
//!   took is [`attach_state`]; the module asks at the start of every
//!   receive pass (and on its poller pass) and attaches its driver's rings
//!   then, so the first frame received after a take reaches the consumer. The IPC TX ring
//!   (`Interface::tx_ring`) is drained by a kernel task into the module's
//!   owned-frame path ([`crate::kabi_data::XMIT_OWNED`]), as built-in
//!   Atlantic's TX pump hands its frames to `aq_ndev_start_xmit`.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use narf_ipc::{channel, Consumer, Producer};
use narf_lib::id::DomainId;
use narf_lib::sync::{IrqSafeSpinLock, OnceLock};
use narf_net::{Frame, RX_RING_N, TX_RING_N};

use crate::kabi_data::{EBUSY, EINVAL, ENODEV, EOPNOTSUPP};

/// Queues a module interface can publish rings for (`AQ_HW_QUEUES_MAX`;
/// one bit each in [`attach_state`]).
pub const RING_QUEUES_MAX: usize = 64;
/// `narf_netif_ring_rx`'s ring: the aggregate one.
pub const RING_ALL: u32 = u32::MAX;
/// RSS key / indirection-table limits (`ETH_RSS_HASH_KEY` 40 bytes on
/// Atlantic, a 64-entry table; wider hardware pads).
pub const RSS_KEY_MAX: usize = 64;
pub const RSS_TABLE_MAX: usize = 512;
const ENOBUFS: i32 = -105;
const ENOENT: i32 = -2;

/// One RX queue's own ring.
struct QueueRing {
    prod: IrqSafeSpinLock<Option<Producer<Frame, RX_RING_N>>>,
    cons: IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>>,
}

/// What the adapter and the module's exports share.
pub(crate) struct RingState {
    ifindex: u32,
    name: narf_lib::tcb_arena::TcbString,
    domain: DomainId,
    nrx: AtomicU32,
    ntx: AtomicU32,
    rss: IrqSafeSpinLock<Option<narf_net::rss::RssConfig>>,
    affinity: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<narf_net::rss::QueueAffinity>>,
    rx_prod: IrqSafeSpinLock<Option<Producer<Frame, RX_RING_N>>>,
    queues: [OnceLock<QueueRing>; RING_QUEUES_MAX],
    /// A consumer asked for the aggregate ring (built in:
    /// `note_rx_mirror_attached`).
    all_attached: AtomicBool,
    /// Bit `q`: a consumer took queue `q`'s ring.
    queue_attached: AtomicU64,
    retired: AtomicBool,
    /// Frames pushed and frames a full ring refused.
    pushed: AtomicU64,
    overruns: AtomicU64,
}

impl RingState {
    fn queue_ring(&self, q: u16) -> Option<&QueueRing> {
        let slot = self.queues.get(usize::from(q))?;
        Some(slot.get_or_init(|| {
            let (prod, cons) = channel::<Frame, RX_RING_N>();
            QueueRing {
                prod: IrqSafeSpinLock::new(Some(prod)),
                cons: IrqSafeSpinLock::new(Some(cons)),
            }
        }))
    }
}

/// The registered `Interface`.
struct ModuleNetIf {
    state: narf_lib::tcb_arena::TcbArc<RingState>,
    rx_cons: IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>>,
    tx_prod: IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>>,
}

impl narf_net::Interface for ModuleNetIf {
    fn name(&self) -> &str {
        &self.state.name
    }
    fn mac(&self) -> [u8; 6] {
        narf_net::iface::lookup(&self.state.name).map_or([0; 6], |s| s.mac)
    }
    fn mtu(&self) -> u32 {
        narf_net::iface::lookup(&self.state.name).map_or(0, |s| s.mtu)
    }
    /// `netif_carrier_ok && netif_device_present` (a retired device has
    /// none).
    fn link_up(&self) -> bool {
        !self.state.retired.load(Ordering::Acquire)
            && narf_net::iface::lookup(&self.state.name).is_some_and(|s| s.carrier)
    }
    fn offloads(&self) -> narf_net::OffloadCapabilities {
        narf_net::iface::lookup(&self.state.name).map_or_else(Default::default, |s| s.offloads)
    }
    fn rx_ring(&self) -> &IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>> {
        self.state.all_attached.store(true, Ordering::Release);
        &self.rx_cons
    }
    fn tx_ring(&self) -> &IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>> {
        &self.tx_prod
    }
    fn num_rx_queues(&self) -> u16 {
        self.state.nrx.load(Ordering::Acquire).max(1) as u16
    }
    fn num_tx_queues(&self) -> u16 {
        self.state.ntx.load(Ordering::Acquire).max(1) as u16
    }
    fn rss(&self) -> Option<narf_net::rss::RssConfig> {
        self.state.rss.lock().clone()
    }
    fn queue_affinity(&self, q: u16) -> narf_net::rss::QueueAffinity {
        self.state
            .affinity
            .lock()
            .get(usize::from(q))
            .copied()
            .unwrap_or_default()
    }
    /// Queue `q`'s own ring, made on first request; the request attaches it
    /// (the module moves the queue's frames there on its next pass). `None`
    /// past `real_num_rx_queues`.
    fn rx_queue_ring(
        &self,
        q: u16,
    ) -> Option<&IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>>> {
        if u32::from(q) >= self.state.nrx.load(Ordering::Acquire).max(1)
            || usize::from(q) >= RING_QUEUES_MAX
        {
            return None;
        }
        let ring = self.state.queue_ring(q)?;
        self.state
            .queue_attached
            .fetch_or(1u64 << q, Ordering::AcqRel);
        Some(&ring.cons)
    }
}

/// The ring state of `(owner, dev, ifindex)`.
fn state(
    owner: u64,
    dev: u64,
    ifindex: u32,
) -> Result<narf_lib::tcb_arena::TcbArc<RingState>, i32> {
    if !narf_bus::driver_match::module_device_live(owner, dev) {
        return Err(ENODEV);
    }
    match crate::kabi_data::with_dev_opt(owner, dev, |d| d.rings.clone()).flatten() {
        Some(s) if s.ifindex == ifindex => Ok(s),
        Some(_) => Err(EINVAL),
        None => Err(EOPNOTSUPP),
    }
}

/// `narf_netif_publish_rings`: register the interface's `Interface` adapter
/// with the net registry. `-EBUSY` when published, `-EOPNOTSUPP` before the
/// owned-frame callback (the IPC TX ring sends through it) or without a
/// registry authority.
pub fn publish_rings(owner: u64, dev: u64, ifindex: u32, domain: DomainId) -> i32 {
    let tx = match crate::kabi_data::module_tx(owner, dev, ifindex) {
        Ok(t) => t,
        Err(e) => return e,
    };
    if crate::kabi_data::with_dev_opt(owner, dev, |d| d.rings.is_some()).unwrap_or(false) {
        return EBUSY;
    }
    let Some(auth) = narf_net::trusted_net_authority() else {
        return EOPNOTSUPP;
    };
    let (rx_prod, rx_cons) = channel::<Frame, RX_RING_N>();
    let (tx_prod, mut tx_cons) = channel::<Frame, TX_RING_N>();
    let state = narf_lib::tcb_arena::TcbArc::new(RingState {
        ifindex,
        name: tx.name.clone(),
        domain,
        nrx: AtomicU32::new(1),
        ntx: AtomicU32::new(1),
        rss: IrqSafeSpinLock::new(None),
        affinity: IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new()),
        rx_prod: IrqSafeSpinLock::new(Some(rx_prod)),
        queues: [const { OnceLock::new() }; RING_QUEUES_MAX],
        all_attached: AtomicBool::new(false),
        queue_attached: AtomicU64::new(0),
        retired: AtomicBool::new(false),
        pushed: AtomicU64::new(0),
        overruns: AtomicU64::new(0),
    });
    let stored = crate::kabi_data::with_dev(owner, dev, |d| {
        if d.rings.is_some() {
            return false;
        }
        d.rings = Some(state.clone());
        true
    });
    if !stored {
        return EBUSY;
    }
    let adapter = ModuleNetIf {
        state: state.clone(),
        rx_cons: IrqSafeSpinLock::new(Some(rx_cons)),
        tx_prod: IrqSafeSpinLock::new(Some(tx_prod)),
    };
    if narf_net::registry().register(&auth, adapter).is_err() {
        let _ = crate::kabi_data::with_dev_opt(owner, dev, |d| d.rings = None);
        return EBUSY;
    }
    // The IPC TX ring's consumer: `ndo_start_xmit` for every frame a ring
    // producer posts, with the offloads and timing it attached.
    let pump = state.clone();
    narf_scheduler::spawn(async move {
        while let Ok(frame) = tx_cons.recv().await {
            if pump.retired.load(Ordering::Acquire) {
                break;
            }
            let meta = frame.tx_meta();
            let _ = tx.offer(0, crate::kabi_data::XMIT_OWNED, frame, meta);
        }
    });
    0
}

/// The device went away: the adapter leaves the registry and its producers
/// close, so ring consumers see the end.
pub(crate) fn retire(state: &narf_lib::tcb_arena::TcbArc<RingState>) {
    state.retired.store(true, Ordering::Release);
    let _ = narf_net::registry().unregister(&state.name);
    drop(state.rx_prod.lock().take());
    for q in state.queues.iter().filter_map(OnceLock::get) {
        drop(q.prod.lock().take());
    }
}

/// `netif_set_real_num_rx_queues` / `_tx_queues` for the adapter.
pub fn set_queue_info(owner: u64, dev: u64, ifindex: u32, nrx: u32, ntx: u32) -> i32 {
    if nrx == 0 || ntx == 0 || nrx as usize > RING_QUEUES_MAX || ntx as usize > RING_QUEUES_MAX {
        return EINVAL;
    }
    let s = match state(owner, dev, ifindex) {
        Ok(s) => s,
        Err(e) => return e,
    };
    s.nrx.store(nrx, Ordering::Release);
    s.ntx.store(ntx, Ordering::Release);
    0
}

/// The RSS configuration the hardware runs (`aq_nic_cfg->aq_rss`): the
/// Toeplitz key and the indirection table of stack queues; an empty key
/// and table clear it (RSS off).
pub fn set_rss(owner: u64, dev: u64, ifindex: u32, key: &[u8], table: &[u8]) -> i32 {
    if key.len() > RSS_KEY_MAX || table.len() > RSS_TABLE_MAX || key.is_empty() != table.is_empty()
    {
        return EINVAL;
    }
    let s = match state(owner, dev, ifindex) {
        Ok(s) => s,
        Err(e) => return e,
    };
    *s.rss.lock() = (!key.is_empty()).then(|| narf_net::rss::RssConfig {
        key: key.to_vec(),
        indirection: table.to_vec(),
    });
    0
}

/// Queue `q`'s vector: its CPU and, with interrupts, its MSI-X / MSI vector
/// (`irq`, `u32::MAX` none; a kernel vector, 0..=255).
pub fn set_queue_affinity(owner: u64, dev: u64, ifindex: u32, q: u32, core: u32, irq: u32) -> i32 {
    if q as usize >= RING_QUEUES_MAX || (irq != u32::MAX && irq > 255) {
        return EINVAL;
    }
    let s = match state(owner, dev, ifindex) {
        Ok(s) => s,
        Err(e) => return e,
    };
    let mut a = s.affinity.lock();
    if a.len() <= q as usize {
        a.resize(q as usize + 1, narf_net::rss::QueueAffinity::default());
    }
    a[q as usize] = narf_net::rss::QueueAffinity {
        core,
        irq: (irq != u32::MAX).then_some(irq as u8),
    };
    0
}

/// Which rings consumers took: `(aggregate, queue bits)`.
pub fn attach_state(owner: u64, dev: u64, ifindex: u32) -> Result<(bool, u64), i32> {
    let s = state(owner, dev, ifindex)?;
    Ok((
        s.all_attached.load(Ordering::Acquire),
        s.queue_attached.load(Ordering::Acquire),
    ))
}

/// One ring consumer's copy of a received frame (built in:
/// `aq_ndev_rx_mirror`), pristine, with its skb fields: into the aggregate
/// ring ([`RING_ALL`]) or queue `ring`'s own (`-ENOENT` before a consumer
/// took it). A full ring drops the copy (`-ENOBUFS`).
#[allow(clippy::too_many_arguments)]
pub fn ring_rx(
    owner: u64,
    dev: u64,
    ifindex: u32,
    ring: u32,
    bytes: &[u8],
    queue: u16,
    meta: narf_net::RxMeta,
) -> i32 {
    let s = match state(owner, dev, ifindex) {
        Ok(s) => s,
        Err(e) => return e,
    };
    let qring = if ring == RING_ALL {
        None
    } else {
        match s.queues.get(ring as usize).and_then(OnceLock::get) {
            Some(r) => Some(r),
            None => return ENOENT,
        }
    };
    let Ok(buf) = narf_io::alloc_staging(bytes.len().max(1), s.domain) else {
        return -12;
    };
    let mut frame = Frame::with_offset_on_queue(buf, 0, bytes.len() as u32, queue);
    frame.payload_mut().copy_from_slice(bytes);
    frame.set_rx_meta(meta);
    let sent = match qring {
        Some(r) => r.prod.lock().as_mut().map(|p| p.try_send(frame).is_ok()),
        None => s.rx_prod.lock().as_mut().map(|p| p.try_send(frame).is_ok()),
    };
    match sent {
        Some(true) => {
            s.pushed.fetch_add(1, Ordering::Relaxed);
            0
        }
        Some(false) => {
            s.overruns.fetch_add(1, Ordering::Relaxed);
            ENOBUFS
        }
        None => ENODEV,
    }
}

/// [`ring_rx`] without the copy: the module's coherent buffer `dma` of DMA
/// device `dma_dev` (its `narf_dma_alloc_mapped` handle) becomes the
/// consumer's frame, payload `offset..offset + len`, and leaves the
/// module. `0` and `-ENOBUFS` (a full ring drops the frame) took the
/// buffer; `-EBUSY` (no such buffer, one too short for the window, or one
/// in use), `-ENOENT` (ring not taken) and `-ENODEV` left it the module's.
#[allow(clippy::too_many_arguments)]
pub fn ring_rx_dma(
    owner: u64,
    dev: u64,
    ifindex: u32,
    ring: u32,
    dma_dev: u64,
    dma: u64,
    offset: u32,
    len: u32,
    queue: u16,
    meta: narf_net::RxMeta,
) -> i32 {
    let s = match state(owner, dev, ifindex) {
        Ok(s) => s,
        Err(e) => return e,
    };
    let qring = if ring == RING_ALL {
        None
    } else {
        match s.queues.get(ring as usize).and_then(OnceLock::get) {
            Some(r) => Some(r),
            None => return ENOENT,
        }
    };
    let end = offset as usize + len as usize;
    let Some(buf) = narf_bus::driver_match::module_dma_take(owner, dma_dev, dma, end) else {
        return EBUSY;
    };
    let mut frame = Frame::with_offset_on_queue(buf, offset, len, queue);
    frame.set_rx_meta(meta);
    let sent = match qring {
        Some(r) => r.prod.lock().as_mut().map(|p| p.try_send(frame).is_ok()),
        None => s.rx_prod.lock().as_mut().map(|p| p.try_send(frame).is_ok()),
    };
    match sent {
        Some(true) => {
            s.pushed.fetch_add(1, Ordering::Relaxed);
            0
        }
        // Taken either way: the frame (and its buffer) is dropped.
        _ => {
            s.overruns.fetch_add(1, Ordering::Relaxed);
            ENOBUFS
        }
    }
}

/// `(pushed, overruns)` of `(owner, dev)`'s rings (smokes).
pub(crate) fn ring_counts(owner: u64, dev: u64) -> (u64, u64) {
    crate::kabi_data::with_dev_opt(owner, dev, |d| {
        d.rings.as_ref().map(|s| {
            (
                s.pushed.load(Ordering::Relaxed),
                s.overruns.load(Ordering::Relaxed),
            )
        })
    })
    .flatten()
    .unwrap_or((0, 0))
}
