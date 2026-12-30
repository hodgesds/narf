// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Kernel side of the module netdev datapath exports (`kabi.rs`, "Module
//! netdev datapath"): the transmit-queue contract, owned-frame handoff,
//! zero-copy TX pools and TX timestamps. The registry adapter with its frame
//! rings is [`crate::kabi_data_rx`], native XDP [`crate::kabi_data_xdp`].
//!
//! A full Ethernet driver built as a module (`drivers/net/aqc1xx`) runs the
//! same transmit code as built in: `ndo_start_xmit` behind the stack's
//! `pfifo_fast` qdisc (`narf_net::txq`), per-queue `netif_tx_stop_queue` /
//! `netif_tx_wake_queue`, `NETDEV_TX_BUSY` handing the skb back for
//! `dev_requeue_skb`, frames the stack builds in the queue's 64 KiB DMA pool
//! mapped in place by `aq_nic_map_skb`, `skb->priority`, and
//! `skb_tx_timestamp`. None of those objects can cross the C ABI, so the
//! kernel keeps every one and the module holds opaque `u64` handles
//! (`DATAPATH_ABI_DESIGN.md`, "Module netdev datapath"):
//!
//! - **TX queues** ([`txq_create`]): a kernel `narf_net::txq::TxQueue`
//!   (`struct netdev_queue`) per module queue, owned by the module (not a
//!   device: the driver allocates its queues before and between probes) and
//!   retired at unload. The module's stop / wake / wake pass are this
//!   queue's, so the qdisc sees the state the driver set.
//! - **TX pools** ([`pool_create`]): a kernel `narf_io::pool::DmaPool` per
//!   module pool, in the module's effective domain, handed to the stack with
//!   [`set_tx_pools`] (`enable_zero_copy_tx_context`).
//! - **Frames**: every owned `narf_net::Frame` the stack offers is parked in
//!   the device's slab and the module gets its handle plus a
//!   [`TXF_REC_LEN`]-byte record (buffer CPU / device address, payload window,
//!   `TxTiming`, timestamp request). The module maps the buffer in place and
//!   ends the frame with [`frame_free`] (`dev_kfree_skb_any`) or
//!   [`frame_recycle`] (`pool.release(frame.into_parts().0)`); a busy refusal
//!   hands the handle back ([`XMIT_RETURNED`]) and the stack requeues the
//!   frame. The sender's byte charge (`tcp_wfree`) and timestamp request stay
//!   in the kernel frame.
//! - **Timestamp requests**: a frame's `raw_sock::TxTstamp` gets its own
//!   handle ([`tstamp_op`]), so a driver may keep it past the frame
//!   (`TxTstamp::keep`, the PTP skb ring) as built in.
//!
//! The CPU address of a frame buffer is given to the module for the same
//! reason `narf_dma_alloc_mapped` returns one (`DATAPATH_ABI_DESIGN.md`, "DMA
//! safety"): module scope keeps the kernel's direct map reachable, so the
//! pointer grants no access the module's domain did not already have.
//!
//! Upcalls never run under a lock of this file, and every one enters the
//! module through `call_in_module_context` (pinned, its effective domain), so
//! an unloading module is never entered: the call fails and the frame is
//! taken back and dropped.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use narf_lib::id::DomainId;
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbArc;
use narf_net::txq::{TxQueue, TxQueueGeometry, TxRefusal, TxSkbInfo};

pub(crate) const ENODEV: i32 = -19;
pub(crate) const EINVAL: i32 = -22;
pub(crate) const EBUSY: i32 = -16;
pub(crate) const EOPNOTSUPP: i32 = -95;

// ── upcalls ─────────────────────────────────────────────────────────

/// `narf_netif_set_tx_frame_callback`'s callback: offer owned frame `frame`
/// (its [`TXF_REC_LEN`]-byte record at `rec`) to queue `q` with its packed
/// `TxMeta` (`narf_bus::driver_match::pack_module_tx_meta`). `mode` is
/// [`XMIT_TRY`], [`XMIT_REQUEUE`] or [`XMIT_OWNED`]; the result one of
/// [`XMIT_OK`], [`XMIT_BUSY`], [`XMIT_DROPPED`], optionally with
/// [`XMIT_RETURNED`].
pub type ModuleTxFrameFn = extern "C" fn(
    dev: u64,
    q: u32,
    mode: u32,
    frame: u64,
    rec: *const u8,
    rec_len: usize,
    meta: u64,
) -> i32;

/// `narf_netif_set_tx_backpressure`'s query callback: [`QUERY_QUEUE_COUNT`]
/// (`real_num_tx_queues`), [`QUERY_QUEUE`] (queue `q`'s TX-queue handle, 0
/// none), [`QUERY_LINK_SPEED`] (Mbit/s, 0 unknown).
pub type ModuleTxQueryFn = extern "C" fn(dev: u64, op: u32, q: u32) -> u64;

/// `narf_netif_set_tx_backpressure`'s queue selection (`ndo_select_queue` /
/// `netdev_pick_tx`): `mode` [`SELECT_FRAME`] or [`SELECT_SKB`] (with
/// `skb->priority` and the recorded RX queue, `u32::MAX` none).
pub type ModuleTxSelectFn = extern "C" fn(
    dev: u64,
    frame: *const u8,
    len: usize,
    priority: u32,
    rx_queue: u32,
    mode: u32,
) -> u32;

/// `try_xmit`: the frame is consumed whatever the outcome.
pub const XMIT_TRY: u32 = 0;
/// `try_xmit_requeue` (`dev_hard_start_xmit` from the qdisc): a busy frame
/// may be handed back.
pub const XMIT_REQUEUE: u32 = 1;
/// The owned-frame send hook (`ndo_start_xmit` outside the queue contract:
/// the IPC TX ring, packet sockets with a hardware timestamp request).
pub const XMIT_OWNED: u32 = 2;
/// `try_xmit_copy` for a module that set [`BP_XMIT_COPY`]: `rec[..rec_len]`
/// is the stack's lent frame (for the call only), `frame` the sender's
/// byte charge by handle (0: none), which the module owns from then on and
/// ends with `narf_txf_free` (at its clean, or at once when it refuses).
pub const XMIT_COPY: u32 = 3;

pub const XMIT_OK: i32 = 0;
pub const XMIT_BUSY: i32 = 1;
pub const XMIT_DROPPED: i32 = 2;
/// The module did not keep the handle: the kernel takes the frame back.
pub const XMIT_RETURNED: i32 = 4;

pub const QUERY_QUEUE_COUNT: u32 = 0;
pub const QUERY_QUEUE: u32 = 1;
pub const QUERY_LINK_SPEED: u32 = 2;

pub const SELECT_FRAME: u32 = 0;
pub const SELECT_SKB: u32 = 1;

/// `narf_netif_set_tx_backpressure` flags: every frame is sent on the queue
/// the stack picked (`TxBackpressure::tx_uses_picked_queue`).
pub const BP_USES_PICKED_QUEUE: u32 = 1 << 0;
/// The module runs `try_xmit_copy` itself ([`XMIT_COPY`]): the lent bytes
/// and the charge cross, and the driver's own copy path builds the skb.
pub const BP_XMIT_COPY: u32 = 1 << 1;

// ── the TX frame record ─────────────────────────────────────────────

/// Bytes of the record an offered frame comes with (little-endian):
///
/// | Off | Size | Field |
/// |---|---|---|
/// | 0 | 8 | CPU address of the buffer's byte 0 |
/// | 8 | 8 | device address of the buffer's byte 0 |
/// | 16 | 4 | buffer length |
/// | 20 | 4 | payload offset |
/// | 24 | 4 | payload length |
/// | 28 | 2 | `Frame::queue` (the pool queue it was built for) |
/// | 30 | 2 | flags: bit 0 timestamp cookie, bit 1 launch time, bit 2 `TxTiming::queue` (`skb->priority`) present |
/// | 32 | 8 | `TxTiming::timestamp_cookie` (`SKBTX_HW_TSTAMP`) |
/// | 40 | 8 | `TxTiming::launch_time_ns` |
/// | 48 | 2 | `TxTiming::queue` |
/// | 50 | 6 | reserved, zero |
/// | 56 | 8 | timestamp-request handle (`raw_sock::TxTstamp`), 0 none |
pub const TXF_REC_LEN: usize = 64;
pub const TXF_HAS_COOKIE: u16 = 1 << 0;
pub const TXF_HAS_LAUNCH: u16 = 1 << 1;
pub const TXF_HAS_PRIORITY: u16 = 1 << 2;

/// The record for `frame`, its timestamp request parked as `tstamp`.
pub(crate) fn frame_record(frame: &narf_net::Frame, tstamp: u64) -> [u8; TXF_REC_LEN] {
    let mut r = [0u8; TXF_REC_LEN];
    let buf = frame.buf();
    let timing = frame.tx_timing();
    r[0..8].copy_from_slice(&(buf.cpu_ptr::<u8>() as u64).to_le_bytes());
    r[8..16].copy_from_slice(&buf.dma_addr().raw().to_le_bytes());
    r[16..20].copy_from_slice(&(buf.len() as u32).to_le_bytes());
    r[20..24].copy_from_slice(&frame.offset().to_le_bytes());
    r[24..28].copy_from_slice(&frame.len().to_le_bytes());
    r[28..30].copy_from_slice(&frame.queue().to_le_bytes());
    let mut flags = 0u16;
    if let Some(c) = timing.timestamp_cookie {
        flags |= TXF_HAS_COOKIE;
        r[32..40].copy_from_slice(&c.to_le_bytes());
    }
    if let Some(t) = timing.launch_time_ns {
        flags |= TXF_HAS_LAUNCH;
        r[40..48].copy_from_slice(&t.to_le_bytes());
    }
    if let Some(q) = timing.queue {
        flags |= TXF_HAS_PRIORITY;
        r[48..50].copy_from_slice(&q.to_le_bytes());
    }
    r[30..32].copy_from_slice(&flags.to_le_bytes());
    r[56..64].copy_from_slice(&tstamp.to_le_bytes());
    r
}

// ── owner-scoped objects: TX queues, TX pools, XDP programs ─────────

/// Handles are global, monotonic and never reused, so a stale handle never
/// names a later object.
static NEXT_HANDLE: AtomicU64 = AtomicU64::new(1);

pub(crate) fn next_handle() -> u64 {
    NEXT_HANDLE.fetch_add(1, Ordering::Relaxed)
}

pub(crate) enum OwnerObj {
    TxQueue(TcbArc<TxQueue>),
    Pool(narf_lib::tcb_arena::TcbArc<narf_io::pool::DmaPool>),
    Prog(crate::kabi_data_xdp::ProgEntry),
    /// An `xdp_do_redirect` target the module holds until `xdp_do_flush`.
    Target(narf_net::bypass::classifier::XdpRedirectTarget),
}

pub(crate) struct OwnerEntry {
    pub(crate) owner: u64,
    pub(crate) obj: OwnerObj,
}

/// Arena-backed (was `BTreeMap`): handles are monotonic and the
/// table is small, so a linear-scan `TcbVec` of pairs keeps the
/// buffer out of the registering module's domain.
pub(crate) static OWNER_OBJS: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<(u64, OwnerEntry)>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

pub(crate) fn owner_insert(owner: u64, obj: OwnerObj) -> u64 {
    let h = next_handle();
    OWNER_OBJS.lock().push((h, OwnerEntry { owner, obj }));
    h
}

/// Drop `owner`'s object `h`; `false` for a foreign or stale handle.
pub(crate) fn owner_release(owner: u64, h: u64) -> bool {
    let removed = {
        let mut g = OWNER_OBJS.lock();
        g.iter()
            .position(|(k, e)| *k == h && e.owner == owner)
            .map(|i| g.swap_remove(i).1)
    };
    removed.is_some()
}

/// Kernel TX queue `h` of `owner`.
pub(crate) fn owner_txq(owner: u64, h: u64) -> Option<TcbArc<TxQueue>> {
    let g = OWNER_OBJS.lock();
    match g.iter().find(|(k, _)| *k == h).map(|(_, e)| e) {
        Some(OwnerEntry {
            owner: o,
            obj: OwnerObj::TxQueue(q),
        }) if *o == owner => Some(q.clone()),
        _ => None,
    }
}

/// Kernel TX pool `h` of `owner`.
pub(crate) fn owner_pool(
    owner: u64,
    h: u64,
) -> Option<narf_lib::tcb_arena::TcbArc<narf_io::pool::DmaPool>> {
    let g = OWNER_OBJS.lock();
    match g.iter().find(|(k, _)| *k == h).map(|(_, e)| e) {
        Some(OwnerEntry {
            owner: o,
            obj: OwnerObj::Pool(p),
        }) if *o == owner => Some(p.clone()),
        _ => None,
    }
}

/// Unload: every queue, pool and program the module still holds goes. A
/// stack reference to a queue or pool (a queued skb's `TxAccount`, a built
/// frame) keeps that object alive on its own, without module code.
pub fn retire_owner(owner: u64) {
    let removed: narf_lib::tcb_arena::TcbVec<OwnerEntry> = {
        let mut g = OWNER_OBJS.lock();
        let mut removed = narf_lib::tcb_arena::TcbVec::new();
        let mut i = 0;
        while i < g.len() {
            if g[i].1.owner == owner {
                removed.push(g.swap_remove(i).1);
            } else {
                i += 1;
            }
        }
        removed
    };
    drop(removed);
}

// ── TX queues (`struct netdev_queue`) ───────────────────────────────

/// `narf_txq_op` operations.
pub const TXQ_IS_STOPPED: u32 = 0;
pub const TXQ_STOP: u32 = 1;
pub const TXQ_WAKE: u32 = 2;
pub const TXQ_REFUSED: u32 = 3;
pub const TXQ_RESET: u32 = 4;
pub const TXQ_RUN_WAKEUPS: u32 = 5;
pub const TXQ_ACTIVATE: u32 = 6;
pub const TXQ_DEACTIVATE: u32 = 7;
pub const TXQ_IS_ACTIVE: u32 = 8;
pub const TXQ_RESTARTS: u32 = 9;
pub const TXQ_BUSY: u32 = 10;
pub const TXQ_SENT: u32 = 11;
pub const TXQ_COMPLETED: u32 = 12;
pub const TXQ_QDISC_LEN: u32 = 13;

/// A kernel TX queue for a `ring_len`-descriptor ring whose worst frame takes
/// `max_frame_descs` descriptors (`TxQueue::new`). 0 on a bad geometry.
pub fn txq_create(owner: u64, ring_len: u32, max_frame_descs: u32) -> u64 {
    if ring_len == 0 || max_frame_descs == 0 {
        return 0;
    }
    let q = TxQueue::new(TxQueueGeometry {
        ring_len,
        max_frame_descs,
    });
    owner_insert(owner, OwnerObj::TxQueue(q))
}

/// One operation on the module's queue `h` (see the `TXQ_*` codes): the
/// value it reads, 0 for a plain action, `-EINVAL` for a bad handle or
/// operation. `TXQ_SENT` takes the bytes and one free-descriptor sample
/// (`a`, `b`); `TXQ_COMPLETED` the packets in `a`'s low and the free
/// descriptors in its high half, the bytes in `b`. `TXQ_RUN_WAKEUPS` runs
/// the qdisc and resumes waiters (`net_tx_action`), which may transmit
/// through the module: no module lock may be held across it.
pub fn txq_op(owner: u64, h: u64, op: u32, a: u64, b: u64) -> i64 {
    let Some(q) = owner_txq(owner, h) else {
        return i64::from(EINVAL);
    };
    match op {
        TXQ_IS_STOPPED => i64::from(q.is_stopped()),
        TXQ_STOP => {
            q.stop();
            0
        }
        TXQ_WAKE => i64::from(q.wake()),
        TXQ_REFUSED => {
            q.refused();
            0
        }
        TXQ_RESET => {
            q.reset();
            0
        }
        TXQ_RUN_WAKEUPS => q.run_wakeups() as i64,
        TXQ_ACTIVATE => {
            q.activate();
            0
        }
        TXQ_DEACTIVATE => {
            q.deactivate();
            0
        }
        TXQ_IS_ACTIVE => i64::from(q.is_active()),
        TXQ_RESTARTS => q.restarts() as i64,
        TXQ_BUSY => q.busy() as i64,
        TXQ_SENT => {
            let free = b as u32;
            q.sent(a as u32, || free);
            0
        }
        TXQ_COMPLETED => {
            q.completed(a as u32, b, (a >> 32) as u32);
            0
        }
        TXQ_QDISC_LEN => i64::from(q.qdisc_len()),
        _ => i64::from(EINVAL),
    }
}

// ── TX pools (`narf_io::pool::DmaPool`) ─────────────────────────────

/// `narf_txpool_op` operations.
pub const POOL_PREFILL: u32 = 0;
pub const POOL_AVAILABLE: u32 = 1;
pub const POOL_BUF_LEN: u32 = 2;

/// Largest buffer a module pool may hold (`GSO_LEGACY_MAX_SIZE`).
pub const POOL_MAX_BUF: usize = 64 * 1024;
/// Most buffers a module pool may hold (`txds / 33` of an 8 Ki-descriptor
/// ring, rounded up).
pub const POOL_MAX_CAP: usize = 256;

/// A kernel pool of up to `cap` coherent `buf_len`-byte buffers in `domain`
/// (the module's effective domain). 0 on bad sizes, and always 0 in
/// `IommuMode::PerDomain`: an unscoped pool has no requester, so its
/// prefill would refuse and the pool would stay silently empty. Use
/// [`pool_create_for`] there.
pub fn pool_create(owner: u64, buf_len: usize, cap: usize, domain: DomainId) -> u64 {
    if buf_len == 0 || buf_len > POOL_MAX_BUF || cap == 0 || cap > POOL_MAX_CAP {
        return 0;
    }
    if !narf_io::iommu::mode().identity_dma_allowed() {
        return 0;
    }
    let pool = TcbArc::new(narf_io::pool::DmaPool::new(buf_len, domain, cap));
    owner_insert(owner, OwnerObj::Pool(pool))
}

/// Device-scoped variant of `pool_create`; sizes and authority fail closed.
pub fn pool_create_for(
    owner: u64,
    device: u64,
    buf_len: usize,
    cap: usize,
    domain: DomainId,
) -> u64 {
    if buf_len == 0 || buf_len > POOL_MAX_BUF || cap == 0 || cap > POOL_MAX_CAP {
        return 0;
    }
    let Ok(dma) = narf_bus::driver_match::module_dma_device(owner, device, 32) else {
        return 0;
    };
    let pool = TcbArc::new(narf_io::pool::DmaPool::new_for(dma, buf_len, domain, cap));
    owner_insert(owner, OwnerObj::Pool(pool))
}

/// One operation on the module's pool `h`: `POOL_PREFILL` (allocate up to
/// `arg` buffers outside the pool lock, returns how many),
/// `POOL_AVAILABLE`, `POOL_BUF_LEN`; `-EINVAL` for a bad handle.
pub fn pool_op(owner: u64, h: u64, op: u32, arg: u64) -> i64 {
    let Some(p) = owner_pool(owner, h) else {
        return i64::from(EINVAL);
    };
    match op {
        POOL_PREFILL => p.prefill(arg.min(POOL_MAX_CAP as u64) as usize) as i64,
        POOL_AVAILABLE => p.available() as i64,
        POOL_BUF_LEN => p.buf_len() as i64,
        _ => i64::from(EINVAL),
    }
}

// ── per-device state: the frame slab and the TX registration ────────

/// What a device slab slot holds.
pub(crate) enum Held {
    /// An owned frame the module holds (`buff->skb`). Boxed in the
    /// TCB arena like the slab storage itself: `Frame` is 224+ bytes
    /// against the other variants' 16, and arena storage keeps the
    /// parked frame reachable from every domain scope that can take
    /// it back out.
    Frame(narf_lib::tcb_arena::TcbBox<narf_net::Frame>),
    /// A sender's timestamp request the module holds.
    Tstamp(Arc<narf_net::raw_sock::TxTstamp>),
    /// A sender's byte charge riding a frame the module built
    /// ([`XMIT_COPY`]; `skb->destructor`'s TSQ accounting), held for its
    /// `Drop`.
    Charge(#[allow(dead_code)] narf_net::txq::TxCharge),
}

/// Generation-checked slab: a handle is `generation << 32 | index + 1`.
#[derive(Default)]
pub(crate) struct Slab {
    slots: narf_lib::tcb_arena::TcbVec<(u32, Option<Held>)>,
    free: narf_lib::tcb_arena::TcbVec<u32>,
    live: usize,
}

impl Slab {
    pub(crate) fn insert(&mut self, v: Held) -> u64 {
        let idx = match self.free.pop() {
            Some(i) => i,
            None => {
                self.slots.push((0, None));
                (self.slots.len() - 1) as u32
            }
        };
        let slot = &mut self.slots[idx as usize];
        slot.0 = slot.0.wrapping_add(1);
        slot.1 = Some(v);
        self.live += 1;
        (u64::from(slot.0) << 32) | (u64::from(idx) + 1)
    }

    fn index(&self, h: u64) -> Option<usize> {
        let idx = (h as u32).checked_sub(1)? as usize;
        let slot = self.slots.get(idx)?;
        (slot.0 == (h >> 32) as u32 && slot.1.is_some()).then_some(idx)
    }

    pub(crate) fn get(&self, h: u64) -> Option<&Held> {
        self.index(h).and_then(|i| self.slots[i].1.as_ref())
    }

    pub(crate) fn take(&mut self, h: u64) -> Option<Held> {
        let i = self.index(h)?;
        let v = self.slots[i].1.take();
        self.free.push(i as u32);
        self.live -= 1;
        v
    }

    pub(crate) fn len(&self) -> usize {
        self.live
    }

    fn drain(&mut self) -> narf_lib::tcb_arena::TcbVec<Held> {
        self.free.clear();
        self.live = 0;
        core::mem::take(&mut self.slots)
            .into_iter()
            .filter_map(|(_, v)| v)
            .collect()
    }
}

/// One module device's datapath state.
pub(crate) struct DevData {
    pub(crate) owner: u64,
    pub(crate) token: u64,
    pub(crate) slab: Slab,
    /// The interface's owned-frame path (`narf_netif_set_tx_frame_callback`).
    pub(crate) tx: Option<narf_lib::tcb_arena::TcbArc<ModuleTx>>,
    /// The registry adapter (`narf_netif_publish_rings`).
    pub(crate) rings: Option<narf_lib::tcb_arena::TcbArc<crate::kabi_data_rx::RingState>>,
    /// The `ndo_bpf` registration (`narf_netif_set_xdp`), by interface name.
    pub(crate) xdp_iface: Option<narf_lib::tcb_arena::TcbString>,
}

pub(crate) static DEVS: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<DevData>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// Run `f` on `(owner, token)`'s state, created on first use.
pub(crate) fn with_dev<R>(owner: u64, token: u64, f: impl FnOnce(&mut DevData) -> R) -> R {
    let mut g = DEVS.lock();
    let i = match g.iter().position(|d| d.owner == owner && d.token == token) {
        Some(i) => i,
        None => {
            g.push(DevData {
                owner,
                token,
                slab: Slab::default(),
                tx: None,
                rings: None,
                xdp_iface: None,
            });
            g.len() - 1
        }
    };
    f(&mut g[i])
}

/// Run `f` on `(owner, token)`'s state if it exists.
pub(crate) fn with_dev_opt<R>(
    owner: u64,
    token: u64,
    f: impl FnOnce(&mut DevData) -> R,
) -> Option<R> {
    let mut g = DEVS.lock();
    g.iter_mut()
        .find(|d| d.owner == owner && d.token == token)
        .map(f)
}

/// Take `h` out of `(owner, token)`'s slab.
pub(crate) fn slab_take(owner: u64, token: u64, h: u64) -> Option<Held> {
    with_dev_opt(owner, token, |d| d.slab.take(h)).flatten()
}

/// Take `h` out of `(owner, token)`'s slab only when `is` accepts what it
/// holds; anything else stays where it is, under its handle.
pub(crate) fn slab_take_if(
    owner: u64,
    token: u64,
    h: u64,
    is: impl FnOnce(&Held) -> bool,
) -> Option<Held> {
    with_dev_opt(owner, token, |d| match d.slab.get(h) {
        Some(v) if is(v) => d.slab.take(h),
        _ => None,
    })
    .flatten()
}

/// A retired device context (unplug, failed probe, unload): the interface's
/// registrations go and whatever the module still held is reclaimed. A frame
/// still held is a buffer the device may yet read (its rings were not
/// drained), so its memory is quarantined (never freed); its byte charge and
/// timestamp request are released, as when Linux frees the skb.
pub fn retire_token(owner: u64, token: u64) {
    let dev = {
        let mut g = DEVS.lock();
        g.iter()
            .position(|d| d.owner == owner && d.token == token)
            .map(|i| g.swap_remove(i))
    };
    let Some(mut dev) = dev else {
        return;
    };
    if let Some(name) = dev.xdp_iface.take() {
        narf_net::bypass::classifier::unregister_xdp_device(&name);
    }
    if let Some(rings) = dev.rings.take() {
        crate::kabi_data_rx::retire(&rings);
    }
    for held in dev.slab.drain() {
        if let Held::Frame(frame) = held {
            core::mem::forget(frame.into_inner().into_parts().0);
        }
    }
}

// ── the owned-frame path ────────────────────────────────────────────

/// A module interface's transmit side, shared by the owned-frame send hook,
/// the queue contract and the IPC TX ring.
pub(crate) struct ModuleTx {
    pub(crate) owner: u64,
    pub(crate) token: u64,
    pub(crate) ifindex: u32,
    pub(crate) name: narf_lib::tcb_arena::TcbString,
    xmit: ModuleTxFrameFn,
    dma: narf_io::DmaDevice,
    /// The module's effective domain (a copied frame's buffer).
    domain: DomainId,
    /// The pools of [`set_tx_pools`], in queue order (`try_xmit_copy`).
    pools: IrqSafeSpinLock<
        narf_lib::tcb_arena::TcbVec<narf_lib::tcb_arena::TcbArc<narf_io::pool::DmaPool>>,
    >,
}

impl core::fmt::Debug for ModuleTx {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ModuleTx")
            .field("owner", &self.owner)
            .field("token", &self.token)
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl ModuleTx {
    /// Park `frame` in the device slab and offer it to the module
    /// (`dev_hard_start_xmit` → `ndo_start_xmit`). `Err((refusal, frame))`
    /// carries the frame back when the module handed it back, or when the
    /// module could not be entered (unload, retired device: dropped).
    #[allow(clippy::result_large_err)]
    pub(crate) fn offer(
        &self,
        q: u16,
        mode: u32,
        mut frame: narf_net::Frame,
        meta: narf_net::TxMeta,
    ) -> Result<(), (TxRefusal, Option<narf_net::Frame>)> {
        if !narf_bus::driver_match::module_device_live(self.owner, self.token) {
            return Err((TxRefusal::Dropped, Some(frame)));
        }
        if frame.prepare_dma_in(&self.dma, self.domain).is_err() {
            return Err((TxRefusal::Dropped, Some(frame)));
        }
        let tstamp = frame.tx_tstamp().cloned();
        // Box before taking the DEVS lock: the arena allocation must
        // not run under the spinlock that guards every device slab.
        let boxed = narf_lib::tcb_arena::TcbBox::new(frame);
        let parked = with_dev_opt(self.owner, self.token, |d| {
            let ts = tstamp.map_or(0, |t| d.slab.insert(Held::Tstamp(t)));
            let rec = frame_record(&boxed, ts);
            (d.slab.insert(Held::Frame(boxed)), ts, rec)
        });
        let Some((h, ts, rec)) = parked else {
            // No device state: the frame was moved into the closure and
            // dropped with it (a retired device).
            return Err((TxRefusal::Dropped, None));
        };
        let (xmit, token) = (self.xmit, self.token);
        let packed = narf_bus::driver_match::pack_module_tx_meta(&meta);
        let mut entered = false;
        let rc = crate::call_in_module_context(self.owner, || {
            entered = true;
            xmit(
                token,
                u32::from(q),
                mode,
                h,
                rec.as_ptr(),
                rec.len(),
                packed,
            )
        });
        let take_back = |ts_too: bool| {
            if ts_too && ts != 0 {
                let _ = slab_take(self.owner, self.token, ts);
            }
            match slab_take(self.owner, self.token, h) {
                Some(Held::Frame(f)) => Some(f.into_inner()),
                _ => None,
            }
        };
        if !entered {
            // The module was not entered: nothing of it holds the handles.
            drop(take_back(true));
            return Err((TxRefusal::Dropped, None));
        }
        // A negative result from module code is a drop the module made.
        let rc = if rc < 0 { XMIT_DROPPED } else { rc };
        let refusal = match rc & !XMIT_RETURNED {
            XMIT_OK => None,
            XMIT_BUSY => Some(TxRefusal::Busy),
            _ => Some(TxRefusal::Dropped),
        };
        let returned = if rc & XMIT_RETURNED != 0 {
            take_back(false)
        } else {
            None
        };
        match refusal {
            None => {
                // Sent: a handed-back frame on success is a contract
                // violation; it is freed.
                drop(returned);
                Ok(())
            }
            Some(r) => Err((r, returned)),
        }
    }

    /// `try_xmit_copy` in the module ([`XMIT_COPY`]): the lent bytes for the
    /// call and the charge by handle. Not entered (unload, retired device):
    /// the charge is taken back and the frame dropped.
    pub(crate) fn offer_copy(
        &self,
        q: u16,
        bytes: &[u8],
        meta: narf_net::TxMeta,
        charge: Option<narf_net::txq::TxCharge>,
    ) -> Result<(), TxRefusal> {
        if !narf_bus::driver_match::module_device_live(self.owner, self.token) {
            return Err(TxRefusal::Dropped);
        }
        let h = match charge {
            Some(c) => {
                match with_dev_opt(self.owner, self.token, |d| d.slab.insert(Held::Charge(c))) {
                    Some(h) => h,
                    None => return Err(TxRefusal::Dropped),
                }
            }
            None => 0,
        };
        let (xmit, token) = (self.xmit, self.token);
        let packed = narf_bus::driver_match::pack_module_tx_meta(&meta);
        let mut entered = false;
        let rc = crate::call_in_module_context(self.owner, || {
            entered = true;
            xmit(
                token,
                u32::from(q),
                XMIT_COPY,
                h,
                bytes.as_ptr(),
                bytes.len(),
                packed,
            )
        });
        if !entered {
            if h != 0 {
                drop(slab_take(self.owner, self.token, h));
            }
            return Err(TxRefusal::Dropped);
        }
        let rc = if rc < 0 { XMIT_DROPPED } else { rc };
        match rc & !XMIT_RETURNED {
            XMIT_OK => Ok(()),
            XMIT_BUSY => Err(TxRefusal::Busy),
            _ => Err(TxRefusal::Dropped),
        }
    }

    /// `try_xmit_copy`'s skb: the lent bytes in queue `q`'s pool when it has
    /// a buffer (so the clean returns it there), else a coherent buffer of
    /// the frame's size in the module's domain; `None` when neither exists
    /// (`aq_nic_map_skb`'s DMA mapping error).
    fn copy_frame(&self, q: u16, bytes: &[u8]) -> Option<narf_net::Frame> {
        let pool = self
            .pools
            .lock()
            .get(usize::from(q))
            .filter(|p| bytes.len() <= p.buf_len())
            .cloned();
        if let Some(mut buf) = pool.and_then(|p| p.try_acquire()) {
            buf.as_mut_slice()[..bytes.len()].copy_from_slice(bytes);
            return Some(narf_net::Frame::with_offset_on_queue(
                buf,
                0,
                bytes.len() as u32,
                q,
            ));
        }
        let mut buf = self.dma.alloc_coherent(bytes.len(), self.domain).ok()?;
        buf.as_mut_slice()[..bytes.len()].copy_from_slice(bytes);
        Some(narf_net::Frame::new(buf, bytes.len() as u32))
    }
}

/// The interface's owned-frame send hook (`SendFrameCtxFn`, cookie = the
/// device token).
fn module_send_owned(token: u64, frame: narf_net::Frame, meta: narf_net::TxMeta) -> Result<(), ()> {
    let tx = {
        let g = DEVS.lock();
        g.iter()
            .find(|d| d.token == token)
            .and_then(|d| d.tx.clone())
    };
    let Some(tx) = tx else {
        return Err(());
    };
    tx.offer(0, XMIT_OWNED, frame, meta).map_err(drop)
}

/// The interface of `(owner, dev, ifindex)`; `-ENODEV` without a live
/// device of that owner, `-EINVAL` for a foreign ifindex.
pub(crate) fn iface_name(owner: u64, dev: u64, ifindex: u32) -> Result<String, i32> {
    crate::kabi_net::netif_name(owner, dev, ifindex)
}

/// `narf_netif_set_tx_frame_callback`: owned frames reach the module through
/// `callback`. `-EBUSY` when one is installed.
pub fn set_tx_frame_callback(
    owner: u64,
    dev: u64,
    ifindex: u32,
    callback: ModuleTxFrameFn,
    domain: DomainId,
) -> i32 {
    let name = match iface_name(owner, dev, ifindex) {
        Ok(n) => n,
        Err(e) => return e,
    };
    let dma = match narf_bus::driver_match::module_dma_device(owner, dev, 32) {
        Ok(dma) => dma,
        Err(error) => return error,
    };
    with_dev(owner, dev, |d| {
        if d.tx.is_some() {
            return EBUSY;
        }
        d.tx = Some(narf_lib::tcb_arena::TcbArc::new(ModuleTx {
            owner,
            token: dev,
            ifindex,
            name: narf_lib::tcb_arena::TcbString::copy_from_str(&name),
            xmit: callback,
            dma,
            domain,
            pools: IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new()),
        }));
        0
    })
}

/// The interface's owned-frame path; `-EOPNOTSUPP` before
/// [`set_tx_frame_callback`].
pub(crate) fn module_tx(
    owner: u64,
    dev: u64,
    ifindex: u32,
) -> Result<narf_lib::tcb_arena::TcbArc<ModuleTx>, i32> {
    if !narf_bus::driver_match::module_device_live(owner, dev) {
        return Err(ENODEV);
    }
    match with_dev_opt(owner, dev, |d| d.tx.clone()).flatten() {
        Some(tx) if tx.ifindex == ifindex => Ok(tx),
        Some(_) => Err(EINVAL),
        None => Err(EOPNOTSUPP),
    }
}

/// `narf_netif_set_tx_pools` (`enable_zero_copy_tx_context`): the stack
/// builds the frames of queue `i` in pool `pools[i]` and hands them to the
/// module owned; with no pools the owned-frame send hook alone. `headroom`
/// bytes precede each payload; `flow_affine` is the pool selection policy.
pub fn set_tx_pools(
    owner: u64,
    dev: u64,
    ifindex: u32,
    pools: &[u64],
    headroom: usize,
    flow_affine: bool,
) -> i32 {
    let tx = match module_tx(owner, dev, ifindex) {
        Ok(t) => t,
        Err(e) => return e,
    };
    let mut resolved = Vec::with_capacity(pools.len());
    for &h in pools {
        match owner_pool(owner, h) {
            Some(p) => resolved.push(p),
            None => return EINVAL,
        }
    }
    if resolved.iter().any(|p| headroom >= p.buf_len()) {
        return EINVAL;
    }
    *tx.pools.lock() = resolved.iter().cloned().collect();
    narf_net::iface::enable_zero_copy_tx_context(
        &tx.name,
        dev,
        module_send_owned,
        resolved,
        headroom,
        flow_affine,
    );
    0
}

// ── the transmit-queue contract ─────────────────────────────────────

/// The module's `TxBackpressure` (`narf_netif_set_tx_backpressure`).
pub(crate) struct ModuleTxBackpressure {
    tx: narf_lib::tcb_arena::TcbArc<ModuleTx>,
    query: ModuleTxQueryFn,
    select: ModuleTxSelectFn,
    flags: u32,
}

impl core::fmt::Debug for ModuleTxBackpressure {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ModuleTxBackpressure")
            .field("tx", &self.tx)
            .field("flags", &self.flags)
            .finish_non_exhaustive()
    }
}

impl ModuleTxBackpressure {
    fn query(&self, op: u32, q: u32) -> u64 {
        let (cb, token) = (self.query, self.tx.token);
        let mut out = 0u64;
        let _ = crate::call_in_module_context(self.tx.owner, || {
            out = cb(token, op, q);
            0
        });
        out
    }

    fn select(&self, frame: &[u8], priority: u32, rx_queue: u32, mode: u32) -> u16 {
        let (cb, token) = (self.select, self.tx.token);
        let mut out = 0u32;
        let _ = crate::call_in_module_context(self.tx.owner, || {
            out = cb(token, frame.as_ptr(), frame.len(), priority, rx_queue, mode);
            0
        });
        out as u16
    }
}

impl narf_net::txq::TxBackpressure for ModuleTxBackpressure {
    fn tx_queue_count(&self) -> u16 {
        self.query(QUERY_QUEUE_COUNT, 0) as u16
    }
    fn tx_queue(&self, q: u16) -> Option<TcbArc<TxQueue>> {
        match self.query(QUERY_QUEUE, u32::from(q)) {
            0 => None,
            h => owner_txq(self.tx.owner, h),
        }
    }
    fn tx_select_queue(&self, frame: &[u8]) -> u16 {
        self.select(frame, 0, u32::MAX, SELECT_FRAME)
    }
    fn tx_select_queue_skb(&self, frame: &[u8], skb: TxSkbInfo) -> u16 {
        self.select(
            frame,
            skb.priority,
            skb.rx_queue.map_or(u32::MAX, u32::from),
            SELECT_SKB,
        )
    }
    fn tx_link_speed_mbps(&self) -> u32 {
        self.query(QUERY_LINK_SPEED, 0) as u32
    }
    fn try_xmit(
        &self,
        q: u16,
        frame: narf_net::Frame,
        meta: narf_net::TxMeta,
    ) -> Result<(), TxRefusal> {
        self.tx.offer(q, XMIT_TRY, frame, meta).map_err(|(r, _)| r)
    }
    fn try_xmit_requeue(
        &self,
        q: u16,
        frame: narf_net::Frame,
        meta: narf_net::TxMeta,
    ) -> Result<(), (TxRefusal, Option<narf_net::Frame>)> {
        self.tx.offer(q, XMIT_REQUEUE, frame, meta)
    }
    /// The driver's `try_xmit_copy`: with [`BP_XMIT_COPY`] the module's own
    /// (`aq_ndev_try_xmit_copy`, its charge by handle); otherwise the copy
    /// is made here, in the driver's order: a queue past the real ones
    /// drops, a stopped one is busy, an empty frame drops, then the copy
    /// goes to `try_xmit` with the charge in the kernel frame.
    fn try_xmit_copy(
        &self,
        q: u16,
        frame: &[u8],
        meta: narf_net::TxMeta,
        charge: Option<narf_net::txq::TxCharge>,
    ) -> Result<(), TxRefusal> {
        if self.flags & BP_XMIT_COPY != 0 {
            return self.tx.offer_copy(q, frame, meta, charge);
        }
        let Some(txq) = self.tx_queue(q) else {
            return Err(TxRefusal::Dropped);
        };
        if txq.is_stopped() {
            return Err(TxRefusal::Busy);
        }
        if frame.is_empty() {
            return Err(TxRefusal::Dropped);
        }
        let Some(mut skb) = self.tx.copy_frame(q, frame) else {
            return Err(TxRefusal::Busy);
        };
        if let Some(charge) = charge {
            skb.set_tx_charge(charge);
        }
        self.try_xmit(q, skb, meta)
    }
    fn tx_uses_picked_queue(&self) -> bool {
        self.flags & BP_USES_PICKED_QUEUE != 0
    }
}

/// `narf_netif_set_tx_backpressure`: the module's per-queue transmit
/// contract on its interface; the stack's `pfifo_fast` then runs for it.
pub fn set_tx_backpressure(
    owner: u64,
    dev: u64,
    ifindex: u32,
    query: ModuleTxQueryFn,
    select: ModuleTxSelectFn,
    flags: u32,
) -> i32 {
    if flags & !(BP_USES_PICKED_QUEUE | BP_XMIT_COPY) != 0 {
        return EINVAL;
    }
    let tx = match module_tx(owner, dev, ifindex) {
        Ok(t) => t,
        Err(e) => return e,
    };
    let name = tx.name.clone();
    let bp = TcbArc::new(ModuleTxBackpressure {
        tx,
        query,
        select,
        flags,
    });
    if narf_net::iface::set_tx_backpressure(&name, bp) {
        0
    } else {
        ENODEV
    }
}

// ── frames, buffers, timestamp requests ─────────────────────────────

/// `dev_kfree_skb_any` of a frame (or timestamp request, or redirect target)
/// the module holds: the kernel drops it (a pool buffer is freed, not
/// recycled; the charge and request go with it).
pub fn frame_free(owner: u64, dev: u64, h: u64) -> i32 {
    match slab_take_if(owner, dev, h, |v| {
        matches!(v, Held::Frame(_) | Held::Charge(_))
    }) {
        Some(frame) => {
            drop(frame);
            0
        }
        None => EINVAL,
    }
}

/// `pool.release(frame.into_parts().0)`: the frame's charge and timestamp
/// request go now, its buffer back to the module's pool `pool` (or is freed
/// when it does not fit, `DmaPool::release`).
pub fn frame_recycle(owner: u64, dev: u64, h: u64, pool: u64) -> i32 {
    let Some(p) = owner_pool(owner, pool) else {
        return EINVAL;
    };
    match slab_take_if(owner, dev, h, |v| matches!(v, Held::Frame(_))) {
        Some(Held::Frame(f)) => {
            p.release(f.into_inner().into_parts().0);
            0
        }
        _ => EINVAL,
    }
}

/// `narf_tx_tstamp_op` operations on a timestamp request.
pub const TS_COOKIE: u32 = 0;
pub const TS_SET_IN_PROGRESS: u32 = 1;
pub const TS_KEEP: u32 = 2;
pub const TS_SKB_TX_TIMESTAMP: u32 = 3;
pub const TS_RELEASE: u32 = 4;

/// One operation on timestamp request `h`: `TS_COOKIE` (the cookie
/// `complete_tx_timestamp` matches, through `out`), `TS_SET_IN_PROGRESS`
/// (`SKBTX_IN_PROGRESS`), `TS_KEEP` (the driver completes the cookie after
/// freeing the frame), `TS_SKB_TX_TIMESTAMP` (`skb_tx_timestamp`: the
/// software stamp now), `TS_RELEASE` (the module's reference goes).
pub fn tstamp_op(owner: u64, dev: u64, h: u64, op: u32, out: &mut u64) -> i32 {
    if op == TS_RELEASE {
        return match slab_take_if(owner, dev, h, |v| matches!(v, Held::Tstamp(_))) {
            Some(_) => 0,
            None => EINVAL,
        };
    }
    let t = with_dev_opt(owner, dev, |d| match d.slab.get(h) {
        Some(Held::Tstamp(t)) => Some(t.clone()),
        _ => None,
    })
    .flatten();
    let Some(t) = t else {
        return EINVAL;
    };
    match op {
        TS_COOKIE => *out = t.cookie(),
        TS_SET_IN_PROGRESS => t.set_in_progress(),
        TS_KEEP => t.keep(),
        TS_SKB_TX_TIMESTAMP => t.skb_tx_timestamp(),
        _ => return EINVAL,
    }
    0
}

/// A driver's hardware transmit timestamp for `cookie` (`skb_tstamp_tx` with
/// `skb_hwtstamps`, `aq_ptp_tx_hwtstamp`): `ns`, or the positive errno
/// `error` (a timeout, a cancelled request). 1 when a request matched, 0
/// when none did (the cookie stays available to native timestamp users).
pub fn tstamp_complete(
    owner: u64,
    dev: u64,
    ifindex: u32,
    cookie: u64,
    ns: u64,
    error: u32,
) -> i32 {
    let name = match iface_name(owner, dev, ifindex) {
        Ok(n) => n,
        Err(e) => return e,
    };
    let event = narf_net::nic::Timestamp {
        cookie,
        nanoseconds: ns,
        transmit: true,
        error: (error != 0).then_some(error as i32),
    };
    i32::from(narf_net::raw_sock::complete_tx_timestamp(&name, event))
}

/// Frames, requests and targets `(owner, token)` holds (smokes).
pub(crate) fn held_count(owner: u64, token: u64) -> usize {
    with_dev_opt(owner, token, |d| d.slab.len()).unwrap_or(0)
}

#[path = "kabi_data_tests.rs"]
mod tests;
