// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

//! The module build's transmit datapath: `narf_net::txq`, `narf_net::Frame`
//! and `narf_net::raw_sock` over the module netdev datapath exports
//! (`data_ffi.rs`; kernel side `modules/src/kabi_data.rs`).
//!
//! The built-in driver's transmit side runs unchanged on these names:
//!
//! - a [`txq::TxQueue`] is a kernel `struct netdev_queue`
//!   (`narf_txq_create`): `aq_ring_update_queue_state`'s
//!   `netif_tx_stop_queue` / `netif_tx_wake_queue`, `netif_tx_disable`,
//!   `dev_activate` / `dev_deactivate` and the wake pass (`net_tx_action`)
//!   act on the queue the stack's `pfifo_fast` qdisc reads;
//! - the driver's `TxBackpressure` (`AqNetIf`) is the interface's queue
//!   contract (`narf_netif_set_tx_backpressure`): the kernel asks it for
//!   the queue count, queue `q`, the link speed and `netdev_pick_tx`
//!   ([`tx_query_upcall`], [`tx_select_upcall`]) and offers it owned
//!   frames ([`tx_frame_upcall`]): `try_xmit`, `try_xmit_requeue` (a busy
//!   frame is handed back for `dev_requeue_skb`) and the owned-frame send
//!   hook;
//! - an owned [`Frame`] is a kernel frame by handle with its buffer's CPU and
//!   device addresses, so `aq_nic_map_skb` maps it in place; its
//!   `TxTiming` (the `SKBTX_HW_TSTAMP` cookie, `skb->priority`) and
//!   timestamp request ([`raw_sock::TxTstamp`], `skb_tx_timestamp`, `keep`)
//!   come with it, and dropping or recycling it at the clean ends the frame
//!   in the kernel (`dev_kfree_skb_any`, the pool's `release`);
//! - the queues' zero-copy pools are kernel pools
//!   (`super::bus::narf_io::pool`), handed to the stack with
//!   [`enable_zero_copy_tx_context`].
//!
//! A frame the stack lends (`try_xmit_copy`) reaches the driver's own
//! `try_xmit_copy` ([`tx_frame_upcall`]'s `XMIT_COPY`): the bytes for the
//! call and the sender's byte charge as a [`txq::TxCharge`] handle, which
//! rides the driver's skb until its clean drops it (`narf_txf_free`).

use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_module_rt::sync::SpinLock;

use super::bus::narf_io::DmaBuffer;
use super::data_ffi as ffi;
use super::net::narf_net::{RxMeta, TxMeta, TxTiming};
use crate::os::narf_lib::tcb_arena::TcbArc;

/// `narf_net::txq`: the per-queue transmit contract.
pub mod txq {
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    use super::super::data_ffi as ffi;
    use super::{Frame, TcbArc, TxMeta};

    /// `TxQueueGeometry`.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct TxQueueGeometry {
        pub ring_len: u32,
        pub max_frame_descs: u32,
    }

    /// `TxRefusal`.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum TxRefusal {
        Busy,
        Dropped,
    }

    /// A sender's byte charge (`narf_net::txq::TxCharge`) by handle: the
    /// kernel ends it — the connection's TSQ bytes come back — when this is
    /// dropped (`narf_txf_free`).
    #[derive(Debug)]
    pub struct TxCharge {
        dev: u64,
        handle: u64,
    }

    impl TxCharge {
        pub(crate) fn new(dev: u64, handle: u64) -> Self {
            Self { dev, handle }
        }
    }

    impl Drop for TxCharge {
        fn drop(&mut self) {
            // SAFETY: the charge's own handle, released once.
            let _ = unsafe { ffi::narf_txf_free(self.dev, self.handle) };
        }
    }

    /// `TxBackpressure`: registered for the interface with
    /// `narf_netif_set_tx_backpressure` (`iface::set_tx_backpressure`).
    pub trait TxBackpressure: core::fmt::Debug + Send + Sync {
        fn tx_queue_count(&self) -> u16;
        fn tx_queue(&self, q: u16) -> Option<TcbArc<TxQueue>>;
        fn tx_select_queue(&self, frame: &[u8]) -> u16;
        fn tx_link_speed_mbps(&self) -> u32;
        fn try_xmit(&self, q: u16, frame: Frame, meta: TxMeta) -> Result<(), TxRefusal>;
        fn try_xmit_copy(
            &self,
            q: u16,
            frame: &[u8],
            meta: TxMeta,
            charge: Option<TxCharge>,
        ) -> Result<(), TxRefusal>;
        fn tx_select_queue_skb(&self, frame: &[u8], skb: TxSkbInfo) -> u16 {
            let _ = skb;
            self.tx_select_queue(frame)
        }
        // As built in: the refused frame comes back by value.
        #[allow(clippy::result_large_err)]
        fn try_xmit_requeue(
            &self,
            q: u16,
            frame: Frame,
            meta: TxMeta,
        ) -> Result<(), (TxRefusal, Option<Frame>)> {
            self.try_xmit(q, frame, meta).map_err(|r| (r, None))
        }
        fn tx_uses_picked_queue(&self) -> bool {
            false
        }
        /// As built in: XPS may steer within the priority's traffic class.
        fn tx_queue_valid_for_priority(&self, q: u16, priority: u32) -> bool {
            let _ = (q, priority);
            true
        }
        /// As built in: `ndo_set_tx_maxrate` (default stores only).
        fn tx_set_maxrate(&self, q: u16, mbps: u32) -> Result<(), i32> {
            let _ = (q, mbps);
            Ok(())
        }
    }

    /// The skb fields queue selection reads besides the frame.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct TxSkbInfo {
        pub priority: u32,
        pub rx_queue: Option<u16>,
        /// `skb->tstamp` as Earliest Departure Time (monotonic ns); 0 = no
        /// pacing delay. Mirrors `narf_net::txq::TxSkbInfo::edt_ns`.
        pub edt_ns: u64,
    }

    /// `struct netdev_queue`: a kernel `narf_net::txq::TxQueue` by handle.
    ///
    /// Without a kernel queue (the kernel refused the geometry) the state is
    /// kept here, and the queue is one the stack never sees.
    #[derive(Debug)]
    pub struct TxQueue {
        handle: u64,
        geometry: TxQueueGeometry,
        active: AtomicBool,
        stopped: AtomicBool,
        restarts: AtomicU64,
        busy: AtomicU64,
    }

    impl TxQueue {
        pub fn new(geometry: TxQueueGeometry) -> Arc<Self> {
            // SAFETY: plain values.
            let handle =
                unsafe { ffi::narf_txq_create(geometry.ring_len, geometry.max_frame_descs) };
            Arc::new(Self {
                handle,
                geometry,
                active: AtomicBool::new(true),
                stopped: AtomicBool::new(false),
                restarts: AtomicU64::new(0),
                busy: AtomicU64::new(0),
            })
        }
        /// The kernel queue's handle (0: none).
        pub(crate) fn handle(&self) -> u64 {
            self.handle
        }
        fn op(&self, op: u32, a: u64, b: u64) -> Option<i64> {
            if self.handle == 0 {
                return None;
            }
            // SAFETY: plain values; the kernel checks the handle.
            let r = unsafe { ffi::narf_txq_op(self.handle, op, a, b) };
            (r >= 0).then_some(r)
        }
        pub fn geometry(&self) -> TxQueueGeometry {
            self.geometry
        }
        /// `netif_tx_queue_stopped`.
        pub fn is_stopped(&self) -> bool {
            self.op(ffi::TXQ_IS_STOPPED, 0, 0)
                .map_or_else(|| self.stopped.load(Ordering::Acquire), |v| v != 0)
        }
        /// `dev_deactivate_queue`: `noop_qdisc`, what waited dropped.
        pub fn deactivate(&self) {
            if self.op(ffi::TXQ_DEACTIVATE, 0, 0).is_none() {
                self.active.store(false, Ordering::SeqCst);
            }
        }
        /// `dev_activate`.
        pub fn activate(&self) {
            if self.op(ffi::TXQ_ACTIVATE, 0, 0).is_none() {
                self.active.store(true, Ordering::SeqCst);
            }
        }
        pub fn is_active(&self) -> bool {
            self.op(ffi::TXQ_IS_ACTIVE, 0, 0)
                .map_or_else(|| self.active.load(Ordering::SeqCst), |v| v != 0)
        }
        pub fn restarts(&self) -> u64 {
            self.op(ffi::TXQ_RESTARTS, 0, 0)
                .map_or_else(|| self.restarts.load(Ordering::Acquire), |v| v as u64)
        }
        pub fn busy(&self) -> u64 {
            self.op(ffi::TXQ_BUSY, 0, 0)
                .map_or_else(|| self.busy.load(Ordering::Acquire), |v| v as u64)
        }
        pub fn refused(&self) {
            if self.op(ffi::TXQ_REFUSED, 0, 0).is_none() {
                self.busy.fetch_add(1, Ordering::AcqRel);
                self.stopped.store(true, Ordering::Release);
            }
        }
        /// `netif_tx_stop_queue`.
        pub fn stop(&self) {
            if self.op(ffi::TXQ_STOP, 0, 0).is_none() {
                self.stopped.store(true, Ordering::Release);
            }
        }
        /// `netif_tx_wake_queue`: whether the queue was stopped.
        pub fn wake(&self) -> bool {
            if let Some(v) = self.op(ffi::TXQ_WAKE, 0, 0) {
                return v != 0;
            }
            let was = self.stopped.swap(false, Ordering::AcqRel);
            if was {
                self.restarts.fetch_add(1, Ordering::AcqRel);
            }
            was
        }
        /// `netdev_tx_reset_queue`.
        pub fn reset(&self) {
            if self.op(ffi::TXQ_RESET, 0, 0).is_none() {
                self.stopped.store(false, Ordering::Release);
            }
        }
        /// `netdev_tx_sent_queue` + `netif_txq_maybe_stop` with one sample
        /// of the free descriptors (taken once here; Atlantic stops its
        /// queues itself and never calls this).
        pub fn sent(&self, bytes: u32, free: impl Fn() -> u32) {
            let _ = self.op(ffi::TXQ_SENT, u64::from(bytes), u64::from(free()));
        }
        /// `netif_txq_completed_wake`.
        pub fn completed(&self, pkts: u32, bytes: u64, free: u32) {
            let a = u64::from(pkts) | (u64::from(free) << 32);
            let _ = self.op(ffi::TXQ_COMPLETED, a, bytes);
        }
        /// The wake pass (`net_tx_action` → `qdisc_run`, then the waiting
        /// connections): may transmit through this module, so no module
        /// lock may be held across it (the built-in contract).
        pub fn run_wakeups(&self) -> usize {
            self.op(ffi::TXQ_RUN_WAKEUPS, 0, 0)
                .map_or(0, |v| v as usize)
        }
    }

    impl Drop for TxQueue {
        fn drop(&mut self) {
            if self.handle != 0 {
                // SAFETY: the queue's own handle, released once.
                let _ = unsafe { ffi::narf_txq_release(self.handle) };
            }
        }
    }
}

/// `narf_net::raw_sock`: a sender's transmit-timestamp request.
pub mod raw_sock {
    use super::super::data_ffi as ffi;

    /// `raw_sock::TxTstamp` by handle: the module's reference to the
    /// request, which outlives the frame while the module keeps it (the PTP
    /// skb ring, a `keep()`).
    #[derive(Debug)]
    pub struct TxTstamp {
        dev: u64,
        handle: u64,
    }

    impl TxTstamp {
        pub(crate) fn new(dev: u64, handle: u64) -> Self {
            Self { dev, handle }
        }
        fn op(&self, op: u32) -> u64 {
            let mut out = 0u64;
            // SAFETY: a live output; the kernel checks the handle.
            let _ = unsafe { ffi::narf_tx_tstamp_op(self.dev, self.handle, op, &mut out) };
            out
        }
        /// The cookie `complete_tx_timestamp` matches.
        pub fn cookie(&self) -> u64 {
            self.op(ffi::TS_COOKIE)
        }
        /// `SKBTX_IN_PROGRESS`.
        pub fn set_in_progress(&self) {
            let _ = self.op(ffi::TS_SET_IN_PROGRESS);
        }
        /// The driver completes the cookie itself after freeing the frame.
        pub fn keep(&self) {
            let _ = self.op(ffi::TS_KEEP);
        }
        /// `skb_tx_timestamp`: the software stamp now, unless a hardware
        /// stamp is in progress and the socket did not ask for both.
        pub fn skb_tx_timestamp(&self) {
            let _ = self.op(ffi::TS_SKB_TX_TIMESTAMP);
        }
    }

    impl Drop for TxTstamp {
        fn drop(&mut self) {
            let _ = self.op(ffi::TS_RELEASE);
        }
    }

    /// `narf_net::nic::Timestamp`: a driver's transmit timestamp.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct Timestamp {
        pub cookie: u64,
        pub nanoseconds: u64,
        pub transmit: bool,
        /// Positive errno on cancellation or timeout.
        pub error: Option<i32>,
    }

    /// `skb_tstamp_tx` with `skb_hwtstamps` for the request `event.cookie`
    /// names, on interface `name` (`narf_netif_tx_tstamp_complete`).
    pub fn complete_tx_timestamp(name: &str, event: Timestamp) -> bool {
        let Some((dev, ifindex)) = super::netif_of(name) else {
            return false;
        };
        let error = event.error.map_or(0, |e| e.unsigned_abs());
        // SAFETY: plain values; the kernel validates the owner.
        unsafe {
            ffi::narf_netif_tx_tstamp_complete(dev, ifindex, event.cookie, event.nanoseconds, error)
                == 1
        }
    }

    /// `skb_tx_timestamp(frame)`.
    pub fn skb_tx_timestamp(frame: &super::Frame) {
        if let Some(t) = frame.tx_tstamp() {
            t.skb_tx_timestamp();
        }
    }
}

/// `Frame`: an owned frame in a coherent DMA buffer — a module buffer, or a
/// kernel frame the stack handed over (see the module docs).
#[derive(Debug)]
pub struct Frame {
    buf: DmaBuffer,
    offset: u32,
    len: u32,
    queue: u16,
    rx_meta: RxMeta,
    tx_meta: TxMeta,
    tx_timing: TxTiming,
    tstamp: Option<Arc<raw_sock::TxTstamp>>,
    /// The sender's byte charge (`skb->destructor`), ended with the frame.
    charge: Option<txq::TxCharge>,
}

fn le_u64(r: &[u8], o: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&r[o..o + 8]);
    u64::from_le_bytes(b)
}
fn le_u32(r: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([r[o], r[o + 1], r[o + 2], r[o + 3]])
}
fn le_u16(r: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([r[o], r[o + 1]])
}

impl Frame {
    pub fn new(buf: DmaBuffer, len: u32) -> Self {
        Self::with_offset_on_queue(buf, 0, len, 0)
    }
    pub fn with_offset_on_queue(buf: DmaBuffer, offset: u32, len: u32, queue: u16) -> Self {
        Self {
            buf,
            offset,
            len,
            queue,
            rx_meta: RxMeta::default(),
            tx_meta: TxMeta::plain(),
            tx_timing: TxTiming::default(),
            tstamp: None,
            charge: None,
        }
    }

    /// Kernel frame `handle` of device `dev` from its record
    /// (`ffi::TXF_REC_LEN` bytes) with its offload requests. `Err(())` for
    /// a record whose payload leaves the buffer: the frame stays the
    /// kernel's.
    pub(crate) fn from_kernel(dev: u64, handle: u64, rec: &[u8], meta: TxMeta) -> Result<Self, ()> {
        if rec.len() < ffi::TXF_REC_LEN {
            return Err(());
        }
        let (cpu, bus) = (le_u64(rec, 0), le_u64(rec, 8));
        let (buf_len, offset, len) = (le_u32(rec, 16), le_u32(rec, 20), le_u32(rec, 24));
        let (queue, flags) = (le_u16(rec, 28), le_u16(rec, 30));
        if cpu == 0 || u64::from(offset) + u64::from(len) > u64::from(buf_len) {
            return Err(());
        }
        let tx_timing = TxTiming {
            timestamp_cookie: (flags & ffi::TXF_HAS_COOKIE != 0).then(|| le_u64(rec, 32)),
            launch_time_ns: (flags & ffi::TXF_HAS_LAUNCH != 0).then(|| le_u64(rec, 40)),
            queue: (flags & ffi::TXF_HAS_PRIORITY != 0).then(|| le_u16(rec, 48)),
        };
        let ts = le_u64(rec, 56);
        Ok(Self {
            buf: DmaBuffer::kernel_frame(dev, handle, cpu as usize, bus, buf_len as usize),
            offset,
            len,
            queue,
            rx_meta: RxMeta::default(),
            tx_meta: meta,
            tx_timing,
            tstamp: (ts != 0).then(|| Arc::new(raw_sock::TxTstamp::new(dev, ts))),
            charge: None,
        })
    }

    /// Give the frame back to the kernel without ending it (`NETDEV_TX_BUSY`
    /// for `dev_requeue_skb`): whether it was a kernel frame. The module's
    /// timestamp-request reference goes; the request stays with the frame.
    pub(crate) fn into_kernel(self) -> bool {
        let Frame { buf, tstamp, .. } = self;
        drop(tstamp);
        buf.into_kernel_frame().is_some()
    }

    /// The sender's charge rides the frame until it is dropped.
    pub fn set_tx_charge(&mut self, charge: txq::TxCharge) {
        self.charge = Some(charge);
    }
    pub fn buf(&self) -> &DmaBuffer {
        &self.buf
    }
    pub fn offset(&self) -> u32 {
        self.offset
    }
    pub fn len(&self) -> u32 {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    pub fn queue(&self) -> u16 {
        self.queue
    }
    pub fn payload(&self) -> &[u8] {
        let s = self.buf.as_slice();
        let start = (self.offset as usize).min(s.len());
        let end = (start + self.len as usize).min(s.len());
        &s[start..end]
    }
    pub fn payload_mut(&mut self) -> &mut [u8] {
        let (off, len) = (self.offset as usize, self.len as usize);
        let s = self.buf.as_mut_slice();
        let start = off.min(s.len());
        let end = (start + len).min(s.len());
        &mut s[start..end]
    }
    pub fn tx_timing(&self) -> TxTiming {
        self.tx_timing
    }
    pub fn tx_meta(&self) -> TxMeta {
        self.tx_meta
    }
    pub fn rx_meta(&self) -> RxMeta {
        self.rx_meta
    }
    pub fn set_rx_meta(&mut self, meta: RxMeta) {
        self.rx_meta = meta;
    }
    /// The sender's timestamp request (`SKBTX_HW_TSTAMP` /
    /// `SKBTX_SW_TSTAMP`).
    pub fn tx_tstamp(&self) -> Option<&Arc<raw_sock::TxTstamp>> {
        self.tstamp.as_ref()
    }
    /// The buffer and the frame length; the timestamp-request reference
    /// goes (the kernel frame keeps the request until it ends).
    pub fn into_parts(self) -> (DmaBuffer, u32) {
        (self.buf, self.len)
    }
}

// ── the interface's transmit registrations ──────────────────────────

/// `SendFrameCtxFn`.
pub type SendFrameCtxFn = fn(u64, Frame, TxMeta) -> Result<(), ()>;

struct TxNetif {
    dev: u64,
    ifindex: u32,
    name: &'static str,
    /// `ndo_start_xmit` for an owned frame (`enable_zero_copy_tx_context`).
    send_owned: Option<(SendFrameCtxFn, u64)>,
    /// The driver's queue contract (`set_tx_backpressure`).
    bp: Option<TcbArc<dyn txq::TxBackpressure>>,
}

static NETIFS: SpinLock<Vec<TxNetif>> = SpinLock::new(Vec::new());

/// `(dev, ifindex)` of the module interface `name`.
pub(crate) fn netif_of(name: &str) -> Option<(u64, u32)> {
    NETIFS
        .lock()
        .iter()
        .find(|n| n.name == name)
        .map(|n| (n.dev, n.ifindex))
}

/// The interface `dev` just registered (`iface::register`): owned frames
/// reach [`tx_frame_upcall`] from here on.
pub(crate) fn netif_registered(dev: u64, ifindex: u32, name: &'static str) {
    NETIFS.lock().push(TxNetif {
        dev,
        ifindex,
        name,
        send_owned: None,
        bp: None,
    });
    // SAFETY: a callback in module text, dropped with the device context.
    let _ =
        unsafe { ffi::narf_netif_set_tx_frame_callback(dev, ifindex, tx_frame_upcall as usize) };
}

/// The interface went (`unregister_netdev`).
pub(crate) fn netif_unregistered(name: &str) {
    NETIFS.lock().retain(|n| n.name != name);
}

/// `iface::set_tx_backpressure`: the driver's per-queue contract becomes
/// the interface's (`narf_netif_set_tx_backpressure`).
pub(crate) fn set_tx_backpressure(name: &str, driver: TcbArc<dyn txq::TxBackpressure>) -> bool {
    // The driver's own `try_xmit_copy` runs here (`XMIT_COPY`).
    let flags = ffi::BP_XMIT_COPY
        | if driver.tx_uses_picked_queue() {
            ffi::BP_USES_PICKED_QUEUE
        } else {
            0
        };
    let found = {
        let mut g = NETIFS.lock();
        g.iter_mut().find(|n| n.name == name).map(|n| {
            n.bp = Some(driver);
            (n.dev, n.ifindex)
        })
    };
    let Some((dev, ifindex)) = found else {
        return false;
    };
    // SAFETY: callbacks in module text, dropped with the device context.
    unsafe {
        ffi::narf_netif_set_tx_backpressure(
            dev,
            ifindex,
            tx_query_upcall as usize,
            tx_select_upcall as usize,
            flags,
        ) == 0
    }
}

/// `iface::enable_zero_copy_tx_context`: the owned-frame send hook, and the
/// queues' pools handed to the stack (`narf_netif_set_tx_pools`). A pool
/// the kernel refused leaves the stack building in memory (it copies).
pub(crate) fn enable_zero_copy_tx_context(
    name: &str,
    cookie: u64,
    send: SendFrameCtxFn,
    pools: Vec<TcbArc<super::bus::narf_io::pool::DmaPool>>,
    headroom: usize,
    flow_affine: bool,
) {
    let found = {
        let mut g = NETIFS.lock();
        g.iter_mut().find(|n| n.name == name).map(|n| {
            n.send_owned = Some((send, cookie));
            (n.dev, n.ifindex)
        })
    };
    let Some((dev, ifindex)) = found else {
        return;
    };
    let mut handles: Vec<u64> = pools.iter().map(|p| p.handle()).collect();
    if handles.contains(&0) {
        handles.clear();
    }
    // SAFETY: `handles` is live for the call.
    let _ = unsafe {
        ffi::narf_netif_set_tx_pools(
            dev,
            ifindex,
            handles.as_ptr(),
            handles.len(),
            headroom,
            u32::from(flow_affine),
        )
    };
}

fn netif_bp(dev: u64) -> Option<TcbArc<dyn txq::TxBackpressure>> {
    NETIFS
        .lock()
        .iter()
        .find(|n| n.dev == dev)
        .and_then(|n| n.bp.clone())
}

fn refusal(r: txq::TxRefusal) -> i32 {
    match r {
        txq::TxRefusal::Busy => ffi::XMIT_BUSY,
        txq::TxRefusal::Dropped => ffi::XMIT_DROPPED,
    }
}

/// The owned-frame callback (`kabi_data::ModuleTxFrameFn`): frame `frame`
/// of device `dev` to queue `q` (`mode` `try_xmit`, `try_xmit_requeue` or
/// the owned-frame send hook).
extern "C" fn tx_frame_upcall(
    dev: u64,
    q: u32,
    mode: u32,
    frame: u64,
    rec: *const u8,
    rec_len: usize,
    meta: u64,
) -> i32 {
    let handed_back = ffi::XMIT_DROPPED | ffi::XMIT_RETURNED;
    if mode == ffi::XMIT_COPY {
        return xmit_copy(dev, q as u16, frame, rec, rec_len, meta);
    }
    if rec.is_null() || rec_len < ffi::TXF_REC_LEN {
        return handed_back;
    }
    // SAFETY: the kernel lends the record for the call.
    let rec = unsafe { core::slice::from_raw_parts(rec, rec_len) };
    let meta = super::net::narf_net::iface::unpack_tx_meta(meta);
    let (bp, send_owned) = {
        let g = NETIFS.lock();
        match g.iter().find(|n| n.dev == dev) {
            Some(n) => (n.bp.clone(), n.send_owned),
            None => return handed_back,
        }
    };
    let Ok(skb) = Frame::from_kernel(dev, frame, rec, meta) else {
        return handed_back;
    };
    let q = q as u16;
    match mode {
        ffi::XMIT_TRY | ffi::XMIT_REQUEUE => {
            let Some(bp) = bp else {
                skb.into_kernel();
                return handed_back;
            };
            if mode == ffi::XMIT_TRY {
                return match bp.try_xmit(q, skb, meta) {
                    Ok(()) => ffi::XMIT_OK,
                    Err(r) => refusal(r),
                };
            }
            match bp.try_xmit_requeue(q, skb, meta) {
                Ok(()) => ffi::XMIT_OK,
                Err((r, Some(f))) => {
                    if f.into_kernel() {
                        refusal(r) | ffi::XMIT_RETURNED
                    } else {
                        // A module frame: not the one offered, which the
                        // driver consumed.
                        refusal(r)
                    }
                }
                Err((r, None)) => refusal(r),
            }
        }
        ffi::XMIT_OWNED => match send_owned {
            Some((send, cookie)) => match send(cookie, skb, meta) {
                Ok(()) => ffi::XMIT_OK,
                Err(()) => ffi::XMIT_DROPPED,
            },
            None => {
                skb.into_kernel();
                handed_back
            }
        },
        _ => {
            skb.into_kernel();
            handed_back
        }
    }
}

/// `XMIT_COPY`: the driver's `try_xmit_copy` over the lent bytes, with the
/// charge handle `charge` (0: none) owned from here on.
fn xmit_copy(dev: u64, q: u16, charge: u64, bytes: *const u8, len: usize, meta: u64) -> i32 {
    let charge = (charge != 0).then(|| txq::TxCharge::new(dev, charge));
    let bp = NETIFS
        .lock()
        .iter()
        .find(|n| n.dev == dev)
        .and_then(|n| n.bp.clone());
    let Some(bp) = bp else {
        return ffi::XMIT_DROPPED;
    };
    let bytes = if bytes.is_null() || len == 0 {
        &[][..]
    } else {
        // SAFETY: the kernel lends the frame's bytes for the call.
        unsafe { core::slice::from_raw_parts(bytes, len) }
    };
    let meta = super::net::narf_net::iface::unpack_tx_meta(meta);
    match bp.try_xmit_copy(q, bytes, meta, charge) {
        Ok(()) => ffi::XMIT_OK,
        Err(r) => refusal(r),
    }
}

/// The queue contract's queries (`kabi_data::ModuleTxQueryFn`).
extern "C" fn tx_query_upcall(dev: u64, op: u32, q: u32) -> u64 {
    let Some(bp) = netif_bp(dev) else {
        return 0;
    };
    match op {
        ffi::QUERY_QUEUE_COUNT => u64::from(bp.tx_queue_count()),
        ffi::QUERY_QUEUE => bp.tx_queue(q as u16).map_or(0, |t| t.handle()),
        ffi::QUERY_LINK_SPEED => u64::from(bp.tx_link_speed_mbps()),
        _ => 0,
    }
}

/// `netdev_pick_tx` (`kabi_data::ModuleTxSelectFn`).
extern "C" fn tx_select_upcall(
    dev: u64,
    frame: *const u8,
    len: usize,
    priority: u32,
    rx_queue: u32,
    mode: u32,
) -> u32 {
    let Some(bp) = netif_bp(dev) else {
        return 0;
    };
    let bytes = if frame.is_null() || len == 0 {
        &[][..]
    } else {
        // SAFETY: the kernel lends `len` readable bytes for the call.
        unsafe { core::slice::from_raw_parts(frame, len) }
    };
    let q = if mode == ffi::SELECT_SKB {
        bp.tx_select_queue_skb(
            bytes,
            txq::TxSkbInfo {
                priority,
                rx_queue: u16::try_from(rx_queue).ok(),
                edt_ns: 0,
            },
        )
    } else {
        bp.tx_select_queue(bytes)
    };
    u32::from(q)
}
