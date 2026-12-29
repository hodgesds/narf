// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): drivers/crypto/virtio/virtio_crypto_core.c,
// drivers/crypto/virtio/virtio_crypto_mgr.c, drivers/virtio/virtio_pci_common.c.
// Linux kernel credits: see LICENSES.md#linux-kernel-credits.
// Modified 2026-12-26: requester-scoped DMA and CPU/device address separation.

//! virtio-crypto over the modern virtio-PCI transport (VirtIO 1.2
//! §4.1, §5.9.2–§5.9.6): bring-up, queues, interrupts, teardown.
//!
//! Queues `0..max_dataqueues` are data queues, queue `max_dataqueues`
//! the control queue (§5.9.2). The driver enables
//! `min(max_dataqueues, online CPUs, 8)` data queues.
//!
//! Every request is one DMA buffer split into a device-readable and a
//! device-writable descriptor. Whoever sees a used entry first — the
//! queue's MSI-X handler or a polling waiter — marks the request done
//! under the virtqueue lock and wakes its owner; buffers are freed and
//! wiped in process context only, never in the handler. A request whose
//! owner went away stays posted until its used entry lands (AGENTS.md
//! invariant 7). MSI-X layouts, best first: config vector plus one per
//! queue; config vector plus one shared by every queue (QEMU's default
//! of two vectors); one shared vector; none (waiters poll on a 1 ms
//! timer).
//!
//! Teardown resets the device (it then touches no ring or buffer),
//! removes the handlers, fails what was posted with
//! [`XportError::Dead`] and leaves the buffers to their owners.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering};
use core::task::{Context, Poll};

use narf_bus::{BusDevice, BusDeviceCap};
use narf_capabilities::{Cap, Write};
use narf_io::DmaBuffer;
use narf_lib::id::DomainId;
use narf_lib::shared_alloc::SharedAllocScope;
use narf_lib::sync::{shared_arc, IrqSafeSpinLock, SharedRegistryLock};
use narf_lib::waker_list::{WakerList, WakerSlot};
use narf_power::device_pm::DevicePmError;
use zeroize::{Zeroize, Zeroizing};

use super::engine::{Queue, Reply, Transport, XportError, XportFuture};
use super::proto::{cfg, Config, Format, Service, S_HW_READY};
use crate::pci::{
    alloc_msix_config_vector, bind_config_msix_vector, bind_queue_msix_vector, discover, map_cap,
    VirtioPciError, VirtioRegion, CC_CONFIG_GENERATION, CC_DEVICE_STATUS, CC_NUM_QUEUES,
    CC_QUEUE_DESC, CC_QUEUE_DEVICE, CC_QUEUE_DRIVER, CC_QUEUE_ENABLE, CC_QUEUE_MSIX_VECTOR,
    CC_QUEUE_NOTIFY_OFF, CC_QUEUE_SELECT, CC_QUEUE_SIZE,
};
use crate::queue::{VirtqDesc, Virtqueue, VirtqueueLayout, VIRTQ_DESC_F_WRITE};
use crate::sleep::{park, pm_error, unpark, Parked, QueueSlot, VirtioSleep};
use crate::{
    VIRTIO_F_VERSION_1, VIRTIO_STATUS_ACKNOWLEDGE, VIRTIO_STATUS_DRIVER, VIRTIO_STATUS_DRIVER_OK,
    VIRTIO_STATUS_FAILED, VIRTIO_STATUS_FEATURES_OK,
};

/// Most data queues the driver enables.
pub const MAX_DATA_QUEUES: u16 = 8;
/// Descriptors per data queue (two per request). One page holds the
/// rings of at most 128.
const DATA_QUEUE_DEPTH: u16 = 128;
const CTRL_QUEUE_DEPTH: u16 = 64;
/// Largest request buffer (device-readable plus device-writable).
pub const MAX_REQUEST: usize = 1 << 20;
/// With interrupts, how long a waiter parks before looking at the used
/// ring itself (lost-interrupt guard).
const IRQ_SLICE_MS: u64 = 100;
/// Without interrupts, the polling period.
const POLL_SLICE_MS: u64 = 1;
const ISR_NAME: &str = "virtio-crypto";
const CFG_ISR_NAME: &str = "virtio-crypto-cfg";
const VIRTIO_MSI_NO_VECTOR: u16 = 0xFFFF;

const POSTED: u8 = 0;
const DONE: u8 = 1;
const FAILED: u8 = 2;

/// Driver features this driver understands.
const DRIVER_FEATURES: u64 = (1 << VIRTIO_F_VERSION_1)
    // Transport features every class takes when offered (#4102):
    // descriptor addresses are platform/bus addresses, and queues
    // honour EVENT_IDX notification suppression.
    | (1 << crate::VIRTIO_F_ACCESS_PLATFORM)
    | (1 << crate::pci::VIRTIO_RING_F_EVENT_IDX)
    | (1 << super::proto::F_REVISION_1)
    | (1 << super::proto::F_CIPHER_STATELESS_MODE)
    | (1 << super::proto::F_HASH_STATELESS_MODE)
    | (1 << super::proto::F_MAC_STATELESS_MODE)
    | (1 << super::proto::F_AEAD_STATELESS_MODE)
    | (1 << super::proto::F_AKCIPHER_STATELESS_MODE);

/// The features to accept from `offered`: VERSION_1 (required),
/// REVISION_1, and the stateless modes, which the specification makes
/// conditional on REVISION_1 (§5.9.3.1).
pub fn negotiate(offered: u64) -> Option<u64> {
    if offered & (1 << VIRTIO_F_VERSION_1) == 0 {
        return None;
    }
    let mut f = offered & DRIVER_FEATURES;
    if f & (1 << super::proto::F_REVISION_1) == 0 {
        f &= !(0x3e);
    }
    Some(f)
}

// ── requests ────────────────────────────────────────────────────────

/// One posted request: its buffer and how it ended. Shared memory: the
/// owner posts it in its own protection domain, the handler completes it in
/// DRIVER_4, and whoever reaps the queue next may free it.
struct ReqState {
    state: AtomicU8,
    used: AtomicU32,
    waker: WakerSlot,
    /// Device-readable bytes then device-writable bytes. Locked only in
    /// process context.
    buf: IrqSafeSpinLock<DmaBuffer>,
    out_len: usize,
    in_len: usize,
}

impl ReqState {
    fn finish(&self, state: u8) {
        self.state.store(state, Ordering::Release);
        self.waker.wake();
    }
}

impl Drop for ReqState {
    fn drop(&mut self) {
        // Requests carry keys and plaintext.
        self.buf.lock().as_mut_slice().zeroize();
    }
}

/// Register state shared with the handlers.
struct Regs {
    dma: narf_io::DmaDevice,
    common: VirtioRegion,
    notify: VirtioRegion,
    device_cfg: VirtioRegion,
    hw_ready: AtomicBool,
    dead: AtomicBool,
}

impl Regs {
    fn status_ready(&self) -> bool {
        // SAFETY: mapped device-config region, offset inside it.
        unsafe { self.device_cfg.read32(cfg::STATUS) & S_HW_READY != 0 }
    }
}

struct HwQueue {
    index: u16,
    regs: Arc<Regs>,
    notify_off: u64,
    vq: IrqSafeSpinLock<Option<Virtqueue>>,
    /// The posted request per chain-head descriptor.
    slots: SharedRegistryLock<Vec<Option<Arc<ReqState>>>>,
    /// Requests the handler completed; their references are dropped in
    /// process context ([`HwQueue::reap`]).
    done: SharedRegistryLock<Vec<Arc<ReqState>>>,
    /// Owners waiting for descriptors.
    space: WakerList,
    irq: AtomicBool,
    _ring: DmaBuffer,
}

impl HwQueue {
    /// Walk the used ring: complete, wake. Runs in the handler and in
    /// waiters; frees nothing but descriptors.
    fn process_used(&self) -> usize {
        let mut n = 0;
        {
            let mut g = self.vq.lock();
            let Some(q) = g.as_mut() else {
                return 0;
            };
            while let Some((id, len)) = q.poll_used() {
                // A device-supplied id that names no live chain head is
                // ignored (free_chain validates it).
                if !q.free_chain(id) {
                    continue;
                }
                n += 1;
                let st = self
                    .slots
                    .lock()
                    .get_mut(id as usize)
                    .and_then(Option::take);
                if let Some(st) = st {
                    st.used.store(len, Ordering::Relaxed);
                    st.finish(DONE);
                    self.done.lock().push(st);
                }
            }
        }
        if n > 0 {
            self.space.wake_all();
        }
        n
    }

    /// Drop the handler's references to completed requests (process
    /// context: the last reference frees and wipes the buffer).
    fn reap(&self) {
        let gone: Vec<Arc<ReqState>> = self.done.lock().drain(..).collect();
        drop(gone);
    }

    /// Post `out` + `in_len`: `Ok(None)` when the queue is full.
    fn post(&self, out: &[u8], in_len: usize) -> Result<Option<Arc<ReqState>>, XportError> {
        if self.regs.dead.load(Ordering::Acquire) {
            return Err(XportError::Dead);
        }
        if !self.regs.hw_ready.load(Ordering::Acquire) {
            return Err(XportError::NotReady);
        }
        self.reap();
        let total = out.len() + in_len;
        if total > MAX_REQUEST || out.is_empty() || in_len == 0 {
            return Err(XportError::TooLarge);
        }
        let shared = SharedAllocScope::enter();
        let mut buf = self
            .regs
            .dma
            .alloc_coherent(total, DomainId::DRIVER_4)
            .map_err(|_| XportError::NoMemory)?;
        let base = buf.dma_addr().raw();
        {
            let b = buf.as_mut_slice();
            b[..out.len()].copy_from_slice(out);
            b[out.len()..total].fill(0);
        }
        let descs = [
            VirtqDesc {
                addr: base,
                len: out.len() as u32,
                flags: 0,
                next: 0,
            },
            VirtqDesc {
                addr: base + out.len() as u64,
                len: in_len as u32,
                flags: VIRTQ_DESC_F_WRITE,
                next: 0,
            },
        ];
        let st = shared_arc(ReqState {
            state: AtomicU8::new(POSTED),
            used: AtomicU32::new(0),
            waker: WakerSlot::new(),
            buf: IrqSafeSpinLock::new(buf),
            out_len: out.len(),
            in_len,
        });
        drop(shared);
        let mut g = self.vq.lock();
        let q = g.as_mut().ok_or(XportError::Dead)?;
        let Some(head) = q.add_buffer(&descs) else {
            return Ok(None);
        };
        if let Some(slot) = self.slots.lock().get_mut(head as usize) {
            *slot = Some(Arc::clone(&st));
        }
        if q.needs_kick() {
            // SAFETY: mapped notify region; offset from the queue's
            // queue_notify_off times the multiplier.
            unsafe { self.regs.notify.write16(self.notify_off, self.index) };
        }
        Ok(Some(st))
    }

    /// Fail everything posted (teardown, after the device reset).
    fn kill(&self) {
        let vq = self.vq.lock().take();
        self.fail_posted();
        drop(vq);
    }

    /// Fail everything posted, once the device can touch it no more
    /// (`virtcrypto_free_unused_reqs`).
    fn fail_posted(&self) {
        let posted: Vec<Arc<ReqState>> = self
            .slots
            .lock()
            .iter_mut()
            .filter_map(Option::take)
            .collect();
        for st in &posted {
            st.finish(FAILED);
        }
        self.space.wake_all();
        drop(posted);
        self.reap();
    }
}

/// An owner's handle on one request.
struct ReqFuture {
    q: Arc<HwQueue>,
    /// Not yet posted (the queue was full).
    pending: Option<Zeroizing<Vec<u8>>>,
    in_len: usize,
    st: Option<Arc<ReqState>>,
    slice: Option<narf_time::SleepUntil>,
}

impl ReqFuture {
    fn arm(&mut self) {
        let ms = if self.q.irq.load(Ordering::Relaxed) {
            IRQ_SLICE_MS
        } else {
            POLL_SLICE_MS
        };
        self.slice = Some(narf_time::sleep_until(narf_time::Deadline::after_ms(ms)));
    }

    /// Whether the fallback timer has run out (re-arming it).
    fn slice_elapsed(&mut self, cx: &mut Context<'_>) -> bool {
        if self.slice.is_none() {
            self.arm();
        }
        let fired = self
            .slice
            .as_mut()
            .is_some_and(|s| Pin::new(s).poll(cx).is_ready());
        if fired {
            self.slice = None;
        }
        fired
    }

    fn outcome(&self, st: &ReqState) -> Option<Result<Reply, XportError>> {
        match st.state.load(Ordering::Acquire) {
            DONE => {
                let buf = st.buf.lock();
                let data =
                    Zeroizing::new(buf.as_slice()[st.out_len..st.out_len + st.in_len].to_vec());
                Some(Ok(Reply {
                    data,
                    used: st.used.load(Ordering::Relaxed),
                }))
            }
            FAILED => Some(Err(XportError::Dead)),
            _ => None,
        }
    }
}

impl Future for ReqFuture {
    type Output = Result<Reply, XportError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = &mut *self;
        for round in 0..3 {
            if this.st.is_none() {
                let out = this.pending.as_ref().map_or(&[][..], |v| v.as_slice());
                match this.q.post(out, this.in_len) {
                    Err(e) => return Poll::Ready(Err(e)),
                    Ok(Some(st)) => {
                        this.pending = None;
                        this.st = Some(st);
                    }
                    Ok(None) => {
                        this.q.space.add(cx.waker());
                        if this.q.process_used() > 0 || this.slice_elapsed(cx) {
                            continue;
                        }
                        return Poll::Pending;
                    }
                }
            }
            let Some(st) = this.st.clone() else {
                continue;
            };
            if let Some(r) = this.outcome(&st) {
                drop(st);
                this.st = None;
                // Free (and wipe) the buffer now rather than at the
                // queue's next request.
                this.q.reap();
                return Poll::Ready(r);
            }
            st.waker.set(cx.waker());
            if this.q.process_used() > 0 {
                continue;
            }
            if this.slice_elapsed(cx) {
                if round < 2 {
                    continue;
                }
                // The timer is spent: come back for another look.
                cx.waker().wake_by_ref();
            }
            return Poll::Pending;
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

impl Drop for ReqFuture {
    fn drop(&mut self) {
        if let Some(st) = self.st.take() {
            let w = st.waker.take();
            drop(w);
            drop(st);
            self.q.reap();
        }
    }
}

// ── interrupts ──────────────────────────────────────────────────────

/// What one IDT vector serves.
struct IsrCtx {
    queues: Vec<Arc<HwQueue>>,
}

fn queue_isr(cookie: u64) -> narf_interrupts::IrqStatus {
    // SAFETY: `cookie` is a leaked `Arc<IsrCtx>` that teardown reclaims
    // only after removing this handler and synchronising the vector.
    let ctx = unsafe { &*(cookie as *const IsrCtx) };
    let mut n = 0;
    for q in &ctx.queues {
        n += q.process_used();
    }
    if n > 0 {
        narf_interrupts::IrqStatus::Handled
    } else {
        narf_interrupts::IrqStatus::None
    }
}

fn config_isr(cookie: u64) -> narf_interrupts::IrqStatus {
    // SAFETY: `cookie` is a leaked `Arc<Regs>`, reclaimed as above.
    let regs = unsafe { &*(cookie as *const Regs) };
    if !regs.dead.load(Ordering::Acquire) {
        regs.hw_ready.store(regs.status_ready(), Ordering::Release);
    }
    narf_interrupts::IrqStatus::Handled
}

enum Handler {
    Queues(u8, u64),
    Config(u8, u64),
}

struct IrqState {
    table: narf_bus::MsixTable,
    handlers: Vec<Handler>,
    /// IDT vectors allocated (installed or not).
    vectors: Vec<u8>,
}

/// Per-queue MSI-X table slots chosen at bring-up.
struct MsixPlan {
    table: narf_bus::MsixTable,
    config: Option<(u8, u16)>,
    /// `(idt vector, table slot)` per queue index in `queues` order.
    queues: Vec<Option<(u8, u16)>>,
    vectors: Vec<u8>,
}

/// # Safety
/// Caller owns the device exclusively (probe).
unsafe fn plan_msix(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
    nq: usize,
) -> Option<MsixPlan> {
    let table = narf_bus::msix::enable_msix(cap, device).ok()?;
    let size = table.size() as usize;
    let mut plan = MsixPlan {
        table,
        config: None,
        queues: alloc::vec![None; nq],
        vectors: Vec::new(),
    };
    if size == 0 {
        return None;
    }
    // The config vector first, when there is room for it and a queue
    // vector (Linux `vp_find_vqs_msix`: config + per-queue, else config
    // + shared, else INTx; with one entry, the queues share it alone).
    if size >= 2 {
        // SAFETY: forwarded.
        if let Ok((v, slot)) = unsafe { alloc_msix_config_vector(&mut plan.table) } {
            plan.vectors.push(v);
            plan.config = Some((v, slot));
        }
    }
    let per_queue = size > nq;
    let mut shared: Option<(u8, u16)> = None;
    for i in 0..nq {
        if !per_queue {
            if let Some(s) = shared {
                plan.queues[i] = Some(s);
                continue;
            }
        }
        let Some(mv) = plan.table.alloc_vector() else {
            break;
        };
        let Ok(v) = narf_interrupts::vector::alloc() else {
            break;
        };
        plan.vectors.push(v);
        // SAFETY: forwarded.
        if unsafe { plan.table.activate_vector(mv.vector, v, None) }.is_err() {
            break;
        }
        plan.queues[i] = Some((v, mv.vector));
        if !per_queue {
            shared = Some((v, mv.vector));
        }
    }
    Some(plan)
}

fn free_vectors(vs: &[u8]) {
    for &v in vs {
        let _ = narf_interrupts::vector::free(v);
    }
}

// ── the device ──────────────────────────────────────────────────────

/// A bound virtio-crypto PCI function.
pub struct VirtioCryptoPci {
    device: BusDevice,
    cap: Cap<BusDeviceCap, Write>,
    regs: Arc<Regs>,
    /// Negotiated feature bits.
    pub features: u64,
    pub cfg: Config,
    /// Data queues, then the control queue.
    queues: Vec<Arc<HwQueue>>,
    parked: IrqSafeSpinLock<Option<Parked>>,
    irq: IrqSafeSpinLock<Option<IrqState>>,
    /// MSI-X layout in use: 0 none, 1 shared, 2 per queue.
    pub msix_mode: u8,
}

impl core::fmt::Debug for VirtioCryptoPci {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VirtioCryptoPci")
            .field("addr", &self.device.addr)
            .field("features", &self.features)
            .field("cfg", &self.cfg)
            .field("queues", &self.queues.len())
            .field("msix_mode", &self.msix_mode)
            .finish_non_exhaustive()
    }
}

/// Reset the device and wait (bounded) for the reset to complete
/// (§4.1.4.3.2: the driver reads 0 back before reusing anything).
fn reset(common: &VirtioRegion) -> bool {
    // SAFETY: mapped common-config region.
    unsafe { common.write8(CC_DEVICE_STATUS, 0) };
    narf_scheduler::responsive_spin_until(
        // SAFETY: as above.
        || unsafe { common.read8(CC_DEVICE_STATUS) } == 0,
        narf_time::Deadline::after_ms(1_000),
    )
}

fn read_config(common: &VirtioRegion, dev_cfg: &VirtioRegion) -> Config {
    let mut img = [0u8; cfg::LEN as usize];
    // §4.1.4.3: re-read until the generation is stable (max_size is two
    // 32-bit reads).
    for _ in 0..16 {
        // SAFETY: mapped common-config region.
        let before = unsafe { common.read8(CC_CONFIG_GENERATION) };
        for off in (0..cfg::LEN).step_by(4) {
            // SAFETY: mapped device-config region; offsets inside the
            // 56-byte layout.
            let w = unsafe { dev_cfg.read32(off) };
            img[off as usize..off as usize + 4].copy_from_slice(&w.to_le_bytes());
        }
        // SAFETY: as above.
        if unsafe { common.read8(CC_CONFIG_GENERATION) } == before {
            break;
        }
    }
    Config::parse(&img)
}

impl VirtioCryptoPci {
    /// Bring the device up: reset, negotiate, read config, set up the
    /// queues and interrupts, `DRIVER_OK`.
    ///
    /// # Safety
    /// Caller owns the device exclusively (probe).
    pub unsafe fn bring_up(
        device: BusDevice,
        cap: Cap<BusDeviceCap, Write>,
    ) -> Result<Self, VirtioPciError> {
        // Every crypto user's domain walks the queues, and the handlers do
        // in DRIVER_4.
        let _shared = SharedAllocScope::enter();
        // SAFETY: bounded capability walk; caller owns the device.
        let caps = unsafe { discover(&device) }?;
        let dev_cap = caps
            .device_cfg
            .as_ref()
            .ok_or(VirtioPciError::NoVendorCap)?;
        // SAFETY: caller owns the device's BARs.
        let common = unsafe { map_cap(&device, &caps.common) }?;
        // SAFETY: same.
        let notify = unsafe { map_cap(&device, &caps.notify) }?;
        // SAFETY: same.
        let device_cfg = unsafe { map_cap(&device, dev_cap) }?;
        let mult = caps.notify.notify_off_multiplier as u64;

        // Shared transport bring-up (#4102): reset+wait, ACK/DRIVER,
        // VERSION_1 + ACCESS_PLATFORM + EVENT_IDX when offered, plus
        // the crypto stateless modes conditional on REVISION_1
        // (§5.9.3.1, `negotiate`); FEATURES_OK verified, FAILED on
        // rejection.
        // SAFETY: caller-owned device.
        let features = unsafe {
            crate::pci::bring_up_select(&common, |offered| negotiate(offered).unwrap_or(0))
        }?;
        let ack = VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER;
        let fail = |e: VirtioPciError| {
            // SAFETY: mapped common-config region.
            unsafe { common.write8(CC_DEVICE_STATUS, (ack | VIRTIO_STATUS_FAILED) as u8) };
            e
        };

        let mut config = read_config(&common, &device_cfg);
        if config.status & S_HW_READY == 0 {
            // The device may finish initialising after FEATURES_OK.
            narf_scheduler::responsive_spin_until(
                || read_config(&common, &device_cfg).status & S_HW_READY != 0,
                narf_time::Deadline::after_ms(1_000),
            );
            config = read_config(&common, &device_cfg);
            if config.status & S_HW_READY == 0 {
                return Err(fail(VirtioPciError::UnexpectedResponse(config.status)));
            }
        }
        // SAFETY: as above.
        let num_queues = unsafe { common.read16(CC_NUM_QUEUES) } as u32;
        if config.max_dataqueues == 0 || num_queues < config.max_dataqueues + 1 {
            return Err(fail(VirtioPciError::NoQueues));
        }
        let n_data = (config.max_dataqueues.min(MAX_DATA_QUEUES as u32) as u16)
            .min(narf_lib::smp::online_count().max(1) as u16)
            .max(1);
        let ctrl_index = config.max_dataqueues as u16;
        let indices: Vec<u16> = (0..n_data).chain(core::iter::once(ctrl_index)).collect();

        // SAFETY: caller owns the device.
        let plan = unsafe { plan_msix(&cap, &device, indices.len()) };
        let dma = narf_bus::dma::configure_masked(&device, u64::MAX)
            .map_err(|_| VirtioPciError::OutOfMemory)?;
        let regs = Arc::new(Regs {
            dma,
            common,
            notify,
            device_cfg,
            hw_ready: AtomicBool::new(true),
            dead: AtomicBool::new(false),
        });

        let mut queues = Vec::with_capacity(indices.len());
        for (i, &qi) in indices.iter().enumerate() {
            let depth = if qi == ctrl_index {
                CTRL_QUEUE_DEPTH
            } else {
                DATA_QUEUE_DEPTH
            };
            let slot = plan.as_ref().and_then(|p| p.queues[i]).map(|(_, s)| s);
            match Self::setup_queue(
                &regs,
                qi,
                depth,
                mult,
                slot,
                features & (1 << crate::pci::VIRTIO_RING_F_EVENT_IDX) != 0,
            ) {
                Ok(q) => queues.push(q),
                Err(e) => {
                    if let Some(p) = plan.as_ref() {
                        free_vectors(&p.vectors);
                    }
                    let _ = reset(&regs.common);
                    return Err(e);
                }
            }
        }

        // Interrupts: handlers first, then the table's enable bit.
        let mut msix_mode = 0;
        let mut irq_state = None;
        if let Some(mut plan) = plan {
            let mut handlers = Vec::new();
            let mut by_vector: Vec<(u8, Vec<Arc<HwQueue>>)> = Vec::new();
            for (i, q) in queues.iter().enumerate() {
                if !q.irq.load(Ordering::Relaxed) {
                    continue;
                }
                let Some((v, _)) = plan.queues[i] else {
                    continue;
                };
                match by_vector.iter_mut().find(|(x, _)| *x == v) {
                    Some((_, qs)) => qs.push(Arc::clone(q)),
                    None => by_vector.push((v, alloc::vec![Arc::clone(q)])),
                }
            }
            for (v, qs) in by_vector {
                let cookie = Arc::into_raw(Arc::new(IsrCtx { queues: qs })) as u64;
                narf_interrupts::install_handler_named_domain(
                    v,
                    ISR_NAME,
                    cookie,
                    queue_isr,
                    DomainId::DRIVER_4.raw(),
                );
                handlers.push(Handler::Queues(v, cookie));
            }
            if let Some((v, slot)) = plan.config {
                // SAFETY: mapped common-config region.
                if unsafe { bind_config_msix_vector(&regs.common, slot) } {
                    let cookie = Arc::into_raw(Arc::clone(&regs)) as u64;
                    narf_interrupts::install_handler_named_domain(
                        v,
                        CFG_ISR_NAME,
                        cookie,
                        config_isr,
                        DomainId::DRIVER_4.raw(),
                    );
                    handlers.push(Handler::Config(v, cookie));
                }
            }
            // SAFETY: caller owns the device.
            if unsafe { plan.table.enable() }.is_ok() {
                let irq_queues = queues
                    .iter()
                    .filter(|q| q.irq.load(Ordering::Relaxed))
                    .count();
                let queue_vectors = handlers
                    .iter()
                    .filter(|h| matches!(h, Handler::Queues(..)))
                    .count();
                msix_mode = match queue_vectors {
                    0 => 0,
                    n if n < irq_queues => 1,
                    _ => 2,
                };
            } else {
                for q in &queues {
                    q.irq.store(false, Ordering::Relaxed);
                }
            }
            irq_state = Some(IrqState {
                table: plan.table,
                handlers,
                vectors: plan.vectors,
            });
        }

        // SAFETY: mapped common-config region.
        unsafe {
            regs.common.write8(
                CC_DEVICE_STATUS,
                (ack | VIRTIO_STATUS_FEATURES_OK | VIRTIO_STATUS_DRIVER_OK) as u8,
            );
        }
        let dev = VirtioCryptoPci {
            device,
            cap,
            regs,
            features,
            cfg: config,
            queues,
            parked: IrqSafeSpinLock::new(None),
            irq: IrqSafeSpinLock::new(irq_state),
            msix_mode,
        };
        Ok(dev)
    }

    fn setup_queue(
        regs: &Arc<Regs>,
        index: u16,
        depth: u16,
        mult: u64,
        msix_slot: Option<u16>,
        event_idx: bool,
    ) -> Result<Arc<HwQueue>, VirtioPciError> {
        let common = &regs.common;
        // SAFETY: mapped common-config region (all accesses below).
        let qmax = unsafe {
            common.write16(CC_QUEUE_SELECT, index);
            common.read16(CC_QUEUE_SIZE)
        };
        if qmax < 2 {
            return Err(VirtioPciError::QueueTooSmall);
        }
        let size = {
            let s = depth.min(qmax);
            1u16 << (15 - s.leading_zeros() as u16)
        };
        let ring = regs
            .dma
            .alloc_coherent(4096, DomainId::DRIVER_4)
            .map_err(|_| VirtioPciError::OutOfMemory)?;
        let layout = VirtqueueLayout::new(size, &ring).ok_or(VirtioPciError::QueueTooSmall)?;
        let irq = msix_slot.is_some_and(|slot| {
            // SAFETY: as above.
            unsafe { bind_queue_msix_vector(common, index, slot) }
        });
        // SAFETY: as above.
        let notify_off = unsafe {
            common.write16(CC_QUEUE_SELECT, index);
            if !irq {
                common.write16(CC_QUEUE_MSIX_VECTOR, VIRTIO_MSI_NO_VECTOR);
            }
            common.write16(CC_QUEUE_SIZE, size);
            common.write64_split(CC_QUEUE_DESC, layout.desc_table().raw());
            common.write64_split(CC_QUEUE_DRIVER, layout.avail_ring().raw());
            common.write64_split(CC_QUEUE_DEVICE, layout.used_ring().raw());
            common.read16(CC_QUEUE_NOTIFY_OFF) as u64 * mult
        };
        // SAFETY: `ring` is a zeroed page of coherent DMA memory this
        // queue owns for its lifetime.
        let mut vq = unsafe { Virtqueue::new(layout) };
        vq.set_event_idx(event_idx);
        // SAFETY: as above.
        unsafe { common.write16(CC_QUEUE_ENABLE, 1) };
        let mut slots = Vec::with_capacity(size as usize);
        slots.resize_with(size as usize, || None);
        Ok(Arc::new(HwQueue {
            index,
            regs: Arc::clone(regs),
            notify_off,
            vq: IrqSafeSpinLock::new(Some(vq)),
            slots: SharedRegistryLock::new(slots),
            done: SharedRegistryLock::new(Vec::with_capacity(size as usize)),
            space: WakerList::new(),
            irq: AtomicBool::new(irq),
            _ring: ring,
        }))
    }

    /// The bus device this driver is bound to.
    pub fn bus_device(&self) -> BusDevice {
        self.device
    }

    /// The authority the driver was probed with (re-probe after
    /// [`VirtioCryptoPci::shutdown`]).
    pub fn bus_cap(&self) -> Cap<BusDeviceCap, Write> {
        self.cap
    }

    /// The negotiated request format.
    pub fn format(&self) -> Format {
        Format::from_features(self.features)
    }

    /// Whether the device still reports `VIRTIO_CRYPTO_S_HW_READY`
    /// (re-read from config space).
    pub fn hw_ready(&self) -> bool {
        let ready = !self.regs.dead.load(Ordering::Acquire) && self.regs.status_ready();
        self.regs.hw_ready.store(ready, Ordering::Release);
        ready
    }

    /// Whether queue `i` (data queues, then the control queue) completes
    /// by interrupt.
    pub fn queue_irq(&self, i: usize) -> Option<bool> {
        self.queues.get(i).map(|q| q.irq.load(Ordering::Relaxed))
    }

    /// Requests posted and not yet returned, per queue.
    pub fn in_flight(&self) -> usize {
        self.queues
            .iter()
            .map(|q| q.slots.lock().iter().filter(|s| s.is_some()).count())
            .sum()
    }

    pub fn is_dead(&self) -> bool {
        self.regs.dead.load(Ordering::Acquire)
    }

    /// Tear the device down: reset it, remove the handlers, fail what was
    /// posted, stop bus mastering. Idempotent.
    pub fn shutdown(&self) {
        if self.regs.dead.swap(true, Ordering::AcqRel) {
            return;
        }
        self.regs.hw_ready.store(false, Ordering::Release);
        // After the reset completes the device no longer reads or
        // writes any ring or buffer (§2.4).
        let _ = reset(&self.regs.common);
        let st = self.irq.lock().take();
        if let Some(mut st) = st {
            // SAFETY: the driver owns the device; handlers are removed
            // and synchronised below before their state is freed.
            unsafe { st.table.disable() };
            for h in &st.handlers {
                let (v, name, cookie) = match *h {
                    Handler::Queues(v, c) => (v, ISR_NAME, c),
                    Handler::Config(v, c) => (v, CFG_ISR_NAME, c),
                };
                narf_interrupts::remove_handler(v, name, cookie);
                narf_interrupts::synchronize_irq(v);
            }
            for h in st.handlers.drain(..) {
                match h {
                    // SAFETY: leaked by `bring_up` with `Arc::into_raw`;
                    // the handler is gone and synchronised.
                    Handler::Queues(_, c) => drop(unsafe { Arc::from_raw(c as *const IsrCtx) }),
                    // SAFETY: as above.
                    Handler::Config(_, c) => drop(unsafe { Arc::from_raw(c as *const Regs) }),
                }
            }
            free_vectors(&st.vectors);
        }
        for q in &self.queues {
            q.kill();
        }
        let _ = narf_bus::pci::set_command(
            &self.cap,
            &self.device,
            narf_bus::pci::cmd::MEM_SPACE | narf_bus::pci::cmd::INTX_DISABLE,
        );
    }

    fn queue(&self, q: Queue) -> Option<&Arc<HwQueue>> {
        match q {
            Queue::Ctrl => self.queues.last(),
            Queue::Data(i) => self
                .queues
                .get(i as usize)
                .filter(|_| (i as usize) + 1 < self.queues.len()),
        }
    }
}

impl VirtioCryptoPci {
    fn slots(&self) -> Vec<(u16, &QueueSlot)> {
        self.queues.iter().map(|q| (q.index, &q.vq)).collect()
    }
}

impl VirtioSleep for Arc<VirtioCryptoPci> {
    /// `virtcrypto_freeze`: the requests with the device fail. A session that
    /// it forgets is made again by the engine.
    fn freeze(&self) -> Result<(), DevicePmError> {
        if self.is_dead() {
            return Ok(());
        }
        self.regs.hw_ready.store(false, Ordering::Release);
        // SAFETY: the driver owns the device.
        let parked = unsafe { park(&self.regs.common, &self.slots()) }.map_err(|error| {
            self.hw_ready();
            pm_error(error)
        })?;
        *self.parked.lock() = Some(parked);
        for q in &self.queues {
            q.fail_posted();
        }
        Ok(())
    }

    /// `virtcrypto_restore`.
    fn restore(&self) -> Result<(), DevicePmError> {
        let Some(parked) = self.parked.lock().take() else {
            return Ok(());
        };
        // SAFETY: the driver owns the device and the queue memory.
        unsafe { unpark(&self.regs.common, self.features, parked, &self.slots()) }
            .map_err(pm_error)?;
        self.hw_ready();
        for q in &self.queues {
            q.space.wake_all();
        }
        Ok(())
    }
}

impl Transport for VirtioCryptoPci {
    fn data_queues(&self) -> u16 {
        (self.queues.len() - 1) as u16
    }

    fn max_request(&self) -> usize {
        MAX_REQUEST
    }

    fn submit(&self, q: Queue, out: &[u8], in_len: usize) -> XportFuture {
        let Some(hq) = self.queue(q) else {
            return Box::pin(core::future::ready(Err(XportError::Dead)));
        };
        let (st, pending) = match hq.post(out, in_len) {
            Err(e) => return Box::pin(core::future::ready(Err(e))),
            Ok(Some(st)) => (Some(st), None),
            Ok(None) => (None, Some(Zeroizing::new(out.to_vec()))),
        };
        Box::pin(ReqFuture {
            q: Arc::clone(hq),
            pending,
            in_len,
            st,
            slice: None,
        })
    }
}

impl Drop for VirtioCryptoPci {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Which services a device's configuration offers, for logs.
pub fn services_str(c: &Config) -> alloc::string::String {
    let mut s = alloc::string::String::new();
    for (svc, name) in [
        (Service::Cipher, "cipher"),
        (Service::Hash, "hash"),
        (Service::Mac, "mac"),
        (Service::Aead, "aead"),
        (Service::Akcipher, "akcipher"),
    ] {
        if c.offers(svc) {
            if !s.is_empty() {
                s.push(',');
            }
            s.push_str(name);
        }
    }
    s
}
