// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright 2015-2020 Amazon.com, Inc. or its affiliates. All rights reserved.
// Linux sources for this file:
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/net/ethernet/amazon/ena/ena_netdev.c
// Modified 2026-12-24: rewritten in Rust over NARF's network interfaces.
// Linux kernel credits: see LICENSES.md#linux-kernel-credits.
// Modified 2026-12-26: requester-scoped DMA and CPU/device address separation.

//! The network interface over an [`Adapter`]: probe, the queues' pollers,
//! and the stack's way to the transmit queues.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use core::task::{Poll, Waker};
use narf_lib::tcb_arena::{TcbArc, TcbWeak};

use narf_bus::{BusDevice, BusDeviceCap, ProbeError};
use narf_capabilities::{Cap, Write};
use narf_drivers_net_core::dim::{Dim, Sample};
use narf_drivers_net_core::{self as core_net, publish};
use narf_ipc::{channel, Consumer, Producer};
use narf_lib::sync::IrqSafeSpinLock;
use narf_net::iface::{self, DeviceConfig, DeviceControl};
use narf_net::napi::{self, SoftirqEnd, SoftirqHandoff};
use narf_net::nic::NicControl;
use narf_net::txq::{TxBackpressure, TxCharge, TxQueue, TxRefusal, TxSkbInfo};
use narf_net::{Frame, OffloadCapabilities, TxMeta, RX_RING_N, TX_RING_N};
use narf_time::Deadline;

use crate::adapter::{Adapter, MIN_MTU, TX_TIMEOUT_MS};
use crate::com::ComError;
use crate::hw::{DEVICES, VENDOR_AMAZON};
use crate::packet::{rx_meta, MAX_FRAME};
use crate::pci::PciFunction;
use crate::ring::{Received, Segment, TxError};
use crate::xdp::{self, EnaXdp};

pub const EIO: i32 = 5;
pub const ENXIO: i32 = 6;
pub const ENOMEM: i32 = 12;
pub const EBUSY: i32 = 16;
pub const ENODEV: i32 = 19;
pub const EINVAL: i32 = 22;
pub const ETIME: i32 = 62;
pub const EOPNOTSUPP: i32 = 95;
pub const ENETDOWN: i32 = 100;

/// Milliseconds between two looks at the device.
const SERVICE_MS: u64 = 1_000;
const TX_TIMEOUT_NS: u64 = TX_TIMEOUT_MS * 1_000_000;

pub fn errno(e: ComError) -> i32 {
    match e {
        ComError::Timeout => ETIME,
        ComError::NotReady | ComError::Down => ENODEV,
        ComError::Full | ComError::Busy => EBUSY,
        ComError::NoMemory => ENOMEM,
        ComError::Unsupported => EOPNOTSUPP,
        ComError::Invalid => EINVAL,
        ComError::BadAnswer => EIO,
    }
}

/// A bound device and its frame rings.
#[derive(Debug)]
pub struct Port {
    pub dev: Adapter,
    pub cookie: u64,
    function: Option<Arc<PciFunction>>,
    xdp_features: AtomicU64,
    /// How often the queues had come up when the stack last learnt of them.
    published: AtomicU64,
    /// The link as the stack was told.
    link: IrqSafeSpinLock<publish::LinkSample>,
    /// What the administrator last asked for, and whether it was seen to.
    admin_up: AtomicBool,
    admin_changed: AtomicBool,
    /// The drops the device had reported when they were last passed on.
    reported_drops: [AtomicU64; 2],

    rx_producer: IrqSafeSpinLock<Producer<Frame, RX_RING_N>>,
    rx_ring: IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>>,
    tx_ring: IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>>,
    /// Tasks to wake when the device goes away.
    leaving: IrqSafeSpinLock<Vec<Waker>>,
}

/// Every bound device. Cookies are never used twice.
static PORTS: IrqSafeSpinLock<Vec<TcbArc<Port>>> = IrqSafeSpinLock::new(Vec::new());
static NEXT_COOKIE: AtomicU64 = AtomicU64::new(0);

/// Every bound port, by probe order.
pub fn ports() -> Vec<TcbArc<Port>> {
    PORTS.lock().clone()
}

fn by_cookie(cookie: u64) -> Option<TcbArc<Port>> {
    PORTS.lock().iter().find(|p| p.cookie == cookie).cloned()
}

// ── receive ───────────────────────────────────────────────────────────

/// What a queue's poller keeps between its polls (`struct ena_napi`).
#[derive(Debug)]
pub struct Poller {
    queue: usize,
    iface: iface::RxHandle,
    mirror: publish::RxMirrorState,
    received: Received,
    /// A frame of several buffers, put together.
    whole: Vec<u8>,
}

/// The traffic since a queue's interrupt was last let through.
#[derive(Debug, Default)]
pub struct Moderation {
    dim: Dim,
    events: u16,
    packets: u64,
}

impl Poller {
    pub fn new(port: &Port, queue: usize) -> Self {
        Self {
            queue,
            iface: iface::RxHandle::new(port.dev.ifname.get()),
            mirror: publish::RxMirrorState::new(),
            received: Received::default(),
            whole: Vec::new(),
        }
    }
}

/// The bytes of a received packet, in its buffer when it is in one.
fn gather<'a>(segments: &'a mut [Segment], whole: &'a mut Vec<u8>) -> &'a mut [u8] {
    if let [one] = segments {
        return &mut one.buf.as_mut_slice()[one.offset..one.offset + one.len];
    }
    whole.clear();
    for s in segments {
        whole.extend_from_slice(&s.buf.as_mut_slice()[s.offset..s.offset + s.len]);
    }
    whole
}

impl Port {
    pub fn name(&self) -> &'static str {
        self.dev.ifname.get()
    }

    /// `ena_io_poll`: finished transmits, then at most `budget` received
    /// frames. Returns the frames and whether the rings hold more.
    pub fn poll(&self, p: &mut Poller, budget: usize) -> (u32, bool) {
        let dev = &self.dev;
        let bars = &*dev.com.bars;
        let Some(queue) = dev.queues.get(p.queue) else {
            return (0, false);
        };
        if !dev.is_up() || dev.reset_due().is_some() {
            return (0, false);
        }
        let mut more = false;
        if let Some(tx) = queue.tx() {
            // `ENA_TX_POLL_BUDGET_DIVIDER`.
            let most = usize::from(tx.depth()) / 4;
            match tx.clean(bars, most) {
                Ok(n) => more |= n == most,
                Err(reason) => dev.request_reset(reason),
            }
            // No lock is held: this transmits.
            tx.txq().run_wakeups();
        }
        let Some(rx) = queue.rx() else {
            return (0, more);
        };
        let checksum = dev.with_config(|c| c.rx_checksum);
        // The frames before a bad one are good.
        if let Err(reason) = rx.receive(bars, budget, checksum, &mut p.received) {
            dev.request_reset(reason);
        }
        let n = p.received.packets.len();
        if n != 0 {
            self.deliver(p, checksum);
        }
        rx.give_back(bars, &mut p.received);
        (n as u32, more || n >= budget)
    }

    /// The frames of one poll, to the program and the stack.
    fn deliver(&self, p: &mut Poller, checksum: bool) {
        let name = self.name();
        if name.is_empty() {
            return;
        }
        if p.iface.name() != name {
            p.iface = iface::RxHandle::new(name);
        }
        let program = self.dev.queues[p.queue].xdp.program();
        let mirrored = p.mirror.attached(name);
        let mut batch = p.iface.batch();
        for packet in &p.received.packets {
            let segments = &mut p.received.segments[packet.first..packet.first + packet.count];
            let bytes = gather(segments, &mut p.whole);
            // The copy comes first: whoever is next may rewrite the frame.
            if mirrored {
                if let Ok(buf) =
                    narf_io::alloc_staging(bytes.len(), narf_lib::id::DomainId::DRIVER_0)
                {
                    let mut copy = Frame::new(buf, bytes.len() as u32);
                    copy.payload_mut().copy_from_slice(bytes);
                    let _ = self.rx_producer.lock().try_send(copy);
                }
            }
            let mut meta = rx_meta(&packet.info, checksum);
            let len = match &program {
                Some(program) => {
                    let len = xdp::execute(&self.dev, p.queue, name, program, bytes);
                    // The program may have changed what was checked.
                    if len.is_some_and(|len| len != bytes.len()) {
                        meta.csum_l3 = false;
                        meta.csum_l4 = false;
                        meta.csum_level = None;
                    }
                    len
                }
                // A program of the interface rather than the device.
                None => xdp::generic(self, name, p.queue, bytes),
            };
            if let Some(len) = len {
                batch.receive_meta(&mut bytes[..len], &meta, Some(p.queue as u16));
            }
        }
    }

    /// A poll for the pumps. Another task may run before the next one, so
    /// what this CPU coalesced goes up first.
    fn napi_poll(&self, p: &mut Poller) -> (u32, bool) {
        let r = self.poll(p, napi::DEFAULT_BUDGET as usize);
        if r.0 != 0 {
            narf_net::tcp_stack::gro_flush();
        }
        r
    }

    /// `napi_complete_done` as `ena_io_poll` has it: adapt the delay to the
    /// traffic, then let the interrupt come again. Returns whether something
    /// came before that.
    pub fn complete(&self, q: usize, m: &mut Moderation) -> bool {
        let dev = &self.dev;
        // [`Self::poll`] does nothing now, whatever waits. The interrupt is
        // let through when the queues are up again.
        if !dev.is_up() || dev.reset_due().is_some() {
            return false;
        }
        let queue = &dev.queues[q];
        let rx = queue.rx();
        if let Some(rx) = rx.as_ref().filter(|_| dev.with_config(|c| c.adaptive)) {
            // `ena_adjust_adaptive_rx_intr_moderation`.
            let stats = rx.stats();
            if stats.packets != m.packets {
                m.packets = stats.packets;
                m.events = m.events.wrapping_add(1);
                let sample = Sample {
                    time_ns: narf_time::monotonic_ns(),
                    packets: stats.packets as u32,
                    bytes: stats.bytes as u32,
                    events: m.events,
                };
                if let Some(usecs) = m.dim.sample(sample) {
                    let units = dev.delay_units(u32::from(usecs));
                    queue.rx_delay.store(units, Ordering::Relaxed);
                }
            }
        }
        dev.unmask(q, true);
        rx.is_some_and(|r| r.pending()) || queue.tx().is_some_and(|r| r.pending())
    }

    /// `future`, or `None` once the device is gone.
    async fn while_here<F: core::future::Future>(&self, future: F) -> Option<F::Output> {
        let mut future = core::pin::pin!(future);
        core::future::poll_fn(|cx| {
            let gone = || self.dev.removed.load(Ordering::Acquire);
            if gone() {
                return Poll::Ready(None);
            }
            {
                let mut wakers = self.leaving.lock();
                if !wakers.iter().any(|w| w.will_wake(cx.waker())) {
                    wakers.push(cx.waker().clone());
                }
            }
            // `remove` sets the flag, then wakes who is listed.
            if gone() {
                return Poll::Ready(None);
            }
            future.as_mut().poll(cx).map(Some)
        })
        .await
    }

    // ── transmit ──────────────────────────────────────────────────────

    fn offload_caps(&self) -> OffloadCapabilities {
        let o = self.dev.shape().offloads;
        OffloadCapabilities {
            // IPv6 checksums the device can't do are done here.
            tx_checksum: o.tx_checksum(false),
            rx_checksum: o.rx_checksum(),
            max_tso_bytes: if o.tso() { MAX_FRAME as u32 } else { 0 },
            vlan_insert: false,
        }
    }

    // The frame goes back by value, as Linux leaves the sk_buff with the
    // qdisc.
    #[allow(clippy::result_large_err)]
    fn send_on(
        &self,
        q: usize,
        frame: Frame,
        meta: &TxMeta,
        wait: bool,
    ) -> Result<(), (TxError, Option<Frame>)> {
        let ring = self.dev.queues.get(q).and_then(|q| q.tx());
        let Some(ring) = ring.filter(|_| q < usize::from(self.dev.active())) else {
            return Err((TxError::Down, None));
        };
        let shape = self.dev.shape();
        // The stack keeps to the interface's MTU; the device's is what a
        // frame must not exceed.
        ring.transmit(
            &*self.dev.com.bars,
            frame,
            meta,
            shape.offloads,
            shape.attr.max_mtu,
            wait,
        )
    }

    /// Send a copy of `bytes` on the queue its flow belongs to.
    pub fn send(&self, bytes: &[u8], meta: &TxMeta) -> Result<(), TxError> {
        let q = usize::from(self.tx_select_queue(bytes));
        let ring = self.dev.queues.get(q).and_then(|q| q.tx());
        let frame = ring.ok_or(TxError::Down)?.copy(bytes)?;
        self.send_on(q, frame, meta, false).map_err(|(e, _)| e)
    }

    /// The pools frames are built in, one per queue, and with that the
    /// queues themselves (`netif_set_real_num_tx_queues`).
    fn publish_queues(&self) {
        let pools: Vec<_> = self.dev.queues[..usize::from(self.dev.active())]
            .iter()
            .filter_map(|q| q.face())
            .map(|f| f.pool)
            .collect();
        if pools.len() == usize::from(self.dev.active()) {
            iface::enable_zero_copy_tx_context(
                self.name(),
                self.cookie,
                send_owned,
                pools,
                0,
                true,
            );
        }
    }

    // ── state ─────────────────────────────────────────────────────────

    pub fn xdp_features(&self) -> u64 {
        self.xdp_features.load(Ordering::Acquire)
    }

    /// The queues or the program changed, and with them what XDP can do.
    pub fn features_changed(&self) {
        let queues = self.dev.with_config(|c| u32::from(c.queues));
        let now = xdp::features(&self.dev, queues);
        if self.xdp_features.swap(now, Ordering::AcqRel) != now && !self.name().is_empty() {
            narf_net::netdev_genl::notify_xdp_feat_change(self.name());
        }
    }

    /// Tell the stack of the link and the queues as they are now.
    pub fn publish(&self) {
        let now = self.dev.link_sample();
        let ups = self.dev.stats.interface_up.load(Ordering::Relaxed);
        if self.dev.is_up() && self.published.swap(ups, Ordering::AcqRel) != ups {
            self.publish_queues();
        }
        let old = core::mem::replace(&mut *self.link.lock(), now);
        if old != now {
            publish::publish_link(self.name(), now);
        }
    }

    /// `ndo_open` and `ndo_stop`, asked for from any context.
    fn request_admin(&self, up: bool) {
        self.admin_up.store(up, Ordering::Release);
        self.admin_changed.store(true, Ordering::Release);
        self.dev.kick();
    }

    /// See to what was asked for.
    fn maintain_admin(&self) {
        if !self.admin_changed.swap(false, Ordering::AcqRel) {
            return;
        }
        let up = self.admin_up.load(Ordering::Acquire);
        let r = if up {
            self.dev.open()
        } else {
            self.dev.close()
        };
        if let Err(e) = r {
            let what = if up { "come up" } else { "go down" };
            narf_console::write_str(&alloc::format!(
                "  ena: {}: did not {what}: {e:?}\n",
                self.name()
            ));
        }
        self.publish();
    }

    /// Pass on the drops the device reported.
    fn report_drops(&self) {
        let stats = &self.dev.stats;
        let news = |i: usize, now: &AtomicU64| {
            let now = now.load(Ordering::Relaxed);
            now.saturating_sub(self.reported_drops[i].swap(now, Ordering::Relaxed))
        };
        let rx = news(0, &stats.rx_drops);
        let tx = news(1, &stats.tx_drops);
        if rx != 0 {
            iface::note_rx_drop(self.name(), rx);
        }
        if tx != 0 {
            iface::note_tx_dropped(self.name(), tx);
        }
    }

    /// `ena_remove`.
    fn remove(&self) {
        if self.dev.removed.swap(true, Ordering::AcqRel) {
            return;
        }
        self.dev.kick();
        let wakers = core::mem::take(&mut *self.leaving.lock());
        wakers.into_iter().for_each(Waker::wake);
        let name = self.name();
        publish::clear_rx_mirror_attached(name);
        narf_net::bypass::classifier::unregister_xdp_device(name);
        narf_net::registry().unregister(name);
        iface::unregister(name);
        narf_power::device_pm::unregister_device_pm(name);
        self.dev.shut_off();
        if let Some(f) = &self.function {
            f.detach(self.dev.vectors());
        }
        self.rx_ring.lock().take();
        self.tx_ring.lock().take();
        PORTS.lock().retain(|p| p.cookie != self.cookie);
    }
}

fn send_copy(cookie: u64, frame: &[u8], meta: TxMeta) -> Result<(), ()> {
    by_cookie(cookie)
        .ok_or(())?
        .send(frame, &meta)
        .map_err(|_| ())
}

fn send_owned(cookie: u64, frame: Frame, meta: TxMeta) -> Result<(), ()> {
    let port = by_cookie(cookie).ok_or(())?;
    let q = usize::from(port.tx_select_queue(frame.payload()));
    port.send_on(q, frame, &meta, false).map_err(|_| ())
}

impl TxBackpressure for Port {
    fn tx_queue_count(&self) -> u16 {
        self.dev.active()
    }
    fn tx_queue(&self, q: u16) -> Option<TcbArc<TxQueue>> {
        if q >= self.dev.active() {
            return None;
        }
        self.dev.queues[usize::from(q)].face().map(|f| f.txq)
    }
    fn tx_select_queue(&self, frame: &[u8]) -> u16 {
        narf_net::rss::tx_queue_for_frame(frame, usize::from(self.dev.active()).max(1)) as u16
    }
    /// `ena_select_queue`: a frame that was received goes out on the queue it
    /// came in on.
    fn tx_select_queue_skb(&self, frame: &[u8], skb: TxSkbInfo) -> u16 {
        match skb.rx_queue {
            Some(q) => q % self.dev.active().max(1),
            None => self.tx_select_queue(frame),
        }
    }
    fn tx_link_speed_mbps(&self) -> u32 {
        self.dev.link_sample().speed_mbps.unwrap_or(0)
    }
    fn try_xmit(&self, q: u16, frame: Frame, meta: TxMeta) -> Result<(), TxRefusal> {
        self.try_xmit_requeue(q, frame, meta).map_err(|(e, _)| e)
    }
    fn try_xmit_requeue(
        &self,
        q: u16,
        frame: Frame,
        meta: TxMeta,
    ) -> Result<(), (TxRefusal, Option<Frame>)> {
        self.send_on(usize::from(q), frame, &meta, true)
            .map_err(|(e, frame)| match e {
                TxError::Busy => (TxRefusal::Busy, frame),
                _ => (TxRefusal::Dropped, None),
            })
    }
    fn try_xmit_copy(
        &self,
        q: u16,
        bytes: &[u8],
        meta: TxMeta,
        charge: Option<TxCharge>,
    ) -> Result<(), TxRefusal> {
        let ring = self.dev.queues.get(usize::from(q)).and_then(|q| q.tx());
        let copy = ring.ok_or(TxError::Down).and_then(|r| r.copy(bytes));
        let mut frame = copy.map_err(|e| match e {
            TxError::Busy => TxRefusal::Busy,
            _ => TxRefusal::Dropped,
        })?;
        if let Some(charge) = charge {
            frame.set_tx_charge(charge);
        }
        self.try_xmit(q, frame, meta)
    }
}

// ── tasks ─────────────────────────────────────────────────────────────

/// A queue's poller: woken by its interrupt, polls until the rings are
/// empty, then lets the interrupt come again.
async fn pump(port: TcbArc<Port>, q: usize, handoff: Arc<SoftirqHandoff>) {
    let mut p = Poller::new(&port, q);
    let mut m = Moderation::default();
    while !port.dev.removed.load(Ordering::Acquire) {
        // Taken before the poll, so an interrupt in between is not lost.
        let irq = port.dev.vector(q).map(narf_interrupts::wait_for_irq);
        let end = napi::softirq_run(
            || port.napi_poll(&mut p),
            || port.complete(q, &mut m),
            &handoff,
            narf_time::monotonic_ns,
        )
        .await;
        if end == SoftirqEnd::Deferred {
            let _ = port.while_here(handoff.returned()).await;
            continue;
        }
        let Some(irq) = irq else {
            return;
        };
        let _ = port.while_here(irq).await;
    }
}

/// Carries on where the pump's run was cut short.
async fn deferral(port: TcbArc<Port>, q: usize, handoff: Arc<SoftirqHandoff>) {
    let mut p = Poller::new(&port, q);
    while port.while_here(handoff.taken()).await.is_some() {
        napi::deferral_run(|| port.napi_poll(&mut p), &handoff, narf_time::monotonic_ns).await;
    }
}

async fn tx_pump(port: TcbArc<Port>, mut frames: Consumer<Frame, TX_RING_N>) {
    while let Some(Ok(frame)) = port.while_here(frames.recv()).await {
        let meta = frame.tx_meta();
        let _ = port.send(frame.payload(), &meta);
    }
}

/// `ena_timer_service`, `ena_intr_msix_mgmnt` and `ena_fw_reset_device`: a
/// look at the device every second, and whenever it says something.
async fn service(port: TcbArc<Port>) {
    let dev = &port.dev;
    let mut due = Deadline::after_ms(SERVICE_MS);
    while !dev.removed.load(Ordering::Acquire) {
        if port.look_after(due.expired()) {
            due = Deadline::after_ms(SERVICE_MS);
        }
        dev.wait(due).await;
    }
}

impl Port {
    /// One pass of the service task. `tick`: a second has gone by. Returns
    /// that.
    pub fn look_after(&self, tick: bool) -> bool {
        let dev = &self.dev;
        dev.management();
        if dev.link_news() {
            dev.refresh_link();
        }
        self.maintain_admin();
        if tick {
            dev.service(narf_time::monotonic_ns());
            self.report_drops();
        }
        if let Some(reason) = dev.reset_due() {
            narf_console::write_str(&alloc::format!(
                "  ena: {}: resetting the device ({reason:?})\n",
                self.name()
            ));
            let _ = dev.reset();
        }
        self.publish();
        tick
    }
}

fn spawn_tasks(port: &TcbArc<Port>, frames: Consumer<Frame, TX_RING_N>) {
    for q in 0..port.dev.queues.len() {
        if port.dev.vector(q).is_none() {
            break;
        }
        let cpu = port.dev.cpu(q);
        let handoff = Arc::new(SoftirqHandoff::new());
        if let Some(spec) = napi::rx_deferral_spec(cpu) {
            narf_scheduler::spawn_with_spec(deferral(port.clone(), q, handoff.clone()), spec);
        }
        narf_scheduler::spawn_with_spec(pump(port.clone(), q, handoff), napi::rx_pump_spec(cpu));
    }
    let any = narf_scheduler::TaskSpec::kernel_any;
    narf_scheduler::spawn_with_spec(tx_pump(port.clone(), frames), any());
    narf_scheduler::spawn_with_spec(service(port.clone()), any());
    let weak: TcbWeak<dyn narf_net::watchdog::NetdevWatchdog> = TcbArc::downgrade(port) as _;
    narf_net::watchdog::DevWatchdog::start_for_device(weak, TX_TIMEOUT_NS);
}

impl narf_net::watchdog::NetdevWatchdog for Port {
    fn tx_timed_out(&self, _now_cycles: u64) -> bool {
        self.dev.transmit_stuck(narf_time::monotonic_ns())
    }
    fn tx_timeout(&self) {
        self.dev.tx_timeout();
    }
}

/// Arena-backed `DevicePmOps` handle; the device stays driver-private.
struct EnaPm(TcbArc<Port>);

impl narf_power::device_pm::DevicePmOps for EnaPm {
    fn suspend(&self) -> Result<(), narf_power::device_pm::DevicePmError> {
        narf_power::device_pm::DevicePmOps::suspend(self.0.as_ref())
    }
    fn resume(&self) -> Result<(), narf_power::device_pm::DevicePmError> {
        narf_power::device_pm::DevicePmOps::resume(self.0.as_ref())
    }
}

impl narf_power::device_pm::DevicePmOps for Port {
    /// `ena_suspend`.
    fn suspend(&self) -> Result<(), narf_power::device_pm::DevicePmError> {
        let failed = |_| narf_power::device_pm::DevicePmError::DriverError;
        self.dev.suspend().map_err(failed)?;
        self.publish();
        match &self.function {
            Some(f) => f
                .save()
                .map_err(|_| narf_power::device_pm::DevicePmError::DriverError),
            None => Ok(()),
        }
    }
    /// `ena_resume`.
    fn resume(&self) -> Result<(), narf_power::device_pm::DevicePmError> {
        let failed = narf_power::device_pm::DevicePmError::DriverError;
        if let Some(f) = &self.function {
            f.restore().map_err(|_| failed)?;
        }
        let r = self.dev.resume();
        self.publish();
        r.map_err(|_| narf_power::device_pm::DevicePmError::DriverError)
    }
}

// ── interfaces ────────────────────────────────────────────────────────

impl DeviceControl for Port {
    /// `ena_change_mtu`. The device receives whatever is sent to its
    /// address, which the network it is on decides, so there are no filters
    /// and the address can't be changed.
    fn configure(&self, config: &DeviceConfig) -> Result<(), i32> {
        if config.mac != self.dev.mac {
            return Err(EOPNOTSUPP);
        }
        if !(MIN_MTU..=self.dev.shape().attr.max_mtu).contains(&config.mtu) {
            return Err(EINVAL);
        }
        if config.mtu == self.dev.with_config(|c| c.mtu) {
            return Ok(());
        }
        self.dev.set_mtu(config.mtu).map_err(errno)
    }
    fn nic(&self) -> Option<&dyn NicControl> {
        Some(self)
    }
}

/// The port as the network registries hold it.
#[derive(Debug)]
struct Nic(TcbArc<Port>);

impl narf_net::Interface for Nic {
    fn name(&self) -> &str {
        self.0.name()
    }
    fn mac(&self) -> [u8; 6] {
        self.0.dev.mac
    }
    fn mtu(&self) -> u32 {
        self.0.dev.with_config(|c| c.mtu)
    }
    fn link_up(&self) -> bool {
        self.0.dev.link_sample().carrier
    }
    fn offloads(&self) -> OffloadCapabilities {
        self.0.offload_caps()
    }
    fn num_rx_queues(&self) -> u16 {
        self.0.dev.active()
    }
    fn num_tx_queues(&self) -> u16 {
        self.0.dev.active()
    }
    fn rss(&self) -> Option<narf_net::rss::RssConfig> {
        NicControl::settings(&*self.0).ok().map(|s| s.rss)
    }
    fn queue_affinity(&self, q: u16) -> narf_net::rss::QueueAffinity {
        narf_net::rss::QueueAffinity {
            core: self.0.dev.cpu(usize::from(q)),
            irq: self.0.dev.vector(usize::from(q)),
        }
    }
    fn rx_ring(&self) -> &IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>> {
        publish::note_rx_mirror_attached(self.0.name());
        &self.0.rx_ring
    }
    fn tx_ring(&self) -> &IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>> {
        &self.0.tx_ring
    }
}

impl core_net::HwNic for Nic {
    fn name(&self) -> &'static str {
        self.0.name()
    }
    fn mac(&self) -> [u8; 6] {
        self.0.dev.mac
    }
    fn mtu(&self) -> u32 {
        narf_net::Interface::mtu(self)
    }
    fn link_up(&self) -> bool {
        self.0.dev.link_sample().carrier
    }
    fn model(&self) -> core_net::NicModel {
        core_net::NicModel::AmazonEna
    }
    fn caps(&self) -> core_net::NicCaps {
        let o = self.0.offload_caps();
        let or = |on: bool, cap| if on { cap } else { core_net::NicCaps::NONE };
        core_net::NicCaps::RSS
            | or(o.tx_checksum, core_net::NicCaps::TX_CSUM)
            | or(o.rx_checksum, core_net::NicCaps::RX_CSUM)
            | or(o.max_tso_bytes != 0, core_net::NicCaps::TSO)
    }
    fn ring_capacity(&self) -> usize {
        self.0.dev.with_config(|c| c.tx) as usize - 1
    }
    fn num_rx_queues(&self) -> u16 {
        self.0.dev.active()
    }
    fn num_tx_queues(&self) -> u16 {
        self.0.dev.active()
    }
    fn rss(&self) -> Option<narf_net::rss::RssConfig> {
        narf_net::Interface::rss(self)
    }
    fn queue_affinity(&self, q: u16) -> narf_net::rss::QueueAffinity {
        narf_net::Interface::queue_affinity(self, q)
    }
    fn rx_ring(&self) -> &IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>> {
        narf_net::Interface::rx_ring(self)
    }
    fn tx_ring(&self) -> &IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>> {
        narf_net::Interface::tx_ring(self)
    }
}

// ── binding ───────────────────────────────────────────────────────────

/// One step of the stack's busy-wait receive.
fn drain() -> bool {
    let mut any = false;
    for port in ports() {
        for q in 0..usize::from(port.dev.active()) {
            let rx = port.dev.queues[q].rx();
            any |=
                rx.is_some_and(|r| r.pending()) && port.poll(&mut Poller::new(&port, q), 1).0 != 0;
        }
    }
    any
}

fn admin_hook(name: &str, up: bool) {
    if let Some(port) = ports().iter().find(|p| p.name() == name) {
        port.request_admin(up);
    }
}

/// Give `dev` a port, known by its cookie but not to the stack.
pub fn adopt(
    dev: Adapter,
    function: Option<Arc<PciFunction>>,
) -> (TcbArc<Port>, Consumer<Frame, TX_RING_N>) {
    let (rx_producer, rx_consumer) = channel::<Frame, RX_RING_N>();
    let (tx_producer, tx_consumer) = channel::<Frame, TX_RING_N>();
    let port = TcbArc::new(Port {
        dev,
        cookie: NEXT_COOKIE.fetch_add(1, Ordering::Relaxed),
        function,
        xdp_features: AtomicU64::new(0),
        published: AtomicU64::new(0),
        link: IrqSafeSpinLock::new(publish::LinkSample::DOWN),
        admin_up: AtomicBool::new(false),
        admin_changed: AtomicBool::new(false),
        reported_drops: [const { AtomicU64::new(0) }; 2],
        rx_producer: IrqSafeSpinLock::new(rx_producer),
        rx_ring: IrqSafeSpinLock::new(Some(rx_consumer)),
        tx_ring: IrqSafeSpinLock::new(Some(tx_producer)),
        leaving: IrqSafeSpinLock::new(Vec::new()),
    });
    PORTS.lock().push(port.clone());
    (port, tx_consumer)
}

/// `register_netdev`: the interface, with the queues it starts with.
pub fn publish_port(port: &TcbArc<Port>, bus_info: String) {
    let dev = &port.dev;
    let name = publish::publish_netdev_with_context(
        dev.mac,
        port.cookie,
        send_copy,
        publish::LinkSample::DOWN,
    );
    dev.ifname.set(name.clone());
    port.features_changed();
    iface::set_offloads(&name, port.offload_caps());
    iface::set_driver_info(&name, "ena", None, bus_info);
    let _ = iface::set_software_gro(&name, true);
    let _ = iface::set_tx_backpressure(&name, port.clone());
    let _ = iface::set_device_control(&name, port.clone());
    let _ = iface::set_open_stop(&name, admin_hook);
    let _ = narf_net::bypass::classifier::register_xdp_device(
        &name,
        Arc::new(EnaXdp(TcbArc::downgrade(port))),
    );
    narf_power::device_pm::register_device_pm_ops(&name, TcbArc::new(EnaPm(port.clone())));
    if let Some(auth) = narf_net::trusted_net_authority().and_then(|a| a.derive().ok()) {
        let _ = narf_net::registry().register(&auth, Nic(port.clone()));
    }
}

fn bind(device: BusDevice, cap: Cap<BusDeviceCap, Write>) -> Result<TcbArc<Port>, ComError> {
    let (function, bars, revision) =
        PciFunction::open(device, cap).map_err(|_| ComError::NotReady)?;
    let function = Arc::new(function);
    let dma = narf_bus::dma::configure(&device).map_err(|_| ComError::Unsupported)?;
    let cpus = narf_scheduler::online_cpu_set().mask().count() as u16;
    let mut dev = Adapter::new(
        Arc::new(bars),
        function.clone(),
        dma,
        revision,
        function.bdf(),
        cpus,
    )?;
    let routed = function.attach(dev.queues.len() as u16 + 1);
    if routed.is_empty() {
        dev.shut_off();
        return Err(ComError::Unsupported);
    }
    dev.set_vectors(routed);
    dev.start_events();
    let (port, frames) = adopt(dev, Some(function));
    let bus_info = match device.addr {
        narf_bus::BusAddr::Pcie(at) => alloc::format!("{at:?}"),
        narf_bus::BusAddr::Mmio(_) => String::new(),
    };
    publish_port(&port, bus_info);
    // An interface here is up from the start; the administrator may take it
    // down.
    port.request_admin(true);
    port.look_after(false);
    spawn_tasks(&port, frames);
    Ok(port)
}

/// `ena_probe`. A second probe of a bound function does nothing.
pub fn probe(device: BusDevice, cap: Cap<BusDeviceCap, Write>) -> Result<(), ProbeError> {
    let bound = |p: &TcbArc<Port>| {
        p.function
            .as_ref()
            .is_some_and(|f| f.device.addr == device.addr)
    };
    if ports().iter().any(bound) {
        return Ok(());
    }
    let port = bind(device, cap).map_err(|e| {
        // The device is reset; keep a broken one off the bus as well.
        let _ = narf_bus::pci::clear_command(&cap, &device, narf_bus::pci::cmd::BUS_MASTER);
        narf_console::write_str(&alloc::format!("  ena: probe failed: {e:?}\n"));
        match e {
            ComError::NoMemory => ProbeError::NoMemory,
            _ => ProbeError::BadDevice,
        }
    })?;
    iface::install_rx_drain(drain);
    narf_drivers::record_bound(narf_drivers::BoundDriver {
        name: String::from("ena"),
        kind: narf_drivers::BoundKind::Net,
        pci_vid: Some(device.id.vendor),
        pci_did: Some(device.id.device),
        domain: narf_drivers::BoundKind::Net.default_domain(),
    });
    narf_console::write_str(&alloc::format!(
        "  ena: {} with {} queues\n",
        port.name(),
        port.dev.active()
    ));
    Ok(())
}

/// Take a port that has no PCI function away again.
#[cfg(any(test, feature = "kernel-test"))]
pub fn forget(port: &TcbArc<Port>) {
    port.remove();
}

fn port_at(device: &BusDevice) -> Option<TcbArc<Port>> {
    ports().into_iter().find(|p| {
        p.function
            .as_ref()
            .is_some_and(|f| f.device.addr == device.addr)
    })
}

fn remove(device: BusDevice, _: Cap<BusDeviceCap, Write>) {
    if let Some(port) = port_at(&device) {
        port.remove();
    }
}

/// `ena_shutdown`.
fn shutdown(device: BusDevice, _: Cap<BusDeviceCap, Write>, _: narf_bus::SystemState) {
    if let Some(port) = port_at(&device) {
        port.dev.shut_off();
    }
}

pub fn register_pci_driver() {
    // `Adapter::init`, before anything else.
    narf_bus::register_pci_reset_declaration("ena", narf_bus::ResetDeclaration::DriverResets);
    narf_bus::driver_match::register_remove("ena", remove);
    for id in DEVICES {
        narf_bus::register_pci_driver(narf_bus::PciMatch {
            name: "ena",
            kind: narf_bus::MatchKind::VendorDevice {
                vendor: VENDOR_AMAZON,
                device: id,
            },
            probe,
        });
    }
    narf_bus::register_pci_shutdown("ena", shutdown);
}
