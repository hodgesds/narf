// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright 2015-2020 Amazon.com, Inc. or its affiliates. All rights reserved.
// Linux sources for this file:
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/net/ethernet/amazon/ena/ena_netdev.c
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/net/ethernet/amazon/ena/ena_netdev.h
// Modified 2026-12-24: rewritten in Rust for NARF; one control gate takes the
// place of the RTNL lock, and one service task that of the timer, the
// management interrupt and the reset work.
// Linux kernel credits: see LICENSES.md.

//! The adapter: bringing the device up, its queues, watching over it, and
//! resetting it when it goes wrong.
//!
//! Whoever changes the device's state holds the control gate. The transmit
//! and receive paths do not: they go through a queue's rings, which are
//! stopped before the state changes under them.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, Ordering};
use core::task::{Poll, Waker};

use narf_drivers_net_core::publish::{IfName, LinkSample};
use narf_io::DmaDevice;
use narf_lib::sync::IrqSafeSpinLock;
use narf_net::iface::LinkDuplex;
use narf_scheduler::{responsive_spin_until, sleep_pumps};
use narf_time::Deadline;

use crate::com::{Bars, Com, ComError, Features, Shared};
use crate::hw::{
    self, DeviceAttr, Direction, Event, HashFunction, Hints, LinkInfo, LlqLayout, Offloads,
    Placement, QueueLimits, ResetReason, RSS_KEY, RSS_TABLE,
};
use crate::pci::Function;
use crate::ring::{Live, RxRing, RxStats, TxFace, TxRing, TxStats};
use crate::xdp::{Program, QueueXdp};

/// `ENA_MAX_NUM_IO_QUEUES`.
pub const MAX_QUEUES: u16 = 128;
/// `ENA_DEFAULT_RING_SIZE` and `ENA_MIN_RING_SIZE`.
pub const DEFAULT_RING: u32 = 1024;
pub const MIN_RING: u32 = 256;
/// `ENA_MIN_MTU`.
pub const MIN_MTU: u32 = 128;
/// `ENA_PKT_MAX_BUFS`.
const MAX_DESCS: u16 = 19;
/// `ENA_MAX_PHYS_ADDR_SIZE_BITS`.
const MAX_DMA_BITS: u32 = 48;

const NS_PER_MS: u64 = 1_000_000;
/// `TX_TIMEOUT` and `ENA_DEVICE_KALIVE_TIMEOUT`, in milliseconds.
pub const TX_TIMEOUT_MS: u64 = 5_000;
const KEEP_ALIVE_MS: u64 = 6_000;
/// `MAX_NUM_OF_TIMEOUTED_PACKETS`.
const MISSED_THRESHOLD: u32 = 128;
/// `ENA_MONITORED_TX_QUEUES`: queues looked at per second.
const MONITORED: usize = 4;
/// `ENA_MAX_NO_INTERRUPT_ITERATIONS`.
const NO_INTERRUPT_CHECKS: u32 = 3;
/// Service passes between two tries to revive a device that did not come
/// back from a reset.
const REVIVE_EVERY: u32 = 10;
const CONTROL_WAIT_MS: u64 = 20_000;

/// What the driver calls itself to the device.
const RELEASE: &str = concat!(env!("CARGO_PKG_VERSION"), "-narf");

/// Text the device may read for the driver's own counters.
const DEBUG_AREA: usize = 64 << 10;

/// An owner flag taken without a lock, so its holder may wait and call out.
#[derive(Debug, Default)]
struct Claim(AtomicBool);

#[derive(Debug)]
struct Claimed<'a>(&'a Claim);

impl Claim {
    fn try_take(&self) -> Option<Claimed<'_>> {
        // Lazily: a `Claimed` dropped here would free the holder's claim.
        (!self.0.swap(true, Ordering::Acquire)).then(|| Claimed(self))
    }
}

impl Drop for Claimed<'_> {
    fn drop(&mut self) {
        self.0 .0.store(false, Ordering::Release);
    }
}

/// The right to change the device's state. The waits under it run no task
/// that could want it too.
#[derive(Debug)]
pub struct Gate<'a> {
    _claim: Claimed<'a>,
    _block: sleep_pumps::NestedBlock,
}

/// What this device can do, as it said at its last reset.
#[derive(Copy, Clone, Debug)]
pub struct Shape {
    pub attr: DeviceAttr,
    pub offloads: Offloads,
    /// The layout of transmit queues in device memory, if they are there.
    pub llq: Option<LlqLayout>,
    /// The device takes 256-byte entries.
    pub large_llq: bool,
    pub max_queues: u16,
    pub max_tx: u32,
    pub max_rx: u32,
    pub rx_descs: usize,
    pub max_header: u32,
    /// Microseconds in a unit of interrupt delay.
    pub delay_unit: Option<u16>,
}

/// Receive-side scaling as configured.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rss {
    pub function: HashFunction,
    pub key: [u8; RSS_KEY],
    /// The queue of each entry.
    pub table: [u8; RSS_TABLE],
    pub fields: [u16; hw::flow::COUNT],
}

impl Rss {
    /// `ena_rss_init_default`.
    fn new(queues: u16) -> Self {
        let mut key = [0; RSS_KEY];
        key.copy_from_slice(&narf_net::rss::RSS_KEY[..RSS_KEY]);
        let mut fields = [0; hw::flow::COUNT];
        fields[..hw::DEFAULT_HASH_FIELDS.len()].copy_from_slice(&hw::DEFAULT_HASH_FIELDS);
        let mut rss = Self {
            function: HashFunction::Toeplitz,
            key,
            table: [0; RSS_TABLE],
            fields,
        };
        rss.spread(queues);
        rss
    }
    /// `ethtool_rxfh_indir_default` for every entry.
    pub fn spread(&mut self, queues: u16) {
        for (i, q) in self.table.iter_mut().enumerate() {
            *q = (i % usize::from(queues.max(1))) as u8;
        }
    }
}

/// The device's hash starts from this (`ena_rss_init_default`).
const RSS_SEED: u32 = u32::MAX;

/// What the administrator set.
#[derive(Clone, Debug)]
pub struct Config {
    pub tx: u32,
    pub rx: u32,
    pub queues: u16,
    pub mtu: u32,
    pub rss: Rss,
    /// Received frames' checksums are taken from the device.
    pub rx_checksum: bool,
    /// Entries of 256 bytes for transmit queues in device memory, and with
    /// that longer headers (`large_llq_header_enabled`).
    pub large_llq: bool,
    pub adaptive: bool,
    pub rx_usecs: u32,
    pub tx_usecs: u32,
    /// The XDP program. With one, every queue also has a transmit queue of
    /// its own for it.
    pub program: Option<Program>,
}

/// One interrupt's worth of queues, whose rings exist while the interface is
/// up.
#[derive(Debug)]
pub struct Queue {
    face: IrqSafeSpinLock<Option<TxFace>>,
    /// The counters of the rings that were there before.
    tx_total: IrqSafeSpinLock<TxStats>,
    rx_total: IrqSafeSpinLock<RxStats>,
    tx: IrqSafeSpinLock<Option<Arc<TxRing>>>,
    rx: IrqSafeSpinLock<Option<Arc<RxRing>>>,
    /// The delay between a packet and its interrupt, in device units.
    pub rx_delay: AtomicU16,
    /// Interrupts seen when the queue came up.
    irq_base: AtomicU64,
    /// Checks that found packets no interrupt had come for.
    unserved: AtomicU32,
    pub xdp: QueueXdp,
}

impl Queue {
    fn new() -> Self {
        Self {
            face: IrqSafeSpinLock::new(None),
            tx_total: IrqSafeSpinLock::new(TxStats::default()),
            rx_total: IrqSafeSpinLock::new(RxStats::default()),
            tx: IrqSafeSpinLock::new(None),
            rx: IrqSafeSpinLock::new(None),
            rx_delay: AtomicU16::new(0),
            irq_base: AtomicU64::new(0),
            unserved: AtomicU32::new(0),
            xdp: QueueXdp::default(),
        }
    }
    pub fn face(&self) -> Option<TxFace> {
        self.face.lock().clone()
    }
    pub fn tx_stats(&self) -> TxStats {
        self.tx()
            .map_or_else(|| *self.tx_total.lock(), |r| r.stats())
    }
    pub fn rx_stats(&self) -> RxStats {
        self.rx()
            .map_or_else(|| *self.rx_total.lock(), |r| r.stats())
    }
    pub fn tx(&self) -> Option<Arc<TxRing>> {
        self.tx.lock().clone()
    }
    pub fn rx(&self) -> Option<Arc<RxRing>> {
        self.rx.lock().clone()
    }
}

/// `struct ena_stats_dev`.
#[derive(Debug, Default)]
pub struct DeviceStats {
    pub tx_timeout: AtomicU64,
    pub suspend: AtomicU64,
    pub resume: AtomicU64,
    pub wd_expired: AtomicU64,
    pub interface_up: AtomicU64,
    pub interface_down: AtomicU64,
    pub admin_q_pause: AtomicU64,
    pub rx_drops: AtomicU64,
    pub tx_drops: AtomicU64,
}

/// The timeouts a device may change by a hint. Zero turns a check off.
#[derive(Debug)]
struct Timeouts {
    keep_alive_ns: AtomicU64,
    missing_tx_ns: AtomicU64,
    missed_threshold: AtomicU32,
    /// `watchdog_timeo`.
    transmit_ns: AtomicU64,
}

#[derive(Debug)]
pub struct Adapter {
    pub com: Com,
    function: Arc<dyn Function>,
    dma: DmaDevice,
    dma_bits: u32,
    pub mac: [u8; 6],
    bdf: u16,
    cpus: u16,
    shape: IrqSafeSpinLock<Shape>,
    config: IrqSafeSpinLock<Config>,
    pub queues: Box<[Queue]>,
    /// Empty when the queues are polled, as a model's are.
    vectors: Vec<u8>,

    gate: Claim,
    /// The device answers and is set up (`ENA_FLAG_DEVICE_RUNNING`).
    running: AtomicBool,
    /// The queues are there (`ENA_FLAG_DEV_UP`).
    up: AtomicBool,
    /// They should be.
    wanted: AtomicBool,
    link_up: AtomicBool,
    /// The link came up, and nobody has asked for its speed since.
    link_news: AtomicBool,
    link: IrqSafeSpinLock<Option<LinkInfo>>,
    /// Queues frames are spread over.
    active: AtomicU16,
    /// A reset is due (`ENA_FLAG_TRIGGER_RESET`), and why.
    reset: AtomicU32,
    /// The device would not let go of a queue.
    stuck: AtomicBool,
    /// It did not answer its last reset, so it may not reach memory.
    untamed: AtomicBool,
    asleep: AtomicBool,
    pub removed: AtomicBool,

    timeouts: Timeouts,
    keep_alive: AtomicBool,
    last_keep_alive: AtomicU64,
    monitored: AtomicU16,
    dead_passes: AtomicU32,
    debug: Option<Shared>,
    pub stats: DeviceStats,
    pub ifname: IfName,

    kicked: AtomicBool,
    waker: IrqSafeSpinLock<Option<Waker>>,
}

const NO_RESET: u32 = u32::MAX;

/// The largest power of two in `n`, zero for none.
fn round_down(n: u32) -> u32 {
    n.checked_ilog2().map_or(0, |b| 1 << b)
}

/// `ena_calc_max_io_queue_num` and `ena_calc_io_queue_size`: what of the
/// device's limits is of use.
fn limits(f: &Features, llq: Option<&LlqLayout>, large: bool, cpus: u16) -> (u16, u32, u32) {
    let QueueLimits {
        tx_sqs,
        tx_cqs,
        rx_sqs,
        rx_cqs,
        tx_sq_depth,
        tx_cq_depth,
        rx_sq_depth,
        rx_cq_depth,
        ..
    } = f.limits;
    let device = llq.and(f.llq.as_ref());
    let sqs = device.map_or(tx_sqs, |l| l.max_queues);
    let sq_depth = device.map_or(tx_sq_depth, |l| l.max_depth);
    let queues = [sqs, tx_cqs, rx_sqs, rx_cqs, u32::from(MAX_QUEUES)]
        .into_iter()
        .fold(u32::from(cpus), u32::min);
    // Indices of a ring are 16 bits wide.
    let mut tx = round_down(tx_cq_depth.min(sq_depth).min(1 << 15));
    if large {
        tx /= 2;
    }
    let rx = round_down(rx_cq_depth.min(rx_sq_depth).min(1 << 15));
    (queues as u16, tx, rx)
}

impl Adapter {
    /// `ena_probe` up to the interrupts: reset the device and learn what it
    /// can do. `dma` keeps to 32 address bits until the device has said how
    /// many it has.
    pub fn new(
        bars: Arc<dyn Bars>,
        function: Arc<dyn Function>,
        mut dma: DmaDevice,
        revision: u8,
        bdf: u16,
        cpus: u16,
    ) -> Result<Self, ComError> {
        let readless = revision & hw::REVISION_NO_READLESS == 0;
        let com = Com::new(bars, &dma, readless)?;
        let (features, llq, bits) = match Self::init(&com, bdf, cpus, false) {
            Ok(v) => v,
            Err(e) => {
                Self::abandon(&com, &*function, ResetReason::InitError);
                return Err(e);
            }
        };
        let shape = Self::shape_of(&com, &features, llq, cpus, false);
        let ready = shape.and_then(|shape| {
            dma.dma_set_mask_and_coherent(u64::MAX >> (64 - bits))
                .map_err(|_| ComError::Unsupported)?;
            Ok(shape)
        });
        let shape = match ready {
            Ok(s) => s,
            Err(e) => {
                Self::abandon(&com, &*function, ResetReason::InitError);
                return Err(e);
            }
        };
        let debug = Shared::new(&dma, DEBUG_AREA).ok();
        let queues = shape.max_queues;
        let this = Self {
            com,
            function,
            dma,
            dma_bits: bits,
            mac: features.attr.mac,
            bdf,
            cpus,
            config: IrqSafeSpinLock::new(Config {
                tx: shape.max_tx.min(DEFAULT_RING),
                rx: shape.max_rx.min(DEFAULT_RING),
                queues,
                mtu: shape.attr.max_mtu.min(1500),
                rss: Rss::new(queues),
                rx_checksum: shape.offloads.rx_checksum(),
                large_llq: false,
                adaptive: false,
                rx_usecs: 0,
                tx_usecs: 0,
                program: None,
            }),
            shape: IrqSafeSpinLock::new(shape),
            queues: (0..queues).map(|_| Queue::new()).collect(),
            vectors: Vec::new(),
            gate: Claim::default(),
            running: AtomicBool::new(true),
            up: AtomicBool::new(false),
            wanted: AtomicBool::new(false),
            link_up: AtomicBool::new(false),
            link_news: AtomicBool::new(false),
            link: IrqSafeSpinLock::new(None),
            active: AtomicU16::new(queues),
            reset: AtomicU32::new(NO_RESET),
            stuck: AtomicBool::new(false),
            untamed: AtomicBool::new(false),
            asleep: AtomicBool::new(false),
            removed: AtomicBool::new(false),
            timeouts: Timeouts {
                keep_alive_ns: AtomicU64::new(KEEP_ALIVE_MS * NS_PER_MS),
                missing_tx_ns: AtomicU64::new(TX_TIMEOUT_MS * NS_PER_MS),
                missed_threshold: AtomicU32::new(MISSED_THRESHOLD),
                transmit_ns: AtomicU64::new(TX_TIMEOUT_MS * NS_PER_MS),
            },
            keep_alive: AtomicBool::new(Self::has_keep_alive(&features)),
            last_keep_alive: AtomicU64::new(narf_time::monotonic_ns()),
            monitored: AtomicU16::new(0),
            dead_passes: AtomicU32::new(0),
            debug,
            stats: DeviceStats::default(),
            ifname: IfName::new(),
            kicked: AtomicBool::new(false),
            waker: IrqSafeSpinLock::new(None),
        };
        this.apply_hints(&features.hints);
        Ok(this)
    }

    fn has_keep_alive(f: &Features) -> bool {
        f.events & 1 << hw::event::KEEP_ALIVE != 0
    }

    /// The vectors of the device and of as many queues, `ena_enable_msix`'s
    /// outcome. Before the device is shared.
    pub fn set_vectors(&mut self, vectors: Vec<u8>) {
        let queues = (vectors.len() as u16).saturating_sub(1);
        {
            let mut c = self.config.lock();
            if queues < c.queues {
                c.queues = queues;
                c.rss.spread(queues);
                self.shape.lock().max_queues = queues;
                self.active.store(queues, Ordering::Relaxed);
            }
        }
        self.vectors = vectors;
    }

    /// The device as after `ena_device_init`: reset, asked, configured, its
    /// admin queue polled. Returns the layout of transmit queues in device
    /// memory if that is used, and how many address bits it has.
    fn init(
        com: &Com,
        bdf: u16,
        cpus: u16,
        large: bool,
    ) -> Result<(Features, Option<LlqLayout>, u32), ComError> {
        com.arm_register_reads();
        com.reset(ResetReason::Normal)?;
        com.version()?;
        let bits = com.dma_width()?;
        if !(32..=MAX_DMA_BITS).contains(&bits) {
            return Err(ComError::BadAnswer);
        }
        com.start()?;
        com.set_interrupt(false);
        let info = hw::host_info(bdf, cpus, RELEASE, 0);
        // A device that does not care who drives it is fine, a silent one is
        // not.
        if let Err(e @ (ComError::Timeout | ComError::Down)) = com.set_host(&info, None) {
            return Err(e);
        }
        let features = com.features()?;
        com.select_events(features.events)?;
        Ok((features, Self::place_queues(com, &features, large), bits))
    }

    /// `ena_set_queues_placement_policy`: transmit queues in the device where
    /// it has memory for them, else in host memory.
    fn place_queues(com: &Com, features: &Features, large: bool) -> Option<LlqLayout> {
        if com.bars.memory() == 0 {
            return None;
        }
        let layout = LlqLayout::negotiate(features.llq.as_ref()?, large)?;
        com.set_llq(&layout).ok().map(|()| layout)
    }

    fn shape_of(
        com: &Com,
        f: &Features,
        llq: Option<LlqLayout>,
        cpus: u16,
        large: bool,
    ) -> Result<Shape, ComError> {
        let (max_queues, max_tx, max_rx) = limits(f, llq.as_ref(), large, cpus);
        // Rings below the minimum are taken as they come; nothing is not.
        if max_queues == 0 || max_tx < 16 || max_rx < 16 {
            return Err(ComError::Invalid);
        }
        let mac = f.attr.mac;
        if mac[0] & 1 != 0 || mac == [0; 6] || f.attr.max_mtu < MIN_MTU {
            return Err(ComError::BadAnswer);
        }
        Ok(Shape {
            attr: f.attr,
            offloads: f.offloads,
            llq,
            large_llq: f.llq.is_some_and(|l| l.large_entries()),
            max_queues,
            max_tx,
            max_rx,
            rx_descs: usize::from(f.limits.rx_descs.clamp(1, MAX_DESCS)),
            max_header: f.limits.max_header,
            delay_unit: com.moderation(&f.attr)?,
        })
    }

    /// The device is of no use: keep it off the bus.
    fn abandon(com: &Com, function: &dyn Function, reason: ResetReason) -> bool {
        com.stop();
        let left = com.reset(reason).is_ok();
        if !left {
            function.set_master(false);
        }
        com.disarm_register_reads();
        left
    }

    /// `ena_probe` after the interrupts: let the device talk
    /// (`ena_enable_msix_and_set_admin_interrupts`).
    pub fn start_events(&self) {
        self.last_keep_alive
            .store(narf_time::monotonic_ns(), Ordering::Relaxed);
        if !self.vectors.is_empty() {
            self.function.set_interrupts(true);
            self.com.set_interrupt(true);
        }
        self.com.enable_events();
        self.offer_debug_area();
    }

    /// `ena_config_debug_area`.
    fn offer_debug_area(&self) {
        let info = hw::host_info(self.bdf, self.cpus, RELEASE, 0);
        if let Some(d) = &self.debug {
            let _ = self.com.set_host(&info, Some((d.dma(), DEBUG_AREA as u32)));
        }
    }

    // ── state ─────────────────────────────────────────────────────────

    pub fn shape(&self) -> Shape {
        *self.shape.lock()
    }
    pub fn with_config<T>(&self, read: impl FnOnce(&Config) -> T) -> T {
        read(&self.config.lock())
    }
    /// The queues that have rings while the interface is up.
    pub fn rings(&self) -> usize {
        self.with_config(Self::ring_count).min(self.queues.len())
    }
    pub fn config(&self) -> Config {
        self.config.lock().clone()
    }
    pub fn is_up(&self) -> bool {
        self.up.load(Ordering::Acquire)
    }
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }
    pub fn dma(&self) -> &DmaDevice {
        &self.dma
    }
    /// Queues frames are spread over.
    pub fn active(&self) -> u16 {
        self.active.load(Ordering::Acquire)
    }
    /// The vector of queue `q`.
    pub fn vector(&self, q: usize) -> Option<u8> {
        self.vectors.get(q + 1).copied()
    }
    pub fn management_vector(&self) -> Option<u8> {
        self.vectors.first().copied()
    }
    pub fn vectors(&self) -> &[u8] {
        &self.vectors
    }
    /// The CPU queue `q`'s interrupt goes to, and its poller runs on.
    pub fn cpu(&self, q: usize) -> u32 {
        if let Some(cpu) = self
            .vector(q)
            .and_then(narf_interrupts::affinity::irq_effective_cpu)
        {
            return cpu as u32;
        }
        let online = narf_scheduler::online_cpu_set().mask();
        online.nth(q % online.count().max(1)).unwrap_or(0) as u32
    }

    pub fn link_sample(&self) -> LinkSample {
        if !self.is_up() || !self.link_up.load(Ordering::Acquire) {
            return LinkSample::DOWN;
        }
        let link = *self.link.lock();
        LinkSample::up(
            link.map(|l| l.speed_mbps).filter(|s| *s != 0),
            link.map(|l| {
                if l.full_duplex {
                    LinkDuplex::Full
                } else {
                    LinkDuplex::Half
                }
            }),
        )
    }

    /// The right to change the device's state, or `Busy`.
    pub fn enter(&self) -> Result<Gate<'_>, ComError> {
        let mut claim = self.gate.try_take();
        if claim.is_none() {
            responsive_spin_until(
                || {
                    claim = self.gate.try_take();
                    claim.is_some()
                },
                Deadline::after_ms(CONTROL_WAIT_MS),
            );
        }
        Ok(Gate {
            _claim: claim.ok_or(ComError::Busy)?,
            _block: sleep_pumps::block_nested(),
        })
    }

    // ── queues ────────────────────────────────────────────────────────

    /// Queues with rings: the ones frames are received on, and as many for
    /// XDP to transmit on.
    fn ring_count(c: &Config) -> usize {
        usize::from(c.queues) * (1 + usize::from(c.program.is_some()))
    }

    /// Whether the device has the queues `c` takes, and the program goes with
    /// the MTU (`ena_xdp_allowed`).
    fn legal(&self, c: &Config) -> bool {
        let most = usize::from(self.shape.lock().max_queues).min(self.queues.len());
        c.queues != 0
            && Self::ring_count(c) <= most
            && (c.program.is_none() || c.mtu <= crate::xdp::MAX_MTU)
    }

    /// Go by `c` from now on.
    fn settle(&self, c: Config) {
        for q in &self.queues {
            q.xdp.give(c.program.as_ref());
        }
        self.active.store(c.queues, Ordering::Release);
        *self.config.lock() = c;
    }

    /// The part of the stack's view that outlives the rings.
    fn face_of(&self, q: usize, depth: u16) -> Result<TxFace, ComError> {
        let slot = &self.queues[q].face;
        if let Some(f) = slot.lock().as_ref().filter(|f| f.depth == depth) {
            return Ok(f.clone());
        }
        let new = TxFace::new(&self.dma, depth)?;
        let old = slot.lock().replace(new.clone());
        if let Some(old) = old {
            // What waited for the old queue is dropped, and whoever waited is
            // told to try the new one.
            old.txq.deactivate();
            old.txq.reset();
            old.txq.run_wakeups();
        }
        Ok(new)
    }

    /// `ena_create_io_tx_queue` and `ena_create_io_rx_queue`: a completion
    /// queue and the submission queue that reports to it.
    fn create(
        &self,
        q: usize,
        dir: Direction,
        depth: u16,
        (sq_base, cq_base): (u64, u64),
        device_bytes: u64,
    ) -> Result<Live, ComError> {
        let cq = self.com.create_cq(dir, depth, q as u16 + 1, cq_base)?;
        let place = if device_bytes != 0 {
            Placement::Device
        } else {
            Placement::Host
        };
        let made = self
            .com
            .create_sq(dir, place, cq.idx, depth, sq_base, device_bytes);
        let sq = match made {
            Ok(sq) => sq,
            Err(e) => {
                if self.com.destroy_cq(cq.idx).is_err() {
                    self.stuck.store(true, Ordering::Release);
                }
                return Err(e);
            }
        };
        // `ena_com_update_numa_node`.
        if let Some(reg) = cq.numa_node {
            let node = narf_interrupts::group_cpus::cpu_to_node(self.cpu(q) as usize);
            if let Ok(node) = u8::try_from(node) {
                self.com.bars.write(reg, hw::numa_config(node));
            }
        }
        Ok(Live { sq, cq })
    }

    fn destroy(&self, live: Live, dir: Direction) {
        // The submission queue goes first: it points at the other.
        let gone = self.com.destroy_sq(live.sq.idx, dir).is_ok()
            && self.com.destroy_cq(live.cq.idx).is_ok();
        if !gone {
            self.stuck.store(true, Ordering::Release);
        }
    }

    /// `create_queues_with_size_backoff`: every ring, smaller ones when
    /// there is no memory for those asked for.
    fn create_queues(&self, c: &Config, shape: &Shape) -> Result<(), ComError> {
        let (mut tx, mut rx) = (c.tx, c.rx);
        loop {
            let r = self.create_queues_of(c, shape, tx as u16, rx as u16);
            if r != Err(ComError::NoMemory) {
                return r;
            }
            self.release_queues(false);
            let (old_tx, old_rx) = (tx, rx);
            if old_rx <= old_tx {
                tx /= 2;
            }
            if old_rx >= old_tx {
                rx /= 2;
            }
            if tx < MIN_RING || rx < MIN_RING || self.stuck.load(Ordering::Acquire) {
                return r;
            }
        }
    }

    fn create_queues_of(
        &self,
        c: &Config,
        shape: &Shape,
        tx: u16,
        rx: u16,
    ) -> Result<(), ComError> {
        for q in 0..Self::ring_count(c) {
            let face = self.face_of(q, tx)?;
            let ring = Arc::new(TxRing::new(
                &self.dma,
                &face,
                shape.llq,
                shape.max_header,
                self.queues[q].tx_stats(),
            )?);
            // Kept where the clean-up finds it, whatever comes next.
            *self.queues[q].tx.lock() = Some(ring.clone());
            let live = self.create(q, Direction::Tx, tx, ring.bases(), ring.device_bytes())?;
            ring.start(live);
        }
        for q in 0..usize::from(c.queues) {
            let ring = Arc::new(RxRing::new(
                &self.dma,
                rx,
                shape.rx_descs,
                self.queues[q].rx_stats(),
            )?);
            *self.queues[q].rx.lock() = Some(ring.clone());
            let live = self.create(q, Direction::Rx, rx, ring.bases(), 0)?;
            ring.attach(live);
        }
        Ok(())
    }

    /// Take the rings back from the device and free them. `reset`: it was
    /// reset, and has none any more.
    fn release_queues(&self, reset: bool) {
        for queue in &self.queues {
            let live = queue.tx().and_then(|r| r.stop());
            if let Some(live) = live.filter(|_| !reset) {
                self.destroy(live, Direction::Tx);
            }
        }
        for queue in &self.queues {
            let live = queue.rx().and_then(|r| r.stop());
            if let Some(live) = live.filter(|_| !reset) {
                self.destroy(live, Direction::Rx);
            }
        }
        if !reset && self.stuck.load(Ordering::Acquire) {
            // It may still use the memory: only a reset ends that.
            self.quiesce(ResetReason::InvalidState);
            self.request_reset(ResetReason::InvalidState);
        }
        for queue in &self.queues {
            let rx = queue.rx.lock().take();
            if let Some(ring) = rx {
                *queue.rx_total.lock() = ring.stats();
            }
            let tx = queue.tx.lock().take();
            if let Some(ring) = tx {
                ring.reclaim();
                *queue.tx_total.lock() = ring.stats();
            }
        }
    }

    /// Reset the device so that it leaves memory alone, by force if it has
    /// to be. Its admin queue is gone afterwards.
    fn quiesce(&self, reason: ResetReason) {
        self.com.stop();
        if self.com.reset(reason).is_err() {
            self.function.set_master(false);
            self.untamed.store(true, Ordering::Release);
        }
        self.stuck.store(false, Ordering::Release);
    }

    /// Reset a device that did not answer its last reset, and may still know
    /// memory it was given before, while it can't reach memory.
    fn tame(&self) -> Result<(), ComError> {
        if self.untamed.load(Ordering::Acquire) {
            self.com.reset_blind(ResetReason::InvalidState)?;
            self.com.disarm_register_reads();
            self.untamed.store(false, Ordering::Release);
        }
        Ok(())
    }

    /// `ena_com_indirect_table_set`: the queue of each table entry by its
    /// receive ring's number in the device.
    fn send_table(&self, attr: &DeviceAttr, rss: &Rss) -> Result<(), ComError> {
        self.com.check_indirection(attr)?;
        let mut table = [0; RSS_TABLE];
        for (sq, q) in table.iter_mut().zip(rss.table) {
            let ring = self.queues.get(usize::from(q)).and_then(Queue::rx);
            let live = ring.and_then(|r| r.live()).ok_or(ComError::Invalid)?;
            *sq = live.sq.idx;
        }
        self.com.set_indirection(attr, &table)
    }

    fn send_hash(&self, attr: &DeviceAttr, rss: &Rss) -> Result<(), ComError> {
        self.com
            .set_hash_function(attr, rss.function, &rss.key, RSS_SEED)
    }

    /// `ena_rss_configure`. A device without RSS, or part of it, is fine.
    fn configure_rss(&self) -> Result<(), ComError> {
        let (attr, rss) = (self.shape.lock().attr, self.config.lock().rss.clone());
        let optional = |r| match r {
            Err(ComError::Unsupported) => Ok(()),
            r => r,
        };
        optional(self.send_table(&attr, &rss))?;
        optional(self.send_hash(&attr, &rss))?;
        optional(self.com.set_hash_fields(&attr, &rss.fields))
    }

    /// Change how flows are spread. What the device refuses is undone.
    pub fn set_rss(&self, change: impl FnOnce(&mut Rss)) -> Result<(), ComError> {
        let _gate = self.enter()?;
        if !self.is_running() {
            return Err(ComError::NotReady);
        }
        let attr = self.shape.lock().attr;
        let old = self.config.lock().rss.clone();
        let mut new = old.clone();
        change(&mut new);
        let send = |from: &Rss, to: &Rss| {
            if from.table != to.table {
                // The table names rings, which come with the interface.
                if self.is_up() {
                    self.send_table(&attr, to)?;
                } else {
                    self.com.check_indirection(&attr)?;
                }
            }
            if from.function != to.function || from.key != to.key {
                self.send_hash(&attr, to)?;
            }
            if from.fields != to.fields {
                self.com.set_hash_fields(&attr, &to.fields)?;
            }
            Ok(())
        };
        let r = send(&old, &new);
        if r.is_err() {
            let _ = send(&new, &old);
        } else {
            self.config.lock().rss = new;
        }
        r
    }

    /// Interrupt delays in the device's unit.
    pub fn delay_units(&self, usecs: u32) -> u16 {
        let unit = self.shape.lock().delay_unit;
        unit.map_or(0, |u| (usecs / u32::from(u)).min(0x7FFF) as u16)
    }

    /// Give the queues the configured delays.
    pub fn apply_delays(&self) {
        let usecs = self.config.lock().rx_usecs;
        let units = self.delay_units(usecs);
        for q in &self.queues {
            q.rx_delay.store(units, Ordering::Relaxed);
        }
    }

    /// `ena_up`.
    fn up_locked(&self, _: &Gate<'_>) -> Result<(), ComError> {
        if self.is_up() {
            return Ok(());
        }
        if !self.is_running() {
            return Err(ComError::NotReady);
        }
        let (c, shape) = (self.config(), self.shape());
        for (q, queue) in self.queues.iter().enumerate() {
            let fired = self.vector(q).map_or(0, narf_interrupts::fire_count);
            queue.irq_base.store(fired, Ordering::Relaxed);
            queue.unserved.store(0, Ordering::Relaxed);
        }
        self.apply_delays();
        let ready = self
            .create_queues(&c, &shape)
            .and_then(|()| self.configure_rss());
        if let Err(e) = ready {
            self.release_queues(false);
            return Err(e);
        }
        // Linux reports a refusal and goes on with what the device has.
        let _ = self.com.set_mtu(&shape.attr, c.mtu);
        self.active.store(c.queues, Ordering::Release);
        for queue in &self.queues {
            if let Some(ring) = queue.rx() {
                ring.fill(&*self.com.bars);
            }
        }
        self.stats.interface_up.fetch_add(1, Ordering::Relaxed);
        self.up.store(true, Ordering::Release);
        for q in 0..Self::ring_count(&c) {
            self.unmask(q, false);
        }
        // Frames that waited while the rings were gone, those of a queue
        // that is no more included.
        for face in self.queues.iter().filter_map(Queue::face) {
            face.txq.run_wakeups();
        }
        Ok(())
    }

    /// `ena_down`. A reset that is due is done here, before the memory is
    /// taken from the device.
    fn down_locked(&self, _: &Gate<'_>) {
        if !self.up.swap(false, Ordering::AcqRel) {
            return;
        }
        self.stats.interface_down.fetch_add(1, Ordering::Relaxed);
        let reset = self.reset_due();
        if let Some(reason) = reset {
            for queue in &self.queues {
                let _ = queue.tx().and_then(|r| r.stop());
                let _ = queue.rx().and_then(|r| r.stop());
            }
            self.quiesce(reason);
        }
        self.release_queues(reset.is_some());
    }

    /// The interrupt shared by the rings of queue `q` may come again
    /// (`ena_unmask_interrupt`).
    pub fn unmask(&self, q: usize, polled: bool) {
        let Some(queue) = self.queues.get(q) else {
            return;
        };
        let Some(tx) = queue.tx() else {
            return;
        };
        let tx_usecs = self.config.lock().tx_usecs;
        let rx = if q < usize::from(self.active()) {
            queue.rx_delay.load(Ordering::Relaxed)
        } else {
            0
        };
        let control = hw::intr_control(rx, self.delay_units(tx_usecs), true);
        tx.unmask(&*self.com.bars, control, polled);
    }

    // ── administration ────────────────────────────────────────────────

    /// `ena_open`: bring the interface up, reviving the device first if its
    /// last reset failed.
    pub fn open(&self) -> Result<(), ComError> {
        let gate = self.enter()?;
        self.wanted.store(true, Ordering::Release);
        if self.asleep.load(Ordering::Acquire) {
            return Ok(());
        }
        if !self.is_running() {
            return self.restore_locked(&gate);
        }
        self.up_locked(&gate)
    }

    /// `ena_close`.
    pub fn close(&self) -> Result<(), ComError> {
        let gate = self.enter()?;
        self.wanted.store(false, Ordering::Release);
        if !self.is_running() {
            return Ok(());
        }
        self.down_locked(&gate);
        self.check_admin();
        if self.reset_due().is_some() {
            self.destroy_locked(&gate, false);
            return self.restore_locked(&gate);
        }
        Ok(())
    }

    /// Bring the interface up again, after the reset that was due if there
    /// was one.
    fn come_back(&self, gate: &Gate<'_>) -> Result<(), ComError> {
        if self.reset_due().is_some() {
            self.destroy_locked(gate, false);
        }
        if self.is_running() {
            self.up_locked(gate)
        } else {
            self.restore_locked(gate)
        }
    }

    /// Change the configuration with the interface down, and bring it back
    /// up if it was (`ena_update_queue_params`). A configuration it does not
    /// come up with is undone.
    pub fn reconfigure(&self, change: impl FnOnce(&mut Config)) -> Result<(), ComError> {
        let gate = self.enter()?;
        let old = self.config();
        let mut new = old.clone();
        change(&mut new);
        if !self.legal(&new) {
            return Err(ComError::Invalid);
        }
        let up = self.is_up();
        self.down_locked(&gate);
        self.settle(new);
        if !up {
            return Ok(());
        }
        let r = self.come_back(&gate);
        if r.is_err() {
            self.settle(old);
            if self.come_back(&gate).is_err() {
                self.request_reset(ResetReason::InvalidState);
            }
        }
        r
    }

    /// `ena_update_queue_params`: other ring sizes, and headers of another
    /// length pushed with a frame, which takes a reset.
    pub fn resize(&self, tx: u32, rx: u32, large: bool) -> Result<(), ComError> {
        if self.with_config(|c| c.large_llq == large) {
            return self.reconfigure(|c| (c.tx, c.rx) = (tx, rx));
        }
        let gate = self.enter()?;
        if !self.is_running() {
            return Err(ComError::NotReady);
        }
        let old = self.config();
        let set = |tx, rx, large| {
            let mut c = self.config.lock();
            (c.tx, c.rx, c.large_llq) = (tx, rx, large);
        };
        self.destroy_locked(&gate, false);
        set(tx, rx, large);
        let r = self.restore_locked(&gate);
        if r.is_err() {
            set(old.tx, old.rx, old.large_llq);
            let _ = self.restore_locked(&gate);
        }
        r
    }

    /// Change what the device can take while it runs. The gate keeps a reset
    /// from coming in between.
    pub fn adjust(&self, change: impl FnOnce(&mut Config)) -> Result<Gate<'_>, ComError> {
        let gate = self.enter()?;
        let mut new = self.config();
        let rings = Self::ring_count(&new);
        change(&mut new);
        if Self::ring_count(&new) != rings || !self.legal(&new) {
            return Err(ComError::Invalid);
        }
        self.settle(new);
        Ok(gate)
    }

    /// `ena_change_mtu`.
    pub fn set_mtu(&self, mtu: u32) -> Result<(), ComError> {
        let _gate = self.enter()?;
        let mut new = self.config();
        new.mtu = mtu;
        if !self.legal(&new) {
            return Err(ComError::Invalid);
        }
        let attr = self.shape.lock().attr;
        if self.is_running() && !self.asleep.load(Ordering::Acquire) {
            self.com.set_mtu(&attr, mtu)?;
        }
        self.config.lock().mtu = mtu;
        Ok(())
    }

    // ── reset ─────────────────────────────────────────────────────────

    /// `ena_reset_device`: something is wrong with the device; the service
    /// task resets it. The first reason stands.
    pub fn request_reset(&self, reason: ResetReason) {
        let first = self.reset.compare_exchange(
            NO_RESET,
            reason as u32,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
        if first.is_ok() {
            self.kick();
        }
    }

    pub fn reset_due(&self) -> Option<ResetReason> {
        let code = self.reset.load(Ordering::Acquire);
        (code != NO_RESET).then(|| ResetReason::from_code(code).unwrap_or(ResetReason::Generic))
    }

    /// `ena_destroy_device`: the device reset, its interrupts off. The
    /// administrator's wish for it to be up stays.
    fn destroy_locked(&self, gate: &Gate<'_>, graceful: bool) {
        self.running.store(false, Ordering::Release);
        if !graceful {
            self.com.stop();
        }
        let up = self.is_up();
        self.down_locked(gate);
        let due = self.reset_due();
        // With a reset due, taking the queues down was one.
        if !(up && due.is_some()) {
            self.quiesce(due.unwrap_or(ResetReason::Normal));
        }
        self.com.stop();
        if !self.vectors.is_empty() {
            self.function.set_interrupts(false);
        }
        self.com.disarm_register_reads();
        self.reset.store(NO_RESET, Ordering::Release);
    }

    /// `ena_restore_device`, and the queues if they should be there.
    fn restore_locked(&self, gate: &Gate<'_>) -> Result<(), ComError> {
        let r = self.tame().and_then(|()| {
            self.function.set_master(true);
            self.restore_inner(gate)
        });
        if let Err(e) = r {
            self.running.store(false, Ordering::Release);
            if !self.untamed.load(Ordering::Acquire) {
                let left = Self::abandon(&self.com, &*self.function, ResetReason::InvalidState);
                self.untamed.store(!left, Ordering::Release);
            }
            if !self.vectors.is_empty() {
                self.function.set_interrupts(false);
            }
            self.reset.store(NO_RESET, Ordering::Release);
            narf_console::write_str(&alloc::format!(
                "  ena: {}: the device did not come back from its reset ({e:?})\n",
                self.ifname.get()
            ));
        }
        r
    }

    fn restore_inner(&self, gate: &Gate<'_>) -> Result<(), ComError> {
        let c = self.config();
        let (features, llq, bits) = Self::init(&self.com, self.bdf, self.cpus, c.large_llq)?;
        let mut shape = Self::shape_of(&self.com, &features, llq, self.cpus, c.large_llq)?;
        // `ena_device_validate_params`, and what the queues were made for.
        let same = features.attr.mac == self.mac
            && features.attr.max_mtu >= c.mtu
            && bits >= self.dma_bits
            && usize::from(shape.max_queues) >= Self::ring_count(&c);
        if !same {
            return Err(ComError::Invalid);
        }
        shape.max_queues = shape.max_queues.min(self.queues.len() as u16);
        if !self.vectors.is_empty() {
            shape.max_queues = shape.max_queues.min(self.vectors.len() as u16 - 1);
        }
        {
            let mut c = self.config.lock();
            c.tx = c.tx.min(shape.max_tx);
            c.rx = c.rx.min(shape.max_rx);
        }
        *self.shape.lock() = shape;
        self.keep_alive
            .store(Self::has_keep_alive(&features), Ordering::Release);
        self.apply_hints(&features.hints);
        self.start_events();
        self.running.store(true, Ordering::Release);
        self.dead_passes.store(0, Ordering::Relaxed);
        if self.wanted.load(Ordering::Acquire) {
            self.up_locked(gate)?;
        }
        Ok(())
    }

    /// `ena_fw_reset_device`.
    pub fn reset(&self) -> Result<(), ComError> {
        let gate = self.enter()?;
        if self.reset_due().is_none() || self.asleep.load(Ordering::Acquire) {
            return Ok(());
        }
        if !self.is_running() {
            // The reset is over, or is `open`'s business.
            self.reset.store(NO_RESET, Ordering::Release);
            return Ok(());
        }
        self.destroy_locked(&gate, false);
        self.restore_locked(&gate)
    }

    /// `ena_suspend`: the device reset and its interrupts off.
    pub fn suspend(&self) -> Result<(), ComError> {
        let gate = self.enter()?;
        self.stats.suspend.fetch_add(1, Ordering::Relaxed);
        self.asleep.store(true, Ordering::Release);
        if self.is_running() {
            // A reset that is due is covered by this one.
            self.reset.store(NO_RESET, Ordering::Release);
            self.destroy_locked(&gate, true);
        }
        Ok(())
    }

    /// `ena_resume`.
    pub fn resume(&self) -> Result<(), ComError> {
        let gate = self.enter()?;
        self.stats.resume.fetch_add(1, Ordering::Relaxed);
        self.asleep.store(false, Ordering::Release);
        self.restore_locked(&gate)
    }

    /// `__ena_shutoff`: the device is given up, for a shutdown or for good.
    pub fn shut_off(&self) {
        // It must stop even if whoever holds the gate does not let go.
        let gate = self.enter();
        self.asleep.store(true, Ordering::Release);
        self.wanted.store(false, Ordering::Release);
        self.running.store(false, Ordering::Release);
        self.up.store(false, Ordering::Release);
        for queue in &self.queues {
            let _ = queue.tx().and_then(|r| r.stop());
            let _ = queue.rx().and_then(|r| r.stop());
        }
        self.quiesce(ResetReason::Shutdown);
        if !self.vectors.is_empty() {
            self.function.set_interrupts(false);
        }
        self.com.disarm_register_reads();
        self.function.set_master(false);
        self.release_queues(true);
        self.link_up.store(false, Ordering::Release);
        drop(gate);
    }

    // ── watching over the device ──────────────────────────────────────

    /// `ena_update_hints`.
    fn apply_hints(&self, h: &Hints) {
        self.com.apply_hints(h);
        let ns = |ms: u16| match ms {
            hw::HINT_NO_TIMEOUT => 0,
            ms => u64::from(ms) * NS_PER_MS,
        };
        let t = &self.timeouts;
        if h.missed_tx_threshold != 0 {
            t.missed_threshold
                .store(u32::from(h.missed_tx_threshold), Ordering::Relaxed);
        }
        if h.missing_tx != 0 {
            t.missing_tx_ns.store(ns(h.missing_tx), Ordering::Relaxed);
        }
        if h.netdev_watchdog != 0 {
            t.transmit_ns
                .store(u64::from(h.netdev_watchdog) * NS_PER_MS, Ordering::Relaxed);
        }
        if h.driver_watchdog != 0 {
            t.keep_alive_ns
                .store(ns(h.driver_watchdog), Ordering::Relaxed);
        }
    }

    /// `ena_intr_msix_mgmnt`: finished commands and events. Returns whether
    /// the link changed.
    pub fn management(&self) -> bool {
        self.com.reap();
        let before = self.link_up.load(Ordering::Acquire);
        self.com.events(|event| match event {
            Event::Link(up) => {
                self.link_up.store(up, Ordering::Release);
                self.link_news.store(up, Ordering::Release);
            }
            Event::KeepAlive { rx_drops, tx_drops } => {
                self.last_keep_alive
                    .store(narf_time::monotonic_ns(), Ordering::Relaxed);
                self.stats.rx_drops.store(rx_drops, Ordering::Relaxed);
                self.stats.tx_drops.store(tx_drops, Ordering::Relaxed);
            }
            Event::Hints(h) => self.apply_hints(&h),
            Event::Fatal => narf_console::write_str(&alloc::format!(
                "  ena: {}: the device reports a fatal error\n",
                self.ifname.get()
            )),
            Event::Warning | Event::Other(_) => {}
        });
        self.link_up.load(Ordering::Acquire) != before
    }

    /// Whether the link came up since the last call.
    pub fn link_news(&self) -> bool {
        self.link_news.swap(false, Ordering::AcqRel)
    }

    /// Ask the device for the speed of its link.
    pub fn refresh_link(&self) {
        let Ok(_gate) = self.enter() else {
            return;
        };
        if self.is_running() {
            let attr = self.shape.lock().attr;
            if let Ok(link) = self.com.link(&attr) {
                *self.link.lock() = Some(link);
            }
        }
    }

    pub fn link_info(&self) -> Option<LinkInfo> {
        *self.link.lock()
    }

    /// `check_for_admin_com_state`.
    fn check_admin(&self) {
        if self.is_running() && !self.com.is_running() {
            self.stats.admin_q_pause.fetch_add(1, Ordering::Relaxed);
            self.request_reset(ResetReason::AdminTimeout);
        }
    }

    /// Whether queue `q`'s interrupt was ever seen since it came up. A
    /// polled queue has none to miss.
    fn interrupted(&self, q: usize) -> bool {
        self.vector(q).is_none_or(|v| {
            narf_interrupts::fire_count(v) != self.queues[q].irq_base.load(Ordering::Relaxed)
        })
    }

    /// `check_for_missing_completions`: a few queues per pass.
    fn check_completions(&self, now: u64) -> Result<(), ResetReason> {
        let timeout = self.timeouts.missing_tx_ns.load(Ordering::Relaxed);
        if timeout == 0 {
            return Ok(());
        }
        let threshold = self.timeouts.missed_threshold.load(Ordering::Relaxed) as usize;
        let count = Self::ring_count(&self.config.lock()).max(1);
        for _ in 0..count.min(MONITORED) {
            let q = (usize::from(self.monitored.load(Ordering::Relaxed)) + 1) % count;
            self.monitored.store(q as u16, Ordering::Relaxed);
            let queue = &self.queues[q];
            let interrupted = self.interrupted(q);
            if let Some(tx) = queue.tx() {
                tx.check_missing(now, timeout, threshold, interrupted)?;
            }
            // `check_for_rx_interrupt_queue`.
            if !interrupted
                && queue.rx().is_some_and(|rx| rx.pending())
                && queue.unserved.fetch_add(1, Ordering::Relaxed) + 1 == NO_INTERRUPT_CHECKS
            {
                return Err(ResetReason::MissInterrupt);
            }
        }
        Ok(())
    }

    /// `ena_timer_service`, once a second.
    pub fn service(&self, now: u64) {
        if self.asleep.load(Ordering::Acquire) || self.removed.load(Ordering::Acquire) {
            return;
        }
        if !self.is_running() {
            // It did not come back from its last reset; it may later.
            let passes = self.dead_passes.fetch_add(1, Ordering::Relaxed) + 1;
            if passes % REVIVE_EVERY == 0 {
                if let Ok(gate) = self.enter() {
                    if !self.is_running() && !self.asleep.load(Ordering::Acquire) {
                        let _ = self.restore_locked(&gate);
                    }
                }
            }
            return;
        }
        // `check_for_missing_keep_alive`.
        let timeout = self.timeouts.keep_alive_ns.load(Ordering::Relaxed);
        let last = self.last_keep_alive.load(Ordering::Relaxed);
        if self.keep_alive.load(Ordering::Acquire)
            && timeout != 0
            && now.saturating_sub(last) > timeout
        {
            self.stats.wd_expired.fetch_add(1, Ordering::Relaxed);
            self.request_reset(ResetReason::KeepAliveTimeout);
        }
        self.check_admin();
        if self.is_up() && self.reset_due().is_none() {
            if let Err(reason) = self.check_completions(now) {
                self.request_reset(reason);
            }
            for queue in &self.queues {
                if let Some(rx) = queue.rx() {
                    rx.check_empty(&*self.com.bars);
                }
            }
        }
        if let Some(area) = &self.debug {
            let mut text = crate::ethtool::debug_text(self);
            text.truncate(DEBUG_AREA - 1);
            text.push('\0');
            area.put(0, text.as_bytes());
        }
    }

    /// Whether a transmit queue has been stopped for too long
    /// (`dev_watchdog`).
    pub fn transmit_stuck(&self, now: u64) -> bool {
        let timeout_ns = self.timeouts.transmit_ns.load(Ordering::Relaxed);
        self.link_sample().carrier
            && self
                .queues
                .iter()
                .filter_map(Queue::tx)
                .any(|r| r.txq().is_stopped() && r.stalled(now, timeout_ns))
    }

    /// `ena_tx_timeout`.
    pub fn tx_timeout(&self) {
        if self.reset_due().is_none() {
            self.stats.tx_timeout.fetch_add(1, Ordering::Relaxed);
            self.request_reset(ResetReason::OsNetdevWatchdog);
        }
    }

    // ── the service task's sleep ──────────────────────────────────────

    /// Have the service task look at the device now.
    pub fn kick(&self) {
        self.kicked.store(true, Ordering::Release);
        let waker = self.waker.lock().clone();
        if let Some(w) = waker {
            w.wake();
        }
    }

    /// Sleep until `until`, an interrupt of the device itself, or a kick.
    pub async fn wait(&self, until: Deadline) {
        let irq = self.management_vector().map(narf_interrupts::wait_for_irq);
        // What came before the wait began is not missed.
        if self.com.events_pending() {
            return;
        }
        let mut irq = core::pin::pin!(irq);
        let mut sleep = core::pin::pin!(narf_time::sleep_until(until));
        core::future::poll_fn(|cx| {
            *self.waker.lock() = Some(cx.waker().clone());
            if self.kicked.swap(false, Ordering::AcqRel) || self.removed.load(Ordering::Acquire) {
                return Poll::Ready(());
            }
            if let Some(irq) = irq.as_mut().as_pin_mut() {
                if irq.poll(cx).is_ready() {
                    return Poll::Ready(());
                }
            }
            sleep.as_mut().poll(cx).map(|_| ())
        })
        .await;
    }
}
