// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 1999-2008 LSI Corporation
// Linux sources for this file:
// - drivers/message/fusion/mptbase.c (PrimeIocFifos, mpt_put_msg_frame,
//   mpt_interrupt, mpt_reply, ProcessEventNotification, SendEventAck)
//   (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/message/fusion/mptbase.c
// - drivers/message/fusion/mptscsih.c (mptscsih_qcmd, mptscsih_io_done,
//   mptscsih_change_queue_depth) (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/message/fusion/mptscsih.c
// Modified 2026-12-24: rewritten in Rust for NARF; each command owns its
// chain frames, and the queue limits hold per logical unit in the driver.
// Linux kernel credits: see LICENSES.md#linux-kernel-credits.
// Modified 2026-12-26: requester-scoped DMA and CPU/device address separation.

//! The message queues: one command slot per request frame, and everything
//! that comes back through the reply queue.
//!
//! All slot, target and event state sits under one interrupt-safe lock held
//! only for short copies and register writes. A slot goes free → in flight →
//! done → free. Whoever sees a reply first, the interrupt handler or a waiter,
//! moves it to done and wakes its owner; the owner frees it in process
//! context, where dropping the payload is allowed. A slot whose owner went
//! away is aborted by the monitor and swept once its reply arrives (AGENTS.md
//! invariant 7).
//!
//! Besides the slots there is one frame for configuration and control, one
//! for task management, and a few for acknowledging events.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{fence, AtomicBool, AtomicU64, AtomicU8, Ordering};
use core::task::{Context as TaskContext, Poll, Waker};

use narf_block::scsi_device::ResetScope;
use narf_drivers_storage_core::req_gate::{give_way, KeepCpu, ReqGate};
use narf_drivers_storage_core::scsi_cmd::{
    DataDir, HostStatus, Payload, ScsiCmd, ScsiResult, UnitChange,
};
use narf_drivers_storage_core::scsi_disk::{Attachment, BoxedScsi, HostLimits, ScsiHost};
use narf_io::{DmaBuffer, DmaDevice};
use narf_lib::id::DomainId;
use narf_lib::sync::IrqSafeSpinLock;

use crate::ioc::{Ioc, IocError, Model, Regs};
use crate::mpi::{
    self, control, int, reg, Context, Event, Facts, Init, Kind, Reply, Request, Sent,
};
use crate::units::{Units, WORK};
use crate::{raid, sas, spi};

/// Commands at the adapter at once (Linux `MPT_SCSI_CAN_QUEUE`).
const CAN_QUEUE: usize = 127;
/// Request frames Linux keeps out of that for its own use.
const OWN_FRAMES: usize = 10;
/// Slots that queued commands leave to synchronous ones. A queued command
/// keeps its slot until its task looks at the outcome, which that task cannot
/// as long as a synchronous caller has its CPU.
const RESERVED: usize = 4;
/// Reply frames (Linux `MPT_DEFAULT_REPLY_DEPTH`).
const REPLIES: usize = 128;
/// Events that can be acknowledged at once.
const ACKS: usize = 8;
/// Events kept for the monitor. Beyond that it looks at everything anew.
const EVENTS: usize = 64;
/// How long a waiter parks before it looks at the reply queue itself: the
/// lost-interrupt fallback, and the clock when no vector was available.
const POLL_SLICE_MS: u64 = 250;
/// The largest configuration page the driver reads.
const PAGE: usize = 4096;
/// `max_sectors` of 8192 in Linux.
const MAX_TRANSFER: u32 = 8192 * 512;
/// Marks the target number of a RAID member disk; its disk number follows.
pub const MEMBER: u32 = 1 << 16;

/// How completions announce themselves.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum IrqMode {
    /// No vector: waiters poll.
    Polled = 0,
    /// MSI: exclusive, edge triggered.
    Message = 1,
    /// INTx: shared, level triggered.
    Line = 2,
}

/// Whether commands are accepted.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Gate {
    Open,
    /// Suspended: queued submitters wait for the resume.
    Suspended,
    /// The adapter could not be recovered. A reset may still help.
    Dead,
    /// Shut down for good.
    Closed,
}

/// Why commands have to wait although the gate is open.
pub(crate) mod held {
    /// Task management is under way.
    pub const TASK: u8 = 1;
    /// The adapter is being reset.
    pub const RESET: u8 = 2;
    /// The SAS topology is changing (`sas_discovery_quiesce_io`).
    pub const DISCOVERY: u8 = 4;
}

/// What the driver knows about a target.
#[derive(Copy, Clone, Debug)]
pub(crate) struct Target {
    /// It takes tagged commands.
    pub tagged: bool,
    /// An integrated RAID volume.
    pub volume: bool,
    /// Deleted, or about to be: it gets no more commands.
    pub gone: bool,
    /// The IOC waits for it to come back, and takes care of its commands
    /// meanwhile (`inDMD`).
    pub delayed: bool,
    /// Being validated: only the commands for that are sent.
    pub quiet: bool,
    /// It said what it can do.
    pub asked: bool,
    /// Commands per logical unit.
    pub depth: u16,
    /// Since when that has been too many, how often, and what for.
    pub full: QueueFull,
    in_flight: u16,
}

/// Reports of a full queue that agree (Linux `scsi_track_queue_full`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct QueueFull {
    pub depth: u16,
    pub count: u8,
    pub seen_ns: u64,
}

impl Target {
    const NEW: Self = Self {
        tagged: false,
        volume: false,
        gone: false,
        delayed: false,
        quiet: false,
        asked: false,
        depth: 1,
        full: QueueFull {
            depth: 0,
            count: 0,
            seen_ns: 0,
        },
        in_flight: 0,
    };

    /// Forget all but the commands under way.
    pub fn renew(&mut self) {
        *self = Self {
            in_flight: self.in_flight,
            ..Self::NEW
        };
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum SlotState {
    Free,
    InFlight,
    Done(ScsiResult),
}

pub(crate) struct Slot {
    pub state: SlotState,
    /// The submitter is gone; whoever finds the slot done frees it.
    pub abandoned: bool,
    /// The driver aborted or reset it because its deadline passed.
    pub timed_out: bool,
    pub target: u32,
    pub lun: u8,
    sent: Sent,
    pub timeout_ms: u64,
    pub deadline_ns: u64,
    payload: Option<Payload>,
    waker: Option<Waker>,
}

impl Slot {
    const fn new() -> Self {
        Self {
            state: SlotState::Free,
            abandoned: false,
            timed_out: false,
            target: 0,
            lun: 0,
            sent: Sent {
                spi: false,
                data_len: 0,
                cdb: [0; 2],
            },
            timeout_ms: 0,
            deadline_ns: u64::MAX,
            payload: None,
            waker: None,
        }
    }
}

/// A frame of the driver's own and what became of the request in it.
#[derive(Copy, Clone, Debug)]
pub(crate) enum Own {
    Idle,
    Waiting,
    /// An empty reply if the IOC had nothing to say but that it is done.
    Done(Reply),
    /// The adapter was reset over it.
    Reset,
    /// Nobody waits any more, but the controller may still use the frame and
    /// what it points to. It is idle once the reply came after all, or after
    /// a reset.
    Stale,
}

/// Which frame of the driver's own.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(usize)]
pub(crate) enum OwnFrame {
    Base = 0,
    Task = 1,
}

/// Why a request of the driver's own got no reply.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Lost {
    /// Not sent: the adapter is being reset, or not in use.
    Busy,
    TimedOut,
    Reset,
}

pub(crate) struct Hw {
    pub gate: Gate,
    /// The controller operates, or is on its way back to that.
    pub running: bool,
    /// [`held`] bits.
    pub held: u8,
    pub slots: Vec<Slot>,
    free: Vec<u16>,
    /// Submitters waiting for a slot. All are woken whenever one frees up:
    /// waking a single one would lose the slot if its future was dropped.
    waiters: Vec<Waker>,
    pub targets: Vec<Target>,
    pub own: [Own; 2],
    /// Which acknowledgement frames are in use.
    acks: u8,
    /// Events to be acknowledged when one of those is free.
    unacked: VecDeque<Event>,
    pub events: VecDeque<Event>,
}

impl Hw {
    /// Wake every waiter, leaving the wakers for process context to drop.
    pub fn wake_waiters(&self) {
        for w in &self.waiters {
            w.wake_by_ref();
        }
    }
    pub fn in_flight(&self) -> usize {
        self.slots
            .iter()
            .filter(|s| s.state == SlotState::InFlight)
            .count()
    }
    fn in_flight_at(&self, target: u32, lun: u8) -> usize {
        self.slots
            .iter()
            .filter(|s| s.state == SlotState::InFlight && s.target == target && s.lun == lun)
            .count()
    }
}

/// How far a command may go that finds the way barred.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Pass {
    Normal,
    /// The suspend path's own.
    Suspend,
    /// Domain validation's own.
    Validation,
}

/// Why a command was not posted.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Refused {
    /// Too many are under way; the waker, if any, is registered.
    Full,
    /// Nothing is sent just now; the waker, if any, is registered.
    Held,
    /// Suspended; the waker, if any, is registered.
    Suspended,
    /// There is no such target.
    NoTarget,
    /// Shut down, or a request the hardware cannot express.
    Never,
}

/// Memory shared with the controller, in one piece: only the lower halves of
/// addresses go through the queues.
struct Memory {
    buf: DmaBuffer,
    req_sz: usize,
    /// Request frames of commands, then those of the driver's own.
    depth: usize,
    replies: usize,
    chains_per_cmd: usize,
    reply_off: usize,
    chain_off: usize,
    sense_off: usize,
}

impl Memory {
    fn frames(depth: usize) -> usize {
        depth + 2 + ACKS
    }

    fn new(dma: &DmaDevice, ioc: &Ioc, facts: &Facts, segs: usize) -> Result<Self, IocError> {
        let req_sz = (usize::from(facts.request_frame) * 4).min(mpi::FRAME);
        let depth = usize::from(facts.credits)
            .saturating_sub(OWN_FRAMES)
            .min(CAN_QUEUE);
        let replies = usize::from(facts.reply_queue_depth).min(REPLIES);
        if depth <= RESERVED || replies == 0 {
            return Err(IocError::Facts);
        }
        let chains_per_cmd = ioc.fmt.chain_frames(req_sz, segs);
        let reply_off = (Self::frames(depth) * req_sz).next_multiple_of(64);
        let chain_off = (reply_off + replies * mpi::REPLY_FRAME).next_multiple_of(64);
        let sense_off = chain_off + depth * chains_per_cmd * req_sz;
        let len = sense_off + depth * mpi::SENSE;
        // The 1078 cannot reach all addresses from 36 GiB on.
        let buf = if ioc.model.is_1078() {
            dma.alloc_coherent_masked(len, DomainId::DRIVER_0, u32::MAX.into())
        } else {
            narf_io::dma_alloc_coherent(dma, len, DomainId::DRIVER_0)
        }
        .map_err(|_| IocError::NoMemory)?;
        let base = buf.dma_addr().raw();
        if base >> 32 != (base + len as u64 - 1) >> 32 {
            return Err(IocError::NoMemory);
        }
        Ok(Self {
            buf,
            req_sz,
            depth,
            replies,
            chains_per_cmd,
            reply_off,
            chain_off,
            sense_off,
        })
    }

    fn dma(&self, off: usize) -> u64 {
        self.buf.dma_addr_at(off as u64).raw()
    }

    fn put(&self, off: usize, b: &[u8]) {
        debug_assert!(off + b.len() <= self.buf.len());
        // SAFETY: every offset the driver computes lies within the buffer,
        // and the frame there is not the controller's at the time.
        unsafe {
            core::ptr::copy_nonoverlapping(
                b.as_ptr(),
                self.buf.cpu_mut_ptr::<u8>().add(off),
                b.len(),
            );
        }
    }

    fn get(&self, off: usize, to: &mut [u8]) {
        debug_assert!(off + to.len() <= self.buf.len());
        // SAFETY: as `put`; the controller is done writing there.
        unsafe {
            core::ptr::copy_nonoverlapping(
                self.buf.cpu_ptr::<u8>().add(off),
                to.as_mut_ptr(),
                to.len(),
            );
        }
    }
}

/// What the two functions of a dual chip have in common.
#[derive(Debug)]
pub struct Chip {
    /// Serialises error recovery: a reset of one is a reset of both.
    recovery: AtomicBool,
    /// Firmware for a controller that has no flash of its own.
    firmware: IrqSafeSpinLock<Option<Arc<DmaBuffer>>>,
}

impl Chip {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            recovery: AtomicBool::new(false),
            firmware: IrqSafeSpinLock::new(None),
        })
    }
    pub(crate) fn firmware(&self) -> Option<Arc<DmaBuffer>> {
        self.firmware.lock().clone()
    }
}

/// Exclusive use of something others spin for ([`Adapter::exclusive`]).
#[derive(Debug)]
pub(crate) struct Exclusive<'a> {
    _gate: ReqGate<'a>,
    _cpu: KeepCpu,
}

/// One adapter. Never freed once probed: its interrupt handler holds a
/// leaked reference.
pub struct Adapter {
    pub(crate) ioc: Ioc,
    pub(crate) dma: DmaDevice,
    pub(crate) chip: Arc<Chip>,
    /// The other function of a dual chip.
    peer: IrqSafeSpinLock<Option<Arc<Adapter>>>,
    mem: Memory,
    max_segs: usize,
    /// Ids per bus.
    pub(crate) ids: usize,
    /// One of ATTO's boards, whose settings are laid out differently.
    pub(crate) atto: bool,
    /// The controller's own pages, for as long as it asks for them.
    _host_pages: Option<DmaBuffer>,
    pub(crate) hw: IrqSafeSpinLock<Hw>,
    irq_mode: AtomicU8,
    /// Replies were taken off the queue without an interrupt, which may still
    /// be on its way.
    drained: AtomicBool,
    /// Owner of the base frame and of `page`.
    base: AtomicBool,
    page: DmaBuffer,
    pub(crate) drain_ms: AtomicU64,
    /// How often the controller was reset.
    pub(crate) resets: AtomicU64,
    pub(crate) raid: raid::State,
    pub(crate) spi: spi::State,
    pub(crate) sas: sas::State,
    pub(crate) units: Units,
}

impl core::fmt::Debug for Adapter {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Adapter")
            .field("ioc", &self.ioc)
            .field("depth", &self.mem.depth)
            .field("attachment", &self.units.attachment)
            .finish_non_exhaustive()
    }
}

/// What [`Adapter::bring_up`] needs to know about where the adapter is.
#[derive(Debug)]
pub struct Place {
    pub attachment: Option<Attachment>,
    /// The board is ATTO's.
    pub atto: bool,
    pub chip: Arc<Chip>,
    pub peer: Option<Arc<Adapter>>,
}

impl Adapter {
    /// Bring the controller behind `regs` into operation. Interrupts stay
    /// masked until [`Self::enable_irq`].
    pub fn bring_up(
        regs: Box<dyn Regs>,
        model: Model,
        dma: DmaDevice,
        place: Place,
    ) -> Result<Arc<Self>, IocError> {
        let Place {
            attachment,
            atto,
            chip,
            peer,
        } = place;
        // As Linux, 64-bit elements only where memory lies that high.
        let wide = dma.dma_mask() > u64::from(u32::MAX);
        let ioc = Ioc::new(regs, model, wide);
        if model.ports_off() {
            ioc.regs.decode_ports(false);
        }
        ioc.quiet();
        let shared = Arc::clone(&chip);
        let gate = Self::exclusive(&shared.recovery);
        Self::ready_chip(&ioc, &chip, peer.as_deref(), false)?;
        let facts = ioc.retry_facts()?;
        let port = ioc.read_port()?;
        let max_id = usize::from(if model.sas {
            port.scsi_id
        } else {
            port.max_devices
        });
        let ids = max_id.min(256);
        let buses = (max_id / 256).max(1);
        if ids == 0 {
            return Err(IocError::Facts);
        }
        let req_sz = (usize::from(facts.request_frame) * 4).min(mpi::FRAME);
        if req_sz < mpi::SGL + 2 * ioc.fmt.size() {
            return Err(IocError::Facts);
        }
        let max_segs = ioc.fmt.max_segments(req_sz, facts.max_chain_depth);
        let mem = Memory::new(&dma, &ioc, &facts, max_segs)?;
        let host_pages = Self::host_pages(&dma, &facts)?;
        ioc.set_init(Init {
            max_devices: ids as u16,
            max_buses: buses as u16,
            high: (mem.dma(0) >> 32) as u32,
            host_pages: match &host_pages {
                Some(b) => {
                    let e = ioc.fmt.host_pages(b.len() as u32, b.dma_addr().raw());
                    mpi::Fields::at(e.as_bytes(), 0)
                }
                None => [0; 12],
            },
            msg_version: facts.msg_version,
        });
        let depth = mem.depth;
        let a = Arc::new(Self {
            hw: IrqSafeSpinLock::new(Hw {
                gate: Gate::Open,
                running: true,
                held: 0,
                slots: (0..depth).map(|_| Slot::new()).collect(),
                free: (0..depth as u16).rev().collect(),
                waiters: Vec::with_capacity(8),
                targets: alloc::vec![Target::NEW; buses * 256],
                own: [Own::Idle; 2],
                acks: 0,
                unacked: VecDeque::with_capacity(EVENTS),
                events: VecDeque::with_capacity(EVENTS),
            }),
            irq_mode: AtomicU8::new(IrqMode::Polled as u8),
            drained: AtomicBool::new(false),
            base: AtomicBool::new(false),
            page: narf_io::dma_alloc_coherent(&dma, PAGE, DomainId::DRIVER_0)
                .map_err(|_| IocError::NoMemory)?,
            drain_ms: AtomicU64::new(crate::recovery::DRAIN_MS),
            resets: AtomicU64::new(0),
            raid: raid::State::default(),
            spi: spi::State::default(),
            sas: sas::State::default(),
            units: Units::new(attachment, buses * 256),
            peer: IrqSafeSpinLock::new(peer.clone()),
            _host_pages: host_pages,
            ioc,
            dma,
            chip,
            mem,
            max_segs,
            ids,
            atto,
        });
        if let Err(e) = a.first_start(&facts) {
            // Its memory goes away.
            a.ioc.quiet();
            a.ioc.regs.bus_master(false);
            return Err(e);
        }
        if let Some(p) = peer {
            *p.peer.lock() = Some(Arc::clone(&a));
        }
        drop(gate);
        Ok(a)
    }

    fn first_start(&self, facts: &Facts) -> Result<(), IocError> {
        self.prime();
        self.ioc.start()?;
        if facts.download_boot {
            self.keep_firmware(facts.fw_image)?;
        }
        self.ioc.enable_events()
    }

    /// Memory the controller keeps configuration pages in, if it wants any.
    fn host_pages(dma: &DmaDevice, f: &Facts) -> Result<Option<DmaBuffer>, IocError> {
        let mut len = mpi::Fields::word(&f.host_pages[..], 0) as usize & 0x00FF_FFFF;
        if f.msg_version < mpi::VERSION_1_5 || f.host_pages_persistent || len == 0 {
            return Ok(None);
        }
        while len != 0 {
            if let Ok(b) = narf_io::dma_alloc_coherent(dma, len, DomainId::DRIVER_0) {
                return Ok(Some(b));
            }
            len = len.saturating_sub(4096);
        }
        Err(IocError::NoMemory)
    }

    /// Read the firmware out of a controller that forgets it when reset. Both
    /// functions of a chip do: "Both channels must upload to prevent IOC from
    /// running in degraded mode" (`mpt_do_upload`). One image is kept.
    fn keep_firmware(&self, len: u32) -> Result<(), IocError> {
        if len == 0 {
            return Ok(());
        }
        let b = narf_io::dma_alloc_coherent(&self.dma, len as usize, DomainId::DRIVER_0)
            .map_err(|_| IocError::NoMemory)?;
        self.ioc.upload_firmware(&b)?;
        let mut firmware = self.chip.firmware.lock();
        if firmware.is_none() {
            *firmware = Some(Arc::new(b));
        }
        Ok(())
    }

    /// What the driver calls itself, by the kind of bus.
    pub(crate) fn name(&self) -> &'static str {
        if self.ioc.model.sas {
            "mptsas"
        } else {
            "mptspi"
        }
    }

    pub(crate) fn peer(&self) -> Option<Arc<Adapter>> {
        self.peer.lock().clone()
    }

    pub(crate) fn chip(&self) -> Arc<Chip> {
        Arc::clone(&self.chip)
    }

    /// Read how the adapter is set up, before the first scan.
    pub fn settle(&self) {
        if self.ioc.model.sas {
            self.settle_sas();
        } else {
            self.settle_spi();
        }
    }

    pub fn ioc(&self) -> &Ioc {
        &self.ioc
    }

    /// Commands at the controller.
    pub fn in_flight(&self) -> usize {
        self.hw.lock().in_flight()
    }

    /// How many commands [`ScsiHost::submit`] takes at a time.
    pub fn queue_depth(&self) -> usize {
        self.mem.depth - RESERVED
    }

    pub fn max_segments(&self) -> usize {
        self.max_segs
    }

    /// Free command slots.
    pub fn free_slots(&self) -> usize {
        self.hw.lock().free.len()
    }

    pub fn irq_mode(&self) -> IrqMode {
        match self.irq_mode.load(Ordering::Acquire) {
            1 => IrqMode::Message,
            2 => IrqMode::Line,
            _ => IrqMode::Polled,
        }
    }

    /// The handler for `mode` is installed: let the controller interrupt.
    pub fn enable_irq(&self, mode: IrqMode) {
        self.irq_mode.store(mode as u8, Ordering::Release);
        self.unmask();
    }

    /// Unmask reply interrupts. The driver polls the doorbell's.
    pub(crate) fn unmask(&self) {
        if self.irq_mode() != IrqMode::Polled {
            self.ioc.regs.write32(reg::INT_MASK, int::MASK_DOORBELL);
        }
    }

    /// Give the controller its reply frames.
    pub(crate) fn prime(&self) {
        for i in 0..self.mem.replies {
            let at = self.mem.dma(self.mem.reply_off + i * mpi::REPLY_FRAME);
            self.ioc.regs.write32(reg::REPLY_FIFO, at as u32);
        }
    }

    /// Where `target` is in [`Hw::targets`]; `None` for a RAID member.
    pub(crate) fn index_of(target: u32) -> Option<usize> {
        (target & MEMBER == 0).then_some(target as usize)
    }

    // ── submission ────────────────────────────────────────────────

    /// Queue `c`.
    fn post(&self, c: &ScsiCmd, waker: Option<&Waker>, pass: Pass) -> Result<u16, Refused> {
        let Ok(data_len) = u32::try_from(c.data_len()) else {
            return Err(Refused::Never);
        };
        if c.segs.len() > self.max_segs {
            return Err(Refused::Never);
        }
        self.sweep();
        let reserved = if waker.is_some() { RESERVED } else { 0 };
        let hw = &mut *self.hw.lock();
        let t = match Self::index_of(c.target) {
            Some(i) => *hw.targets.get(i).ok_or(Refused::NoTarget)?,
            None => Target::NEW,
        };
        let refused = match hw.gate {
            Gate::Closed | Gate::Dead => return Err(Refused::Never),
            Gate::Suspended if pass != Pass::Suspend => Some(Refused::Suspended),
            _ if t.gone => return Err(Refused::NoTarget),
            _ if hw.held != 0 || t.quiet && pass != Pass::Validation => Some(Refused::Held),
            _ if hw.free.len() <= reserved => Some(Refused::Full),
            _ if t.in_flight >= t.depth
                && hw.in_flight_at(c.target, c.lun) >= usize::from(t.depth) =>
            {
                Some(Refused::Full)
            }
            _ => None,
        };
        if let Some(r) = refused {
            if let Some(w) = waker {
                if !hw.waiters.iter().any(|q| q.will_wake(w)) {
                    hw.waiters.push(w.clone());
                }
            }
            return Err(r);
        }
        let slot = hw.free.pop().expect("checked non-empty");
        if let Some(t) = Self::index_of(c.target).and_then(|i| hw.targets.get_mut(i)) {
            t.in_flight += 1;
        }
        hw.slots[usize::from(slot)] = Slot {
            state: SlotState::InFlight,
            abandoned: false,
            timed_out: false,
            target: c.target,
            lun: c.lun,
            sent: Sent {
                spi: !self.ioc.model.sas,
                data_len,
                cdb: [c.cdb[0], c.cdb[1]],
            },
            timeout_ms: c.timeout_ms,
            deadline_ns: Self::deadline(c.timeout_ms),
            payload: c.payload.clone(),
            waker: waker.cloned(),
        };
        self.write_request(slot, c, data_len, t.tagged);
        Ok(slot)
    }

    pub(crate) fn deadline(ms: u64) -> u64 {
        narf_time::monotonic_ns().saturating_add(ms.saturating_mul(1_000_000))
    }

    /// Fill the slot's frames and hand them over. Hw lock held.
    fn write_request(&self, slot: u16, c: &ScsiCmd, data_len: u32, tagged: bool) {
        let m = &self.mem;
        let s = usize::from(slot);
        let dir = match c.dir {
            _ if data_len == 0 => 0,
            DataDir::None => 0,
            DataDir::In => control::READ,
            DataDir::Out => control::WRITE,
        };
        let member = c.target & MEMBER != 0;
        let r = mpi::scsi_io(
            &mpi::ScsiIo {
                bus: if member { 0 } else { (c.target >> 8) as u8 },
                id: c.target as u8,
                member,
                lun: c.lun,
                cdb: &c.cdb,
                cdb_len: c.cdb_len,
                control: dir | if tagged { 0 } else { control::UNTAGGED },
                data_len,
                sense: m.dma(m.sense_off + s * mpi::SENSE) as u32,
                index: slot,
            },
            self.ioc.fmt.wide,
        );
        let frame = s * m.req_sz;
        let chains = m.chain_off + s * m.chains_per_cmd * m.req_sz;
        m.put(frame, r.as_bytes());
        let (chain, used) = self.ioc.fmt.lay_out(
            m.req_sz,
            c.dir == DataDir::Out,
            &c.segs,
            m.dma(chains),
            &mut |at, off, b| {
                let base = at.map_or(frame, |i| chains + i * m.req_sz);
                m.put(base + off, b);
            },
        );
        m.put(frame + 2, &[chain]);
        let facts = self.ioc.facts();
        let blocks = if c.segs.is_empty() {
            facts.default_blocks()
        } else {
            facts.request_blocks(used)
        };
        self.hand_over(frame, reg::REQUEST_FIFO, blocks);
    }

    /// Queue the request frame at `off`.
    fn hand_over(&self, off: usize, queue: u64, blocks: u32) {
        fence(Ordering::Release);
        self.ioc
            .regs
            .write32(queue, self.mem.dma(off) as u32 | blocks);
    }

    fn own_frame(&self, f: OwnFrame) -> usize {
        (self.mem.depth + f as usize) * self.mem.req_sz
    }

    fn ack_frame(&self, i: usize) -> usize {
        (self.mem.depth + 2 + i) * self.mem.req_sz
    }

    // ── the driver's own requests ─────────────────────────────────

    /// Exclusive use of `flag`, which others spin for: its holder is not
    /// taken off the CPU.
    pub(crate) fn exclusive(flag: &AtomicBool) -> Exclusive<'_> {
        loop {
            let cpu = KeepCpu::new();
            if let Some(gate) = ReqGate::try_acquire(flag) {
                return Exclusive {
                    _gate: gate,
                    _cpu: cpu,
                };
            }
            drop(cpu);
            if !give_way() {
                let _ = narf_scheduler::responsive_spin_until(
                    || !flag.load(Ordering::Acquire),
                    narf_time::Deadline::after_ms(1),
                );
            }
        }
    }

    /// The right to recover commands and to reset the adapter.
    pub(crate) fn recovery(&self) -> Exclusive<'_> {
        Self::exclusive(&self.chip.recovery)
    }

    /// The right to use the base frame and the page buffer.
    pub(crate) fn base(&self) -> Exclusive<'_> {
        Self::exclusive(&self.base)
    }

    /// The page buffer. The base frame's owner only.
    pub(crate) fn page(&self) -> &DmaBuffer {
        &self.page
    }

    /// The controller has not answered what was last sent from frame `f`, and may
    /// still work on it. It has to be reset. The frame's owner only.
    pub(crate) fn is_stuck(&self, f: OwnFrame) -> bool {
        matches!(self.hw.lock().own[f as usize], Own::Stale)
    }

    /// Send `r` from frame `f` and wait for its reply. The frame's owner only.
    pub(crate) fn exchange(&self, f: OwnFrame, r: &Request, ms: u64) -> Result<Reply, Lost> {
        {
            let mut hw = self.hw.lock();
            if !hw.running || hw.held & held::RESET != 0 {
                return Err(Lost::Busy);
            }
            if matches!(hw.own[f as usize], Own::Stale) {
                // Whoever sent that is about to reset the controller, and so
                // is this caller unless it comes second.
                return Err(Lost::TimedOut);
            }
            hw.own[f as usize] = Own::Waiting;
            let off = self.own_frame(f);
            self.mem.put(off, r.as_bytes());
            let facts = self.ioc.facts();
            if f == OwnFrame::Base {
                self.hand_over(off, reg::REQUEST_FIFO, facts.default_blocks());
            } else if facts.hi_pri_queue {
                self.hand_over(off, reg::REQUEST_HI_PRI_FIFO, 0);
            }
        }
        if f == OwnFrame::Task && !self.ioc.facts().hi_pri_queue {
            // Without that queue it would wait behind what it is to end.
            self.ioc.send_by_doorbell(r).map_err(|_| Lost::TimedOut)?;
        }
        self.ioc.regs.wait(ms, &mut || {
            self.process_replies();
            !matches!(self.hw.lock().own[f as usize], Own::Waiting)
        });
        let mut hw = self.hw.lock();
        let own = &mut hw.own[f as usize];
        match core::mem::replace(own, Own::Idle) {
            Own::Done(reply) => Ok(reply),
            Own::Reset => Err(Lost::Reset),
            Own::Waiting | Own::Stale => {
                *own = Own::Stale;
                Err(Lost::TimedOut)
            }
            Own::Idle => Err(Lost::TimedOut),
        }
    }

    // ── completion ────────────────────────────────────────────────

    /// Consume every posted reply. Any context. Whether there was one.
    pub fn process_replies(&self) -> bool {
        let hw = &mut *self.hw.lock();
        let found = self.process_locked(hw);
        if found {
            self.drained.store(true, Ordering::Release);
        }
        found
    }

    fn process_locked(&self, hw: &mut Hw) -> bool {
        // While it is reset, the queue is not there to be read.
        if !hw.running || hw.held & held::RESET != 0 {
            return false;
        }
        let mut found = false;
        // Bounded, whatever the register says.
        for _ in 0..4 * self.mem.depth {
            let v = self.ioc.regs.read32(reg::REPLY_FIFO);
            if v == u32::MAX {
                break;
            }
            fence(Ordering::Acquire);
            found = true;
            if v & 1 << 31 == 0 {
                // Turbo reply: the request's context, and it went well.
                if let Some(c) = Context::decode(v) {
                    self.complete(hw, c, None);
                }
                continue;
            }
            let low = v << 1;
            let first = self.mem.dma(self.mem.reply_off) as u32;
            let i = low.wrapping_sub(first) as usize / mpi::REPLY_FRAME;
            if i >= self.mem.replies {
                continue;
            }
            let mut r = Reply::EMPTY;
            let off = self.mem.reply_off + i * mpi::REPLY_FRAME;
            self.mem.get(off, &mut r.0[..mpi::REPLY_FRAME]);
            // The frame can be used again.
            self.ioc.regs.write32(reg::REPLY_FIFO, low);
            if r.function() == mpi::func::EVENT_NOTIFICATION {
                self.take_event(hw, &Event::parse(&r));
            } else if let Some(c) = r.context() {
                self.complete(hw, c, Some(&r));
            }
        }
        found
    }

    fn complete(&self, hw: &mut Hw, c: Context, r: Option<&Reply>) {
        match c.kind {
            Kind::Scsi => self.complete_scsi(hw, c.index.into(), r),
            Kind::Base | Kind::Task => {
                let f = if c.kind == Kind::Base {
                    OwnFrame::Base
                } else {
                    OwnFrame::Task
                };
                let own = &mut hw.own[f as usize];
                match own {
                    Own::Waiting => *own = Own::Done(*r.unwrap_or(&Reply::EMPTY)),
                    Own::Stale => *own = Own::Idle,
                    Own::Idle | Own::Done(_) | Own::Reset => {}
                }
            }
            Kind::EventAck => {
                hw.acks &= !(1u8.checked_shl(c.index.into()).unwrap_or(0));
                if let Some(e) = hw.unacked.pop_front() {
                    self.acknowledge(hw, &e);
                }
            }
        }
    }

    fn complete_scsi(&self, hw: &mut Hw, slot: usize, r: Option<&Reply>) {
        let Some(s) = hw.slots.get(slot) else {
            return;
        };
        if s.state != SlotState::InFlight {
            return;
        }
        let (target, sent, timed_out) = (s.target, s.sent, s.timed_out);
        let mut result = match r {
            None => ScsiResult::host(HostStatus::Ok),
            Some(r) => {
                let mut sense = [0u8; mpi::SENSE];
                self.mem
                    .get(self.mem.sense_off + slot * mpi::SENSE, &mut sense);
                mpi::scsi_result(&sent, r, &mut sense)
            }
        };
        if let Some(t) = Self::index_of(target).and_then(|i| hw.targets.get_mut(i)) {
            if self.ioc.model.sas {
                if !t.volume && r.is_some_and(mpi::is_nexus_loss) {
                    t.delayed = true;
                }
                if t.gone {
                    result = ScsiResult::host(HostStatus::NoConnect);
                }
            }
        }
        // A command that beat its abort completed normally. Anything else
        // is the abort speaking.
        if timed_out && result.host != HostStatus::Ok {
            result = ScsiResult::host(HostStatus::TimedOut);
        }
        Self::finish(hw, slot, result);
    }

    pub(crate) fn finish(hw: &mut Hw, slot: usize, r: ScsiResult) {
        let s = &mut hw.slots[slot];
        s.state = SlotState::Done(r);
        s.deadline_ns = u64::MAX;
        if let Some(t) = Self::index_of(s.target).and_then(|i| hw.targets.get_mut(i)) {
            t.in_flight = t.in_flight.saturating_sub(1);
        }
        if let Some(w) = &s.waker {
            w.wake_by_ref();
        }
        if s.abandoned {
            // Its owner is gone; a waiter sweeps it up.
            hw.wake_waiters();
        }
    }

    /// End everything in flight: the controller was reset and touches no
    /// memory of theirs any more.
    pub(crate) fn flush(&self) {
        let hw = &mut *self.hw.lock();
        for slot in 0..hw.slots.len() {
            if hw.slots[slot].state == SlotState::InFlight {
                let r = if hw.slots[slot].timed_out {
                    HostStatus::TimedOut
                } else {
                    HostStatus::Reset
                };
                Self::finish(hw, slot, ScsiResult::host(r));
            }
        }
        for own in &mut hw.own {
            match own {
                Own::Waiting => *own = Own::Reset,
                Own::Stale => *own = Own::Idle,
                Own::Idle | Own::Done(_) | Own::Reset => {}
            }
        }
        hw.acks = 0;
        hw.unacked.clear();
        hw.events.clear();
        for t in &mut hw.targets {
            t.delayed = false;
        }
    }

    /// Keep an event for the monitor, and acknowledge it if the controller
    /// waits for that.
    fn take_event(&self, hw: &mut Hw, e: &Event) {
        if e.code == mpi::event::EVENT_CHANGE {
            self.ioc.set_events_on(e.data[0] != 0);
        }
        if self.ioc.model.sas {
            self.sas_event_now(hw, e);
        }
        if hw.events.len() < EVENTS {
            hw.events.push_back(*e);
        } else {
            self.units.look_again();
        }
        if e.ack {
            self.acknowledge(hw, e);
        }
        WORK.kick();
    }

    /// `mpt_send_event_ack`, when there is a frame for it.
    fn acknowledge(&self, hw: &mut Hw, e: &Event) {
        let i = (!hw.acks).trailing_zeros() as usize;
        if i < ACKS {
            hw.acks |= 1 << i;
            let off = self.ack_frame(i);
            self.mem.put(off, e.acknowledge(i as u16).as_bytes());
            self.hand_over(off, reg::REQUEST_FIFO, self.ioc.facts().default_blocks());
        } else if hw.unacked.len() < EVENTS {
            hw.unacked.push_back(*e);
        }
        // Beyond that the controller takes no requests any more, and the
        // reset that follows voids the event as well.
    }

    /// The outcome of `slot` if it has one, freeing the slot. Process
    /// context: drops the payload.
    fn take(&self, slot: u16) -> Option<ScsiResult> {
        let (r, payload, waker, waiters) = {
            let mut hw = self.hw.lock();
            let s = &mut hw.slots[usize::from(slot)];
            let SlotState::Done(r) = s.state else {
                return None;
            };
            s.state = SlotState::Free;
            s.abandoned = false;
            let payload = s.payload.take();
            let waker = s.waker.take();
            hw.free.push(slot);
            (r, payload, waker, core::mem::take(&mut hw.waiters))
        };
        for w in waiters {
            w.wake();
        }
        drop((payload, waker));
        Some(r)
    }

    /// Free the slots of completed commands whose submitters are gone.
    pub(crate) fn sweep(&self) {
        loop {
            let found = {
                let hw = self.hw.lock();
                hw.slots
                    .iter()
                    .position(|s| s.abandoned && matches!(s.state, SlotState::Done(_)))
            };
            match found {
                Some(slot) => drop(self.take(slot as u16)),
                None => return,
            }
        }
    }

    /// The submitter of `slot` is gone. Unless the command is done, the
    /// monitor aborts it, and [`Self::sweep`] frees the slot.
    fn abandon(&self, slot: u16) {
        let waker = {
            let mut hw = self.hw.lock();
            let s = &mut hw.slots[usize::from(slot)];
            s.abandoned = true;
            if s.state == SlotState::InFlight {
                s.deadline_ns = 0;
            }
            s.waker.take()
        };
        drop(waker);
        self.sweep();
        WORK.kick();
    }

    // ── synchronous execution ─────────────────────────────────────

    pub(crate) fn execute_inner(&self, c: &ScsiCmd, pass: Pass) -> ScsiResult {
        /// How long a discovery may take before commands give up.
        const DISCOVERY_MS: u64 = 60_000;
        let mut give_up = Self::deadline(c.timeout_ms);
        let discovered = Self::deadline(DISCOVERY_MS);
        let slot = loop {
            match self.post(c, None, pass) {
                Ok(slot) => break slot,
                Err(r @ (Refused::Full | Refused::Held)) => {
                    let look = || {
                        self.process_replies();
                        self.sweep();
                        let hw = self.hw.lock();
                        let quiet = Self::index_of(c.target).is_some_and(|i| hw.targets[i].quiet);
                        match r {
                            Refused::Held => hw.held == 0 && (!quiet || pass == Pass::Validation),
                            _ => !hw.free.is_empty(),
                        }
                    };
                    self.ioc.regs.wait(POLL_SLICE_MS, &mut { look });
                    self.recover_overdue();
                    self.check_discovery();
                    if self.hw.lock().held & held::DISCOVERY != 0 {
                        // The target can't help that.
                        give_up = Self::deadline(c.timeout_ms).min(discovered).max(give_up);
                    }
                    if r == Refused::Held && narf_time::monotonic_ns() > give_up {
                        return ScsiResult::host(HostStatus::BusBusy);
                    }
                }
                Err(Refused::NoTarget) => return ScsiResult::host(HostStatus::NoConnect),
                Err(Refused::Suspended | Refused::Never) => {
                    return ScsiResult::host(HostStatus::Offline);
                }
            }
        };
        let mut ms = c.timeout_ms;
        loop {
            let done = || {
                self.process_replies();
                self.hw.lock().slots[usize::from(slot)].state != SlotState::InFlight
            };
            if !self.ioc.regs.wait(ms, &mut { done }) {
                self.recover(slot);
            }
            if let Some(r) = self.take(slot) {
                return r;
            }
            // By the clock that `recover` reads, it is not overdue yet, or it
            // was given more time.
            ms = POLL_SLICE_MS;
        }
    }

    /// Perform `c` through the queue and let other tasks run meanwhile.
    fn execute_yielding(self: &Arc<Self>, c: &ScsiCmd) -> ScsiResult {
        let mut f = core::pin::pin!(Submit::new(self, c.clone()));
        let mut cx = TaskContext::from_waker(Waker::noop());
        let mut look = narf_time::Deadline::after_ms(POLL_SLICE_MS);
        loop {
            if let Poll::Ready(r) = f.as_mut().poll(&mut cx) {
                return r;
            }
            if look.expired() {
                // The monitor sees to that too, unless it is the caller.
                self.recover_overdue();
                self.check_discovery();
                look = narf_time::Deadline::after_ms(POLL_SLICE_MS);
            }
            if !give_way() {
                self.ioc.regs.wait(1, &mut || self.process_replies());
            }
        }
    }

    /// The interrupt handler's part.
    fn interrupt(&self) -> narf_interrupts::IrqStatus {
        let found = self.process_locked(&mut self.hw.lock());
        // Whoever polls the queue may have emptied it while the interrupt was
        // under way.
        let drained = self.drained.swap(false, Ordering::AcqRel);
        if found || drained || self.irq_mode() == IrqMode::Message {
            narf_interrupts::IrqStatus::Handled
        } else {
            narf_interrupts::IrqStatus::None
        }
    }
}

/// The interrupt handler; `cookie` is a leaked `Arc<Adapter>`.
pub(crate) fn isr(cookie: u64) -> narf_interrupts::IrqStatus {
    // SAFETY: the reference was leaked for this handler at installation.
    let a = unsafe { &*(cookie as *const Adapter) };
    a.interrupt()
}

// ── the disk layer's view ─────────────────────────────────────────

/// An adapter as a [`ScsiHost`]. Its target numbers are the bus times 256
/// plus the id.
#[derive(Debug)]
pub struct Host(pub Arc<Adapter>);

impl ScsiHost for Host {
    fn limits(&self) -> HostLimits {
        HostLimits {
            max_segments: self.0.max_segs as u32,
            max_segment_bytes: 0x1_0000,
            max_transfer_bytes: MAX_TRANSFER.min(self.0.max_segs as u32 * 4096),
            // Linux aligns user memory to the sector too.
            dma_alignment: 512,
            queue_depth: self.0.queue_depth() as u32,
        }
    }
    fn dma(&self) -> &DmaDevice {
        &self.0.dma
    }
    fn queued(&self) -> bool {
        true
    }
    fn submit(&self, cmd: ScsiCmd) -> BoxedScsi {
        Box::pin(Submit::new(&self.0, cmd))
    }
    fn execute(&self, cmd: &ScsiCmd) -> ScsiResult {
        self.0.execute_inner(cmd, Pass::Normal)
    }
    fn execute_long(&self, cmd: &ScsiCmd) -> ScsiResult {
        self.0.execute_yielding(cmd)
    }
    fn reset(&self, target: u32, scope: ResetScope) -> bool {
        self.0.reset(target, scope)
    }
    fn unit_changed(&self, target: u32, change: UnitChange) {
        self.0.units.changed(target, change);
    }
    fn address(&self, target: u32) -> (u32, u32) {
        self.0.address(target)
    }
}

/// One queued command, from waiting for a slot to its outcome.
struct Submit {
    adapter: Arc<Adapter>,
    cmd: ScsiCmd,
    slot: Option<u16>,
    slice: Option<narf_time::SleepUntil>,
}

impl Submit {
    fn new(a: &Arc<Adapter>, cmd: ScsiCmd) -> Self {
        Self {
            adapter: Arc::clone(a),
            cmd,
            slot: None,
            slice: None,
        }
    }
}

impl Future for Submit {
    type Output = ScsiResult;
    fn poll(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<ScsiResult> {
        let this = &mut *self;
        let a = &this.adapter;
        let slot = match this.slot {
            Some(s) => {
                let old = {
                    let mut hw = a.hw.lock();
                    let s = &mut hw.slots[usize::from(s)];
                    match &s.waker {
                        Some(w) if w.will_wake(cx.waker()) => None,
                        _ => s.waker.replace(cx.waker().clone()),
                    }
                };
                drop(old);
                s
            }
            None => match a.post(&this.cmd, Some(cx.waker()), Pass::Normal) {
                Ok(s) => {
                    this.slot = Some(s);
                    s
                }
                Err(Refused::NoTarget) => {
                    return Poll::Ready(ScsiResult::host(HostStatus::NoConnect));
                }
                Err(Refused::Never) => {
                    return Poll::Ready(ScsiResult::host(HostStatus::Offline));
                }
                Err(Refused::Full | Refused::Held | Refused::Suspended) => return Poll::Pending,
            },
        };
        if let Some(r) = a.take(slot) {
            this.slot = None;
            return Poll::Ready(r);
        }
        // Interrupts wake us; the slice only covers a lost one.
        loop {
            let s = this.slice.get_or_insert_with(|| {
                narf_time::sleep_until(narf_time::Deadline::after_ms(POLL_SLICE_MS))
            });
            if Pin::new(s).poll(cx).is_pending() {
                return Poll::Pending;
            }
            this.slice = None;
            a.process_replies();
            if let Some(r) = a.take(slot) {
                this.slot = None;
                return Poll::Ready(r);
            }
        }
    }
}

impl Drop for Submit {
    fn drop(&mut self) {
        if let Some(slot) = self.slot.take() {
            self.adapter.abandon(slot);
        }
    }
}
