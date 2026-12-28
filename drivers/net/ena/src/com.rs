// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright 2015-2020 Amazon.com, Inc. or its affiliates. All rights reserved.
// Linux sources for this file:
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/net/ethernet/amazon/ena/ena_com.c
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/net/ethernet/amazon/ena/ena_com.h
// Modified 2026-12-24: rewritten in Rust for NARF; the shared memory is
// allocated once and kept across resets, and a waiter reaps the completion
// queue itself instead of relying on the interrupt.
// Linux kernel credits: see LICENSES.md.

//! Talking to the adapter: registers, the reset handshake, the admin queue
//! and what is configured through it, and the event queue.
//!
//! Everything here but [`Com::reap`] and [`Com::events`] belongs to whoever
//! holds the device's control gate; those two may run beside it.

use alloc::boxed::Box;
use alloc::sync::Arc;
use core::sync::atomic::{fence, AtomicBool, AtomicU16, AtomicU64, Ordering};

use narf_io::{DmaBuffer, DmaDevice};
use narf_lib::id::DomainId;
use narf_lib::sync::IrqSafeSpinLock;
use narf_scheduler::responsive_spin_until;
use narf_time::Deadline;

use crate::hw::{
    self, event, feature, feature_command, get16, get32, opcode, put16, put32, reg, Caps,
    DeviceAttr, Direction, Entry, Event, HashFunction, Hints, LinkInfo, LlqFeature, LlqLayout,
    Offloads, Placement, QueueLimits, ResetReason, ADMIN_DEPTH, ADMIN_ENTRY, AENQ_DEPTH,
    FEATURE_DATA, RESPONSE_DATA, RSS_KEY, RSS_TABLE,
};

/// What a register read returns when the device does not answer
/// (`ENA_MMIO_READ_TIMEOUT`), or is gone.
const NO_ANSWER: u32 = u32::MAX;
/// `ENA_REG_READ_TIMEOUT`.
const READ_TIMEOUT_MS: u16 = 200;
/// `ADMIN_CMD_TIMEOUT_US`.
const ADMIN_TIMEOUT_MS: u16 = 3000;

/// The device's two memory windows.
pub trait Bars: Send + Sync + core::fmt::Debug {
    /// A register, all ones when it is not there.
    fn read(&self, off: u32) -> u32;
    fn write(&self, off: u32, value: u32);
    /// Whether a register offset the device named is inside its window.
    fn has_register(&self, off: u32) -> bool;
    /// Bytes of device memory for transmit queues, zero without any.
    fn memory(&self) -> u64;
    /// Store `data`, a multiple of 8 bytes, into device memory at `off`.
    fn push(&self, off: u64, data: &[u8]);
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ComError {
    /// The device did not answer in time.
    Timeout,
    /// The device is not in a state to be used.
    NotReady,
    /// The admin queue is down until the next reset.
    Down,
    /// Every admin command slot is taken.
    Full,
    NoMemory,
    Unsupported,
    Invalid,
    /// The device is out of the resource, for now.
    Busy,
    /// The device answered with something it must not.
    BadAnswer,
}

impl ComError {
    /// `ena_com_comp_status_to_errno`.
    fn from_status(status: u8) -> Result<(), Self> {
        match status {
            hw::STATUS_SUCCESS => Ok(()),
            hw::STATUS_ALLOCATION => Err(Self::NoMemory),
            hw::STATUS_UNSUPPORTED => Err(Self::Unsupported),
            hw::STATUS_BUSY => Err(Self::Busy),
            _ => Err(Self::Invalid),
        }
    }
}

/// Memory the device reads and writes, accessed by offset.
#[derive(Debug)]
pub struct Shared {
    buf: DmaBuffer,
    len: usize,
}

impl Shared {
    pub fn new(dma: &DmaDevice, len: usize) -> Result<Self, ComError> {
        let buf = narf_io::dma_alloc_coherent(dma, len, DomainId::DRIVER_0)
            .map_err(|_| ComError::NoMemory)?;
        let shared = Self { buf, len };
        shared.clear();
        Ok(shared)
    }
    pub fn dma(&self) -> u64 {
        self.buf.dma_addr().raw()
    }
    fn ptr(&self, off: usize, len: usize) -> *mut u8 {
        assert!(
            off.checked_add(len).is_some_and(|end| end <= self.len),
            "ena: shared memory access out of range"
        );
        self.buf.cpu_mut_ptr_at::<u8>(off as u64)
    }
    /// One byte the device may be writing right now.
    pub fn byte(&self, off: usize) -> u8 {
        // SAFETY: `ptr` checked the range, which lies in a live DMA buffer;
        // the device writes concurrently, hence volatile.
        unsafe { self.ptr(off, 1).read_volatile() }
    }
    pub fn word(&self, off: usize) -> u32 {
        assert!(off % 4 == 0, "ena: unaligned shared word");
        // SAFETY: as in `byte`, at a multiple of four in a page-aligned
        // buffer.
        u32::from_le(unsafe { self.ptr(off, 4).cast::<u32>().read_volatile() })
    }
    /// An entry the device has finished writing.
    pub fn get<const N: usize>(&self, off: usize) -> [u8; N] {
        let mut out = [0; N];
        // SAFETY: `ptr` checked the source range; `out` is this function's
        // own. The caller saw the entry's phase, so the device is done.
        unsafe { core::ptr::copy_nonoverlapping(self.ptr(off, N), out.as_mut_ptr(), N) };
        out
    }
    pub fn put(&self, off: usize, data: &[u8]) {
        // SAFETY: `ptr` checked the destination range; the device does not
        // read it before the doorbell or command that publishes it, and
        // `data` is ordinary memory elsewhere.
        unsafe {
            core::ptr::copy_nonoverlapping(data.as_ptr(), self.ptr(off, data.len()), data.len());
        }
    }
    pub fn clear(&self) {
        // SAFETY: the whole buffer, which no queue is using.
        unsafe { core::ptr::write_bytes(self.ptr(0, self.len), 0, self.len) };
    }
}

/// `struct ena_comp_ctx`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Slot {
    Free,
    Waiting,
    Done(Entry),
}

/// The admin queue's positions (`struct ena_com_admin_queue`).
#[derive(Debug)]
struct Admin {
    tail: u16,
    phase: bool,
    head: u16,
    cq_phase: bool,
    next_id: u16,
    slots: Box<[Slot; ADMIN_DEPTH]>,
}

impl Admin {
    fn new() -> Self {
        Self {
            tail: 0,
            phase: true,
            head: 0,
            cq_phase: true,
            next_id: 0,
            slots: Box::new([Slot::Free; ADMIN_DEPTH]),
        }
    }
}

/// The event queue's position (`struct ena_com_aenq`).
#[derive(Copy, Clone, Debug)]
struct Events {
    head: u16,
    phase: bool,
}

/// `struct ena_com_stats_admin`.
#[derive(Debug, Default)]
pub struct AdminStats {
    pub aborted: AtomicU64,
    pub submitted: AtomicU64,
    pub completed: AtomicU64,
    pub out_of_space: AtomicU64,
    pub no_completion: AtomicU64,
}

/// What the device said about itself (`struct ena_com_dev_get_features_ctx`).
#[derive(Copy, Clone, Debug, Default)]
pub struct Features {
    pub attr: DeviceAttr,
    pub limits: QueueLimits,
    pub offloads: Offloads,
    /// The event groups it can report.
    pub events: u32,
    pub hints: Hints,
    pub llq: Option<LlqFeature>,
}

/// A submission queue the device created.
#[derive(Copy, Clone, Debug)]
pub struct IoSq {
    pub idx: u16,
    pub doorbell: u32,
    /// Where its entries go in device memory.
    pub memory: Option<u64>,
}

/// A completion queue the device created, with the registers it has.
#[derive(Copy, Clone, Debug)]
pub struct IoCq {
    pub idx: u16,
    pub unmask: u32,
    pub head_doorbell: Option<u32>,
    pub numa_node: Option<u32>,
}

/// `struct ena_com_dev`, the part that is about the admin queue.
#[derive(Debug)]
pub struct Com {
    pub bars: Arc<dyn Bars>,
    /// Register reads go through memory (`ena_com_set_mmio_read_mode`).
    readless: AtomicBool,
    read_seq: AtomicU16,
    /// The admin entries, then the completions, the events, the register
    /// answer.
    queues: Shared,
    host_info: Shared,
    /// The indirection table, the hash key and the hashed fields.
    rss: Shared,
    admin: IrqSafeSpinLock<Admin>,
    events: IrqSafeSpinLock<Events>,
    running: AtomicBool,
    read_timeout_ms: AtomicU16,
    admin_timeout_ms: AtomicU16,
    pub stats: AdminStats,
}

/// Offsets in `Com::queues`.
const SQ: usize = 0;
const CQ: usize = SQ + ADMIN_DEPTH * ADMIN_ENTRY;
const AENQ: usize = CQ + ADMIN_DEPTH * ADMIN_ENTRY;
const ANSWER: usize = AENQ + AENQ_DEPTH * ADMIN_ENTRY;
const QUEUES: usize = ANSWER + 8;
/// Offsets in `Com::rss`.
const RSS_KEY_AT: usize = RSS_TABLE * 4;
const RSS_FIELDS_AT: usize = RSS_KEY_AT + 64;
const RSS_LEN: usize = RSS_FIELDS_AT + hw::HASH_CONTROL;

impl Com {
    /// `dma` must keep to 32 address bits: any device reaches those, and how
    /// many more this one does is only known once it can be asked.
    pub fn new(bars: Arc<dyn Bars>, dma: &DmaDevice, readless: bool) -> Result<Self, ComError> {
        Ok(Self {
            bars,
            readless: AtomicBool::new(readless),
            read_seq: AtomicU16::new(0),
            queues: Shared::new(dma, QUEUES)?,
            host_info: Shared::new(dma, 4096)?,
            rss: Shared::new(dma, RSS_LEN)?,
            admin: IrqSafeSpinLock::new(Admin::new()),
            events: IrqSafeSpinLock::new(Events {
                head: AENQ_DEPTH as u16,
                phase: true,
            }),
            running: AtomicBool::new(false),
            read_timeout_ms: AtomicU16::new(READ_TIMEOUT_MS),
            admin_timeout_ms: AtomicU16::new(ADMIN_TIMEOUT_MS),
            stats: AdminStats::default(),
        })
    }

    // ── registers and reset ───────────────────────────────────────────

    fn write_addr(&self, lo: u32, addr: u64) {
        self.bars.write(lo, addr as u32);
        self.bars.write(lo + 4, (addr >> 32) as u32);
    }

    /// `ena_com_mmio_reg_read_request_write_dev_addr`: where the device
    /// leaves what a register holds. A reset forgets it.
    pub fn arm_register_reads(&self) {
        self.write_addr(reg::MMIO_RESP_LO, self.queues.dma() + ANSWER as u64);
    }

    /// `ena_com_mmio_reg_read_request_destroy`.
    pub fn disarm_register_reads(&self) {
        self.write_addr(reg::MMIO_RESP_LO, 0);
    }

    /// `ena_com_reg_bar_read32`: a read would stall the CPU for a round trip
    /// to the device, so the value is asked for and the device writes it to
    /// memory.
    pub fn read(&self, off: u32) -> u32 {
        if !self.readless.load(Ordering::Relaxed) {
            return self.bars.read(off);
        }
        let timeout = self.read_timeout_ms.load(Ordering::Relaxed);
        let seq = self
            .read_seq
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1);
        // Not this request's number until the device writes it.
        self.queues.put(ANSWER, &(!u32::from(seq)).to_le_bytes());
        fence(Ordering::SeqCst);
        self.bars
            .write(reg::MMIO_REG_READ, off << 16 | u32::from(seq));
        let answered = responsive_spin_until(
            || self.queues.word(ANSWER) & 0xFFFF == u32::from(seq),
            Deadline::after_ms(u64::from(timeout)),
        );
        fence(Ordering::Acquire);
        // The number and the offset are written with the value.
        if !answered || self.queues.word(ANSWER) >> 16 != off {
            return NO_ANSWER;
        }
        self.queues.word(ANSWER + 4)
    }

    fn read_ok(&self, off: u32) -> Result<u32, ComError> {
        match self.read(off) {
            NO_ANSWER => Err(ComError::Timeout),
            v => Ok(v),
        }
    }

    /// `wait_for_reset_state`.
    fn wait_reset(&self, in_progress: bool, timeout_ms: u64) -> Result<(), ComError> {
        let mut lost = false;
        let done = responsive_spin_until(
            || {
                let sts = self.read(reg::DEV_STS);
                lost = sts == NO_ANSWER;
                lost || (sts & hw::STS_RESET_IN_PROGRESS != 0) == in_progress
            },
            Deadline::after_ms(timeout_ms),
        );
        if done && !lost {
            Ok(())
        } else {
            Err(ComError::Timeout)
        }
    }

    /// `ena_com_dev_reset`. When it returns `Ok` the device has let go of
    /// all memory.
    pub fn reset(&self, reason: ResetReason) -> Result<(), ComError> {
        let status = self.read_ok(reg::DEV_STS)?;
        let caps = Caps(self.read_ok(reg::CAPS)?);
        if status & hw::STS_READY == 0 {
            return Err(ComError::NotReady);
        }
        let timeout = caps.reset_timeout_ms();
        if timeout == 0 {
            return Err(ComError::BadAnswer);
        }
        self.bars.write(
            reg::DEV_CTL,
            hw::CTL_RESET | (reason as u32) << hw::CTL_REASON_SHIFT,
        );
        self.arm_register_reads();
        self.wait_reset(true, timeout)?;
        self.bars.write(reg::DEV_CTL, 0);
        self.wait_reset(false, timeout)?;
        let admin = match caps.admin_timeout_ms() {
            0 => ADMIN_TIMEOUT_MS,
            ms => ms as u16,
        };
        self.admin_timeout_ms.store(admin, Ordering::Relaxed);
        Ok(())
    }

    /// [`Self::reset`] of a device that must not write to memory, so its
    /// registers are read the slow way.
    pub fn reset_blind(&self, reason: ResetReason) -> Result<(), ComError> {
        let readless = self.readless.swap(false, Ordering::Relaxed);
        let r = self.reset(reason);
        self.readless.store(readless, Ordering::Relaxed);
        r
    }

    /// `ena_com_validate_version`: the specification and controller
    /// versions of a device this driver can run.
    pub fn version(&self) -> Result<(u32, u32), ComError> {
        let version = self.read_ok(reg::VERSION)?;
        let controller = self.read_ok(reg::CONTROLLER_VERSION)?;
        if controller & 0x00FF_FFFF < hw::MIN_CONTROLLER_VERSION {
            return Err(ComError::Unsupported);
        }
        Ok((version, controller))
    }

    /// `ena_com_get_dma_width`.
    pub fn dma_width(&self) -> Result<u32, ComError> {
        let width = Caps(self.read_ok(reg::CAPS)?).dma_width();
        if (32..=48).contains(&width) {
            Ok(width)
        } else {
            Err(ComError::BadAnswer)
        }
    }

    // ── the admin queue ───────────────────────────────────────────────

    /// `ena_com_admin_init`: point the device, just reset, at the queues.
    pub fn start(&self) -> Result<(), ComError> {
        if self.read_ok(reg::DEV_STS)? & hw::STS_READY == 0 {
            return Err(ComError::NotReady);
        }
        self.queues.clear();
        *self.admin.lock() = Admin::new();
        *self.events.lock() = Events {
            head: AENQ_DEPTH as u16,
            phase: true,
        };
        fence(Ordering::SeqCst);
        let base = self.queues.dma();
        let caps = |depth: usize| depth as u32 | (ADMIN_ENTRY as u32) << 16;
        self.write_addr(reg::AQ_BASE_LO, base + SQ as u64);
        self.write_addr(reg::ACQ_BASE_LO, base + CQ as u64);
        self.bars.write(reg::AQ_CAPS, caps(ADMIN_DEPTH));
        self.bars.write(reg::ACQ_CAPS, caps(ADMIN_DEPTH));
        self.write_addr(reg::AENQ_BASE_LO, base + AENQ as u64);
        self.bars.write(reg::AENQ_CAPS, caps(AENQ_DEPTH));
        self.running.store(true, Ordering::Release);
        Ok(())
    }

    /// `ena_com_set_admin_running_state(false)`: no more commands, and those
    /// waiting give up (`ena_com_abort_admin_commands`).
    pub fn stop(&self) {
        self.running.store(false, Ordering::Release);
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }

    /// `ena_com_admin_aenq_enable`: let events come.
    pub fn enable_events(&self) {
        self.bars.write(reg::AENQ_HEAD_DB, AENQ_DEPTH as u32);
    }

    /// `ena_com_set_admin_polling_mode`: whether the admin queue raises its
    /// interrupt.
    pub fn set_interrupt(&self, on: bool) {
        self.bars
            .write(reg::INTR_MASK, if on { 0 } else { hw::ADMIN_INTR_MASK });
    }

    /// `__ena_com_submit_admin_cmd`.
    fn submit(&self, mut cmd: Entry) -> Result<usize, ComError> {
        let mut q = self.admin.lock();
        if !self.is_running() {
            return Err(ComError::Down);
        }
        let id = usize::from(q.next_id);
        // Ids go round, so a slot still taken means a full queue.
        if q.slots[id] != Slot::Free {
            self.stats.out_of_space.fetch_add(1, Ordering::Relaxed);
            return Err(ComError::Full);
        }
        q.next_id = (q.next_id + 1) % ADMIN_DEPTH as u16;
        q.slots[id] = Slot::Waiting;
        cmd[3] = cmd[3] & !hw::AQ_PHASE | u8::from(q.phase);
        put16(&mut cmd, 0, id as u16);
        let at = usize::from(q.tail) % ADMIN_DEPTH;
        self.queues.put(SQ + at * ADMIN_ENTRY, &cmd);
        q.tail = q.tail.wrapping_add(1);
        if usize::from(q.tail) % ADMIN_DEPTH == 0 {
            q.phase = !q.phase;
        }
        self.stats.submitted.fetch_add(1, Ordering::Relaxed);
        fence(Ordering::SeqCst);
        self.bars.write(reg::AQ_DB, u32::from(q.tail));
        Ok(id)
    }

    /// `ena_com_handle_admin_completion`.
    pub fn reap(&self) {
        let mut q = self.admin.lock();
        if !self.is_running() {
            return;
        }
        for _ in 0..ADMIN_DEPTH {
            let at = CQ + usize::from(q.head) % ADMIN_DEPTH * ADMIN_ENTRY;
            if (self.queues.byte(at + 3) & 1 != 0) != q.cq_phase {
                break;
            }
            // The rest of the entry is older than its phase.
            fence(Ordering::Acquire);
            let entry: Entry = self.queues.get(at);
            q.head = q.head.wrapping_add(1);
            if usize::from(q.head) % ADMIN_DEPTH == 0 {
                q.cq_phase = !q.cq_phase;
            }
            let id = usize::from(get16(&entry, 0) & 0xFFF);
            match q.slots.get_mut(id) {
                Some(slot @ Slot::Waiting) => {
                    *slot = Slot::Done(entry);
                    self.stats.completed.fetch_add(1, Ordering::Relaxed);
                }
                // A completion for no command: the queue can't be trusted
                // (`ena_com_handle_single_admin_completion`).
                _ => {
                    self.running.store(false, Ordering::Release);
                    break;
                }
            }
        }
    }

    fn take(&self, id: usize) -> Option<Entry> {
        let mut q = self.admin.lock();
        let Slot::Done(entry) = q.slots[id] else {
            return None;
        };
        q.slots[id] = Slot::Free;
        Some(entry)
    }

    /// `ena_com_execute_admin_command`: one command, and its answer when the
    /// device liked it.
    pub fn execute(&self, cmd: Entry) -> Result<Entry, ComError> {
        let id = self.submit(cmd)?;
        let mut answer = None;
        let timeout = u64::from(self.admin_timeout_ms.load(Ordering::Relaxed));
        responsive_spin_until(
            || {
                self.reap();
                answer = self.take(id);
                answer.is_some() || !self.is_running()
            },
            Deadline::after_ms(timeout),
        );
        match answer {
            Some(entry) => ComError::from_status(entry[2]).map(|()| entry),
            None if !self.is_running() => {
                self.stats.aborted.fetch_add(1, Ordering::Relaxed);
                Err(ComError::Down)
            }
            None => {
                self.stats.no_completion.fetch_add(1, Ordering::Relaxed);
                self.stop();
                Err(ComError::Timeout)
            }
        }
    }

    // ── events ────────────────────────────────────────────────────────

    /// `ena_com_aenq_intr_handler`: hand on the events that arrived.
    pub fn events(&self, mut each: impl FnMut(Event)) {
        let mut batch = [Event::Warning; AENQ_DEPTH];
        let mut n = 0;
        {
            let mut q = self.events.lock();
            if !self.is_running() {
                return;
            }
            while n < AENQ_DEPTH {
                let at = AENQ + usize::from(q.head) % AENQ_DEPTH * ADMIN_ENTRY;
                if (self.queues.byte(at + 4) & 1 != 0) != q.phase {
                    break;
                }
                fence(Ordering::Acquire);
                batch[n] = Event::decode(&self.queues.get(at));
                n += 1;
                q.head = q.head.wrapping_add(1);
                if usize::from(q.head) % AENQ_DEPTH == 0 {
                    q.phase = !q.phase;
                }
            }
            if n != 0 {
                fence(Ordering::SeqCst);
                self.bars.write(reg::AENQ_HEAD_DB, u32::from(q.head));
            }
        }
        batch[..n].iter().for_each(|e| each(*e));
    }

    /// Whether an event waits.
    pub fn events_pending(&self) -> bool {
        let q = self.events.lock();
        let at = AENQ + usize::from(q.head) % AENQ_DEPTH * ADMIN_ENTRY;
        self.is_running() && (self.queues.byte(at + 4) & 1 != 0) == q.phase
    }

    /// `ena_update_hints`, those about this layer.
    pub fn apply_hints(&self, h: &Hints) {
        if h.admin != 0 {
            self.admin_timeout_ms.store(h.admin, Ordering::Relaxed);
        }
        if h.mmio_read != 0 {
            self.read_timeout_ms.store(h.mmio_read, Ordering::Relaxed);
        }
    }

    // ── features ──────────────────────────────────────────────────────

    /// `ena_com_get_feature_ex`: the feature's data from the answer.
    fn feature(
        &self,
        id: u8,
        version: u8,
        buf: Option<(u64, u32)>,
    ) -> Result<[u8; ADMIN_ENTRY - RESPONSE_DATA], ComError> {
        let entry = self.execute(feature_command(opcode::GET_FEATURE, id, version, buf))?;
        let mut out = [0; ADMIN_ENTRY - RESPONSE_DATA];
        out.copy_from_slice(&entry[RESPONSE_DATA..]);
        Ok(out)
    }

    fn set_feature(
        &self,
        id: u8,
        buf: Option<(u64, u32)>,
        fill: impl FnOnce(&mut [u8]),
    ) -> Result<(), ComError> {
        let mut cmd = feature_command(opcode::SET_FEATURE, id, 0, buf);
        fill(&mut cmd[FEATURE_DATA..]);
        self.execute(cmd).map(|_| ())
    }

    /// `ena_com_get_dev_attr_feat`.
    pub fn features(&self) -> Result<Features, ComError> {
        let attr = DeviceAttr::decode(&self.feature(feature::DEVICE_ATTRIBUTES, 0, None)?);
        let limits = if attr.supports(feature::MAX_QUEUES_EXT) {
            let d = self.feature(feature::MAX_QUEUES_EXT, hw::MAX_QUEUES_EXT_VERSION, None)?;
            QueueLimits::decode_ext(&d).ok_or(ComError::BadAnswer)?
        } else if attr.supports(feature::MAX_QUEUES_NUM) {
            QueueLimits::decode(&self.feature(feature::MAX_QUEUES_NUM, 0, None)?)
        } else {
            return Err(ComError::Unsupported);
        };
        let required = |id| {
            if attr.supports(id) {
                self.feature(id, 0, None)
            } else {
                Err(ComError::Unsupported)
            }
        };
        let optional = |id| match required(id) {
            Ok(d) => Ok(Some(d)),
            Err(ComError::Unsupported) => Ok(None),
            Err(e) => Err(e),
        };
        Ok(Features {
            attr,
            limits,
            events: get32(&required(feature::AENQ_CONFIG)?, 0),
            offloads: Offloads::decode(&required(feature::STATELESS_OFFLOAD)?),
            hints: optional(feature::HW_HINTS)?.map_or(Hints::default(), |d| Hints::decode(&d)),
            llq: optional(feature::LLQ)?.map(|d| LlqFeature::decode(&d)),
        })
    }

    /// `ena_com_set_aenq_config` for the events of ours the device knows.
    pub fn select_events(&self, supported: u32) -> Result<(), ComError> {
        self.set_feature(feature::AENQ_CONFIG, None, |d| {
            put32(d, 4, supported & event::ALL)
        })
    }

    /// `ena_com_config_dev_mode`: use device-memory queues laid out so.
    pub fn set_llq(&self, layout: &LlqLayout) -> Result<(), ComError> {
        self.execute(layout.command()).map(|_| ())
    }

    /// `ena_com_set_dev_mtu`.
    pub fn set_mtu(&self, attr: &DeviceAttr, mtu: u32) -> Result<(), ComError> {
        if !attr.supports(feature::MTU) {
            return Err(ComError::Unsupported);
        }
        self.set_feature(feature::MTU, None, |d| put32(d, 0, mtu))
    }

    /// `ena_com_set_host_attributes`: who we are, and where to look for this
    /// driver's own counters.
    pub fn set_host(
        &self,
        info: &[u8; hw::HOST_INFO],
        debug: Option<(u64, u32)>,
    ) -> Result<(), ComError> {
        self.host_info.put(0, info);
        fence(Ordering::SeqCst);
        self.set_feature(feature::HOST_ATTR, None, |d| {
            hw::put_addr(d, 0, self.host_info.dma());
            let (addr, len) = debug.unwrap_or((0, 0));
            hw::put_addr(d, 8, addr);
            put32(d, 16, len);
        })
    }

    /// `ena_com_get_link_params`.
    pub fn link(&self, attr: &DeviceAttr) -> Result<LinkInfo, ComError> {
        if !attr.supports(feature::LINK_CONFIG) {
            return Err(ComError::Unsupported);
        }
        Ok(LinkInfo::decode(&self.feature(
            feature::LINK_CONFIG,
            0,
            None,
        )?))
    }

    /// `ena_com_init_interrupt_moderation`: microseconds in a unit of delay,
    /// or `None` when interrupts can't be delayed.
    pub fn moderation(&self, attr: &DeviceAttr) -> Result<Option<u16>, ComError> {
        if !attr.supports(feature::INTERRUPT_MODERATION) {
            return Ok(None);
        }
        match self.feature(feature::INTERRUPT_MODERATION, 0, None) {
            Ok(d) => Ok(Some(get16(&d, 0).max(1))),
            Err(ComError::Unsupported) => Ok(None),
            Err(e) => Err(e),
        }
    }

    // ── counters ──────────────────────────────────────────────────────

    /// `ena_com_get_eni_stats`: how often a packet found an instance
    /// allowance used up.
    pub fn eni_stats(&self, attr: &DeviceAttr) -> Result<[u64; 5], ComError> {
        if !attr.has_eni_stats() {
            return Err(ComError::Unsupported);
        }
        let e = self.execute(hw::get_stats(hw::STATS_ENI))?;
        Ok(core::array::from_fn(|i| {
            hw::get64(&e, RESPONSE_DATA + i * 8)
        }))
    }

    // ── I/O queues ────────────────────────────────────────────────────

    /// `ena_com_create_io_cq`.
    pub fn create_cq(
        &self,
        dir: Direction,
        depth: u16,
        vector: u16,
        base: u64,
    ) -> Result<IoCq, ComError> {
        let e = self.execute(hw::create_cq(dir, depth, u32::from(vector), base))?;
        let c = hw::CreatedCq::decode(&e);
        let optional = |off| (off != 0).then_some(off);
        let named = [
            Some(c.unmask),
            optional(c.head_doorbell),
            optional(c.numa_node),
        ];
        if named
            .into_iter()
            .flatten()
            .any(|off| !self.bars.has_register(off))
        {
            let _ = self.execute(hw::destroy_cq(c.idx));
            return Err(ComError::BadAnswer);
        }
        Ok(IoCq {
            idx: c.idx,
            unmask: c.unmask,
            head_doorbell: optional(c.head_doorbell),
            numa_node: optional(c.numa_node),
        })
    }

    /// `ena_com_create_io_sq`. `entries` is the queue's size in bytes when
    /// it lives in the device.
    pub fn create_sq(
        &self,
        dir: Direction,
        place: Placement,
        cq: u16,
        depth: u16,
        base: u64,
        entries: u64,
    ) -> Result<IoSq, ComError> {
        let e = self.execute(hw::create_sq(dir, place, cq, depth, base))?;
        let c = hw::CreatedSq::decode(&e);
        let at = u64::from(c.llq_descs);
        let fits = place == Placement::Host || at + entries <= self.bars.memory();
        if !self.bars.has_register(c.doorbell) || !fits {
            let _ = self.execute(hw::destroy_sq(c.idx, dir));
            return Err(ComError::BadAnswer);
        }
        Ok(IoSq {
            idx: c.idx,
            doorbell: c.doorbell,
            memory: (place == Placement::Device).then_some(at),
        })
    }

    pub fn destroy_sq(&self, idx: u16, dir: Direction) -> Result<(), ComError> {
        self.execute(hw::destroy_sq(idx, dir)).map(|_| ())
    }

    pub fn destroy_cq(&self, idx: u16) -> Result<(), ComError> {
        self.execute(hw::destroy_cq(idx)).map(|_| ())
    }

    // ── receive-side scaling ──────────────────────────────────────────

    /// `ena_com_indirect_table_allocate`'s check: the device takes a table
    /// of [`RSS_TABLE`] entries.
    pub fn check_indirection(&self, attr: &DeviceAttr) -> Result<(), ComError> {
        if !attr.supports(feature::RSS_INDIRECTION) {
            return Err(ComError::Unsupported);
        }
        let d = self.feature(feature::RSS_INDIRECTION, 0, None)?;
        if (get16(&d, 0)..=get16(&d, 2)).contains(&hw::RSS_TABLE_LOG) {
            Ok(())
        } else {
            Err(ComError::Invalid)
        }
    }

    /// `ena_com_indirect_table_set`: the submission queue each entry names.
    pub fn set_indirection(
        &self,
        attr: &DeviceAttr,
        queues: &[u16; RSS_TABLE],
    ) -> Result<(), ComError> {
        if !attr.supports(feature::RSS_INDIRECTION) {
            return Err(ComError::Unsupported);
        }
        for (i, q) in queues.iter().enumerate() {
            self.rss.put(i * 4, &u32::from(*q).to_le_bytes());
        }
        fence(Ordering::SeqCst);
        let buf = Some((self.rss.dma(), RSS_TABLE as u32 * 4));
        self.set_feature(feature::RSS_INDIRECTION, buf, |d| {
            put16(d, 4, hw::RSS_TABLE_LOG);
            put32(d, 8, u32::MAX);
        })
    }

    fn key_buf(&self) -> Option<(u64, u32)> {
        Some((self.rss.dma() + RSS_KEY_AT as u64, hw::HASH_KEY_BUF as u32))
    }

    /// `ena_com_fill_hash_function`.
    pub fn set_hash_function(
        &self,
        attr: &DeviceAttr,
        func: HashFunction,
        key: &[u8; RSS_KEY],
        seed: u32,
    ) -> Result<(), ComError> {
        if !attr.supports(feature::RSS_HASH_FUNCTION) {
            return Err(ComError::Unsupported);
        }
        let d = self.feature(feature::RSS_HASH_FUNCTION, 0, self.key_buf())?;
        let bit = 1 << func as u32;
        if get32(&d, 0) & bit == 0 {
            return Err(ComError::Unsupported);
        }
        let mut buf = [0; hw::HASH_KEY_BUF];
        put32(&mut buf, 0, RSS_KEY as u32 / 4);
        buf[8..].copy_from_slice(key);
        self.rss.put(RSS_KEY_AT, &buf);
        fence(Ordering::SeqCst);
        self.set_feature(feature::RSS_HASH_FUNCTION, self.key_buf(), |d| {
            put32(d, 4, bit);
            put32(d, 8, seed);
        })
    }

    fn fields_buf(&self) -> Option<(u64, u32)> {
        Some((
            self.rss.dma() + RSS_FIELDS_AT as u64,
            hw::HASH_CONTROL as u32,
        ))
    }

    /// `ena_com_get_hash_ctrl`: which fields can be hashed for each kind of
    /// packet, and which are.
    pub fn hash_fields(
        &self,
        attr: &DeviceAttr,
    ) -> Result<[(u16, u16); hw::flow::COUNT], ComError> {
        if !attr.supports(feature::RSS_HASH_INPUT) {
            return Err(ComError::Unsupported);
        }
        self.feature(feature::RSS_HASH_INPUT, 0, self.fields_buf())?;
        fence(Ordering::Acquire);
        let at = |i: usize| self.rss.word(RSS_FIELDS_AT + i * 4) as u16;
        Ok(core::array::from_fn(|i| (at(i), at(hw::flow::COUNT + i))))
    }

    /// `ena_com_set_hash_ctrl`. A field the device can't hash is refused.
    pub fn set_hash_fields(
        &self,
        attr: &DeviceAttr,
        fields: &[u16; hw::flow::COUNT],
    ) -> Result<(), ComError> {
        let current = self.hash_fields(attr)?;
        if fields
            .iter()
            .zip(current)
            .any(|(want, (can, _))| want & !can != 0)
        {
            return Err(ComError::Unsupported);
        }
        for (i, f) in fields.iter().enumerate() {
            let at = RSS_FIELDS_AT + (hw::flow::COUNT + i) * 4;
            self.rss.put(at, &u32::from(*f).to_le_bytes());
        }
        fence(Ordering::SeqCst);
        self.set_feature(feature::RSS_HASH_INPUT, self.fields_buf(), |d| {
            put16(d, 2, hw::HASH_SORT)
        })
    }
}
