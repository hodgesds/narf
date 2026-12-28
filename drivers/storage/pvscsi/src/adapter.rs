// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2008-2014, VMware, Inc. All Rights Reserved.
// Linux sources for this file:
// - drivers/scsi/vmw_pvscsi.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/scsi/vmw_pvscsi.c
// Modified 2026-12-22: rewritten in Rust for NARF; error handling runs in the
// driver (NARF has no SCSI error-handler thread), and suspend/resume is new.
// Linux kernel credits: see LICENSES.md.

//! The adapter: request, completion and message rings, one command slot per
//! request-ring entry, and everything that keeps the slots honest.
//!
//! All ring and slot state sits under one interrupt-safe lock held only for
//! short copies and register writes (Linux `hw_lock`). A slot goes
//! free → in flight → done → free. Whoever sees a completion first, the
//! interrupt handler or a waiter, moves it to done and wakes its owner; the
//! owner frees it in process context, where dropping the payload is allowed.
//! A slot whose owner went away is aborted at the device and swept once its
//! completion arrives (AGENTS.md invariant 7).
//!
//! A command that overruns its deadline is escalated as in Linux: abort,
//! device reset, bus reset, adapter reset. The last one always ends it: the
//! device touches no ring or buffer after an adapter reset.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{fence, AtomicBool, AtomicU64, AtomicU8, Ordering};
use core::task::{Context, Poll, Waker};

use narf_block::scsi_device::{self, host_status, ResetScope, ScsiData, ScsiDevice};
use narf_drivers_storage_core::req_gate::{give_way, KeepCpu, ReqGate};
use narf_drivers_storage_core::scsi_cmd::{
    is_rw, test_unit_ready, HostStatus, Payload, ScsiCmd, ScsiResult, UnitChange, SENSE_BYTES,
};
use narf_drivers_storage_core::scsi_disk::{
    self, AttachError, Attachment, BoxedScsi, HostLimits, ScsiDisk, ScsiHost,
};
use narf_drivers_storage_core::scsi_unit;
use narf_io::{DmaBuffer, DmaDevice, IoError};
use narf_lib::id::DomainId;
use narf_lib::sync::IrqSafeSpinLock;

use crate::ring::{self, state, Completion, PAGE};
use narf_lib::tcb_arena::TcbArc;

/// How long each step of the escalation is given (Linux waits 2 s for an
/// abort).
const RECOVERY_STEP_MS: u64 = 2_000;
/// How long a waiter parks before it looks at the ring itself: the
/// lost-interrupt fallback, and the clock when no vector was available.
const POLL_SLICE_MS: u64 = 250;
/// The monitor's idle period.
const MONITOR_PERIOD_MS: u64 = 1_000;
/// Slots that queued commands leave to synchronous ones. A queued command
/// keeps its slot until its task looks at the outcome, which that task cannot
/// as long as a synchronous caller has its CPU.
const RESERVED: usize = 4;
/// How long suspend and shutdown wait for outstanding commands.
const DRAIN_MS: u64 = 10_000;
/// How long a unit may take to say that it is there.
const PROBE_MS: u32 = 5_000;
/// Targets addressable by a request descriptor.
const MAX_TARGETS: u32 = 256;

/// The adapter's registers. The PCI BAR in production, a device model in
/// the tests.
pub trait Regs: Send + Sync {
    fn read32(&self, off: u64) -> u32;
    fn write32(&self, off: u64, val: u32);
    /// Keep what a power loss takes from the device besides its registers:
    /// its bus configuration.
    fn save(&self) {}
    fn restore(&self) {}
}

/// How completions announce themselves.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum IrqMode {
    /// No vector: waiters poll.
    Polled = 0,
    /// MSI or MSI-X: exclusive, edge triggered.
    Message = 1,
    /// INTx: shared, level triggered, acknowledged at the device.
    Line = 2,
}

/// Whether commands are accepted.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Gate {
    Open,
    /// Suspended: queued submitters wait for the resume.
    Suspended,
    /// Shut down for good.
    Closed,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum SlotState {
    Free,
    InFlight,
    Done(ScsiResult),
}

struct Slot {
    state: SlotState,
    /// The submitter is gone; whoever finds the slot done frees it.
    abandoned: bool,
    /// The driver aborted or reset it because its deadline passed.
    timed_out: bool,
    target: u32,
    data_len: u64,
    rw: bool,
    deadline_ns: u64,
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
            data_len: 0,
            rw: false,
            deadline_ns: u64::MAX,
            payload: None,
            waker: None,
        }
    }
}

struct Hw {
    gate: Gate,
    slots: Vec<Slot>,
    free: Vec<u16>,
    /// Submitters waiting for a slot. All are woken whenever one frees up:
    /// waking a single one would lose the slot if its future was dropped.
    waiters: Vec<Waker>,
}

impl Hw {
    /// Wake every waiter, leaving the wakers for process context to drop.
    fn wake_waiters(&self) {
        for w in &self.waiters {
            w.wake_by_ref();
        }
    }
    fn in_flight(&self) -> usize {
        self.slots
            .iter()
            .filter(|s| s.state == SlotState::InFlight)
            .count()
    }
}

/// Exclusive use of the error recovery ([`Adapter::recovery`]).
struct Recovery<'a> {
    _gate: ReqGate<'a>,
    _cpu: KeepCpu,
}

/// Why a command was not posted.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Refused {
    /// Every slot is taken; the waker, if any, is registered.
    Full,
    /// Suspended; the waker, if any, is registered.
    Suspended,
    /// Shut down, or a request the hardware cannot express.
    Never,
}

/// A disk published from this adapter.
#[derive(Clone, Debug)]
struct Published {
    disk: Arc<ScsiDisk>,
    name: &'static str,
}

/// One PVSCSI adapter. Never freed once probed: its interrupt handler holds
/// a leaked reference.
pub struct Adapter {
    regs: Box<dyn Regs>,
    dma: DmaDevice,
    state: DmaBuffer,
    req_ring: DmaBuffer,
    cmp_ring: DmaBuffer,
    msg_ring: Option<DmaBuffer>,
    /// SG tables, two per page: a table must not cross one.
    sg: Vec<DmaBuffer>,
    sense: DmaBuffer,
    ring_pages: usize,
    max_targets: u32,
    hw: IrqSafeSpinLock<Hw>,
    irq_mode: AtomicU8,
    req_threshold: AtomicBool,
    /// Serialises error recovery.
    recovery: AtomicBool,
    recovery_step_ms: AtomicU64,
    drain_ms: AtomicU64,
    /// Targets whose parameters a unit attention reported changed.
    stale: [AtomicU64; (MAX_TARGETS / 64) as usize],
    /// The target population may have changed: scan again.
    rescan: AtomicBool,
    disks: IrqSafeSpinLock<Vec<Published>>,
    /// Units that are no disks, by target.
    others: IrqSafeSpinLock<Vec<(u32, TcbArc<ScsiDevice>)>>,
    attachment: Option<Attachment>,
}

impl core::fmt::Debug for Adapter {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Adapter")
            .field("depth", &self.depth())
            .field("max_targets", &self.max_targets)
            .field("attachment", &self.attachment)
            .finish_non_exhaustive()
    }
}

static ADAPTERS: IrqSafeSpinLock<Vec<Arc<Adapter>>> = IrqSafeSpinLock::new(Vec::new());

/// Every probed adapter, in probe order.
pub fn adapters() -> Vec<Arc<Adapter>> {
    ADAPTERS.lock().clone()
}

/// Write `words` as `cmd`'s descriptor. The register pair is one sequential
/// port: callers hold the hw lock (or own the adapter during bring-up).
fn write_cmd(regs: &dyn Regs, cmd: u32, words: &[u32]) {
    regs.write32(ring::REG_COMMAND, cmd);
    for &w in words {
        regs.write32(ring::REG_COMMAND_DATA, w);
    }
}

/// Whether the device knows `cmd`: starting an unknown one reads back -1.
fn supports_cmd(regs: &dyn Regs, cmd: u32) -> bool {
    regs.write32(ring::REG_COMMAND, cmd);
    regs.read32(ring::REG_COMMAND_STATUS) != u32::MAX
}

/// Ask the device how many targets it serves (`pvscsi_get_max_targets`);
/// 16 when it does not say.
fn query_max_targets(regs: &dyn Regs, dma: &DmaDevice) -> u32 {
    const DEFAULT: u32 = 16;
    let Ok(page) = narf_io::dma_alloc_coherent(dma, PAGE, DomainId::DRIVER_1) else {
        return DEFAULT;
    };
    // SAFETY: a fresh page, exclusively ours until the command below, which
    // the device performs before the last register write returns.
    unsafe {
        let p = page.cpu_mut_ptr::<u8>();
        // Error values the device overwrites on success.
        core::ptr::write_volatile(
            p.add(ring::CONFIG_HOST_STATUS).cast::<u16>(),
            ring::BTSTAT_INVPARAM,
        );
        core::ptr::write_volatile(p.add(ring::CONFIG_SCSI_STATUS).cast::<u16>(), 2);
        fence(Ordering::SeqCst);
        write_cmd(
            regs,
            ring::CMD_CONFIG,
            &ring::config_controller_words(page.dma_addr().raw()),
        );
        fence(Ordering::SeqCst);
        let host = core::ptr::read_volatile(p.add(ring::CONFIG_HOST_STATUS).cast::<u16>());
        let scsi = core::ptr::read_volatile(p.add(ring::CONFIG_SCSI_STATUS).cast::<u16>());
        if host != ring::BTSTAT_SUCCESS || scsi != 0 {
            return DEFAULT;
        }
        core::ptr::read_volatile(p.add(ring::CONFIG_NUM_PHYS).cast::<u32>()).clamp(1, MAX_TARGETS)
    }
}

impl Adapter {
    /// Reset the device behind `regs` and set up its rings. Interrupts stay
    /// masked until [`Self::enable_irq`].
    pub fn bring_up(
        regs: Box<dyn Regs>,
        dma: DmaDevice,
        attachment: Option<Attachment>,
    ) -> Result<Arc<Self>, IoError> {
        regs.write32(ring::REG_INTR_MASK, 0);
        // A boot loader's driver may have left rings behind.
        write_cmd(&*regs, ring::CMD_ADAPTER_RESET, &[]);
        let max_targets = query_max_targets(&*regs, &dma);
        let ring_pages = if max_targets > 16 {
            ring::MAX_RING_PAGES
        } else {
            ring::DEFAULT_RING_PAGES
        };
        write_cmd(&*regs, ring::CMD_ADAPTER_RESET, &[]);
        let use_msg = supports_cmd(&*regs, ring::CMD_SETUP_MSG_RING);
        let alloc = |len| narf_io::dma_alloc_coherent(&dma, len, DomainId::DRIVER_1);
        let depth = ring_pages * ring::REQS_PER_PAGE;
        let sg = (0..depth.div_ceil(2))
            .map(|_| alloc(PAGE))
            .collect::<Result<Vec<_>, _>>()?;
        let a = Arc::new(Self {
            state: alloc(PAGE)?,
            req_ring: alloc(ring_pages * PAGE)?,
            cmp_ring: alloc(ring_pages * PAGE)?,
            msg_ring: if use_msg {
                Some(alloc(ring::MSG_RING_PAGES * PAGE)?)
            } else {
                None
            },
            sg,
            sense: alloc(depth * SENSE_BYTES)?,
            regs,
            dma,
            ring_pages,
            max_targets,
            hw: IrqSafeSpinLock::new(Hw {
                gate: Gate::Open,
                slots: (0..depth).map(|_| Slot::new()).collect(),
                free: (0..depth as u16).rev().collect(),
                waiters: Vec::with_capacity(8),
            }),
            irq_mode: AtomicU8::new(IrqMode::Polled as u8),
            req_threshold: AtomicBool::new(false),
            recovery: AtomicBool::new(false),
            recovery_step_ms: AtomicU64::new(RECOVERY_STEP_MS),
            drain_ms: AtomicU64::new(DRAIN_MS),
            stale: [const { AtomicU64::new(0) }; (MAX_TARGETS / 64) as usize],
            rescan: AtomicBool::new(false),
            disks: IrqSafeSpinLock::new(Vec::new()),
            others: IrqSafeSpinLock::new(Vec::new()),
            attachment,
        });
        {
            let _hw = a.hw.lock();
            a.setup_rings();
        }
        Ok(a)
    }

    /// Commands the rings hold.
    pub fn depth(&self) -> usize {
        self.ring_pages * ring::REQS_PER_PAGE
    }

    /// Targets the device serves.
    pub fn max_targets(&self) -> u32 {
        self.max_targets
    }

    /// Whether the device announces hot-plug through a message ring.
    pub fn has_msg_ring(&self) -> bool {
        self.msg_ring.is_some()
    }

    /// Commands at the device.
    pub fn in_flight(&self) -> usize {
        self.hw.lock().in_flight()
    }

    /// How many commands [`ScsiHost::submit`] takes at a time.
    pub fn queue_depth(&self) -> usize {
        self.depth() - RESERVED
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

    /// The handler for `mode` is installed: let the device interrupt.
    pub fn enable_irq(&self, mode: IrqMode) {
        self.irq_mode.store(mode as u8, Ordering::Release);
        let _hw = self.hw.lock();
        self.unmask();
    }

    fn unmask(&self) {
        if self.irq_mode() == IrqMode::Polled {
            return;
        }
        let mut bits = ring::INTR_CMPL_MASK;
        if self.msg_ring.is_some() {
            bits |= ring::INTR_MSG_MASK;
        }
        self.regs.write32(ring::REG_INTR_MASK, bits);
    }

    // ── shared memory ─────────────────────────────────────────────

    fn state_word(&self, w: usize) -> u32 {
        // SAFETY: `w` is one of `ring::state`, inside the live state page.
        unsafe { core::ptr::read_volatile(self.state.cpu_ptr::<u32>().add(w)) }
    }

    fn set_state_word(&self, w: usize, v: u32) {
        // SAFETY: as `state_word`; the driver-owned indices are only
        // written under the hw lock.
        unsafe { core::ptr::write_volatile(self.state.cpu_mut_ptr::<u32>().add(w), v) }
    }

    fn completions_pending(&self) -> bool {
        self.state_word(state::CMP_PROD) != self.state_word(state::CMP_CONS)
    }

    fn messages_pending(&self) -> bool {
        self.msg_ring.is_some()
            && self.state_word(state::MSG_PROD) != self.state_word(state::MSG_CONS)
    }

    /// Hand the rings to a freshly reset device and turn request
    /// coalescing on. Hw lock held.
    fn setup_rings(&self) {
        let zero = |b: &DmaBuffer| {
            // SAFETY: the device was reset and uses no ring; the buffer is
            // live and `len` bytes long.
            unsafe { core::ptr::write_bytes(b.cpu_mut_ptr::<u8>(), 0, b.len()) }
        };
        zero(&self.state);
        zero(&self.req_ring);
        zero(&self.cmp_ring);
        fence(Ordering::SeqCst);
        write_cmd(
            &*self.regs,
            ring::CMD_SETUP_RINGS,
            &ring::setup_rings_words(
                self.state.dma_addr().raw(),
                self.req_ring.dma_addr().raw(),
                self.cmp_ring.dma_addr().raw(),
                self.ring_pages,
            ),
        );
        if let Some(m) = &self.msg_ring {
            zero(m);
            fence(Ordering::SeqCst);
            write_cmd(
                &*self.regs,
                ring::CMD_SETUP_MSG_RING,
                &ring::setup_msg_ring_words(m.dma_addr().raw(), ring::MSG_RING_PAGES),
            );
        }
        let threshold = supports_cmd(&*self.regs, ring::CMD_SETUP_REQCALLTHRESHOLD) && {
            write_cmd(&*self.regs, ring::CMD_SETUP_REQCALLTHRESHOLD, &[1]);
            self.regs.read32(ring::REG_COMMAND_STATUS) != 0
        };
        self.req_threshold.store(threshold, Ordering::Relaxed);
    }

    // ── submission ────────────────────────────────────────────────

    /// Queue `c`. `pm`: the suspend path's own commands, which pass a
    /// suspended gate.
    fn post(&self, c: &ScsiCmd, waker: Option<&Waker>, pm: bool) -> Result<u16, Refused> {
        if c.segs.len() > ring::MAX_SG || c.target >= MAX_TARGETS {
            return Err(Refused::Never);
        }
        self.sweep();
        let reserved = if waker.is_some() { RESERVED } else { 0 };
        let slot = {
            let mut hw = self.hw.lock();
            let refused = match hw.gate {
                Gate::Closed => return Err(Refused::Never),
                Gate::Suspended if !pm => Some(Refused::Suspended),
                _ if hw.free.len() <= reserved => Some(Refused::Full),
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
            let now = narf_time::monotonic_ns();
            hw.slots[usize::from(slot)] = Slot {
                state: SlotState::InFlight,
                abandoned: false,
                timed_out: false,
                target: c.target,
                data_len: c.data_len(),
                rw: c.is_rw(),
                deadline_ns: now.saturating_add(c.timeout_ms.saturating_mul(1_000_000)),
                payload: c.payload.clone(),
                waker: waker.cloned(),
            };
            self.write_request(slot, c);
            slot
        };
        self.kick(c.cdb[0]);
        Ok(slot)
    }

    /// Fill the request-ring entry at the producer index. One slot per
    /// entry, so a slot in hand means there is room. Hw lock held.
    fn write_request(&self, slot: u16, c: &ScsiCmd) {
        let s = usize::from(slot);
        let (data, is_sg) = match &c.segs[..] {
            [] => (0, false),
            [one] => (one.dma, false),
            many => {
                let page = &self.sg[s / 2];
                let base = (s % 2) * ring::MAX_SG * ring::SG_ELEM_BYTES;
                for (i, seg) in many.iter().enumerate() {
                    let e = ring::encode_sg(seg.dma, seg.len);
                    // SAFETY: at most MAX_SG elements in this slot's half
                    // of the page; the slot is ours.
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            e.as_ptr(),
                            page.cpu_mut_ptr::<u8>().add(base + i * e.len()),
                            e.len(),
                        );
                    }
                }
                (page.dma_addr_at(base as u64).raw(), true)
            }
        };
        let sense_off = s * SENSE_BYTES;
        let d = ring::encode_req(
            c,
            u64::from(slot) + 1,
            data,
            is_sg,
            (
                self.sense.dma_addr_at(sense_off as u64).raw(),
                SENSE_BYTES as u32,
            ),
            narf_lib::percpu::current_cpu() as u16,
        );
        let prod = self.state_word(state::REQ_PROD);
        let at = prod as usize % self.depth();
        // SAFETY: the sense area and the ring entry lie inside their live
        // buffers and belong to this slot; the device reads the entry only
        // after the producer index moves.
        unsafe {
            core::ptr::write_bytes(
                self.sense.cpu_mut_ptr::<u8>().add(sense_off),
                0,
                SENSE_BYTES,
            );
            core::ptr::copy_nonoverlapping(
                d.as_ptr(),
                self.req_ring
                    .cpu_mut_ptr::<u8>()
                    .add(at * ring::REQ_DESC_BYTES),
                d.len(),
            );
        }
        fence(Ordering::Release);
        self.set_state_word(state::REQ_PROD, prod.wrapping_add(1));
    }

    /// Tell the device about new requests (`pvscsi_kick_io`).
    fn kick(&self, op: u8) {
        // The producer index must be visible before the consumer index and
        // threshold are read, or both sides could decide to wait.
        fence(Ordering::SeqCst);
        if !is_rw(op) {
            self.regs.write32(ring::REG_KICK_NON_RW_IO, 0);
            return;
        }
        let queued = self
            .state_word(state::REQ_PROD)
            .wrapping_sub(self.state_word(state::REQ_CONS));
        if !self.req_threshold.load(Ordering::Relaxed)
            || queued >= self.state_word(state::REQ_CALL_THRESHOLD)
        {
            self.regs.write32(ring::REG_KICK_RW_IO, 0);
        }
    }

    // ── completion ────────────────────────────────────────────────

    /// Consume every posted completion. Any context.
    pub fn process_completions(&self) {
        let hw = &mut *self.hw.lock();
        self.process_locked(hw);
    }

    fn process_locked(&self, hw: &mut Hw) {
        // Bounded by what can be outstanding, whatever the index says.
        for _ in 0..self.depth() {
            let cons = self.state_word(state::CMP_CONS);
            if cons == self.state_word(state::CMP_PROD) {
                return;
            }
            fence(Ordering::Acquire);
            // The completion ring has room for four entries per request
            // entry; the device picks how many it uses.
            let log2 = self.state_word(state::CMP_LOG2);
            let cap = self.ring_pages * PAGE / ring::CMP_DESC_BYTES;
            let entries = 1usize.checked_shl(log2).unwrap_or(cap).min(cap);
            let at = cons as usize % entries;
            let mut d = [0u8; ring::CMP_DESC_BYTES];
            // SAFETY: `at < cap` entries, inside the live ring.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    self.cmp_ring.cpu_ptr::<u8>().add(at * ring::CMP_DESC_BYTES),
                    d.as_mut_ptr(),
                    d.len(),
                );
            }
            fence(Ordering::SeqCst);
            self.set_state_word(state::CMP_CONS, cons.wrapping_add(1));
            self.complete(hw, &ring::decode_cmp(&d));
        }
    }

    fn complete(&self, hw: &mut Hw, e: &Completion) {
        let Some(slot) = e
            .context
            .checked_sub(1)
            .and_then(|s| usize::try_from(s).ok())
            .filter(|&s| s < hw.slots.len())
        else {
            return;
        };
        let mut sense = [0u8; SENSE_BYTES];
        // SAFETY: the slot's sense area; the device is done with it.
        unsafe {
            core::ptr::copy_nonoverlapping(
                self.sense.cpu_ptr::<u8>().add(slot * SENSE_BYTES),
                sense.as_mut_ptr(),
                SENSE_BYTES,
            );
        }
        let s = &mut hw.slots[slot];
        if s.state != SlotState::InFlight {
            return;
        }
        let mut r = ring::result_of(e, s.data_len, s.rw, &sense);
        // A command that beat its abort completed normally. Anything else
        // is the abort speaking.
        if s.timed_out && r.host != HostStatus::Ok {
            r = ScsiResult::host(HostStatus::TimedOut);
        }
        Self::finish(hw, slot, r);
    }

    fn finish(hw: &mut Hw, slot: usize, r: ScsiResult) {
        let s = &mut hw.slots[slot];
        s.state = SlotState::Done(r);
        s.deadline_ns = u64::MAX;
        if let Some(w) = &s.waker {
            w.wake_by_ref();
        }
        if s.abandoned {
            // Its owner is gone; a waiter sweeps it up.
            hw.wake_waiters();
        }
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
    fn sweep(&self) {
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

    /// The submitter of `slot` is gone: abort the command, and leave the
    /// slot to [`Self::sweep`] unless it is already done.
    fn abandon(&self, slot: u16) {
        let waker = {
            let mut hw = self.hw.lock();
            let s = &mut hw.slots[usize::from(slot)];
            let waker = s.waker.take();
            s.abandoned = true;
            if s.state == SlotState::InFlight {
                let target = s.target;
                self.abort_locked(slot, target);
            }
            waker
        };
        drop(waker);
        self.sweep();
    }

    fn abort_locked(&self, slot: u16, target: u32) {
        write_cmd(
            &*self.regs,
            ring::CMD_ABORT_CMD,
            &ring::abort_words(u64::from(slot) + 1, target),
        );
    }

    // ── error recovery ────────────────────────────────────────────

    /// Wait up to `ms` until `slot` is out of the state that `waiting` names.
    fn wait_while(&self, slot: u16, ms: u64, waiting: impl Fn(&Slot) -> bool) -> bool {
        narf_scheduler::responsive_spin_until(
            || {
                if self.completions_pending() {
                    self.process_completions();
                }
                !waiting(&self.hw.lock().slots[usize::from(slot)])
            },
            narf_time::Deadline::after_ms(ms),
        )
    }

    /// Wait up to `ms` for the caller's own `slot` to complete.
    fn wait_done(&self, slot: u16, ms: u64) -> bool {
        self.wait_while(slot, ms, |s| s.state == SlotState::InFlight)
    }

    /// The right to recover commands.
    fn recovery(&self) -> Recovery<'_> {
        loop {
            let cpu = KeepCpu::new();
            if let Some(gate) = ReqGate::try_acquire(&self.recovery) {
                return Recovery {
                    _gate: gate,
                    _cpu: cpu,
                };
            }
            drop(cpu);
            if !give_way() {
                let _ = narf_scheduler::responsive_spin_until(
                    || !self.recovery.load(Ordering::Acquire),
                    narf_time::Deadline::after_ms(1),
                );
            }
        }
    }

    /// End the command in `slot` if it is overdue, by the mildest means that
    /// works. Process context, no lock held.
    fn recover(&self, slot: u16) {
        let _g = self.recovery();
        // Several overdue commands may queue here; an earlier recovery may
        // have ended this one, even reused its slot.
        self.process_completions();
        let target = {
            let mut hw = self.hw.lock();
            let s = &mut hw.slots[usize::from(slot)];
            if s.state != SlotState::InFlight || s.deadline_ns > narf_time::monotonic_ns() {
                return;
            }
            s.timed_out = true;
            let target = s.target;
            self.abort_locked(slot, target);
            target
        };
        let _ = writeln!(
            narf_console::Writer,
            "  pvscsi: command timed out on target {target}, aborting"
        );
        let step = self.recovery_step_ms.load(Ordering::Relaxed);
        // The mark goes with the command: another may get the slot meanwhile.
        let ended = || {
            self.wait_while(slot, step, |s| {
                s.state == SlotState::InFlight && s.timed_out
            })
        };
        if ended() {
            return;
        }
        self.reset_step(ring::CMD_RESET_DEVICE, &ring::reset_device_words(target));
        if ended() {
            return;
        }
        self.reset_step(ring::CMD_RESET_BUS, &[]);
        if ended() {
            return;
        }
        let _ = writeln!(narf_console::Writer, "  pvscsi: resetting the adapter");
        self.host_reset();
    }

    /// Flush queued requests to the device, then reset part of it, with new
    /// submissions held off so none slips in between.
    fn reset_step(&self, cmd: u32, words: &[u32]) {
        let hw = &mut *self.hw.lock();
        self.regs.write32(ring::REG_KICK_NON_RW_IO, 0);
        write_cmd(&*self.regs, cmd, words);
        self.process_locked(hw);
    }

    /// Reset what `scope` says, as `pvscsi_device_reset`, `pvscsi_bus_reset`
    /// and `pvscsi_host_reset` do for `SG_SCSI_RESET`. What is in flight there
    /// ends with a reset status, and whoever sent it tries again.
    fn reset(&self, target: u32, scope: ResetScope) -> bool {
        let _g = self.recovery();
        if self.hw.lock().gate != Gate::Open {
            return false;
        }
        match scope {
            ResetScope::Device | ResetScope::Target => {
                self.reset_step(ring::CMD_RESET_DEVICE, &ring::reset_device_words(target));
            }
            ResetScope::Bus => self.reset_step(ring::CMD_RESET_BUS, &[]),
            ResetScope::Host => self.host_reset(),
        }
        true
    }

    /// Reset the adapter: every command in flight ends with `Reset`, and
    /// the rings start over (`pvscsi_host_reset`).
    pub fn host_reset(&self) {
        let hw = &mut *self.hw.lock();
        if hw.gate == Gate::Closed {
            // It must not start again.
            return;
        }
        self.stop_locked(hw);
        self.setup_rings();
        self.unmask();
        // Messages queued in the old ring are lost.
        self.rescan.store(true, Ordering::Release);
        WORK.kick();
    }

    /// Reset the device and end everything in flight. Completions are taken
    /// after the reset: the device posts none past it, so the ring is final.
    fn stop_locked(&self, hw: &mut Hw) {
        self.regs.write32(ring::REG_KICK_NON_RW_IO, 0);
        write_cmd(&*self.regs, ring::CMD_ADAPTER_RESET, &[]);
        self.process_locked(hw);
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
    }

    /// Recover every command past its deadline.
    fn recover_overdue(&self) {
        let now = narf_time::monotonic_ns();
        loop {
            let overdue = {
                let hw = self.hw.lock();
                hw.slots
                    .iter()
                    .position(|s| s.state == SlotState::InFlight && s.deadline_ns <= now)
            };
            match overdue {
                Some(slot) => self.recover(slot as u16),
                None => return,
            }
        }
    }

    // ── synchronous execution ─────────────────────────────────────

    fn execute_inner(&self, c: &ScsiCmd, pm: bool) -> ScsiResult {
        let slot = loop {
            match self.post(c, None, pm) {
                Ok(slot) => break slot,
                Err(Refused::Full) => {
                    let _ = narf_scheduler::responsive_spin_until(
                        || {
                            if self.completions_pending() {
                                self.process_completions();
                            }
                            self.sweep();
                            self.free_slots() != 0
                        },
                        narf_time::Deadline::after_ms(POLL_SLICE_MS),
                    );
                    self.recover_overdue();
                }
                Err(Refused::Suspended | Refused::Never) => {
                    return ScsiResult::host(HostStatus::Offline);
                }
            }
        };
        let mut ms = c.timeout_ms;
        loop {
            if !self.wait_done(slot, ms) {
                self.recover(slot);
            }
            if let Some(r) = self.take(slot) {
                return r;
            }
            // By the clock that `recover` reads, it is not overdue yet.
            ms = 1;
        }
    }

    /// Perform `c` through the queue and let other tasks run meanwhile.
    fn execute_yielding(self: &Arc<Self>, c: &ScsiCmd) -> ScsiResult {
        let mut f = core::pin::pin!(Submit {
            adapter: Arc::clone(self),
            cmd: c.clone(),
            slot: None,
            slice: None,
        });
        let mut cx = Context::from_waker(Waker::noop());
        let mut look = narf_time::Deadline::after_ms(POLL_SLICE_MS);
        loop {
            if let Poll::Ready(r) = f.as_mut().poll(&mut cx) {
                return r;
            }
            if look.expired() {
                // The monitor sees to that too, unless it is the caller.
                self.recover_overdue();
                look = narf_time::Deadline::after_ms(POLL_SLICE_MS);
            }
            if !give_way() {
                let _ = narf_scheduler::responsive_spin_until(
                    || self.completions_pending(),
                    narf_time::Deadline::after_ms(1),
                );
            }
        }
    }

    // ── targets ───────────────────────────────────────────────────

    fn host(self: &Arc<Self>) -> Arc<dyn ScsiHost> {
        Arc::new(Host(Arc::clone(self)))
    }

    fn published(&self, target: u32, lun: u8) -> Option<Published> {
        self.disks
            .lock()
            .iter()
            .find(|p| p.disk.target() == target && p.disk.lun() == lun)
            .cloned()
    }

    /// Attach and publish the disk at `target`:`lun` unless it already is.
    fn add_target(self: &Arc<Self>, target: u32, lun: u8) {
        if self.published(target, lun).is_some() || self.other(target, lun).is_some() {
            return;
        }
        let Some(at) = &self.attachment else {
            return;
        };
        match ScsiDisk::attach(self.host(), target, lun) {
            Ok(disk) => {
                let name = scsi_disk::publish(&disk, at);
                let _ = writeln!(
                    narf_console::Writer,
                    "  pvscsi: {name}: {} {} at target {target}",
                    disk.vendor(),
                    disk.model()
                );
                self.disks.lock().push(Published { disk, name });
            }
            Err(AttachError::NoDevice) => {}
            Err(AttachError::NotADisk(inquiry)) => {
                let _ = writeln!(
                    narf_console::Writer,
                    "  pvscsi: target {target}: peripheral type {:#x}, for SG_IO only",
                    inquiry[0] & 0x1F
                );
                let unit = scsi_unit::publish_other(self.host(), target, lun, &inquiry, at);
                self.others.lock().push((target, unit));
            }
            Err(e) => {
                let _ = writeln!(narf_console::Writer, "  pvscsi: target {target}: {e:?}");
            }
        }
    }

    /// The unit at `target`:`lun` that is no disk.
    fn other(&self, target: u32, lun: u8) -> Option<TcbArc<ScsiDevice>> {
        self.others
            .lock()
            .iter()
            .find(|(t, d)| *t == target && d.info().lun == u64::from(lun))
            .map(|(_, d)| TcbArc::clone(d))
    }

    fn remove_target(&self, target: u32, lun: u8) {
        if let Some(d) = self.other(target, lun) {
            scsi_device::remove(&d);
            self.others.lock().retain(|(_, o)| !TcbArc::ptr_eq(o, &d));
        }
        let gone = {
            let mut g = self.disks.lock();
            g.iter()
                .position(|p| p.disk.target() == target && p.disk.lun() == lun)
                .map(|i| g.swap_remove(i))
        };
        if let Some(p) = gone {
            p.disk.mark_gone();
            scsi_disk::unpublish(p.name);
            let _ = writeln!(narf_console::Writer, "  pvscsi: {} removed", p.name);
        }
    }

    /// Bring the published disks in line with what answers. The adapter
    /// serves LUN 0 of each target (Linux `max_lun = 1`).
    pub fn scan(self: &Arc<Self>) {
        for target in 0..self.max_targets {
            if let Some(d) = self.other(target, 0) {
                let r = d.execute(&test_unit_ready(), ScsiData::None, PROBE_MS);
                if r.host != host_status::DID_NO_CONNECT {
                    continue;
                }
                self.remove_target(target, 0);
            }
            match self.published(target, 0) {
                Some(p) => {
                    if p.disk.probe_presence().is_err() {
                        self.remove_target(target, 0);
                    } else {
                        let _ = p.disk.revalidate();
                    }
                }
                None => self.add_target(target, 0),
            }
        }
    }

    /// Consume the message ring. Only the monitor (and probe, before the
    /// monitor runs) calls this: the consumer index has one writer.
    fn process_messages(self: &Arc<Self>) {
        while let Some(message) = self.next_message() {
            match message {
                ring::Message::Added { target, lun } => self.add_target(target, lun),
                ring::Message::Removed { target, lun } => self.remove_target(target, lun),
                ring::Message::Unknown(_) => {}
            }
        }
    }

    /// Take one message off the ring. Under the hw lock: a reset starts the
    /// ring over, and an index written behind its back would never meet the
    /// device's again.
    fn next_message(&self) -> Option<ring::Message> {
        let m = self.msg_ring.as_ref()?;
        let _hw = self.hw.lock();
        if !self.messages_pending() {
            return None;
        }
        fence(Ordering::Acquire);
        let cap = m.len() / ring::MSG_DESC_BYTES;
        let cons = self.state_word(state::MSG_CONS);
        let entries = 1usize
            .checked_shl(self.state_word(state::MSG_LOG2))
            .unwrap_or(cap)
            .min(cap);
        let mut d = [0u8; ring::MSG_DESC_BYTES];
        // SAFETY: the index is below the ring's capacity.
        unsafe {
            core::ptr::copy_nonoverlapping(
                m.cpu_ptr::<u8>()
                    .add(cons as usize % entries * ring::MSG_DESC_BYTES),
                d.as_mut_ptr(),
                d.len(),
            );
        }
        fence(Ordering::SeqCst);
        self.set_state_word(state::MSG_CONS, cons.wrapping_add(1));
        Some(ring::decode_msg(&d))
    }

    /// One round of the monitor: overdue commands, abandoned slots,
    /// hot-plug, changed units.
    fn service(self: &Arc<Self>) {
        if self.hw.lock().gate != Gate::Open {
            return;
        }
        if self.completions_pending() {
            self.process_completions();
        }
        self.recover_overdue();
        self.sweep();
        self.process_messages();
        if self.rescan.swap(false, Ordering::AcqRel) {
            self.scan();
        }
        for (i, word) in self.stale.iter().enumerate() {
            let mut bits = word.swap(0, Ordering::AcqRel);
            while bits != 0 {
                let target = i as u32 * 64 + bits.trailing_zeros();
                bits &= bits - 1;
                if let Some(p) = self.published(target, 0) {
                    let _ = p.disk.revalidate();
                }
            }
        }
    }

    // ── power management ──────────────────────────────────────────

    /// Stop taking commands, finish those in flight, drain every disk's
    /// write cache and reset the device. `Err`: a cache could not be
    /// drained; the adapter runs on.
    fn quiesce(&self, to: Gate) -> Result<(), ()> {
        self.hw.lock().gate = Gate::Suspended;
        let mut drained = narf_scheduler::responsive_spin_until(
            || {
                if self.completions_pending() {
                    self.process_completions();
                }
                self.in_flight() == 0
            },
            narf_time::Deadline::after_ms(self.drain_ms.load(Ordering::Relaxed)),
        );
        if !drained && to == Gate::Closed {
            // There is no later. What is still under way, a user's command
            // most likely, matters less than the caches.
            self.host_reset();
            drained = self.in_flight() == 0;
        }
        let disks = self.disks.lock().clone();
        let flushed = drained
            && disks.iter().all(|p| {
                p.disk
                    .drain_cache_via(&mut |c| self.execute_inner(c, true))
                    .is_ok()
            });
        if !flushed && to == Gate::Suspended {
            self.reopen();
            return Err(());
        }
        {
            let hw = &mut *self.hw.lock();
            hw.gate = to;
            self.regs.write32(ring::REG_INTR_MASK, 0);
            self.stop_locked(hw);
            if to == Gate::Closed {
                hw.wake_waiters();
            }
        }
        if to == Gate::Suspended {
            self.regs.save();
        }
        if flushed {
            Ok(())
        } else {
            Err(())
        }
    }

    fn reopen(&self) {
        let mut hw = self.hw.lock();
        hw.gate = Gate::Open;
        hw.wake_waiters();
    }

    fn resume(&self) {
        self.regs.restore();
        {
            let hw = &mut *self.hw.lock();
            // The device lost its state; whatever it holds now is not ours.
            self.stop_locked(hw);
            self.setup_rings();
            self.unmask();
        }
        self.reopen();
        // Disks may have come, gone or changed while nobody listened.
        self.rescan.store(true, Ordering::Release);
        WORK.kick();
    }
}

fn suspend_all() -> Result<(), narf_power::device_pm::DeviceSuspendError> {
    let all = adapters();
    for (i, a) in all.iter().enumerate().rev() {
        if a.quiesce(Gate::Suspended).is_err() {
            // The fan-out does not resume a driver that failed.
            for done in &all[i + 1..] {
                done.resume();
            }
            return Err(narf_power::device_pm::DeviceSuspendError::Busy);
        }
    }
    Ok(())
}

fn resume_all() -> Result<(), narf_power::device_pm::DeviceSuspendError> {
    for a in adapters() {
        a.resume();
    }
    Ok(())
}

fn shutdown_all() {
    for a in adapters().iter().rev() {
        let _ = a.quiesce(Gate::Closed);
    }
}

/// Add a brought-up adapter and hook it into power management. Call before
/// its first scan.
pub(crate) fn install(a: &Arc<Adapter>) {
    ADAPTERS.lock().push(Arc::clone(a));
    narf_power::device_pm::register_device_pm("pvscsi", suspend_all, resume_all);
    narf_power::system::register_shutdown_hook("pvscsi", shutdown_all);
}

/// Whether an adapter at `pci` is installed.
pub(crate) fn installed(pci: narf_bus::PcieAddr) -> bool {
    ADAPTERS
        .lock()
        .iter()
        .any(|a| a.attachment.as_ref().is_some_and(|at| at.pci == pci))
}

/// The interrupt handler; `cookie` is a leaked `Arc<Adapter>`.
pub(crate) fn isr(cookie: u64) -> narf_interrupts::IrqStatus {
    // SAFETY: the reference was leaked for this handler at installation.
    let a = unsafe { &*(cookie as *const Adapter) };
    if a.irq_mode() != IrqMode::Message {
        // The line is shared: claim only our own interrupt, and drop it.
        let s = a.regs.read32(ring::REG_INTR_STATUS);
        if s & ring::INTR_ALL_SUPPORTED == 0 {
            return narf_interrupts::IrqStatus::None;
        }
        a.regs.write32(ring::REG_INTR_STATUS, s);
    }
    a.process_completions();
    if a.messages_pending() {
        WORK.kick();
    }
    narf_interrupts::IrqStatus::Handled
}

// ── the disk layer's view ─────────────────────────────────────────

/// An adapter as a [`ScsiHost`].
#[derive(Debug)]
pub struct Host(pub Arc<Adapter>);

impl ScsiHost for Host {
    fn limits(&self) -> HostLimits {
        HostLimits {
            max_segments: ring::MAX_SG as u32,
            max_segment_bytes: 0xFFFF * 512,
            // Linux `max_sectors = 0xffff`.
            max_transfer_bytes: 0xFFFF * 512,
            dma_alignment: 1,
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
        Box::pin(Submit {
            adapter: Arc::clone(&self.0),
            cmd,
            slot: None,
            slice: None,
        })
    }
    fn execute(&self, cmd: &ScsiCmd) -> ScsiResult {
        self.0.execute_inner(cmd, false)
    }
    fn execute_long(&self, cmd: &ScsiCmd) -> ScsiResult {
        self.0.execute_yielding(cmd)
    }
    fn reset(&self, target: u32, scope: ResetScope) -> bool {
        self.0.reset(target, scope)
    }
    fn unit_changed(&self, target: u32, change: UnitChange) {
        match change {
            UnitChange::Parameters => {
                if let Some(w) = self.0.stale.get(target as usize / 64) {
                    w.fetch_or(1 << (target % 64), Ordering::AcqRel);
                }
            }
            UnitChange::Luns => self.0.rescan.store(true, Ordering::Release),
            // The disk layer polls removable media itself.
            UnitChange::Medium => return,
        }
        WORK.kick();
    }
}

/// One queued command, from waiting for a slot to its outcome.
struct Submit {
    adapter: Arc<Adapter>,
    cmd: ScsiCmd,
    slot: Option<u16>,
    slice: Option<narf_time::SleepUntil>,
}

impl Future for Submit {
    type Output = ScsiResult;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<ScsiResult> {
        let this = &mut *self;
        let a = &this.adapter;
        let slot = match this.slot {
            Some(s) => {
                if a.completions_pending() {
                    a.process_completions();
                }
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
            None => match a.post(&this.cmd, Some(cx.waker()), false) {
                Ok(s) => {
                    this.slot = Some(s);
                    s
                }
                Err(Refused::Never) => {
                    return Poll::Ready(ScsiResult::host(HostStatus::Offline));
                }
                Err(Refused::Full | Refused::Suspended) => return Poll::Pending,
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
            a.process_completions();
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

// ── the monitor ───────────────────────────────────────────────────

/// Wakes the monitor before its period is up.
struct Work {
    kicked: AtomicBool,
    waker: IrqSafeSpinLock<Option<Waker>>,
}

static WORK: Work = Work {
    kicked: AtomicBool::new(false),
    waker: IrqSafeSpinLock::new(None),
};

impl Work {
    fn kick(&self) {
        self.kicked.store(true, Ordering::Release);
        if let Some(w) = self.waker.lock().as_ref() {
            w.wake_by_ref();
        }
    }
}

struct WorkOrPeriod(narf_time::SleepUntil);

impl Future for WorkOrPeriod {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let old = WORK.waker.lock().replace(cx.waker().clone());
        drop(old);
        if WORK.kicked.swap(false, Ordering::AcqRel) {
            return Poll::Ready(());
        }
        Pin::new(&mut self.0).poll(cx)
    }
}

/// Start the task that recovers overdue queued commands and follows
/// hot-plug on every adapter. Once, from a `Stage::Late` initcall.
pub fn spawn_monitor_task() {
    narf_scheduler::spawn_stackful(async {
        loop {
            WorkOrPeriod(narf_time::sleep_until(narf_time::Deadline::after_ms(
                MONITOR_PERIOD_MS,
            )))
            .await;
            for a in adapters() {
                a.service();
            }
        }
    });
}

#[cfg(feature = "kernel-test")]
impl Adapter {
    /// One monitor round, for tests that own the adapter.
    pub fn __service_for_test(self: &Arc<Self>) {
        self.service();
    }
    pub fn __set_recovery_step_for_test(&self, ms: u64) {
        self.recovery_step_ms.store(ms, Ordering::Relaxed);
    }
    /// Take in a disk that [`Self::scan`] did not find.
    pub fn __adopt_for_test(&self, disk: Arc<ScsiDisk>) {
        self.disks.lock().push(Published {
            disk,
            name: "model",
        });
    }
    pub fn __shutdown_for_test(&self, drain_ms: u64) -> bool {
        self.drain_ms.store(drain_ms, Ordering::Relaxed);
        self.quiesce(Gate::Closed).is_ok()
    }
    pub fn __suspend_for_test(&self) -> bool {
        self.quiesce(Gate::Suspended).is_ok()
    }
    pub fn __resume_for_test(&self) {
        self.resume();
    }
}
