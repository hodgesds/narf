// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2013,2016-2019 Advanced Micro Devices, Inc.
// Linux sources for portions of this file:
// - include/linux/ccp.h (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/include/linux/ccp.h
//   Original authors: Tom Lendacky, Gary R Hook (Advanced Micro Devices, Inc.)
// - drivers/crypto/ccp/ccp-dev.h (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/crypto/ccp/ccp-dev.h
//   Original authors: Tom Lendacky, Gary R Hook (Advanced Micro Devices, Inc.)
// - drivers/crypto/ccp/ccp-dev.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/crypto/ccp/ccp-dev.c
//   Original authors: Tom Lendacky, Gary R Hook (Advanced Micro Devices, Inc.)
// - drivers/crypto/ccp/ccp-dev-v5.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/crypto/ccp/ccp-dev-v5.c
//   Original authors: Gary R Hook (Advanced Micro Devices, Inc.)
// - drivers/crypto/ccp/ccp-dmaengine.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/crypto/ccp/ccp-dmaengine.c
//   Original authors: Gary R Hook (Advanced Micro Devices, Inc.)
// - drivers/crypto/ccp/sp-pci.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/crypto/ccp/sp-pci.c
//   Original authors: Tom Lendacky, Gary R Hook (Advanced Micro Devices, Inc.)
// - drivers/crypto/ccp/sp-dev.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/crypto/ccp/sp-dev.c
//   Original authors: Tom Lendacky, Gary R Hook, Brijesh Singh (Advanced Micro Devices, Inc.)
// Linux kernel credits: see LICENSES.md#linux-kernel-credits.
// Modified for NARF. Attribution updated 2026-12-15.
// Modified 2026-12-26: requester-scoped DMA and CPU/device address separation.

//! AMD CCP v5 bound as a device: queue bring-up, the per-device
//! request queue, interrupt-driven command completion, and the
//! consumers that make the engine useful — the crypto API
//! ([`register_algs`], flows in [`crate::ccp_ops`], glue in
//! [`crate::ccp_crypto`]), the DMA engine ([`register_dma`]) and the
//! PCI probe ([`register_pci_driver`]).
//!
//! The register layout and descriptor encoding live in
//! [`crate::amd_ccp`]; this module follows Linux's v5 driver for what
//! to put in them:
//!
//! - bring-up is `ccp5_config` / `ccp5other_config` + `ccp5_init`
//!   (`drivers/crypto/ccp/ccp-dev-v5.c`): queue mask, LSB (local
//!   storage block) private → public mask copy, one private LSB
//!   region per command queue, ring base in `TAIL_LO` / `HEAD_LO`
//!   with the high address bits and the ring size in the queue
//!   control word, completion and error interrupts enabled;
//! - commands are `ccp5_do_cmd`: write the descriptor at the ring
//!   index with `IOC` set, move the tail, set `Q_RUN`, wait for the
//!   queue's interrupt, and on error move the head to the tail to
//!   flush;
//! - the interrupt is `ccp5_irq_handler` / `ccp5_irq_bh`: for every
//!   queue, latch `INT_STATUS` (and `Q_STATUS` on error), write the
//!   status back to clear it and wake the waiter; the vector comes
//!   from `sp_get_irqs` (`sp-pci.c`): MSI-X (entry 1 when the
//!   function has two, else entry 0, shared with the PSP), else MSI.
//!   `sp-pci.c` never falls back to INTx and neither does this
//!   driver: without a message-signalled vector the waiter polls the
//!   same status registers instead;
//! - requests are `ccp_enqueue_cmd` / `ccp_dequeue_cmd`
//!   (`ccp-dev.c`): at most [`MAX_CMD_QLEN`] requests wait for a
//!   command queue, further ones wait in a backlog when they may
//!   (`CCP_CMD_MAY_BACKLOG`, `-EBUSY`) and are refused otherwise
//!   (`-ENOSPC`, [`CcpError::QueueFull`]); every time a queue takes a
//!   request, one backlogged request moves to the command list. A
//!   request runs start to finish on one command queue (Linux's
//!   per-queue kthread) and idle queues are handed out round-robin so
//!   load spreads over all of them.
//!
//! What is simpler than Linux: data is staged through a 64 KiB
//! coherent bounce buffer per queue because crypto API requests
//! arrive as heap memory, and requests are futures that own their
//! queue instead of kthreads that own requests.
//!
//! Key material is zeroized after use: each flow ends by overwriting
//! the queue's key and context LSB slots with zeros, and the staging
//! and bounce buffers are cleared before the queue is handed on. A
//! request abandoned mid-flight leaves its queue marked, and the next
//! request on it clears the slots first.
//!
//! No emulator models the CCP, so the hardware path is checked
//! against a register-level model of the engine
//! (`ccp_model.rs`, kernel-test builds) and, on real parts, by the
//! crypto API's known-answer self-test at registration: an engine
//! that computes a wrong answer is registered as failed and never
//! selected.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, Ordering};
use core::task::{Context, Poll, Waker};
use narf_lib::tcb_arena::TcbArc;

use narf_bus::{BusDevice, BusDeviceCap, MatchKind, MmioRegion, PciMatch, ProbeError};
use narf_capabilities::{Cap, Write};
use narf_io::DmaBuffer;
use narf_lib::id::DomainId;
use narf_lib::sync::{shared_arc, SharedRegistryLock};
use narf_lib::tcb_map::TcbQueue;
use narf_power::device_pm::{DevicePmError, DevicePmOps};

use crate::amd_ccp::{
    passthru_function, queue_reg, CcpError, CcpMmio, Desc, COMMANDS_PER_QUEUE, DESC_SIZE_BYTES,
    ENGINE_PASSTHRU, INT_COMPLETION, INT_ERROR, LSB_ITEMS_PER_BANK, LSB_ITEM_BYTES, POLL_BUDGET,
    QUEUE_SIZE_VAL, Q_CONTROL, Q_HEAD_LO, Q_INT_ENABLE, Q_INT_STATUS, Q_INT_STATUS2, Q_RING_BYTES,
    Q_RUN, Q_SIZE_SHIFT, Q_STATUS, Q_TAIL_LO, SUPPORTED_INTERRUPTS,
};

pub use crate::amd_ccp::{
    lsb_regions_for, variant_for, Loc, Variant, BOUNCE_BYTES, BYTESWAP_256BIT, BYTESWAP_NOOP,
    CCP_BAR, CCP_REG_SPAN, CMD5_AES_MASK, CMD5_CLK_GATE_CTL, CMD5_CMD_TIMEOUT, CMD5_CONFIG_0,
    CMD5_QUEUE_MASK, CMD5_QUEUE_PRIO, CMD5_REQID_CONFIG, CMD5_TRNG_CTL, DMA_MASK,
    LSB_PRIVATE_MASK_HI, LSB_PRIVATE_MASK_LO, LSB_PUBLIC_MASK_HI, LSB_PUBLIC_MASK_LO,
    LSB_REGION_WIDTH, MAX_CMD_QLEN, MAX_HW_QUEUES, MAX_LSB_CNT, Q_MASK_REG, Q_STATUS_ERROR_MASK,
    TRNG_OUT_REG,
};
pub(crate) use crate::amd_ccp::{
    SCRUB_SLOTS, STAGE_BYTES, ST_CTX, ST_KEY, ST_MISC, ST_OUT, ST_ZERO,
};
pub use crate::ccp_crypto::{algorithms, register_algs, unregister_algs};

// ── The device ──────────────────────────────────────────────────────

/// One command queue bring-up enabled; for logs and tests.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct QueueInfo {
    /// Hardware queue index (0..5).
    pub id: u32,
    /// LSB region the queue owns.
    pub lsb: u32,
    /// LSB slot holding the key (two slots reserved).
    pub sb_key: u32,
    /// LSB slot holding the IV / hash state (two slots).
    pub sb_ctx: u32,
    /// Bus address of the command ring.
    pub ring: u64,
    /// Queues the firmware exposed (`Q_MASK_REG`).
    pub available: u32,
}

/// A queue's data buffers, owned by whichever request holds it.
pub(crate) struct QueueRes {
    pub(crate) bounce: DmaBuffer,
    pub(crate) stage: DmaBuffer,
}

struct QState {
    info: QueueInfo,
    ring: DmaBuffer,
    qcontrol: u32,
    qidx: u32,
    /// Tail written for the command in flight.
    inflight: Option<u32>,
    /// Interrupt status latched for that command.
    status: u32,
    /// `Q_STATUS` error code latched with `INT_ERROR`.
    code: u32,
    /// The task waiting for the command.
    waker: Option<Waker>,
    /// Held by a request (or handed to a waiter not yet polled).
    busy: bool,
    res: Option<QueueRes>,
    /// The LSB may still hold key material from an abandoned request.
    scrub: bool,
    commands: u64,
}

struct Waiter {
    ticket: u64,
    waker: Option<Waker>,
}

struct Hw {
    mmio: Box<dyn CcpMmio + Send>,
    q: Vec<QState>,
    /// Requests waiting for a command queue (`ccp->cmd`).
    cmd: TcbQueue<Waiter>,
    /// Requests beyond [`MAX_CMD_QLEN`] (`ccp->backlog`).
    backlog: TcbQueue<Waiter>,
    /// Queues handed to a waiter that has not collected them yet.
    granted: Vec<(u64, usize)>,
    next_ticket: u64,
    /// Where the next round-robin search for an idle queue starts.
    rr: usize,
    max_qlen: usize,
    stopped: bool,
    /// No request gets a queue until the resume (`ccp->suspending`).
    suspended: bool,
    /// What bring-up wrote to the public LSB mask registers.
    lsb_mask: (u32, u32),
    commands: u64,
    errors: u64,
    backlogged: u64,
}

/// Queue occupancy, for tests and status output.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct QueueStats {
    /// Command queues held by requests.
    pub busy: usize,
    /// Requests waiting for a queue (`cmd_count`).
    pub waiting: usize,
    /// Requests in the backlog.
    pub backlog: usize,
    /// Requests that ever went to the backlog.
    pub backlogged_total: u64,
}

/// One bound CCP.
pub struct CcpDevice {
    dma: narf_io::DmaDevice,
    name: String,
    variant: Variant,
    queues: Vec<QueueInfo>,
    hw: SharedRegistryLock<Hw>,
    /// Completion arrives by interrupt: waiters sleep until the
    /// handler wakes them instead of re-polling the status registers.
    irq_driven: AtomicBool,
}

impl core::fmt::Debug for CcpDevice {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CcpDevice")
            .field("name", &self.name)
            .field("variant", &self.variant)
            .field("queues", &self.queues)
            .finish_non_exhaustive()
    }
}

/// Why bring-up stopped.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum InitError {
    /// `Q_MASK_REG` read all-ones: firmware has locked the host out
    /// (Linux: "you might be running a broken BIOS").
    NoAccess,
    /// No queue is exposed to the host.
    NoQueues,
    /// No exposed queue may use an LSB region.
    NoLsb,
    /// Ring or bounce buffer allocation failed.
    NoMemory,
}

pub(crate) fn alloc_dma(dma: &narf_io::DmaDevice, len: usize) -> Result<DmaBuffer, InitError> {
    dma.alloc_coherent_masked(len, DomainId::DRIVER_4, DMA_MASK)
        .map_err(|_| InitError::NoMemory)
}

/// `vdata->setup` (`ccp5_config`, `ccp5other_config`).
fn configure(mmio: &mut dyn CcpMmio, variant: Variant) {
    if variant == Variant::V5b {
        mmio.write(CMD5_TRNG_CTL, 0x0001_2D57);
        mmio.write(CMD5_CONFIG_0, 0x0000_0003);
        for _ in 0..12 {
            let rnd = mmio.read(TRNG_OUT_REG);
            mmio.write(CMD5_AES_MASK, rnd);
        }
        mmio.write(CMD5_QUEUE_MASK, 0x0000_001F);
        mmio.write(CMD5_QUEUE_PRIO, 0x0000_5B6D);
        mmio.write(CMD5_CMD_TIMEOUT, 0);
        mmio.write(LSB_PRIVATE_MASK_LO, 0x3FFF_FFFF);
        mmio.write(LSB_PRIVATE_MASK_HI, 0x0000_03FF);
        mmio.write(CMD5_CLK_GATE_CTL, 0x0010_8823);
    }
    // ccp5_config.
    mmio.write(CMD5_REQID_CONFIG, 0);
}

/// Turn the queue off, interrupts masked and acknowledged
/// (ccp5_disable_queue_interrupts + the reset loop in ccp5_init).
fn stop_queue(mmio: &mut dyn CcpMmio, id: u32) {
    mmio.write(queue_reg(id, Q_INT_ENABLE), 0);
    mmio.write(queue_reg(id, Q_CONTROL), 0);
    let _ = mmio.read(queue_reg(id, Q_INT_STATUS2));
    let _ = mmio.read(queue_reg(id, Q_STATUS));
    mmio.write(queue_reg(id, Q_INT_STATUS), SUPPORTED_INTERRUPTS);
}

/// Ring base and size (ccp5_init's "configure size of each virtual queue"),
/// then ccp5_enable_queue_interrupts: completion and error.
fn start_queue(mmio: &mut dyn CcpMmio, id: u32, ring: u64, qcontrol: u32) {
    mmio.write(queue_reg(id, Q_TAIL_LO), ring as u32);
    mmio.write(queue_reg(id, Q_HEAD_LO), ring as u32);
    mmio.write(queue_reg(id, Q_CONTROL), qcontrol);
    mmio.write(queue_reg(id, Q_INT_ENABLE), SUPPORTED_INTERRUPTS);
}

impl Hw {
    /// Program everything bring-up did, for D3 may have reset it. No command
    /// is in flight.
    fn restart(&mut self, variant: Variant) {
        configure(&mut *self.mmio, variant);
        for qs in &self.q {
            stop_queue(&mut *self.mmio, qs.info.id);
        }
        self.mmio.write(LSB_PUBLIC_MASK_LO, self.lsb_mask.0);
        self.mmio.write(LSB_PUBLIC_MASK_HI, self.lsb_mask.1);
        for qs in &mut self.q {
            qs.qidx = 0;
            start_queue(&mut *self.mmio, qs.info.id, qs.info.ring, qs.qcontrol);
        }
    }

    /// Next idle queue, round-robin.
    fn pick_idle(&mut self) -> Option<usize> {
        if self.suspended {
            return None;
        }
        let n = self.q.len();
        let q = (0..n)
            .map(|i| (self.rr + i) % n)
            .find(|&q| !self.q[q].busy)?;
        self.rr = (q + 1) % n;
        self.q[q].busy = true;
        Some(q)
    }

    /// Hand queue `q` to the oldest waiter, or mark it idle
    /// (`ccp_dequeue_cmd`, which also moves one backlogged request
    /// onto the command list).
    fn release(&mut self, q: usize) -> Option<Waker> {
        if !self.stopped && !self.suspended {
            if let Some(w) = self.cmd.pop_front() {
                self.granted.push((w.ticket, q));
                if let Some(b) = self.backlog.pop_front() {
                    self.cmd.push_back(b);
                }
                return w.waker;
            }
        }
        self.q[q].busy = false;
        None
    }

    /// Latch and acknowledge queue `q`'s interrupt status
    /// (`ccp5_irq_bh`). Returns whether any status was pending.
    fn harvest(&mut self, q: usize) -> bool {
        let id = self.q[q].info.id;
        let st = self.mmio.read(queue_reg(id, Q_INT_STATUS));
        if st == 0 {
            return false;
        }
        let code = if st & INT_ERROR != 0 {
            self.mmio.read(queue_reg(id, Q_STATUS)) & Q_STATUS_ERROR_MASK
        } else {
            0
        };
        self.mmio.write(queue_reg(id, Q_INT_STATUS), st);
        let qs = &mut self.q[q];
        if qs.inflight.is_some() {
            qs.status |= st;
            if qs.code == 0 {
                qs.code = code;
            }
        }
        true
    }

    fn completed(&self, q: usize) -> bool {
        let qs = &self.q[q];
        qs.inflight.is_some() && qs.status & (INT_COMPLETION | INT_ERROR) != 0
    }

    /// Finish queue `q`'s command if it has completed. Polled mode
    /// also accepts the head reaching the tail.
    fn take_result(&mut self, q: usize, polled: bool) -> Option<Result<(), CcpError>> {
        let tail = self.q[q].inflight?;
        if !self.completed(q) {
            if !polled {
                return None;
            }
            let id = self.q[q].info.id;
            if self.mmio.read(queue_reg(id, Q_HEAD_LO)) != tail {
                return None;
            }
            // The head reached the tail; pick up any status the
            // completion latched.
            self.harvest(q);
        }
        let id = self.q[q].info.id;
        let qs = &mut self.q[q];
        let st = qs.status;
        let code = qs.code;
        qs.inflight = None;
        qs.status = 0;
        qs.code = 0;
        if st & INT_ERROR != 0 {
            // ccp5_do_cmd: flush the failed command by moving the head.
            self.mmio.write(queue_reg(id, Q_HEAD_LO), tail);
            self.errors += 1;
            return Some(Err(CcpError::HardwareError(code)));
        }
        Some(Ok(()))
    }

    /// Stop queue `q` and drop what it was given.
    fn halt(&mut self, q: usize) {
        let qs = &mut self.q[q];
        let Some(tail) = qs.inflight.take() else {
            return;
        };
        qs.status = 0;
        qs.code = 0;
        qs.scrub = true;
        let (id, qcontrol) = (qs.info.id, qs.qcontrol);
        self.mmio.write(queue_reg(id, Q_CONTROL), qcontrol);
        self.mmio.write(queue_reg(id, Q_HEAD_LO), tail);
        self.errors += 1;
    }
}

impl CcpDevice {
    /// Bring the engine up over `mmio` (BAR2): the variant's
    /// configuration, then `ccp5_init` for every exposed queue that
    /// gets an LSB region of its own.
    pub fn init(
        mmio: Box<dyn CcpMmio + Send>,
        variant: Variant,
        name: String,
    ) -> Result<Arc<Self>, InitError> {
        Self::init_for(narf_io::DmaDevice::coherent(), mmio, variant, name)
    }

    /// Initialize queues in the probed requester's address space.
    pub fn init_for(
        dma: narf_io::DmaDevice,
        mut mmio: Box<dyn CcpMmio + Send>,
        variant: Variant,
        name: String,
    ) -> Result<Arc<Self>, InitError> {
        // ccp_dev_init: vdata->setup before perform->init.
        configure(&mut *mmio, variant);

        let qmr = mmio.read(Q_MASK_REG);
        if qmr == 0xffff_ffff {
            return Err(InitError::NoAccess);
        }
        let available = qmr & ((1 << MAX_HW_QUEUES) - 1);
        if available == 0 {
            return Err(InitError::NoQueues);
        }

        for q in (0..MAX_HW_QUEUES).filter(|q| available & (1 << q) != 0) {
            stop_queue(&mut *mmio, q);
        }

        // Copy the private LSB mask to the public registers.
        let lo = mmio.read(LSB_PRIVATE_MASK_LO);
        let hi = mmio.read(LSB_PRIVATE_MASK_HI);
        mmio.write(LSB_PUBLIC_MASK_LO, lo);
        mmio.write(LSB_PUBLIC_MASK_HI, hi);
        let status = (u64::from(hi) << 30) | u64::from(lo);

        // ccp_assign_lsbs: each queue gets a private region. Queues
        // left without one are not used.
        let mut taken = 0u32;
        let mut plan = Vec::new();
        for q in (0..MAX_HW_QUEUES).filter(|q| available & (1 << q) != 0) {
            let free = lsb_regions_for(q, status) & !taken;
            if free != 0 {
                let lsb = free.trailing_zeros();
                taken |= 1 << lsb;
                plan.push((q, lsb));
            }
        }
        if plan.is_empty() {
            return Err(InitError::NoLsb);
        }

        let mut queues = Vec::new();
        let mut states = Vec::new();
        for (id, lsb) in plan {
            let ring = dma
                .alloc_coherent(Q_RING_BYTES as usize, DomainId::DRIVER_4)
                .map_err(|_| InitError::NoMemory)?;
            let bounce = dma
                .alloc_coherent(BOUNCE_BYTES, DomainId::DRIVER_4)
                .map_err(|_| InitError::NoMemory)?;
            let stage = dma
                .alloc_coherent(STAGE_BYTES, DomainId::DRIVER_4)
                .map_err(|_| InitError::NoMemory)?;
            let ring_bus = ring.dma_addr().raw();
            let qcontrol =
                (QUEUE_SIZE_VAL << Q_SIZE_SHIFT) | ((((ring_bus >> 32) & 0xffff) as u32) << 16);
            start_queue(&mut *mmio, id, ring_bus, qcontrol);
            let base = lsb * LSB_ITEMS_PER_BANK as u32;
            let info = QueueInfo {
                id,
                lsb,
                sb_key: base,
                sb_ctx: base + 2,
                ring: ring_bus,
                available,
            };
            queues.push(info);
            states.push(QState {
                info,
                ring,
                qcontrol,
                qidx: 0,
                inflight: None,
                status: 0,
                code: 0,
                waker: None,
                busy: false,
                res: Some(QueueRes { bounce, stage }),
                scrub: false,
                commands: 0,
            });
        }
        Ok(Arc::new(Self {
            dma,
            name,
            variant,
            queues,
            hw: SharedRegistryLock::new(Hw {
                mmio,
                q: states,
                cmd: TcbQueue::new(),
                backlog: TcbQueue::new(),
                granted: Vec::new(),
                next_ticket: 0,
                rr: 0,
                max_qlen: MAX_CMD_QLEN,
                stopped: false,
                suspended: false,
                lsb_mask: (lo, hi),
                commands: 0,
                errors: 0,
                backlogged: 0,
            }),
            irq_driven: AtomicBool::new(false),
        }))
    }

    /// Device name (`ccp-<bus:dev.fn>`).
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Variant.
    pub fn variant(&self) -> Variant {
        self.variant
    }

    /// The first command queue bring-up enabled.
    pub fn queue(&self) -> QueueInfo {
        self.queues[0]
    }

    /// Every command queue bring-up enabled, in hardware order.
    pub fn queues(&self) -> &[QueueInfo] {
        &self.queues
    }

    /// Commands issued and commands that reported an error.
    pub fn counters(&self) -> (u64, u64) {
        let g = self.hw.lock();
        (g.commands, g.errors)
    }

    /// Commands issued on each queue, in [`Self::queues`] order.
    pub fn queue_commands(&self) -> Vec<u64> {
        self.hw.lock().q.iter().map(|q| q.commands).collect()
    }

    /// Queue occupancy.
    pub fn queue_stats(&self) -> QueueStats {
        let g = self.hw.lock();
        QueueStats {
            busy: g.q.iter().filter(|q| q.busy).count(),
            waiting: g.cmd.len() + g.granted.len(),
            backlog: g.backlog.len(),
            backlogged_total: g.backlogged,
        }
    }

    /// Change how many requests may wait before the backlog starts
    /// (tests; the default is Linux's [`MAX_CMD_QLEN`]).
    pub fn set_max_qlen(&self, n: usize) {
        self.hw.lock().max_qlen = n;
    }

    /// Whether completions arrive by interrupt.
    pub fn irq_driven(&self) -> bool {
        self.irq_driven.load(Ordering::Acquire)
    }

    /// Switch completion between interrupt-driven waits and polling.
    /// The probe turns it on once an MSI-X / MSI vector is routed to
    /// [`Self::service_irq`]; tests drive it from the model.
    pub fn set_irq_driven(&self, on: bool) {
        self.irq_driven.store(on, Ordering::Release);
    }

    /// The interrupt handler body (`ccp5_irq_handler` +
    /// `ccp5_irq_bh`): latch and acknowledge every queue's status and
    /// wake the requests whose command finished. Returns whether any
    /// queue had status pending (the vector may be shared with the
    /// PSP).
    pub fn service_irq(&self) -> bool {
        // No allocation in interrupt context: at most one waiter per
        // hardware queue.
        let mut wakers: [Option<Waker>; MAX_HW_QUEUES as usize] = Default::default();
        let mut seen = false;
        {
            let mut hw = self.hw.lock();
            let n = hw.q.len();
            for (q, slot) in wakers.iter_mut().enumerate().take(n) {
                seen |= hw.harvest(q);
                if hw.completed(q) {
                    *slot = hw.q[q].waker.take();
                }
            }
        }
        for w in wakers.into_iter().flatten() {
            w.wake();
        }
        seen
    }

    /// One read of `TRNG_OUT_REG` (0 = no data); `None` once the
    /// device is shut down.
    pub fn trng_word(&self) -> Option<u32> {
        let mut hw = self.hw.lock();
        if hw.stopped {
            return None;
        }
        if hw.suspended {
            // In D3 the register reads as all ones, which is not random.
            return Some(0);
        }
        Some(hw.mmio.read(TRNG_OUT_REG))
    }

    /// `ccp_dev_suspend`: let the requests that hold a queue finish and give
    /// no other one a queue; new requests wait for [`Self::resume`]. `false`
    /// when they do not finish within a second: nothing is suspended then.
    pub fn suspend(&self) -> bool {
        self.hw.lock().suspended = true;
        let idle = narf_scheduler::responsive_spin_until(
            || self.hw.lock().q.iter().all(|q| !q.busy),
            narf_time::Deadline::after_ms(1000),
        );
        if !idle {
            self.let_requests_run();
        }
        idle
    }

    /// `ccp_dev_resume`, with the registers programmed again. A device that
    /// does not sleep is left alone.
    pub fn resume(&self) {
        {
            let mut hw = self.hw.lock();
            if !hw.suspended {
                return;
            }
            hw.restart(self.variant);
        }
        self.let_requests_run();
    }

    /// End the pause of [`Self::suspend`]: every idle queue takes a request
    /// that came in it.
    fn let_requests_run(&self) {
        let mut wakers: [Option<Waker>; MAX_HW_QUEUES as usize] = Default::default();
        {
            let mut hw = self.hw.lock();
            hw.suspended = false;
            for waker in &mut wakers {
                if hw.cmd.is_empty() {
                    break;
                }
                let Some(q) = hw.pick_idle() else {
                    break;
                };
                *waker = hw.release(q);
            }
        }
        for w in wakers.into_iter().flatten() {
            w.wake();
        }
    }

    /// Refuse new requests and fail the ones still waiting for a
    /// queue with [`CcpError::Stopped`]. Requests already running
    /// finish; [`Self::idle`] reports when they have.
    pub fn shutdown(&self) {
        let waiters = {
            let mut hw = self.hw.lock();
            hw.stopped = true;
            [
                core::mem::take(&mut hw.cmd),
                core::mem::take(&mut hw.backlog),
            ]
        };
        for w in waiters.into_iter().flatten().filter_map(|w| w.waker) {
            w.wake();
        }
    }

    /// No request holds or waits for a queue.
    pub fn idle(&self) -> bool {
        let hw = self.hw.lock();
        hw.q.iter().all(|q| !q.busy) && hw.cmd.is_empty() && hw.backlog.is_empty()
    }

    /// Ask for a command queue (`ccp_enqueue_cmd`). With every queue
    /// busy the request waits; past [`MAX_CMD_QLEN`] waiters it goes
    /// to the backlog when `may_backlog` (Linux returns `-EBUSY`
    /// then, see [`Acquire::backlogged`]) and is refused with
    /// [`CcpError::QueueFull`] otherwise.
    pub fn acquire(self: &Arc<Self>, may_backlog: bool) -> Result<Acquire, CcpError> {
        let mut hw = self.hw.lock();
        if hw.stopped {
            return Err(CcpError::Stopped);
        }
        if hw.cmd.is_empty() {
            if let Some(q) = hw.pick_idle() {
                return Ok(Acquire {
                    dev: self.clone(),
                    state: AcqState::Ready(q),
                    backlogged: false,
                });
            }
        }
        let ticket = hw.next_ticket;
        let waiter = Waiter {
            ticket,
            waker: None,
        };
        let backlogged = if hw.cmd.len() < hw.max_qlen {
            hw.cmd.push_back(waiter);
            false
        } else if may_backlog {
            hw.backlog.push_back(waiter);
            hw.backlogged += 1;
            true
        } else {
            return Err(CcpError::QueueFull);
        };
        hw.next_ticket += 1;
        Ok(Acquire {
            dev: self.clone(),
            state: AcqState::Waiting(ticket),
            backlogged,
        })
    }

    fn grant(self: &Arc<Self>, q: usize) -> QueueGrant {
        let (res, scrub) = {
            let mut hw = self.hw.lock();
            let qs = &mut hw.q[q];
            (qs.res.take(), core::mem::take(&mut qs.scrub))
        };
        QueueGrant {
            dev: self.clone(),
            q,
            info: self.queues[q],
            res,
            dirty: scrub,
            bounce_used: 0,
        }
    }

    /// Run one flow on a queue from a sync caller, spinning on the
    /// completion status (the probe's self-tests, the DMA engine's
    /// `start`).
    pub(crate) fn block<F: Future>(f: F) -> F::Output {
        let mut f = core::pin::pin!(f);
        let mut cx = Context::from_waker(Waker::noop());
        loop {
            if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
                return v;
            }
            // In a module the flow reads the clock, which answers too.
            #[cfg(feature = "builtin")]
            narf_lib::sync::service_masked_spin();
            core::hint::spin_loop();
        }
    }

    /// Copy `len` bytes between system memory and LSB slots, or
    /// between two bus addresses (`ccp5_perform_passthru`).
    pub fn passthru(
        self: &Arc<Self>,
        src: Loc,
        dst: Loc,
        len: u32,
        byteswap: u8,
    ) -> Result<(), CcpError> {
        // This caller spins, and no queue comes free in a system sleep.
        if self.hw.lock().suspended {
            return Err(CcpError::Stopped);
        }
        let dev = self.clone();
        Self::block(async move {
            let mut g = dev.acquire(true)?.await?;
            g.passthru(src, dst, len, byteswap).await
        })
    }

    /// DMA-engine memcpy: `len` bytes from bus address `src` to `dst`.
    pub fn memcpy(self: &Arc<Self>, dst: u64, src: u64, len: u64) -> Result<(), CcpError> {
        let len32 = u32::try_from(len).map_err(|_| CcpError::UnalignedLength)?;
        if len == 0 || !bus_ok(src, len) || !bus_ok(dst, len) {
            return Err(CcpError::UnalignedLength);
        }
        self.passthru(Loc::Sys(src), Loc::Sys(dst), len32, BYTESWAP_NOOP)
    }
}

// ── Queue ownership ─────────────────────────────────────────────────

enum AcqState {
    Ready(usize),
    Waiting(u64),
    Done,
}

/// A request waiting for a command queue; resolves to the
/// [`QueueGrant`] that owns it. Dropping it gives up the place in
/// line (or the queue, if one was handed over already).
pub struct Acquire {
    dev: Arc<CcpDevice>,
    state: AcqState,
    backlogged: bool,
}

impl core::fmt::Debug for Acquire {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Acquire")
            .field("backlogged", &self.backlogged)
            .finish_non_exhaustive()
    }
}

impl Acquire {
    /// The request went to the backlog (Linux's `-EBUSY` to a
    /// `CRYPTO_TFM_REQ_MAY_BACKLOG` submitter).
    pub fn backlogged(&self) -> bool {
        self.backlogged
    }
}

impl Future for Acquire {
    type Output = Result<QueueGrant, CcpError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        match this.state {
            AcqState::Ready(q) => {
                this.state = AcqState::Done;
                Poll::Ready(Ok(this.dev.grant(q)))
            }
            AcqState::Waiting(ticket) => {
                let mut hw = this.dev.hw.lock();
                if let Some(i) = hw.granted.iter().position(|&(t, _)| t == ticket) {
                    let (_, q) = hw.granted.swap_remove(i);
                    drop(hw);
                    this.state = AcqState::Done;
                    return Poll::Ready(Ok(this.dev.grant(q)));
                }
                let h = &mut *hw;
                let slot = h
                    .cmd
                    .iter_mut()
                    .chain(h.backlog.iter_mut())
                    .find(|w| w.ticket == ticket);
                match slot {
                    Some(w) => {
                        w.waker = Some(cx.waker().clone());
                        Poll::Pending
                    }
                    None => {
                        // Not waiting and not granted: `shutdown`
                        // emptied the lists.
                        drop(hw);
                        this.state = AcqState::Done;
                        Poll::Ready(Err(CcpError::Stopped))
                    }
                }
            }
            AcqState::Done => Poll::Ready(Err(CcpError::Stopped)),
        }
    }
}

impl Drop for Acquire {
    fn drop(&mut self) {
        let waker = {
            let mut hw = self.dev.hw.lock();
            match self.state {
                AcqState::Ready(q) => hw.release(q),
                AcqState::Waiting(ticket) => {
                    if let Some(i) = hw.granted.iter().position(|&(t, _)| t == ticket) {
                        let (_, q) = hw.granted.swap_remove(i);
                        hw.release(q)
                    } else if let Some(i) = hw.cmd.iter().position(|w| w.ticket == ticket) {
                        hw.cmd.remove(i);
                        // Keep the command list full.
                        if let Some(b) = hw.backlog.pop_front() {
                            hw.cmd.push_back(b);
                        }
                        None
                    } else {
                        if let Some(i) = hw.backlog.iter().position(|w| w.ticket == ticket) {
                            hw.backlog.remove(i);
                        }
                        None
                    }
                }
                AcqState::Done => None,
            }
        };
        if let Some(w) = waker {
            w.wake();
        }
    }
}

/// Exclusive use of one command queue, its LSB region and its
/// buffers for the length of a request.
pub struct QueueGrant {
    dev: Arc<CcpDevice>,
    q: usize,
    info: QueueInfo,
    res: Option<QueueRes>,
    /// LSB slots may hold key material (this request's, or an
    /// abandoned one's).
    pub(crate) dirty: bool,
    bounce_used: usize,
}

impl core::fmt::Debug for QueueGrant {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("QueueGrant")
            .field("queue", &self.info)
            .finish_non_exhaustive()
    }
}

impl QueueGrant {
    /// The queue held.
    pub fn queue(&self) -> QueueInfo {
        self.info
    }

    fn res(&mut self) -> &mut QueueRes {
        // `res` is only taken by `Drop`.
        self.res.as_mut().expect("queue buffers held")
    }

    /// The bounce buffer; `upto` bytes of it will hold request data.
    pub(crate) fn bounce(&mut self, upto: usize) -> &mut [u8] {
        self.bounce_used = self.bounce_used.max(upto.min(BOUNCE_BYTES));
        self.res().bounce.as_mut_slice()
    }

    pub(crate) fn bounce_bus(&mut self) -> u64 {
        self.res().bounce.dma_addr().raw()
    }

    pub(crate) fn stage(&mut self) -> &mut [u8] {
        self.res().stage.as_mut_slice()
    }

    pub(crate) fn stage_bus(&mut self) -> u64 {
        self.res().stage.dma_addr().raw()
    }

    /// Write `d` to the ring and start the queue (`ccp5_do_cmd`);
    /// the returned future resolves when the command completes.
    pub(crate) fn run(&mut self, d: &Desc) -> CmdWait {
        let mut d = *d;
        d.set_ioc(true);
        let dev = self.dev.clone();
        let q = self.q;
        {
            let mut hw = dev.hw.lock();
            let Hw { mmio, q: qs, .. } = &mut *hw;
            let qs = &mut qs[q];
            let id = qs.info.id;
            // Drop status left from an earlier command so it cannot
            // read as this one's completion.
            let stale = mmio.read(queue_reg(id, Q_INT_STATUS));
            if stale != 0 {
                mmio.write(queue_reg(id, Q_INT_STATUS), stale);
            }
            let off = (qs.qidx * DESC_SIZE_BYTES) as usize;
            {
                let ring = qs.ring.as_mut_slice();
                for (i, w) in d.dw.iter().enumerate() {
                    ring[off + i * 4..off + i * 4 + 4].copy_from_slice(&w.to_le_bytes());
                }
            }
            // The descriptor must be in memory before the tail moves
            // (wmb).
            core::sync::atomic::fence(Ordering::SeqCst);
            qs.qidx = (qs.qidx + 1) % COMMANDS_PER_QUEUE;
            let tail = (qs.info.ring + u64::from(qs.qidx * DESC_SIZE_BYTES)) as u32;
            qs.inflight = Some(tail);
            qs.status = 0;
            qs.code = 0;
            qs.commands += 1;
            let run = qs.qcontrol | Q_RUN;
            mmio.write(queue_reg(id, Q_TAIL_LO), tail);
            mmio.write(queue_reg(id, Q_CONTROL), run);
            hw.commands += 1;
        }
        CmdWait { dev, q, polls: 0 }
    }

    /// One passthrough copy (`ccp5_perform_passthru`).
    pub(crate) async fn passthru(
        &mut self,
        src: Loc,
        dst: Loc,
        len: u32,
        byteswap: u8,
    ) -> Result<(), CcpError> {
        let mut d = Desc::new();
        d.set_engine(ENGINE_PASSTHRU);
        d.set_function(passthru_function(byteswap, 0));
        d.set_eom(true);
        d.set_length(len);
        src.set_src(&mut d);
        dst.set_dst(&mut d);
        if matches!(dst, Loc::Sb(_)) {
            self.dirty = true;
        }
        self.run(&d).await
    }

    /// Fill `slots` LSB slots starting at `slot` from a zeroed
    /// staging area at `area` holding `parts` (offset, bytes), with
    /// the given byte swap (`ccp_copy_to_sb`).
    pub(crate) async fn load_slots(
        &mut self,
        area: usize,
        parts: &[(usize, &[u8])],
        slot: u32,
        slots: u32,
        byteswap: u8,
    ) -> Result<(), CcpError> {
        let len = (slots * LSB_ITEM_BYTES) as usize;
        {
            let s = &mut self.stage()[area..area + len];
            s.fill(0);
            for &(off, bytes) in parts {
                s[off..off + bytes.len()].copy_from_slice(bytes);
            }
        }
        let bus = self.stage_bus() + area as u64;
        let r = self
            .passthru(Loc::Sys(bus), Loc::Sb(slot), len as u32, byteswap)
            .await;
        self.stage()[area..area + len].fill(0);
        r
    }

    /// Copy `slots` LSB slots at `slot` into the staging area at
    /// [`ST_OUT`] with the given byte swap (`ccp_copy_from_sb`).
    pub(crate) async fn read_slots(
        &mut self,
        slot: u32,
        slots: u32,
        byteswap: u8,
    ) -> Result<(), CcpError> {
        let len = slots * LSB_ITEM_BYTES;
        let bus = self.stage_bus() + ST_OUT as u64;
        self.passthru(Loc::Sb(slot), Loc::Sys(bus), len, byteswap)
            .await
    }

    /// Overwrite the key and context slots with zeros.
    pub(crate) async fn scrub(&mut self) -> Result<(), CcpError> {
        if !self.dirty {
            return Ok(());
        }
        let bus = self.stage_bus() + ST_ZERO as u64;
        let slot = self.info.sb_key;
        self.passthru(
            Loc::Sys(bus),
            Loc::Sb(slot),
            SCRUB_SLOTS * LSB_ITEM_BYTES,
            BYTESWAP_NOOP,
        )
        .await?;
        self.dirty = false;
        Ok(())
    }

    /// Clear slots an abandoned request may have left loaded.
    pub(crate) async fn prepare(&mut self) -> Result<(), CcpError> {
        self.scrub().await
    }
}

impl Drop for QueueGrant {
    fn drop(&mut self) {
        let mut res = self.res.take();
        if let Some(r) = res.as_mut() {
            r.bounce.as_mut_slice()[..self.bounce_used].fill(0);
            let s = r.stage.as_mut_slice();
            s[..ST_ZERO].fill(0);
            s[ST_MISC..].fill(0);
        }
        let waker = {
            let mut hw = self.dev.hw.lock();
            let q = self.q;
            if hw.q[q].inflight.is_some() {
                // Abandoned mid-command: let the command finish (it
                // writes into buffers this queue keeps), then stop
                // the queue if it has not.
                let polled = true;
                let mut done = false;
                for _ in 0..POLL_BUDGET / 64 {
                    hw.harvest(q);
                    if hw.take_result(q, polled).is_some() {
                        done = true;
                        break;
                    }
                    core::hint::spin_loop();
                }
                if !done {
                    hw.halt(q);
                }
            }
            let qs = &mut hw.q[q];
            qs.scrub |= self.dirty;
            qs.res = res;
            qs.waker = None;
            hw.release(q)
        };
        if let Some(w) = waker {
            w.wake();
        }
    }
}

/// A command in flight on a queue.
pub(crate) struct CmdWait {
    dev: Arc<CcpDevice>,
    q: usize,
    polls: u32,
}

impl Future for CmdWait {
    type Output = Result<(), CcpError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let polled = !this.dev.irq_driven();
        let mut hw = this.dev.hw.lock();
        // Reading the status here as well as in the handler lets a
        // sync caller spin with interrupts masked, and closes the
        // window between a completion and the waker being stored.
        hw.harvest(this.q);
        if let Some(r) = hw.take_result(this.q, polled) {
            hw.q[this.q].waker = None;
            return Poll::Ready(r);
        }
        // Linux waits for the interrupt without a timeout. A task the
        // interrupt wakes is polled once per wake, but a caller that
        // spins on this future (a sync wrapper, a registration
        // self-test at probe) re-polls it continuously: counting polls
        // in both modes bounds the spinner on a dead engine and never
        // the interrupt-driven task.
        this.polls += 1;
        if this.polls >= POLL_BUDGET {
            hw.halt(this.q);
            return Poll::Ready(Err(CcpError::Timeout));
        }
        hw.q[this.q].waker = Some(cx.waker().clone());
        drop(hw);
        if polled {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    }
}

/// `[addr, addr + len)` is non-empty and inside the 48-bit DMA window.
fn bus_ok(addr: u64, len: u64) -> bool {
    len != 0 && addr.checked_add(len).is_some_and(|end| end - 1 <= DMA_MASK)
}

// ── DMA engine ──────────────────────────────────────────────────────

use narf_drivers_dma::{
    Caps, Directions, DmaDevice, DmaError, HwDesc, Provider, ProviderInfo, Started, Transfer,
};

struct CcpDma {
    dev: Arc<CcpDevice>,
}

impl Provider for CcpDma {
    fn prepare(&self, _ch: u32, xfer: &Transfer) -> Result<HwDesc, DmaError> {
        match *xfer {
            Transfer::Memcpy { dst, src, len } => {
                if !bus_ok(src, len) || !bus_ok(dst, len) {
                    return Err(DmaError::Invalid);
                }
                Ok(Box::new((dst, src, len)))
            }
            _ => Err(DmaError::Unsupported),
        }
    }

    fn start(&self, _ch: u32, desc: &mut HwDesc) -> Result<Started, DmaError> {
        let &(dst, src, len) = desc
            .downcast_ref::<(u64, u64, u64)>()
            .ok_or(DmaError::Invalid)?;
        Ok(Started::Done(
            self.dev
                .memcpy(dst, src, len)
                .map_err(|_| DmaError::Transfer),
        ))
    }

    fn stop(&self, _ch: u32) {
        // Commands complete inside `start`; nothing is left running.
    }
}

/// Register the CCP's passthrough engine as a one-channel memcpy
/// DMA device (`ccp_dmaengine_register`), named `name`.
pub fn register_dma(dev: &Arc<CcpDevice>, name: &str) -> Result<Arc<DmaDevice>, DmaError> {
    narf_drivers_dma::register(
        ProviderInfo {
            name: String::from(name),
            caps: Caps::MEMCPY,
            directions: Directions::of(&[]),
            channels: 1,
            max_segment: u64::from(u32::MAX),
            phandle: None,
        },
        narf_lib::sync::shared_arc(CcpDma { dev: dev.clone() }),
    )
}

// ── PCI binding ─────────────────────────────────────────────────────

/// BAR2 MMIO.
struct BarMmio(MmioRegion);

impl CcpMmio for BarMmio {
    fn read(&mut self, off: u32) -> u32 {
        // SAFETY: the probe checked the BAR covers CCP_REG_SPAN and
        // every offset this driver uses is below it and 4-aligned.
        unsafe { self.0.read32(u64::from(off)) }
    }
    fn write(&mut self, off: u32, val: u32) {
        // SAFETY: as for `read`; the driver owns the CCP queue range.
        unsafe { self.0.write32(u64::from(off), val) }
    }
}

/// How a bound CCP's completions arrive.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum IrqKind {
    /// MSI-X, with the number of table entries routed (1 or 2).
    Msix(u16),
    /// Single-message MSI.
    Msi,
    /// No message-signalled vector: requests poll.
    Polled,
}

/// The vector a CCP's handler is installed on. Kept for the life of
/// the binding; no unbind path exists yet.
struct IrqRoute {
    _vector: u8,
    _msix: Option<narf_bus::MsixTable>,
    kind: IrqKind,
}

fn irq_handler(cookie: u64) -> narf_interrupts::dispatch::IrqStatus {
    // SAFETY: `cookie` is `Arc::as_ptr` of a device kept alive by
    // `PROBED` for as long as the handler is installed.
    let dev = unsafe { &*(cookie as *const CcpDevice) };
    if dev.service_irq() {
        narf_interrupts::dispatch::IrqStatus::Handled
    } else {
        narf_interrupts::dispatch::IrqStatus::None
    }
}

/// `sp_get_irqs`: MSI-X first (both entries when there are two, as
/// the PSP and CCP halves would split them; with no PSP driver both
/// land on this handler), then MSI. Never INTx.
fn setup_irq(
    dev: &Arc<CcpDevice>,
    device: &BusDevice,
    cap: &Cap<BusDeviceCap, Write>,
) -> Option<IrqRoute> {
    use narf_interrupts::{dispatch, vector};
    let v = vector::alloc().ok()?;
    let cookie = Arc::as_ptr(dev) as u64;
    dispatch::install_handler_named_domain(v, "ccp", cookie, irq_handler, 13);
    if let Ok(mut table) = narf_bus::enable_msix(cap, device) {
        // SAFETY: the probe owns the claimed function's MSI-X table;
        // the handler is installed before any entry is enabled.
        unsafe { table.disable() };
        let mut routed = 0u16;
        while routed < 2 {
            let Some(entry) = table.alloc_vector() else {
                break;
            };
            // SAFETY: as above; `entry` came from this table.
            if unsafe { table.activate_vector(entry.vector, v, None) }.is_err() {
                break;
            }
            routed += 1;
        }
        // SAFETY: as above.
        if routed > 0 && unsafe { table.enable() }.is_ok() {
            return Some(IrqRoute {
                _vector: v,
                _msix: Some(table),
                kind: IrqKind::Msix(routed),
            });
        }
        // SAFETY: as above.
        unsafe { table.disable() };
    }
    #[cfg(target_arch = "x86_64")]
    if let Ok(mut msi) = narf_bus::msi::enable_msi(cap, device, 1) {
        // SAFETY: the claimed function's config space; the handler
        // is installed before the message is enabled.
        if unsafe { narf_bus::msi::activate_msi(&mut msi, v, None) }.is_ok()
            // SAFETY: as above.
            && unsafe { narf_bus::msi::enable(&msi) }.is_ok()
        {
            return Some(IrqRoute {
                _vector: v,
                _msix: None,
                kind: IrqKind::Msi,
            });
        }
    }
    dispatch::remove_handler(v, "ccp", cookie);
    dispatch::synchronize_irq(v);
    let _ = vector::free(v);
    None
}

struct Bound {
    dev: Arc<CcpDevice>,
    _irq: Option<IrqRoute>,
}

/// `sp_pci_pm_ops`: `sp_suspend` and `sp_resume` have work for a CCP only.
/// The registration is what makes the bus put the function into D3.
struct SpPm(Option<Arc<CcpDevice>>);

impl DevicePmOps for SpPm {
    fn suspend(&self) -> Result<(), DevicePmError> {
        match &self.0 {
            Some(dev) if !dev.suspend() => Err(DevicePmError::Busy),
            _ => Ok(()),
        }
    }
    fn resume(&self) -> Result<(), DevicePmError> {
        if let Some(dev) = &self.0 {
            dev.resume();
        }
        Ok(())
    }
}

/// Called in the probe, which names the function of the registration.
fn register_pm(name: &str, dev: Option<Arc<CcpDevice>>) {
    narf_power::device_pm::register_device_pm_ops(name, TcbArc::new(SpPm(dev)));
}

fn device_name(device: &BusDevice) -> String {
    match device.kind {
        narf_bus::BusKind::Pcie { addr, .. } => {
            format!("ccp-{:02x}:{:02x}.{}", addr.bus, addr.device, addr.function)
        }
        _ => String::from("ccp"),
    }
}

/// PCI probe of a function with a PSP and no CCP. NARF has no use for the PSP
/// yet, but the function has to sleep with the system.
pub fn probe_psp(device: BusDevice, _cap: Cap<BusDeviceCap, Write>) -> Result<(), ProbeError> {
    register_pm(&device_name(&device), None);
    Ok(())
}

static PROBED: SharedRegistryLock<Vec<Bound>> = SharedRegistryLock::new(Vec::new());

/// CCPs bound so far.
pub fn probed() -> Vec<Arc<CcpDevice>> {
    PROBED.lock().iter().map(|b| b.dev.clone()).collect()
}

fn log(args: core::fmt::Arguments<'_>) {
    let _ = core::fmt::write(&mut narf_console::Writer, args);
}

/// PCI probe (`sp_pci_probe` → `ccp_dev_init`). The PSP shares the
/// function; no NARF driver binds the PSP, and this one touches only
/// the CCP registers at the bottom of BAR2.
pub fn probe(device: BusDevice, cap: Cap<BusDeviceCap, Write>) -> Result<(), ProbeError> {
    let Some(variant) = variant_for(device.id.device) else {
        return Err(ProbeError::NotForThisDriver);
    };
    // ccp_alloc_struct numbers every CCP, usable or not.
    let rng_name = crate::ccp_rng::next_name();
    narf_bus::pci::prepare_memory_probe(&cap, &device).map_err(|_| ProbeError::BadDevice)?;
    let dma =
        narf_bus::dma::configure_masked(&device, DMA_MASK).map_err(|_| ProbeError::BadDevice)?;
    use narf_bus::pci::cmd;
    narf_bus::pci::set_command(
        &cap,
        &device,
        cmd::MEM_SPACE | cmd::BUS_MASTER | cmd::INTX_DISABLE,
    )
    .map_err(|_| ProbeError::BadDevice)?;
    // SAFETY: BAR2 is the CCP/PSP register window; mapping it has no
    // side effect and the driver only touches the CCP range.
    let bar = unsafe { narf_bus::map_bar(&device, CCP_BAR) }.map_err(|_| ProbeError::BadDevice)?;
    if bar.len < CCP_REG_SPAN {
        return Err(ProbeError::BadDevice);
    }
    let name = device_name(&device);
    // `sp_init` keeps the function when the CCP is not for the host.
    register_pm(&name, None);
    let dev = match CcpDevice::init_for(dma, Box::new(BarMmio(bar)), variant, name.clone()) {
        Ok(d) => d,
        Err(InitError::NoAccess) => {
            log(format_args!(
                "  {name}: unable to access the CCP; firmware may be blocking it\n"
            ));
            return Err(ProbeError::NotDriven("firmware keeps the CCP"));
        }
        Err(InitError::NoQueues) => {
            log(format_args!("  {name}: no queue is exposed to the host\n"));
            return Err(ProbeError::NotDriven("no CCP queue for the host"));
        }
        Err(InitError::NoMemory) => return Err(ProbeError::NoMemory),
        Err(e) => {
            log(format_args!("  {name}: CCP not usable ({e:?})\n"));
            return Err(ProbeError::BadDevice);
        }
    };
    let irq = setup_irq(&dev, &device, &cap);
    let irq_kind = irq.as_ref().map_or(IrqKind::Polled, |r| r.kind);
    dev.set_irq_driven(irq.is_some());
    register_pm(&name, Some(dev.clone()));
    let first = {
        let mut p = PROBED.lock();
        p.push(Bound {
            dev: dev.clone(),
            _irq: irq,
        });
        p.len() == 1
    };
    // Linux registers the algorithms once and spreads requests over
    // every CCP; here the first CCP serves them.
    let (ok, failed) = if first {
        register_algs(&dev, "ccp")
    } else {
        (Vec::new(), Vec::new())
    };
    // Like the crypto self-tests: the memcpy channel is offered only
    // after one copy through the engine checks out.
    let dma = memcpy_selftest(&dev) && register_dma(&dev, &name).is_ok();
    // ccp5_init → ccp_register_rng.
    let rng = crate::ccp_rng::register(&dev, &rng_name);
    log(format_args!(
        "  {name}: CCP {:?}, {} queues, irq {:?}, {} algorithms, {} failed self-test, dma memcpy {}, hwrng {}\n",
        variant,
        dev.queues().len(),
        irq_kind,
        ok.len(),
        failed.len(),
        if dma { "on" } else { "off" },
        if rng.is_ok() { rng_name.as_str() } else { "off" },
    ));
    for d in &failed {
        log(format_args!(
            "  {name}: {d} failed its self-test; not used\n"
        ));
    }
    Ok(())
}

/// Copy a 4 KiB pattern through the passthrough engine and compare,
/// leaving the guard bytes past the end untouched.
pub fn memcpy_selftest(dev: &Arc<CcpDevice>) -> bool {
    const LEN: usize = 4096;
    let (Ok(mut src), Ok(mut dst)) = (alloc_dma(&dev.dma, LEN), alloc_dma(&dev.dma, LEN + 64))
    else {
        return false;
    };
    for (i, b) in src.as_mut_slice().iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(13) ^ 0x5a;
    }
    dst.as_mut_slice().fill(0xa5);
    let ok = dev
        .memcpy(dst.dma_addr().raw(), src.dma_addr().raw(), LEN as u64)
        .is_ok()
        && dst.as_slice()[..LEN] == src.as_slice()[..LEN]
        && dst.as_slice()[LEN..].iter().all(|&b| b == 0xa5);
    narf_io::free_coherent(src);
    narf_io::free_coherent(dst);
    ok
}

/// Register the PCI match entries for every v5 CCP, and for the functions with
/// a PSP alone.
pub fn register_pci_driver() {
    use crate::amd_ccp::{CCP_PCI_TABLE, PSP_PCI_TABLE};
    let tables: [(&[(u16, u16)], narf_bus::driver_match::PciProbeFn); 2] =
        [(CCP_PCI_TABLE, probe), (PSP_PCI_TABLE, probe_psp)];
    for (table, probe) in tables {
        for &(vendor, device) in table {
            narf_bus::register_pci_driver(PciMatch {
                name: "ccp",
                kind: MatchKind::VendorDevice { vendor, device },
                probe,
            });
        }
    }
}
