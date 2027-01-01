// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2013-2019 Advanced Micro Devices, Inc.
// Linux sources for portions of this file:
// - drivers/crypto/ccp/ccp-dev-v5.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/crypto/ccp/ccp-dev-v5.c
//   Original authors: Gary R Hook (Advanced Micro Devices, Inc.)
// - drivers/crypto/ccp/ccp-dev.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/crypto/ccp/ccp-dev.c
//   Original authors: Tom Lendacky, Gary R Hook (Advanced Micro Devices, Inc.)
// - drivers/crypto/ccp/ccp-ops.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/crypto/ccp/ccp-ops.c
//   Original authors: Tom Lendacky, Gary R Hook (Advanced Micro Devices, Inc.)
// - drivers/crypto/ccp/ccp-crypto-aes-cmac.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/crypto/ccp/ccp-crypto-aes-cmac.c
//   Original authors: Tom Lendacky (Advanced Micro Devices, Inc.)
// - drivers/crypto/ccp/ccp-crypto-sha.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/crypto/ccp/ccp-crypto-sha.c
//   Original authors: Tom Lendacky, Gary R Hook (Advanced Micro Devices, Inc.)
// NARF references: drivers/crypto/ccp/src/ccp.rs (queue bring-up and
// command path), drivers/crypto/ccp/src/ccp_ops.rs (the flows ported here).
// Linux kernel credits: see LICENSES.md.
// Modified for NARF. Attribution updated 2026-12-16.

//! A synchronous CCP v5 engine with no allocator: the loadable
//! module's driver core, and the same command flows the built-in
//! driver runs (`ccp.rs`, `ccp_ops.rs`) without futures, `Box`,
//! `Vec` or `Arc`.
//!
//! - bring-up is `ccp5_config` / `ccp5other_config` + `ccp5_init`, as
//!   in [`crate::ccp::CcpDevice::init`]: one private LSB region per
//!   exposed queue, a 16-entry ring, a 64 KiB bounce buffer and a
//!   staging buffer per queue, all in fixed arrays sized for the five
//!   hardware queues;
//! - a request takes an idle queue round-robin (a compare-and-swap on
//!   the queue's busy flag), runs its whole flow there, then clears
//!   the key and context slots and the buffers it used. With every
//!   queue busy it waits, bounded, for one: the holders' commands are
//!   bounded themselves;
//! - a command is `ccp5_do_cmd`: descriptor at the ring index with
//!   `IOC`, tail moved, `Q_RUN`, then the queue's interrupt status is
//!   polled (the module has no completion vector of its own; the
//!   built-in driver polls the same registers when it has none). An
//!   error flushes the queue by moving the head to the tail; a command
//!   that does not finish within [`CMD_TIMEOUT_NS`] halts the queue
//!   and marks its slots for clearing.
//!
//! The host supplies BAR2 access, coherent DMA memory below 2^48 and
//! a clock through [`Platform`]: the module over the PCI / BAR / DMA
//! exports, kernel tests over the register model (`ccp_model.rs`).
//!
//! Nothing here may panic: in a module a panic spins the CPU forever.
//! Every slice bound is checked against lengths validated up front,
//! and request sizes are checked before any buffer is touched.

use core::cell::UnsafeCell;
use core::sync::atomic::{fence, AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use zeroize::Zeroize;

use crate::amd_ccp::{
    aes_function, des3_function, ecc_function, lsb_regions_for, passthru_function, queue_reg,
    rsa_function, rsa_o_len, sha_function, xts_function, AesAction, AesKeySize, AesMode, CcpError,
    Des3Mode, Desc, Loc, ShaType, Variant, XtsUnit, BOUNCE_BYTES, BYTESWAP_256BIT, BYTESWAP_NOOP,
    CMD5_AES_MASK, CMD5_CLK_GATE_CTL, CMD5_CMD_TIMEOUT, CMD5_CONFIG_0, CMD5_QUEUE_MASK,
    CMD5_QUEUE_PRIO, CMD5_REQID_CONFIG, CMD5_TRNG_CTL, COMMANDS_PER_QUEUE, DESC_SIZE_BYTES,
    DMA_MASK, ECC_DST_BUF_SIZE, ECC_FUNC_PMUL, ECC_MODULUS_BYTES, ECC_OPERAND_SIZE,
    ECC_RESULT_OFFSET, ECC_RESULT_SUCCESS, ECC_SRC_BUF_SIZE, ENGINE_AES, ENGINE_DES3, ENGINE_ECC,
    ENGINE_PASSTHRU, ENGINE_RSA, ENGINE_SHA, ENGINE_XTS_AES_128, INT_COMPLETION, INT_ERROR,
    LSB_ITEMS_PER_BANK, LSB_ITEM_BYTES, LSB_PRIVATE_MASK_HI, LSB_PRIVATE_MASK_LO,
    LSB_PUBLIC_MASK_HI, LSB_PUBLIC_MASK_LO, MAX_HW_QUEUES, MEMTYPE_SB, MEMTYPE_SYSTEM,
    QUEUE_SIZE_VAL, Q_CONTROL, Q_HEAD_LO, Q_INT_ENABLE, Q_INT_STATUS, Q_INT_STATUS2, Q_MASK_REG,
    Q_RING_BYTES, Q_RUN, Q_SIZE_SHIFT, Q_STATUS, Q_STATUS_ERROR_MASK, Q_TAIL_LO, SCRUB_SLOTS,
    STAGE_BYTES, ST_CTX, ST_KEY, ST_MISC, ST_OUT, ST_ZERO, SUPPORTED_INTERRUPTS, TRNG_OUT_REG,
};

/// Longest a command may run before its queue is halted. Linux waits
/// for the interrupt without a bound; a module callback holding a CPU
/// cannot.
pub const CMD_TIMEOUT_NS: u64 = 1_000_000_000;
/// Longest a request waits for a queue.
pub const ACQUIRE_TIMEOUT_NS: u64 = 2_000_000_000;

const QUEUES: usize = MAX_HW_QUEUES as usize;

// ── Host interface ──────────────────────────────────────────────────

/// Coherent DMA memory the CPU may access.
#[derive(Copy, Clone, Debug)]
pub struct DmaRegion {
    /// CPU address of the first byte.
    pub cpu: *mut u8,
    /// Device (bus) address of the first byte.
    pub bus: u64,
    /// Usable bytes.
    pub len: usize,
    /// The host's handle, for [`Platform::dma_free`].
    pub handle: u64,
}

impl DmaRegion {
    /// No memory.
    pub const EMPTY: Self = Self {
        cpu: core::ptr::null_mut(),
        bus: 0,
        len: 0,
        handle: 0,
    };

    /// The region's bytes.
    ///
    /// # Safety
    /// The region is live and the caller has exclusive CPU access to it
    /// for the lifetime of the slice.
    #[allow(clippy::mut_from_ref)]
    unsafe fn bytes(&self) -> &mut [u8] {
        if self.cpu.is_null() {
            return &mut [];
        }
        // SAFETY: the host handed out `len` bytes at `cpu`; the caller
        // promises liveness and exclusivity.
        unsafe { core::slice::from_raw_parts_mut(self.cpu, self.len) }
    }
}

/// What the engine needs from its host.
pub trait Platform {
    /// Read the CCP register at BAR2 offset `off`; all-ones once the
    /// device is gone.
    fn read32(&self, off: u32) -> u32;
    /// Write the CCP register at BAR2 offset `off`.
    fn write32(&self, off: u32, val: u32);
    /// At least `len` bytes of zeroed coherent DMA memory below
    /// [`DMA_MASK`], CPU-accessible.
    fn dma_alloc(&self, len: usize) -> Option<DmaRegion>;
    /// Give back a region from [`Platform::dma_alloc`].
    fn dma_free(&self, region: DmaRegion);
    /// Monotonic nanoseconds.
    fn now_ns(&self) -> u64;
    /// Wait about `ns` nanoseconds.
    fn delay_ns(&self, ns: u64);
}

// ── The engine ──────────────────────────────────────────────────────

/// One command queue bring-up enabled.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct QueueInfo {
    /// Hardware queue index (0..5).
    pub id: u32,
    /// LSB region the queue owns.
    pub lsb: u32,
    /// First key slot.
    pub sb_key: u32,
    /// First context slot.
    pub sb_ctx: u32,
    /// Ring bus address.
    pub ring: u64,
}

/// Why bring-up failed (as [`crate::ccp::InitError`] in the built-in
/// driver).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum InitError {
    /// `Q_MASK_REG` reads all-ones: firmware is blocking the CCP.
    NoAccess,
    /// No queue is exposed to the host.
    NoQueues,
    /// No exposed queue may use an LSB region.
    NoLsb,
    /// Ring or buffer allocation failed.
    NoMemory,
}

struct QState {
    info: QueueInfo,
    ring: DmaRegion,
    bounce: DmaRegion,
    stage: DmaRegion,
    qcontrol: u32,
    qidx: u32,
    /// The LSB key and context slots may hold key material.
    dirty: bool,
    /// Bounce bytes the current holder wrote.
    bounce_used: usize,
}

impl QState {
    const EMPTY: Self = Self {
        info: QueueInfo {
            id: 0,
            lsb: 0,
            sb_key: 0,
            sb_ctx: 0,
            ring: 0,
        },
        ring: DmaRegion::EMPTY,
        bounce: DmaRegion::EMPTY,
        stage: DmaRegion::EMPTY,
        qcontrol: 0,
        qidx: 0,
        dirty: false,
        bounce_used: 0,
    };
}

struct QSlot {
    /// Held by the one request using the queue; guards `st`.
    busy: AtomicBool,
    st: UnsafeCell<QState>,
}

/// `ccp5other_config` and `ccp5_config`.
fn configure<P: Platform>(plat: &P, variant: Variant) {
    if variant == Variant::V5b {
        plat.write32(CMD5_TRNG_CTL, 0x0001_2D57);
        plat.write32(CMD5_CONFIG_0, 0x0000_0003);
        for _ in 0..12 {
            let rnd = plat.read32(TRNG_OUT_REG);
            plat.write32(CMD5_AES_MASK, rnd);
        }
        plat.write32(CMD5_QUEUE_MASK, 0x0000_001F);
        plat.write32(CMD5_QUEUE_PRIO, 0x0000_5B6D);
        plat.write32(CMD5_CMD_TIMEOUT, 0);
        plat.write32(LSB_PRIVATE_MASK_LO, 0x3FFF_FFFF);
        plat.write32(LSB_PRIVATE_MASK_HI, 0x0000_03FF);
        plat.write32(CMD5_CLK_GATE_CTL, 0x0010_8823);
    }
    plat.write32(CMD5_REQID_CONFIG, 0);
}

/// Turn a queue off, its interrupts masked and acknowledged.
fn stop_queue<P: Platform>(plat: &P, q: u32) {
    plat.write32(queue_reg(q, Q_INT_ENABLE), 0);
    plat.write32(queue_reg(q, Q_CONTROL), 0);
    let _ = plat.read32(queue_reg(q, Q_INT_STATUS2));
    let _ = plat.read32(queue_reg(q, Q_STATUS));
    plat.write32(queue_reg(q, Q_INT_STATUS), SUPPORTED_INTERRUPTS);
}

/// Point a queue at its empty ring and let it run.
fn start_queue<P: Platform>(plat: &P, info: &QueueInfo, qcontrol: u32) {
    plat.write32(queue_reg(info.id, Q_TAIL_LO), info.ring as u32);
    plat.write32(queue_reg(info.id, Q_HEAD_LO), info.ring as u32);
    plat.write32(queue_reg(info.id, Q_CONTROL), qcontrol);
    plat.write32(queue_reg(info.id, Q_INT_ENABLE), SUPPORTED_INTERRUPTS);
}

/// A brought-up CCP: its queues and the host behind them.
pub struct Engine<P: Platform> {
    plat: P,
    variant: Variant,
    n: usize,
    available: u32,
    q: [QSlot; QUEUES],
    rr: AtomicUsize,
    stopped: AtomicBool,
    /// Between [`Self::suspend`] and [`Self::resume`], which hold every
    /// queue's busy flag.
    suspended: AtomicBool,
    /// `LSB_PUBLIC_MASK_LO` and `_HI`.
    lsb_mask: (u32, u32),
    commands: AtomicU64,
    errors: AtomicU64,
    cmd_timeout_ns: AtomicU64,
    acquire_timeout_ns: AtomicU64,
    /// Zero TRNG reads in a row (`hwrng_retries`).
    trng_zeros: AtomicU32,
}

// SAFETY: a queue's state is only reached by the request that won its
// busy flag (acquire/release ordering), or by `release` once every
// queue is idle; the DMA regions are plain memory the engine owns.
unsafe impl<P: Platform + Sync> Sync for Engine<P> {}
// SAFETY: as above; nothing is tied to the creating CPU.
unsafe impl<P: Platform + Send> Send for Engine<P> {}

impl<P: Platform> core::fmt::Debug for Engine<P> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Engine")
            .field("variant", &self.variant)
            .field("queues", &self.n)
            .finish_non_exhaustive()
    }
}

impl<P: Platform> Engine<P> {
    /// Bring the CCP behind `plat` up (`ccp5_config` or
    /// `ccp5other_config`, then `ccp5_init`). Every buffer is allocated
    /// before the first queue is programmed, so a failure leaves no
    /// queue pointing at freed memory.
    pub fn init(plat: P, variant: Variant) -> Result<Self, InitError> {
        configure(&plat, variant);
        let qmr = plat.read32(Q_MASK_REG);
        if qmr == u32::MAX {
            return Err(InitError::NoAccess);
        }
        let available = qmr & ((1 << MAX_HW_QUEUES) - 1);
        if available == 0 {
            return Err(InitError::NoQueues);
        }
        for q in (0..MAX_HW_QUEUES).filter(|q| available & (1 << q) != 0) {
            stop_queue(&plat, q);
        }
        let lo = plat.read32(LSB_PRIVATE_MASK_LO);
        let hi = plat.read32(LSB_PRIVATE_MASK_HI);
        plat.write32(LSB_PUBLIC_MASK_LO, lo);
        plat.write32(LSB_PUBLIC_MASK_HI, hi);
        let status = (u64::from(hi) << 30) | u64::from(lo);

        let mut eng = Self {
            plat,
            variant,
            n: 0,
            available,
            q: [const {
                QSlot {
                    busy: AtomicBool::new(false),
                    st: UnsafeCell::new(QState::EMPTY),
                }
            }; QUEUES],
            rr: AtomicUsize::new(0),
            stopped: AtomicBool::new(false),
            suspended: AtomicBool::new(false),
            lsb_mask: (lo, hi),
            commands: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            cmd_timeout_ns: AtomicU64::new(CMD_TIMEOUT_NS),
            acquire_timeout_ns: AtomicU64::new(ACQUIRE_TIMEOUT_NS),
            trng_zeros: AtomicU32::new(0),
        };
        // ccp_assign_lsbs: each queue gets a private region; queues
        // left without one are not used.
        let mut taken = 0u32;
        for q in (0..MAX_HW_QUEUES).filter(|q| available & (1 << q) != 0) {
            let free = lsb_regions_for(q, status) & !taken;
            if free == 0 {
                continue;
            }
            let lsb = free.trailing_zeros();
            taken |= 1 << lsb;
            let base = lsb * LSB_ITEMS_PER_BANK as u32;
            let st = eng.q[eng.n].st.get_mut();
            st.info = QueueInfo {
                id: q,
                lsb,
                sb_key: base,
                sb_ctx: base + 2,
                ring: 0,
            };
            eng.n += 1;
        }
        if eng.n == 0 {
            return Err(InitError::NoLsb);
        }
        for i in 0..eng.n {
            let ring = eng.alloc(Q_RING_BYTES as usize);
            let bounce = eng.alloc(BOUNCE_BYTES);
            let stage = eng.alloc(STAGE_BYTES);
            let st = eng.q[i].st.get_mut();
            st.ring = ring.unwrap_or(DmaRegion::EMPTY);
            st.bounce = bounce.unwrap_or(DmaRegion::EMPTY);
            st.stage = stage.unwrap_or(DmaRegion::EMPTY);
            // The ring index wraps inside one aligned 512-byte block.
            let ring_ok = ring.is_some_and(|r| r.bus % u64::from(Q_RING_BYTES) == 0);
            if !ring_ok || bounce.is_none() || stage.is_none() {
                eng.free_all();
                return Err(InitError::NoMemory);
            }
        }
        for i in 0..eng.n {
            let st = eng.q[i].st.get_mut();
            let ring_bus = st.ring.bus;
            st.info.ring = ring_bus;
            st.qcontrol =
                (QUEUE_SIZE_VAL << Q_SIZE_SHIFT) | ((((ring_bus >> 32) & 0xffff) as u32) << 16);
            start_queue(&eng.plat, &st.info, st.qcontrol);
        }
        Ok(eng)
    }

    /// `len` bytes of DMA memory the engine may hand the device: not
    /// shorter than asked and wholly inside the 48-bit window.
    fn alloc(&self, len: usize) -> Option<DmaRegion> {
        let r = self.plat.dma_alloc(len)?;
        if r.cpu.is_null() || r.len < len || !bus_ok(r.bus, r.len as u64) {
            self.plat.dma_free(r);
            return None;
        }
        Some(r)
    }

    fn free_all(&mut self) {
        for i in 0..QUEUES {
            let st = self.q[i].st.get_mut();
            for r in [&mut st.ring, &mut st.bounce, &mut st.stage] {
                if !r.cpu.is_null() {
                    // SAFETY: `&mut self`: nothing else reaches the region.
                    unsafe { r.bytes() }.zeroize();
                    self.plat.dma_free(*r);
                }
                *r = DmaRegion::EMPTY;
            }
        }
    }

    /// The host.
    pub fn platform(&self) -> &P {
        &self.plat
    }

    /// The part's programming model.
    pub fn variant(&self) -> Variant {
        self.variant
    }

    /// The queues brought up, in use order.
    pub fn queues(&self) -> impl Iterator<Item = QueueInfo> + '_ {
        // SAFETY: `info` is written only by `init`, before the engine
        // is shared.
        (0..self.n).map(|i| unsafe { (*self.q[i].st.get()).info })
    }

    /// Queues brought up.
    pub fn queue_count(&self) -> usize {
        self.n
    }

    /// `Q_MASK_REG`'s exposed queues.
    pub fn available(&self) -> u32 {
        self.available
    }

    /// (commands run, commands failed or timed out).
    pub fn counters(&self) -> (u64, u64) {
        (
            self.commands.load(Ordering::Relaxed),
            self.errors.load(Ordering::Relaxed),
        )
    }

    /// Override the command and queue-wait bounds (tests).
    pub fn set_timeouts(&self, cmd_ns: u64, acquire_ns: u64) {
        self.cmd_timeout_ns.store(cmd_ns, Ordering::Relaxed);
        self.acquire_timeout_ns.store(acquire_ns, Ordering::Relaxed);
    }

    /// Whether [`Self::stop`] ran.
    pub fn stopped(&self) -> bool {
        self.stopped.load(Ordering::Acquire)
    }

    /// No request holds a queue.
    pub fn idle(&self) -> bool {
        self.q[..self.n]
            .iter()
            .all(|s| !s.busy.load(Ordering::Acquire))
    }

    /// Wait (bounded) for the running requests, then take the queues' busy
    /// flags and keep them: no request can use a queue again, including an
    /// `acquire` that looked before the caller said no. Returns how many
    /// queues it took, from the first on.
    fn take_queues(&self) -> usize {
        let deadline = self.plat.now_ns().saturating_add(
            self.cmd_timeout_ns
                .load(Ordering::Relaxed)
                .saturating_mul(2),
        );
        while !self.idle() {
            if self.plat.now_ns() >= deadline {
                return 0;
            }
            self.plat.delay_ns(10_000);
        }
        self.q[..self.n]
            .iter()
            .take_while(|q| {
                q.busy
                    .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
                    .is_ok()
            })
            .count()
    }

    /// `ccp_dev_suspend`: let the running requests finish and give no queue
    /// to another one until [`Self::resume`]. `false`, with nothing changed,
    /// when they do not finish.
    pub fn suspend(&self) -> bool {
        self.suspended.store(true, Ordering::Release);
        let taken = self.take_queues();
        if taken == self.n {
            return true;
        }
        for q in &self.q[..taken] {
            q.busy.store(false, Ordering::Release);
        }
        self.suspended.store(false, Ordering::Release);
        false
    }

    /// `ccp_dev_resume`, with the registers that D3 lost programmed again. An
    /// engine that does not sleep is left alone.
    pub fn resume(&self) {
        if !self.suspended.load(Ordering::Acquire) {
            return;
        }
        configure(&self.plat, self.variant);
        for q in (0..MAX_HW_QUEUES).filter(|q| self.available & (1 << q) != 0) {
            stop_queue(&self.plat, q);
        }
        self.plat.write32(LSB_PUBLIC_MASK_LO, self.lsb_mask.0);
        self.plat.write32(LSB_PUBLIC_MASK_HI, self.lsb_mask.1);
        for q in &self.q[..self.n] {
            // SAFETY: the suspend holds the busy flag.
            let st = unsafe { &mut *q.st.get() };
            st.qidx = 0;
            start_queue(&self.plat, &st.info, st.qcontrol);
        }
        self.suspended.store(false, Ordering::Release);
        for q in &self.q[..self.n] {
            q.busy.store(false, Ordering::Release);
        }
    }

    /// Refuse new requests, wait (bounded) for the running ones, then
    /// mask the queues' interrupts and stop them. Returns whether
    /// every queue went idle, i.e. whether the device can no longer
    /// touch the engine's buffers.
    pub fn stop(&self) -> bool {
        self.stopped.store(true, Ordering::Release);
        // A suspend holds the queues already.
        if !self.suspended.swap(false, Ordering::AcqRel) && self.take_queues() != self.n {
            return false;
        }
        for i in 0..self.n {
            // SAFETY: the busy flag is ours.
            let st = unsafe { &*self.q[i].st.get() };
            self.plat.write32(queue_reg(st.info.id, Q_INT_ENABLE), 0);
            self.plat
                .write32(queue_reg(st.info.id, Q_CONTROL), st.qcontrol);
        }
        true
    }

    /// Free every buffer. Only after [`Self::stop`] returned true (it
    /// leaves every queue's busy flag taken, so nothing can use them).
    pub fn release(&mut self) {
        self.free_all();
    }

    /// One read of `TRNG_OUT_REG` (0: no data); `None` once stopped or
    /// gone.
    pub fn trng_word(&self) -> Option<u32> {
        if self.stopped() {
            return None;
        }
        if self.suspended.load(Ordering::Acquire) {
            // In D3 the register reads as all ones, which is not random.
            return Some(0);
        }
        match self.plat.read32(TRNG_OUT_REG) {
            u32::MAX => None,
            w => Some(w),
        }
    }

    /// Fill `buf` from the TRNG (Linux `ccp_trng_read`): `Ok(n)` bytes,
    /// 0 when it had nothing yet, `Err` once it returned zeros more
    /// than [`TRNG_RETRIES`] times in a row or the device is gone.
    pub fn trng_read(&self, buf: &mut [u8]) -> Result<usize, CcpError> {
        let mut n = 0;
        while n < buf.len() {
            let Some(word) = self.trng_word() else {
                return if n > 0 { Ok(n) } else { Err(CcpError::Stopped) };
            };
            if word == 0 {
                let seen = self.trng_zeros.fetch_add(1, Ordering::AcqRel);
                if n > 0 {
                    return Ok(n);
                }
                return if seen > TRNG_RETRIES {
                    Err(CcpError::HardwareError(0))
                } else {
                    Ok(0)
                };
            }
            self.trng_zeros.store(0, Ordering::Release);
            let take = (buf.len() - n).min(4);
            buf[n..n + take].copy_from_slice(&word.to_le_bytes()[..take]);
            n += take;
        }
        Ok(n)
    }

    /// Whether every idle queue's bounce and staging buffers hold only
    /// zeros (kernel tests: nothing a request staged outlives it).
    #[cfg(feature = "kernel-test")]
    pub fn buffers_clear(&self) -> bool {
        (0..self.n).all(|i| {
            if self.q[i]
                .busy
                .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_err()
            {
                return true;
            }
            // SAFETY: the busy flag is ours for the read.
            let st = unsafe { &*self.q[i].st.get() };
            // SAFETY: as above.
            let clear = unsafe { st.bounce.bytes() }.iter().all(|&b| b == 0)
                // SAFETY: as above.
                && unsafe { st.stage.bytes() }.iter().all(|&b| b == 0);
            self.q[i].busy.store(false, Ordering::Release);
            clear
        })
    }

    /// Take an idle queue, round-robin (`ccp_enqueue_cmd` without the
    /// request list: the caller waits here, bounded).
    pub fn acquire(&self) -> Result<Grant<'_, P>, CcpError> {
        let start = self.plat.now_ns();
        let limit = self.acquire_timeout_ns.load(Ordering::Relaxed);
        let mut spins = 0u32;
        loop {
            if self.stopped() {
                return Err(CcpError::Stopped);
            }
            if self.suspended.load(Ordering::Acquire) {
                // The caller spins, and no queue comes free in a sleep.
                return Err(CcpError::QueueFull);
            }
            let first = self.rr.load(Ordering::Relaxed) % self.n;
            for i in 0..self.n {
                let q = (first + i) % self.n;
                if self.q[q]
                    .busy
                    .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
                    .is_ok()
                {
                    self.rr.store((q + 1) % self.n, Ordering::Relaxed);
                    if self.stopped() {
                        self.q[q].busy.store(false, Ordering::Release);
                        return Err(CcpError::Stopped);
                    }
                    return Ok(Grant { eng: self, q });
                }
            }
            if self.plat.now_ns().wrapping_sub(start) >= limit {
                return Err(CcpError::QueueFull);
            }
            spins += 1;
            if spins < 32 {
                core::hint::spin_loop();
            } else {
                self.plat.delay_ns(2_000);
            }
        }
    }

    /// Run `f` on a queue, then clear the LSB slots it loaded (also
    /// after an error).
    pub fn on_queue<T>(
        &self,
        f: impl FnOnce(&mut Grant<'_, P>) -> Result<T, CcpError>,
    ) -> Result<T, CcpError> {
        let mut g = self.acquire()?;
        let r = f(&mut g);
        let s = g.scrub();
        let out = r?;
        s?;
        Ok(out)
    }

    /// Copy a 4 KiB pattern through the passthrough engine and
    /// compare, leaving the guard bytes past the end untouched (the
    /// built-in driver's `memcpy_selftest`): the memcpy channel is
    /// offered only after one copy checks out.
    pub fn memcpy_selftest(&self) -> bool {
        const LEN: usize = 4096;
        const GUARD: usize = 64;
        let Some(src) = self.alloc(LEN) else {
            return false;
        };
        let Some(dst) = self.alloc(LEN + GUARD) else {
            self.plat.dma_free(src);
            return false;
        };
        // SAFETY: both regions were just allocated for this call and
        // only this function reaches them until they are freed.
        let (s, d) = unsafe { (src.bytes(), dst.bytes()) };
        for (i, b) in s[..LEN].iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(13) ^ 0x5a;
        }
        d[..LEN + GUARD].fill(0xa5);
        let ok = self.memcpy(dst.bus, src.bus, LEN as u64).is_ok()
            && s[..LEN] == d[..LEN]
            && d[LEN..LEN + GUARD].iter().all(|&b| b == 0xa5);
        self.plat.dma_free(src);
        self.plat.dma_free(dst);
        ok
    }

    /// DMA-engine memcpy: `len` bytes from bus address `src` to `dst`.
    pub fn memcpy(&self, dst: u64, src: u64, len: u64) -> Result<(), CcpError> {
        let len32 = u32::try_from(len).map_err(|_| CcpError::UnalignedLength)?;
        if !bus_ok(src, len) || !bus_ok(dst, len) {
            return Err(CcpError::UnalignedLength);
        }
        self.on_queue(|g| g.passthru(Loc::Sys(src), Loc::Sys(dst), len32, BYTESWAP_NOOP))
    }
}

/// `[addr, addr + len)` is non-empty and inside the 48-bit DMA window.
pub fn bus_ok(addr: u64, len: u64) -> bool {
    len != 0 && addr.checked_add(len).is_some_and(|end| end - 1 <= DMA_MASK)
}

/// Zero TRNG reads in a row before a read fails (`TRNG_RETRIES`).
pub const TRNG_RETRIES: u32 = 10;

// ── Queue ownership ─────────────────────────────────────────────────

/// A queue held by one request.
pub struct Grant<'a, P: Platform> {
    eng: &'a Engine<P>,
    q: usize,
}

impl<P: Platform> core::fmt::Debug for Grant<'_, P> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Grant").field("q", &self.q).finish()
    }
}

impl<P: Platform> Drop for Grant<'_, P> {
    fn drop(&mut self) {
        let st = self.st();
        let used = st.bounce_used.min(st.bounce.len);
        // SAFETY: the busy flag is still ours.
        let bounce = unsafe { st.bounce.bytes() };
        bounce[..used].fill(0);
        st.bounce_used = 0;
        // SAFETY: as above.
        let stage = unsafe { st.stage.bytes() };
        // The host may round the region up (both of ours do, to a page).
        if stage.len() >= STAGE_BYTES {
            stage[..ST_ZERO].fill(0);
            stage[ST_MISC..].fill(0);
        }
        self.eng.q[self.q].busy.store(false, Ordering::Release);
    }
}

impl<'a, P: Platform> Grant<'a, P> {
    #[allow(clippy::mut_from_ref)]
    fn st(&self) -> &mut QState {
        // SAFETY: this grant holds the queue's busy flag, which excludes
        // every other reference to its state.
        unsafe { &mut *self.eng.q[self.q].st.get() }
    }

    /// The queue held.
    pub fn queue(&self) -> QueueInfo {
        self.st().info
    }

    fn bounce(&mut self, upto: usize) -> &mut [u8] {
        let st = self.st();
        st.bounce_used = st.bounce_used.max(upto.min(BOUNCE_BYTES));
        // SAFETY: the busy flag is ours.
        unsafe { st.bounce.bytes() }
    }

    fn bounce_bus(&self) -> u64 {
        self.st().bounce.bus
    }

    fn stage(&mut self) -> &mut [u8] {
        // SAFETY: the busy flag is ours.
        unsafe { self.st().stage.bytes() }
    }

    fn stage_bus(&self) -> u64 {
        self.st().stage.bus
    }

    fn read(&self, reg: u32) -> u32 {
        self.eng.plat.read32(queue_reg(self.st().info.id, reg))
    }

    fn write(&self, reg: u32, val: u32) {
        self.eng
            .plat
            .write32(queue_reg(self.st().info.id, reg), val);
    }

    /// Write `d` to the ring, start the queue and poll for its end
    /// (`ccp5_do_cmd`).
    fn run(&mut self, d: &Desc) -> Result<(), CcpError> {
        let mut d = *d;
        d.set_ioc(true);
        // Drop status left from an earlier command so it cannot read as
        // this one's completion.
        let stale = self.read(Q_INT_STATUS);
        if stale == u32::MAX {
            return Err(CcpError::Stopped);
        }
        if stale != 0 {
            self.write(Q_INT_STATUS, stale);
        }
        let st = self.st();
        let off = (st.qidx * DESC_SIZE_BYTES) as usize;
        {
            // SAFETY: the busy flag is ours.
            let ring = unsafe { st.ring.bytes() };
            let Some(slot) = ring.get_mut(off..off + DESC_SIZE_BYTES as usize) else {
                return Err(CcpError::Stopped);
            };
            for (i, w) in d.dw.iter().enumerate() {
                slot[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
            }
        }
        // The descriptor must be in memory before the tail moves (wmb).
        fence(Ordering::SeqCst);
        st.qidx = (st.qidx + 1) % COMMANDS_PER_QUEUE;
        let tail = (st.info.ring + u64::from(st.qidx * DESC_SIZE_BYTES)) as u32;
        let run = st.qcontrol | Q_RUN;
        self.write(Q_TAIL_LO, tail);
        self.write(Q_CONTROL, run);
        self.eng.commands.fetch_add(1, Ordering::Relaxed);
        self.wait(tail)
    }

    /// Latch and acknowledge the queue's status (`ccp5_irq_bh`):
    /// `Some` once the command completed or failed.
    fn harvest(&mut self, tail: u32) -> Option<Result<(), CcpError>> {
        let st = self.read(Q_INT_STATUS);
        if st == 0 {
            return None;
        }
        if st == u32::MAX {
            return Some(Err(CcpError::Stopped));
        }
        let code = if st & INT_ERROR != 0 {
            self.read(Q_STATUS) & Q_STATUS_ERROR_MASK
        } else {
            0
        };
        self.write(Q_INT_STATUS, st);
        if st & INT_ERROR != 0 {
            // Flush the failed command by moving the head.
            self.write(Q_HEAD_LO, tail);
            self.eng.errors.fetch_add(1, Ordering::Relaxed);
            return Some(Err(CcpError::HardwareError(code)));
        }
        (st & INT_COMPLETION != 0).then_some(Ok(()))
    }

    fn wait(&mut self, tail: u32) -> Result<(), CcpError> {
        let start = self.eng.plat.now_ns();
        let limit = self.eng.cmd_timeout_ns.load(Ordering::Relaxed);
        let mut spins = 0u32;
        loop {
            if let Some(r) = self.harvest(tail) {
                if r == Err(CcpError::Stopped) {
                    self.halt(tail);
                }
                return r;
            }
            // Polled completion also accepts the head reaching the
            // tail, picking up any status latched meanwhile.
            if self.read(Q_HEAD_LO) == tail {
                return self.harvest(tail).unwrap_or(Ok(()));
            }
            if self.eng.plat.now_ns().wrapping_sub(start) >= limit {
                self.halt(tail);
                return Err(CcpError::Timeout);
            }
            spins += 1;
            if spins < 64 {
                core::hint::spin_loop();
            } else {
                self.eng.plat.delay_ns(1_000);
            }
        }
    }

    /// Stop the queue and drop what it was given.
    fn halt(&mut self, tail: u32) {
        let qcontrol = self.st().qcontrol;
        self.write(Q_CONTROL, qcontrol);
        self.write(Q_HEAD_LO, tail);
        self.st().dirty = true;
        self.eng.errors.fetch_add(1, Ordering::Relaxed);
    }

    /// One passthrough copy (`ccp5_perform_passthru`).
    pub fn passthru(&mut self, src: Loc, dst: Loc, len: u32, byteswap: u8) -> Result<(), CcpError> {
        let mut d = Desc::new();
        d.set_engine(ENGINE_PASSTHRU);
        d.set_function(passthru_function(byteswap, 0));
        d.set_eom(true);
        d.set_length(len);
        src.set_src(&mut d);
        dst.set_dst(&mut d);
        if matches!(dst, Loc::Sb(_)) {
            self.st().dirty = true;
        }
        self.run(&d)
    }

    /// Fill `slots` LSB slots at `slot` from a zeroed staging area at
    /// `area` holding `parts` (offset, bytes) (`ccp_copy_to_sb`).
    fn load_slots(
        &mut self,
        area: usize,
        parts: &[(usize, &[u8])],
        slot: u32,
        slots: u32,
        byteswap: u8,
    ) -> Result<(), CcpError> {
        let len = (slots * LSB_ITEM_BYTES) as usize;
        {
            let Some(s) = self.stage().get_mut(area..area + len) else {
                return Err(CcpError::BadKey);
            };
            s.fill(0);
            for &(off, bytes) in parts {
                let Some(dst) = s.get_mut(off..off + bytes.len()) else {
                    return Err(CcpError::BadKey);
                };
                dst.copy_from_slice(bytes);
            }
        }
        let bus = self.stage_bus() + area as u64;
        let r = self.passthru(Loc::Sys(bus), Loc::Sb(slot), len as u32, byteswap);
        if let Some(s) = self.stage().get_mut(area..area + len) {
            s.fill(0);
        }
        r
    }

    /// Copy `slots` LSB slots at `slot` to the staging area at
    /// [`ST_OUT`] (`ccp_copy_from_sb`).
    fn read_slots(&mut self, slot: u32, slots: u32, byteswap: u8) -> Result<(), CcpError> {
        let bus = self.stage_bus() + ST_OUT as u64;
        self.passthru(
            Loc::Sb(slot),
            Loc::Sys(bus),
            slots * LSB_ITEM_BYTES,
            byteswap,
        )
    }

    /// Overwrite the key and context slots with zeros.
    pub fn scrub(&mut self) -> Result<(), CcpError> {
        if !self.st().dirty {
            return Ok(());
        }
        let bus = self.stage_bus() + ST_ZERO as u64;
        let slot = self.st().info.sb_key;
        self.passthru(
            Loc::Sys(bus),
            Loc::Sb(slot),
            SCRUB_SLOTS * LSB_ITEM_BYTES,
            BYTESWAP_NOOP,
        )?;
        self.st().dirty = false;
        Ok(())
    }

    /// Clear slots an earlier request may have left loaded.
    fn prepare(&mut self) -> Result<(), CcpError> {
        self.scrub()
    }

    fn load_aes_key(&mut self, key: &[u8]) -> Result<(), CcpError> {
        let slot = self.st().info.sb_key;
        self.load_slots(ST_KEY, &[(32 - key.len(), key)], slot, 1, BYTESWAP_256BIT)
    }

    fn aes_cmd(&self, function: u16, init: bool, eom: bool, len: usize, at: u64) -> Desc {
        let q = self.st().info;
        let mut d = Desc::new();
        d.set_engine(ENGINE_AES);
        d.set_function(function);
        d.set_init(init);
        d.set_eom(eom);
        d.set_length(len as u32);
        d.set_src(at, MEMTYPE_SYSTEM);
        d.set_dst(at, MEMTYPE_SYSTEM);
        d.set_key(u64::from(q.sb_key * LSB_ITEM_BYTES), MEMTYPE_SB);
        d.set_lsb_cxt_id(q.sb_ctx as u8);
        d
    }

    // ── Flows (ccp-ops.c, as ccp_ops.rs runs them) ──────────────────

    /// AES ECB/CBC/CTR from `src` into `dst` (`ccp_run_aes_cmd`).
    pub fn aes(
        &mut self,
        key: &[u8],
        mode: AesMode,
        action: AesAction,
        iv: &[u8],
        src: &[u8],
        dst: &mut [u8],
    ) -> Result<(), CcpError> {
        let key_size = aes_key_size(key.len())?;
        if !matches!(mode, AesMode::Ecb | AesMode::Cbc | AesMode::Ctr) {
            return Err(CcpError::BadKey);
        }
        if mode != AesMode::Ecb && iv.len() != 16 {
            return Err(CcpError::BadIv);
        }
        if (mode != AesMode::Ctr && src.len() % 16 != 0) || dst.len() != src.len() {
            return Err(CcpError::UnalignedLength);
        }
        if src.is_empty() {
            return Ok(());
        }
        self.prepare()?;
        let q = self.st().info;
        self.load_aes_key(key)?;
        if mode != AesMode::Ecb {
            self.load_slots(ST_CTX, &[(16, iv)], q.sb_ctx, 1, BYTESWAP_256BIT)?;
        }
        let size: u16 = if mode == AesMode::Ctr { 127 } else { 0 };
        let function = aes_function(key_size, mode, action) | size;
        let bus = self.bounce_bus();
        let total = src.len();
        let mut done = 0usize;
        let mut first = true;
        while done < total {
            let n = (total - done).min(BOUNCE_BYTES);
            let last = done + n == total;
            // CTR's partial final block is padded to a whole block and
            // the pad discarded.
            let op_len = n.next_multiple_of(16);
            {
                let b = self.bounce(op_len);
                b[..n].copy_from_slice(&src[done..done + n]);
                b[n..op_len].fill(0);
            }
            let d = self.aes_cmd(function, first && mode != AesMode::Ecb, last, op_len, bus);
            self.run(&d)?;
            dst[done..done + n].copy_from_slice(&self.bounce(op_len)[..n]);
            done += n;
            first = false;
        }
        Ok(())
    }

    /// Digest the concatenation of `parts` into `out`, returning the
    /// digest length (`ccp_run_sha_cmd`, first and final).
    pub fn sha(&mut self, ty: ShaType, parts: &[&[u8]], out: &mut [u8]) -> Result<usize, CcpError> {
        let p = sha_params(ty);
        if out.len() < p.digest {
            return Err(CcpError::UnalignedLength);
        }
        let total = parts
            .iter()
            .try_fold(0usize, |a, p| a.checked_add(p.len()))
            .ok_or(CcpError::UnalignedLength)?;
        let mut init = [0u8; 64];
        let init_len = sha_init_be(ty, &mut init);
        self.prepare()?;
        let q = self.st().info;
        // Initial state into the context slots. SHA-384/512 span two
        // slots with the right half of the state first.
        if p.slots == 1 {
            self.load_slots(
                ST_CTX,
                &[(p.ioffset, &init[..init_len])],
                q.sb_ctx,
                1,
                BYTESWAP_256BIT,
            )?;
        } else {
            self.load_slots(
                ST_CTX,
                &[(32, &init[..32]), (0, &init[32..64])],
                q.sb_ctx,
                2,
                BYTESWAP_256BIT,
            )?;
        }
        let bus = self.bounce_bus();
        let msg_bits = (total as u64).wrapping_mul(8);
        let mut done = 0usize;
        loop {
            // Whole blocks until the last command (BOUNCE_BYTES is a
            // multiple of both block sizes).
            let n = (total - done).min(BOUNCE_BYTES);
            let last = done + n == total;
            copy_parts(&mut self.bounce(n)[..n], parts, done);
            let mut d = Desc::new();
            d.set_engine(ENGINE_SHA);
            d.set_function(sha_function(ty));
            d.set_init(true);
            d.set_eom(last);
            d.set_length(n as u32);
            d.set_src(bus, MEMTYPE_SYSTEM);
            d.set_lsb_cxt_id(q.sb_ctx as u8);
            d.set_sha_msg_bits(if last { msg_bits } else { 0 });
            self.run(&d)?;
            done += n;
            if last {
                break;
            }
        }
        // Read the state back, swapped to big-endian.
        self.read_slots(q.sb_ctx, p.slots as u32, BYTESWAP_256BIT)?;
        let mut s = [0u8; 64];
        s.copy_from_slice(&self.stage()[ST_OUT..ST_OUT + 64]);
        if p.slots == 1 {
            out[..p.digest].copy_from_slice(&s[p.ooffset..p.ooffset + p.digest]);
        } else {
            let hi = 64 - (32 + p.ooffset);
            out[..hi].copy_from_slice(&s[32 + p.ooffset..64]);
            out[hi..p.digest].copy_from_slice(&s[..p.digest - hi]);
        }
        s.zeroize();
        Ok(p.digest)
    }

    /// HMAC-SHA, `H((K ^ opad) ‖ H((K ^ ipad) ‖ m))` in two passes
    /// through the engine, as `ccp-crypto-sha.c` builds `hmac(shaN)`
    /// (a key longer than a block is digested first).
    pub fn hmac(
        &mut self,
        ty: ShaType,
        key: &[u8],
        data: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CcpError> {
        let p = sha_params(ty);
        let mut k = [0u8; 128];
        let mut pad = [0u8; 128];
        let mut ih = [0u8; 64];
        let r = (|| {
            if key.len() > p.block {
                self.sha(ty, &[key], &mut k)?;
            } else {
                k[..key.len()].copy_from_slice(key);
            }
            for i in 0..p.block {
                pad[i] = k[i] ^ 0x36;
            }
            self.sha(ty, &[&pad[..p.block], data], &mut ih)?;
            for i in 0..p.block {
                pad[i] = k[i] ^ 0x5c;
            }
            self.sha(ty, &[&pad[..p.block], &ih[..p.digest]], out)
        })();
        k.zeroize();
        pad.zeroize();
        ih.zeroize();
        r
    }

    /// XTS-AES over exactly one data unit (`ccp_run_xts_aes_cmd`):
    /// `key` is K1 ‖ K2 of 16 or 32 bytes each.
    pub fn xts(
        &mut self,
        key: &[u8],
        action: AesAction,
        iv: &[u8],
        src: &[u8],
        dst: &mut [u8],
    ) -> Result<(), CcpError> {
        let half = key.len() / 2;
        let key_size = match key.len() {
            32 => AesKeySize::Aes128,
            64 => AesKeySize::Aes256,
            _ => return Err(CcpError::BadKey),
        };
        if iv.len() != 16 {
            return Err(CcpError::BadIv);
        }
        let unit = XtsUnit::for_len(src.len()).ok_or(CcpError::UnalignedLength)?;
        if dst.len() != src.len() {
            return Err(CcpError::UnalignedLength);
        }
        self.prepare()?;
        let q = self.st().info;
        // "Version 5 CCPs use a 512-bit space for the key: each portion
        // occupies 256 bits, or one entire slot, and is zero-padded."
        self.load_slots(
            ST_KEY,
            &[(32 - half, &key[..half]), (64 - half, &key[half..])],
            q.sb_key,
            2,
            BYTESWAP_256BIT,
        )?;
        // The tweak is already little-endian: no swap.
        self.load_slots(ST_CTX, &[(0, iv)], q.sb_ctx, 1, BYTESWAP_NOOP)?;
        let n = unit.bytes();
        let bus = self.bounce_bus();
        self.bounce(n)[..n].copy_from_slice(src);
        let mut d = Desc::new();
        d.set_engine(ENGINE_XTS_AES_128);
        d.set_function(xts_function(key_size, action, unit));
        d.set_init(true);
        d.set_eom(true);
        d.set_length(n as u32);
        d.set_src(bus, MEMTYPE_SYSTEM);
        d.set_dst(bus, MEMTYPE_SYSTEM);
        d.set_key(u64::from(q.sb_key * LSB_ITEM_BYTES), MEMTYPE_SB);
        d.set_lsb_cxt_id(q.sb_ctx as u8);
        self.run(&d)?;
        dst.copy_from_slice(&self.bounce(n)[..n]);
        Ok(())
    }

    /// AES-CMAC of `data` (SP 800-38B; `ccp_run_aes_cmac_cmd` with the
    /// padding and subkey choice of `ccp-crypto-aes-cmac.c`). The
    /// subkey seed `L = AES_K(0^128)` comes from the engine too.
    pub fn cmac(&mut self, key: &[u8], data: &[u8]) -> Result<[u8; 16], CcpError> {
        let key_size = aes_key_size(key.len())?;
        self.prepare()?;
        let q = self.st().info;
        self.load_aes_key(key)?;
        let bus = self.bounce_bus();

        // L = AES_K(0) through ECB.
        self.bounce(16)[..16].fill(0);
        let ecb = aes_function(key_size, AesMode::Ecb, AesAction::Encrypt);
        let d = self.aes_cmd(ecb, false, true, 16, bus);
        self.run(&d)?;
        let mut l = [0u8; 16];
        l.copy_from_slice(&self.bounce(16)[..16]);
        let mut k1 = dbl(&l);
        let mut k2 = dbl(&k1);
        l.zeroize();

        // Complete final block → K1, else pad 10* → K2.
        let complete = !data.is_empty() && data.len() % 16 == 0;
        let total = if complete {
            data.len()
        } else {
            (data.len() + 1).next_multiple_of(16)
        };
        let r = (|| {
            let subkey: &[u8; 16] = if complete { &k1 } else { &k2 };
            // Zero IV in the context's low half.
            self.load_slots(ST_CTX, &[], q.sb_ctx, 1, BYTESWAP_256BIT)?;
            let function = aes_function(key_size, AesMode::Cmac, AesAction::Encrypt);
            let mut done = 0usize;
            let mut first = true;
            while done < total {
                let n = (total - done).min(BOUNCE_BYTES);
                let last = done + n == total;
                {
                    let b = self.bounce(n);
                    let have = data.len().saturating_sub(done).min(n);
                    b[..have].copy_from_slice(&data[done..done + have]);
                    b[have..n].fill(0);
                    if last && !complete {
                        b[have] = 0x80;
                    }
                }
                if last {
                    // The subkey in the high half of the context,
                    // keeping the chaining value.
                    self.read_slots(q.sb_ctx, 1, BYTESWAP_256BIT)?;
                    let mut ctx = [0u8; 32];
                    ctx[16..].copy_from_slice(&self.stage()[ST_OUT + 16..ST_OUT + 32]);
                    ctx[..16].copy_from_slice(subkey);
                    let r = self.load_slots(ST_CTX, &[(0, &ctx)], q.sb_ctx, 1, BYTESWAP_256BIT);
                    ctx.zeroize();
                    r?;
                }
                let d = self.aes_cmd(function, first, last, n, bus);
                self.run(&d)?;
                done += n;
                first = false;
            }
            self.read_slots(q.sb_ctx, 1, BYTESWAP_256BIT)?;
            let mut tag = [0u8; 16];
            tag.copy_from_slice(&self.stage()[ST_OUT + 16..ST_OUT + 32]);
            Ok(tag)
        })();
        k1.zeroize();
        k2.zeroize();
        r
    }

    /// AES-GCM from `src` into `dst`, returning the full 16-byte tag
    /// (`ccp_run_aes_gcm_cmd`). The caller compares or truncates it.
    pub fn gcm(
        &mut self,
        key: &[u8],
        iv: &[u8],
        aad: &[u8],
        src: &[u8],
        dst: &mut [u8],
        action: AesAction,
    ) -> Result<[u8; 16], CcpError> {
        let key_size = aes_key_size(key.len())?;
        if iv.len() != GCM_IV_LEN {
            return Err(CcpError::BadIv);
        }
        if dst.len() != src.len() {
            return Err(CcpError::UnalignedLength);
        }
        // J0 = IV ‖ 0^31 ‖ 1.
        let mut j0 = [0u8; 16];
        j0[..12].copy_from_slice(iv);
        j0[15] = 1;
        self.prepare()?;
        let q = self.st().info;
        self.load_aes_key(key)?;
        self.load_slots(ST_CTX, &[(16, &j0)], q.sb_ctx, 1, BYTESWAP_256BIT)?;
        let bus = self.bounce_bus();

        // GHASH over the AAD, zero-padded to whole blocks.
        let ghash_aad = aes_function(key_size, AesMode::Ghash, AesAction::Decrypt);
        let mut done = 0usize;
        let mut init = true;
        while done < aad.len() {
            let n = (aad.len() - done).min(BOUNCE_BYTES);
            let op = n.next_multiple_of(16);
            {
                let b = self.bounce(op);
                b[..n].copy_from_slice(&aad[done..done + n]);
                b[n..op].fill(0);
            }
            let d = self.aes_cmd(ghash_aad, init, false, op, bus);
            self.run(&d)?;
            init = false;
            done += n;
        }

        // GCTR over the text; a partial last block is its own command
        // with its bit length in the size field.
        let gctr = aes_function(key_size, AesMode::Gctr, action);
        let mut done = 0usize;
        let mut init = true;
        while done < src.len() {
            let n = (src.len() - done).min(BOUNCE_BYTES);
            let whole = n & !15;
            let tail = n - whole;
            let op = n.next_multiple_of(16);
            {
                let b = self.bounce(op);
                b[..n].copy_from_slice(&src[done..done + n]);
                b[n..op].fill(0);
            }
            if whole > 0 {
                let d = self.aes_cmd(gctr, init, false, whole, bus);
                self.run(&d)?;
                init = false;
            }
            if tail > 0 {
                let size = (tail * 8 - 1) as u16;
                let d = self.aes_cmd(gctr | size, init, true, 16, bus + whole as u64);
                self.run(&d)?;
                init = false;
            }
            dst[done..done + n].copy_from_slice(&self.bounce(op)[..n]);
            done += n;
        }

        // Restore J0 in the counter half, keeping the hash.
        self.read_slots(q.sb_ctx, 1, BYTESWAP_256BIT)?;
        let mut ctx = [0u8; 32];
        ctx[..16].copy_from_slice(&self.stage()[ST_OUT..ST_OUT + 16]);
        ctx[16..].copy_from_slice(&j0);
        let r = self.load_slots(ST_CTX, &[(0, &ctx)], q.sb_ctx, 1, BYTESWAP_256BIT);
        ctx.zeroize();
        r?;

        // GHASH of len(A) ‖ len(C) in bits → tag.
        let fin = self.stage_bus() + ST_MISC as u64;
        {
            let s = &mut self.stage()[ST_MISC..ST_MISC + 16];
            s[..8].copy_from_slice(&((aad.len() as u64).wrapping_mul(8)).to_be_bytes());
            s[8..].copy_from_slice(&((src.len() as u64).wrapping_mul(8)).to_be_bytes());
        }
        let ghash_final = aes_function(key_size, AesMode::Ghash, AesAction::Encrypt);
        let d = self.aes_cmd(ghash_final, true, true, 16, fin);
        self.run(&d)?;
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&self.stage()[ST_MISC..ST_MISC + 16]);
        self.stage()[ST_MISC..ST_MISC + 16].fill(0);
        Ok(tag)
    }

    /// Three-key TDEA in ECB or CBC mode (`ccp_run_des3_cmd`).
    pub fn des3(
        &mut self,
        key: &[u8],
        mode: Des3Mode,
        action: AesAction,
        iv: &[u8],
        src: &[u8],
        dst: &mut [u8],
    ) -> Result<(), CcpError> {
        if key.len() != 24 {
            return Err(CcpError::BadKey);
        }
        let cbc = match mode {
            Des3Mode::Ecb => false,
            Des3Mode::Cbc => true,
            Des3Mode::Cfb => return Err(CcpError::BadKey),
        };
        if cbc && iv.len() != 8 {
            return Err(CcpError::BadIv);
        }
        if src.len() % 8 != 0 || dst.len() != src.len() {
            return Err(CcpError::UnalignedLength);
        }
        if src.is_empty() {
            return Ok(());
        }
        self.prepare()?;
        let q = self.st().info;
        // Right-aligned K3 ‖ K2 ‖ K1, swapped.
        self.load_slots(
            ST_KEY,
            &[(24, &key[..8]), (16, &key[8..16]), (8, &key[16..])],
            q.sb_key,
            1,
            BYTESWAP_256BIT,
        )?;
        if cbc {
            self.load_slots(ST_CTX, &[(24, iv)], q.sb_ctx, 1, BYTESWAP_256BIT)?;
        }
        let bus = self.bounce_bus();
        let total = src.len();
        let mut done = 0usize;
        while done < total {
            let n = (total - done).min(BOUNCE_BYTES);
            self.bounce(n)[..n].copy_from_slice(&src[done..done + n]);
            let mut d = Desc::new();
            d.set_engine(ENGINE_DES3);
            d.set_function(des3_function(mode, action));
            // Linux keeps INIT on every CBC command.
            d.set_init(cbc);
            d.set_eom(done + n == total);
            d.set_length(n as u32);
            d.set_src(bus, MEMTYPE_SYSTEM);
            d.set_dst(bus, MEMTYPE_SYSTEM);
            d.set_key(u64::from(q.sb_key * LSB_ITEM_BYTES), MEMTYPE_SB);
            d.set_lsb_cxt_id(q.sb_ctx as u8);
            self.run(&d)?;
            dst[done..done + n].copy_from_slice(&self.bounce(n)[..n]);
            done += n;
        }
        Ok(())
    }

    /// `msg^exp mod modulus`, big-endian, into `out[..modulus.len()]`
    /// (`ccp_run_rsa_cmd`, v5). The modulus has no leading zero byte
    /// and `msg` is no longer than it.
    pub fn rsa(
        &mut self,
        exp: &[u8],
        modulus: &[u8],
        msg: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CcpError> {
        let bits = modulus.len() * 8;
        if !(RSA_MIN_BITS..=RSA_MAX_BITS).contains(&bits) || out.len() < modulus.len() {
            return Err(CcpError::InvalidKeySize);
        }
        let o_len = rsa_o_len(bits as u32) as usize;
        if exp.is_empty() || exp.len() > o_len {
            return Err(CcpError::InvalidKeySize);
        }
        if msg.len() > modulus.len() {
            return Err(CcpError::UnalignedLength);
        }
        // Bounce layout: exponent | (modulus ‖ message) | result.
        const EXP: usize = 0;
        const SRC: usize = 4096;
        const DST: usize = 8192;
        {
            let b = self.bounce(DST + o_len);
            b[..DST + o_len].fill(0);
            put_le(&mut b[EXP..EXP + o_len], exp);
            put_le(&mut b[SRC..SRC + o_len], modulus);
            put_le(&mut b[SRC + o_len..SRC + 2 * o_len], msg);
        }
        let bus = self.bounce_bus();
        let mut d = Desc::new();
        d.set_engine(ENGINE_RSA);
        d.set_function(rsa_function(bits as u32));
        d.set_eom(true);
        d.set_length((2 * o_len) as u32);
        d.set_src(bus + SRC as u64, MEMTYPE_SYSTEM);
        d.set_dst(bus + DST as u64, MEMTYPE_SYSTEM);
        d.set_key(bus + EXP as u64, MEMTYPE_SYSTEM);
        let r = self.run(&d);
        let m = modulus.len();
        {
            let b = self.bounce(DST + o_len);
            for (o, s) in out[..m].iter_mut().zip(b[DST..DST + m].iter().rev()) {
                *o = *s;
            }
            // The exponent may be a private key.
            b[..DST + o_len].fill(0);
        }
        if r.is_err() {
            out[..m].fill(0);
        }
        r.map(|()| m)
    }

    /// ECC point multiplication `k·(x, y)` on the curve of prime `p`
    /// and coefficient `a` (`ccp_run_ecc_pm_cmd`). All big-endian, at
    /// most 48 bytes; the result's coordinates are written to `out_x`
    /// and `out_y`, `p.len()` bytes each.
    #[allow(clippy::too_many_arguments)]
    pub fn ecc_mul(
        &mut self,
        p: &[u8],
        a: &[u8],
        x: &[u8],
        y: &[u8],
        k: &[u8],
        out_x: &mut [u8],
        out_y: &mut [u8],
    ) -> Result<(), CcpError> {
        let m = p.len();
        let fits = |v: &[u8]| v.len() <= m;
        if m == 0
            || m > ECC_MODULUS_BYTES
            || !fits(a)
            || !fits(x)
            || !fits(y)
            || k.len() > ECC_MODULUS_BYTES
            || out_x.len() < m
            || out_y.len() < m
        {
            return Err(CcpError::BadEccParam);
        }
        const SRC: usize = 0;
        const DST: usize = 512;
        {
            let b = self.bounce(DST + ECC_DST_BUF_SIZE);
            b[..DST + ECC_DST_BUF_SIZE].fill(0);
            for (slot, be) in [p, x, y, &[1u8][..], a, k].iter().enumerate() {
                let at = SRC + slot * ECC_OPERAND_SIZE;
                put_le(&mut b[at..at + ECC_OPERAND_SIZE], be);
            }
        }
        let bus = self.bounce_bus();
        let mut d = Desc::new();
        d.set_engine(ENGINE_ECC);
        d.set_function(ecc_function(ECC_FUNC_PMUL));
        d.set_eom(true);
        d.set_length(ECC_SRC_BUF_SIZE as u32);
        d.set_src(bus + SRC as u64, MEMTYPE_SYSTEM);
        d.set_dst(bus + DST as u64, MEMTYPE_SYSTEM);
        let r = self.run(&d);
        let b = self.bounce(DST + ECC_DST_BUF_SIZE);
        let flags =
            u16::from_le_bytes([b[DST + ECC_RESULT_OFFSET], b[DST + ECC_RESULT_OFFSET + 1]]);
        for (o, s) in out_x[..m].iter_mut().zip(b[DST..DST + m].iter().rev()) {
            *o = *s;
        }
        let yo = DST + ECC_OPERAND_SIZE;
        for (o, s) in out_y[..m].iter_mut().zip(b[yo..yo + m].iter().rev()) {
            *o = *s;
        }
        // The scalar may be a private key.
        b[..DST + ECC_DST_BUF_SIZE].fill(0);
        let r = match r {
            Ok(()) if flags & ECC_RESULT_SUCCESS == 0 => Err(CcpError::EccFailed),
            r => r,
        };
        if r.is_err() {
            out_x[..m].fill(0);
            out_y[..m].fill(0);
        }
        r
    }
}

/// Little-endian copy of big-endian `be` into `dst` (no longer than
/// `dst`; the rest stays as it was).
fn put_le(dst: &mut [u8], be: &[u8]) {
    for (d, s) in dst.iter_mut().zip(be.iter().rev()) {
        *d = *s;
    }
}

/// Copy `dst.len()` bytes of the concatenation of `parts`, from
/// `offset` on.
fn copy_parts(dst: &mut [u8], parts: &[&[u8]], offset: usize) {
    let mut skip = offset;
    let mut at = 0;
    for p in parts {
        if at == dst.len() {
            break;
        }
        if skip >= p.len() {
            skip -= p.len();
            continue;
        }
        let take = (p.len() - skip).min(dst.len() - at);
        dst[at..at + take].copy_from_slice(&p[skip..skip + take]);
        at += take;
        skip = 0;
    }
}

// ── Shared flow parameters (ccp-ops.c) ──────────────────────────────

/// SHA parameters (`ccp_run_sha_cmd`, v5 branch).
#[derive(Copy, Clone, Debug)]
pub struct ShaParams {
    /// Block bytes.
    pub block: usize,
    /// Digest bytes.
    pub digest: usize,
    /// LSB slots the state occupies.
    pub slots: usize,
    /// Offset of the initial state in the staging buffer.
    pub ioffset: usize,
    /// Offset of the digest in the read-back buffer.
    pub ooffset: usize,
}

/// [`ShaParams`] of `ty`.
pub fn sha_params(ty: ShaType) -> ShaParams {
    let p = |block, digest, slots, ioffset, ooffset| ShaParams {
        block,
        digest,
        slots,
        ioffset,
        ooffset,
    };
    match ty {
        ShaType::Sha1 => p(64, 20, 1, 12, 12),
        ShaType::Sha224 => p(64, 28, 1, 0, 4),
        ShaType::Sha256 => p(64, 32, 1, 0, 0),
        ShaType::Sha384 => p(128, 48, 2, 0, 16),
        ShaType::Sha512 => p(128, 64, 2, 0, 0),
    }
}

/// SHA-1 initial hash value.
pub const SHA1_H: [u32; 5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
/// SHA-224 initial hash value.
pub const SHA224_H: [u32; 8] = [
    0xc1059ed8, 0x367cd507, 0x3070dd17, 0xf70e5939, 0xffc00b31, 0x68581511, 0x64f98fa7, 0xbefa4fa4,
];
/// SHA-256 initial hash value.
pub const SHA256_H: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];
/// SHA-384 initial hash value.
pub const SHA384_H: [u64; 8] = [
    0xcbbb9d5dc1059ed8,
    0x629a292a367cd507,
    0x9159015a3070dd17,
    0x152fecd8f70e5939,
    0x67332667ffc00b31,
    0x8eb44a8768581511,
    0xdb0c2e0d64f98fa7,
    0x47b5481dbefa4fa4,
];
/// SHA-512 initial hash value.
pub const SHA512_H: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

/// The initial state of `ty` as big-endian bytes in `out`
/// (`ccp_sha*_init`); returns its length.
pub fn sha_init_be(ty: ShaType, out: &mut [u8; 64]) -> usize {
    fn put32(out: &mut [u8; 64], h: &[u32]) -> usize {
        for (i, w) in h.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
        }
        h.len() * 4
    }
    fn put64(out: &mut [u8; 64], h: &[u64; 8]) -> usize {
        for (i, w) in h.iter().enumerate() {
            out[i * 8..i * 8 + 8].copy_from_slice(&w.to_be_bytes());
        }
        64
    }
    match ty {
        ShaType::Sha1 => put32(out, &SHA1_H),
        ShaType::Sha224 => put32(out, &SHA224_H),
        ShaType::Sha256 => put32(out, &SHA256_H),
        ShaType::Sha384 => put64(out, &SHA384_H),
        ShaType::Sha512 => put64(out, &SHA512_H),
    }
}

/// The AES key size of a `len`-byte key.
pub fn aes_key_size(len: usize) -> Result<AesKeySize, CcpError> {
    Ok(match len {
        16 => AesKeySize::Aes128,
        24 => AesKeySize::Aes192,
        32 => AesKeySize::Aes256,
        _ => return Err(CcpError::BadKey),
    })
}

/// GF(2^128) doubling for CMAC subkeys (SP 800-38B §6.1, `Rb` 0x87).
pub fn dbl(b: &[u8; 16]) -> [u8; 16] {
    let v = u128::from_be_bytes(*b);
    let r = (v << 1) ^ if v >> 127 != 0 { 0x87 } else { 0 };
    r.to_be_bytes()
}

/// GCM's IV length: J0 is defined here for the 96-bit IV Linux's glue
/// uses.
pub const GCM_IV_LEN: usize = 12;

/// RSA key sizes Linux's CCP glue accepts (`ccp_check_key_length`).
pub const RSA_MIN_BITS: usize = 8;
/// See [`RSA_MIN_BITS`].
pub const RSA_MAX_BITS: usize = 4096;
