// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The SMU firmware mailbox that amd_pmc and amd_pmf share.
//!
//! AMD client SoCs expose PMFW mailboxes in one 4 KiB MMIO window whose
//! base two SMN registers report. Each driver owns a mailbox there — a
//! message, an argument and a response register at its own offsets —
//! and speaks the same protocol to it (`amd_pmc_send_cmd`,
//! `amd_pmf_send_cmd`): wait for the previous response, clear it, write
//! the argument and the message ID, wait up to 1 s for the new
//! response, and decode it.
//!
//! Each driver serializes its mailbox with a mutex (Linux `dev->lock`,
//! taken for each whole `*_send_cmd`), never with an interrupt-masking
//! spinlock: a transaction waits for PMFW, up to 1 s per response if the
//! SMU wedges. The waits are Linux's `readx_poll_timeout` (a
//! `usleep_range` between response reads) and the data-reply
//! `usleep_range`. A caller that may sleep — a system call on its task's
//! own stack — sleeps there ([`WaitMode::Sleep`]); one that may not — an
//! executor poll, an interrupt-masked section, the suspend-to-idle park,
//! where `CLOCK_MONOTONIC` is frozen — waits on the raw cycle counter
//! ([`WaitMode::Spin`], Linux `poll_timeout_us_atomic`), interrupts left
//! as they are.
//!
//! Ref: drivers/platform/x86/amd/pmc/pmc.c, drivers/platform/x86/amd/pmf/core.c,
//! include/linux/iopoll.h (`poll_timeout_us`).

use narf_lib::mutex::{Mutex, MutexGuard};

/// The window size and its offset from the SMN-reported base
/// (`AMD_PMC_MAPPING_SIZE` / `AMD_PMF_MAPPING_SIZE`,
/// `*_BASE_ADDR_OFFSET`).
pub const MAPPING_SIZE: u64 = 0x1000;
pub const BASE_ADDR_OFFSET: u64 = 0x1_0000;
/// SMN registers holding the window base (`*_BASE_ADDR_LO` / `_HI`).
pub const BASE_ADDR_LO: u32 = 0x13b1_02e8;
pub const BASE_ADDR_HI: u32 = 0x13b1_02ec;
const BASE_ADDR_LO_MASK: u32 = 0xffff;
const BASE_ADDR_HI_MASK: u32 = 0xfff0_0000;

/// Response codes, identical for both mailboxes.
pub const RESULT_OK: u32 = 0x01;
pub const RESULT_CMD_REJECT_BUSY: u32 = 0xfc;
pub const RESULT_CMD_REJECT_PREREQ: u32 = 0xfd;
pub const RESULT_CMD_UNKNOWN: u32 = 0xfe;
pub const RESULT_FAILED: u32 = 0xff;

/// `PMC_MSG_DELAY_MIN_US` / `PMF_MSG_DELAY_MIN_US`: `readx_poll_timeout`'s
/// `sleep_us`, the most it sleeps between two response reads.
pub const MSG_DELAY_MIN_US: u64 = 50; // linux: PMC_MSG_DELAY_MIN_US
/// The least it sleeps between two reads: `poll_timeout_us` sleeps
/// `usleep_range((sleep_us >> 2) + 1, sleep_us)`.
pub const POLL_SLEEP_MIN_US: u64 = (MSG_DELAY_MIN_US >> 2) + 1; // linux: n/a (poll_timeout_us)
/// `RESPONSE_REGISTER_LOOP_MAX`.
const RESPONSE_REGISTER_LOOP_MAX: u64 = 20_000; // linux: RESPONSE_REGISTER_LOOP_MAX
/// `readx_poll_timeout(..., MSG_DELAY_MIN_US, MSG_DELAY_MIN_US *
/// RESPONSE_REGISTER_LOOP_MAX)`: 50 µs × 20000 = 1 s, for both drivers.
pub const RESPONSE_TIMEOUT_NS: u64 = MSG_DELAY_MIN_US * RESPONSE_REGISTER_LOOP_MAX * 1_000;

/// One mailbox's registers, as offsets in the window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MailboxRegs {
    pub message: u32,
    pub argument: u32,
    pub response: u32,
}

/// A failed mailbox transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SmuError {
    /// "failed to talk to SMU" / "SMU response timed out".
    Timeout,
    /// `RESULT_CMD_REJECT_BUSY` (Linux `-EBUSY`).
    Busy,
    /// `RESULT_CMD_UNKNOWN` (Linux `-EINVAL`).
    Unknown,
    /// Any other response, `RESULT_CMD_REJECT_PREREQ` and
    /// `RESULT_FAILED` included (Linux `-EIO`).
    Failed(u32),
}

/// How a mailbox transaction waits for PMFW.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitMode {
    /// Linux's `usleep_range`: the caller sleeps on an hrtimer and its CPU
    /// runs other tasks meanwhile. Only where the caller can park: a task on
    /// its own stack, interrupts on, outside any handler.
    Sleep,
    /// Linux's `udelay` / `poll_timeout_us_atomic`: a busy wait on the raw
    /// cycle counter, interrupts left as the caller has them. For the
    /// contexts that cannot park: an executor poll, a masked section, the
    /// boot and test harness, and the suspend-to-idle park (whose frozen
    /// `CLOCK_MONOTONIC` would never end a timer sleep).
    Spin,
}

impl WaitMode {
    /// The mode the current context allows: [`WaitMode::Sleep`] on a
    /// stackful task (a system call runs on its user task's own stack) with
    /// interrupts on, no handler running and preemption allowed;
    /// [`WaitMode::Spin`] everywhere else.
    pub fn current() -> Self {
        let parkable = narf_scheduler::stackful::current_stackful_waker().is_some()
            && narf_arch::interrupts_enabled()
            && !narf_lib::context::in_irq()
            && narf_scheduler::stackful::preempt_count() == 0;
        if parkable {
            WaitMode::Sleep
        } else {
            WaitMode::Spin
        }
    }
}

/// Register access to the mailbox window, plus a clock for its waits.
pub trait SmuMailbox {
    fn read32(&mut self, offset: u32) -> u32;
    fn write32(&mut self, offset: u32, value: u32);
    /// Nanoseconds on a clock that runs in every context the mailbox is
    /// used in (the raw cycle counter: the suspend-to-idle park freezes
    /// `CLOCK_MONOTONIC`).
    fn now_ns(&mut self) -> u64;
    /// The wait mode for the transaction about to run (set by whoever
    /// took the mailbox's lock). A mailbox that only spins ignores it.
    fn set_wait_mode(&mut self, _mode: WaitMode) {}
    /// Linux `usleep_range(min_us, max_us)`: wait at least `min_us`, as
    /// the transaction's [`WaitMode`] allows. The default spins `min_us`
    /// on [`Self::now_ns`].
    fn usleep_range(&mut self, min_us: u64, _max_us: u64) {
        let end = self.now_ns().saturating_add(min_us.saturating_mul(1000));
        while self.now_ns() < end {
            core::hint::spin_loop();
        }
    }
}

/// [`SmuMailbox::usleep_range`] for real hardware: an hrtimer sleep in
/// [`WaitMode::Sleep`] (`narf_filesystem::wait_sync` parks the calling
/// task until it ends), a raw-counter busy wait in [`WaitMode::Spin`].
pub fn usleep_range(mode: WaitMode, min_us: u64, max_us: u64) {
    match mode {
        WaitMode::Sleep => narf_filesystem::wait_sync(narf_time::usleep_range(min_us, max_us)),
        WaitMode::Spin => spin_us(min_us),
    }
}

/// Busy-wait `us` microseconds on the raw cycle counter (Linux `udelay`).
/// With interrupts masked it keeps servicing TLB-shootdown and membarrier
/// requests, which its CPU cannot take as IPIs meanwhile
/// (`narf_lib::sync::service_masked_spin`).
pub fn spin_us(us: u64) {
    let end = raw_ns().saturating_add(us.saturating_mul(1000));
    while raw_ns() < end {
        if !narf_arch::interrupts_enabled() {
            narf_lib::sync::service_masked_spin();
        }
        core::hint::spin_loop();
    }
}

/// Take a mailbox's lock (Linux `guard(mutex)(&dev->lock)`) from a
/// synchronous caller. [`WaitMode::Sleep`] parks until the lock is handed
/// over; [`WaitMode::Spin`] retries without sleeping, interrupts left as
/// they are.
///
/// A spinning waiter must never wait for a holder that sleeps on its own
/// CPU: the holder would never run again. Drivers keep the contexts that
/// can only spin out of contention instead (see the amd_pmc suspend hold
/// and amd_pmf's deferred pushes).
#[track_caller]
pub fn lock<T>(mutex: &Mutex<T>, mode: WaitMode) -> MutexGuard<'_, T> {
    if mode == WaitMode::Sleep {
        return narf_filesystem::wait_sync(mutex.lock());
    }
    loop {
        if let Some(guard) = mutex.try_lock() {
            return guard;
        }
        if !narf_arch::interrupts_enabled() {
            narf_lib::sync::service_masked_spin();
        }
        core::hint::spin_loop();
    }
}

/// The window's physical base from the two SMN words, masked as Linux
/// masks them (the low word keeps bits 31:20, the high word bits 15:0),
/// plus the offset.
pub fn window(lo: u32, hi: u32) -> u64 {
    let base = (u64::from(hi & BASE_ADDR_LO_MASK) << 32) | u64::from(lo & BASE_ADDR_HI_MASK);
    base + BASE_ADDR_OFFSET
}

/// `readx_poll_timeout(ioread32, response, val, val != 0,
/// MSG_DELAY_MIN_US, MSG_DELAY_MIN_US * RESPONSE_REGISTER_LOOP_MAX)`
/// (include/linux/iopoll.h `poll_timeout_us`): the expiry is sampled
/// before each read, so the register is read once more after the timeout
/// passes, and the caller waits `usleep_range(13, 50)` between reads.
fn wait_response<M: SmuMailbox + ?Sized>(mb: &mut M, regs: &MailboxRegs) -> Result<u32, SmuError> {
    let deadline = mb.now_ns().saturating_add(RESPONSE_TIMEOUT_NS);
    loop {
        let expired = mb.now_ns() > deadline;
        let value = mb.read32(regs.response);
        if value != 0 {
            return Ok(value);
        }
        if expired {
            return Err(SmuError::Timeout);
        }
        mb.usleep_range(POLL_SLEEP_MIN_US, MSG_DELAY_MIN_US);
    }
}

/// `*_send_cmd` without a data reply: wait for the previous response,
/// clear it, write the argument and the message, then wait for and
/// decode the new response.
pub fn send<M: SmuMailbox + ?Sized>(
    mb: &mut M,
    regs: &MailboxRegs,
    arg: u32,
    msg: u32,
) -> Result<(), SmuError> {
    wait_response(mb, regs)?;
    mb.write32(regs.response, 0);
    mb.write32(regs.argument, arg);
    mb.write32(regs.message, msg);
    match wait_response(mb, regs)? {
        RESULT_OK => Ok(()),
        RESULT_CMD_REJECT_BUSY => Err(SmuError::Busy),
        RESULT_CMD_UNKNOWN => Err(SmuError::Unknown),
        other => Err(SmuError::Failed(other)),
    }
}

/// `*_send_cmd` with a data reply: the argument register, read after
/// PMFW has had `usleep_range(settle_min_us, settle_max_us)` to fill it.
pub fn send_read<M: SmuMailbox + ?Sized>(
    mb: &mut M,
    regs: &MailboxRegs,
    arg: u32,
    msg: u32,
    settle_min_us: u64,
    settle_max_us: u64,
) -> Result<u32, SmuError> {
    send(mb, regs, arg, msg)?;
    mb.usleep_range(settle_min_us, settle_max_us);
    Ok(mb.read32(regs.argument))
}

/// The raw monotonic clock the mailbox waits run on.
pub fn raw_ns() -> u64 {
    narf_time::cycles_to_ns(narf_time::raw_cycles())
}

/// The mapped window.
#[derive(Debug)]
pub struct MmioMailbox {
    regs: u64,
    wait: WaitMode,
}

impl MmioMailbox {
    /// `devm_ioremap` of the window at `phys`.
    pub fn map(phys: u64) -> Option<Self> {
        // SAFETY: the SMU mailbox window is device MMIO; Device attributes
        // keep the accesses uncached and ordered. The ioremap cache hands
        // a second driver the same mapping of the shared page.
        let mapping = unsafe {
            narf_memory::ioremap::ioremap(
                phys,
                MAPPING_SIZE,
                narf_memory::ioremap::MmioAttrs::Device,
            )
        }
        .ok()?;
        Some(Self {
            regs: mapping.va(),
            wait: WaitMode::Spin,
        })
    }

    /// The mapped base, for drivers that add their own registers.
    pub fn va(&self) -> u64 {
        self.regs
    }
}

impl SmuMailbox for MmioMailbox {
    fn read32(&mut self, offset: u32) -> u32 {
        debug_assert!(u64::from(offset) + 4 <= MAPPING_SIZE);
        // SAFETY: the window is a Device ioremap of MAPPING_SIZE bytes and
        // every mailbox offset is inside it.
        unsafe { core::ptr::read_volatile((self.regs + u64::from(offset)) as *const u32) }
    }
    fn write32(&mut self, offset: u32, value: u32) {
        debug_assert!(u64::from(offset) + 4 <= MAPPING_SIZE);
        // SAFETY: as for `read32`.
        unsafe { core::ptr::write_volatile((self.regs + u64::from(offset)) as *mut u32, value) }
    }
    fn now_ns(&mut self) -> u64 {
        raw_ns()
    }
    fn set_wait_mode(&mut self, mode: WaitMode) {
        self.wait = mode;
    }
    fn usleep_range(&mut self, min_us: u64, max_us: u64) {
        usleep_range(self.wait, min_us, max_us);
    }
}
