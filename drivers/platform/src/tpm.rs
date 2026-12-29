// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md#linux-kernel-credits.
// Modified 2026-12-26: requester-scoped DMA and CPU/device address separation.

//! TPM 2.0 driver — clean-room (CRB + TIS).
//!
//! References (free PDFs, trustedcomputinggroup.org):
//!
//! - **"PC Client Specific TPM Interface Specification (TIS)"**
//!   v1.21 — legacy memory-mapped interface with ACCESS / STS /
//!   DATA_FIFO / DID_VID register block.
//! - **"PC Client Platform TPM Profile (PTP) for TPM 2.0"** rev
//!   1.05 — defines the **CRB (Command/Response Buffer)** interface
//!   used by modern TPMs and QEMU's `swtpm` backend.
//! - **"Trusted Platform Module Library Part 3: Commands"** rev
//!   1.59 — TPM2_GetRandom, TPM2_GetCapability, etc.
//!   <https://trustedcomputinggroup.org/resource/tpm-library-specification/>
//!
//! ## Discovery
//!
//! The control-area address comes from firmware, in order:
//!
//! 1. The **TPM2 ACPI table** (`control_address` field), parsed by
//!    `narf_acpi` — this is the only way to find an AMD fTPM whose
//!    control area firmware publishes at a non-fixed address (TCG
//!    ACPI spec; Linux `tpm_crb.c` discovers the same way). Start
//!    methods 11 (ARM SMC) and 15 (CRB with ARM FF-A) are named in
//!    `drivers/tpm/src/probe.rs` and are **not** driven here — they
//!    have no transport in-tree yet, so a table advertising one is
//!    skipped rather than probed as if it were MMIO CRB.
//! 2. The platform-fixed locality-0 window `0xFED4_0000` (PC Client
//!    PTP §5.2.1.1) when no usable table entry exists.
//!
//! At the chosen base, `TPM_INTERFACE_ID` (offset `0x30`) tells us
//! which interface the silicon exposes — bits[3:0] = 0 means CRB,
//! 0xF means TIS-only. An undefined interface type is a clean
//! `NotPresent`, never a guess.
//!
//! ## CRB register layout (PTP §6)
//!
//! Offsets relative to the control-area base. This map is the one
//! validated against Linux `tpm_crb.c`'s register structs and is
//! identical to the reference model in `drivers/tpm/src/crb.rs`.
//! (The map this file used before #939 based the block at `+0x40`,
//! disagreeing with both other in-tree CRB implementations.)
//!
//! | offset | name                    | width |
//! |--------|-------------------------|-------|
//! | 0x00   | LOC_STATE               | u32   |
//! | 0x08   | LOC_CTRL                | u32   |
//! | 0x0C   | LOC_STS                 | u32   |
//! | 0x30   | INTF_ID                 | u32   |
//! | 0x40   | CTRL_REQ                | u32   |
//! | 0x44   | CTRL_STS                | u32   |
//! | 0x48   | CTRL_CANCEL             | u32   |
//! | 0x4C   | CTRL_START              | u32   |
//! | 0x58   | CMD_SIZE                | u32   |
//! | 0x5C   | CMD_PA_LO               | u32   |
//! | 0x60   | CMD_PA_HI               | u32   |
//! | 0x68   | RSP_SIZE                | u32   |
//! | 0x6C   | RSP_PA_LO               | u32   |
//! | 0x70   | RSP_PA_HI               | u32   |
//!
//! ## CRB buffer contract (PTP §6)
//!
//! The `CMD_*` / `RSP_*` registers are **host-programmed**: the host
//! allocates the command/response buffers and writes their physical
//! addresses + sizes into the chip (cf.
//! `drivers/tpm/src/crb.rs::program_buffers`, which writes all six).
//! Probe therefore allocates host-owned coherent buffers and
//! programs them; firmware is never expected to publish them. The
//! pre-#939 probe *read* the registers as firmware-published and
//! failed `NoCommandBuffer` whenever firmware had left them zero —
//! the expected state — so CRB probe could never succeed on the
//! target laptops.
//!
//! ## Scope
//!
//! x86_64 only for now: off-x86_64 `probe` reports `NotPresent`,
//! preserving the previous stub behaviour. aarch64 CRB arrives via
//! the FF-A/SMC start methods above, which need their own transport.
//!
//! ## Composition (#934)
//!
//! This is the sole production TPM transport. It owns the MMIO
//! probe/submit paths and the probed-device singleton; it does NOT
//! own a wire codec — every command frame it submits is built by
//! the canonical builders in `narf_tpm` (`tpm2` / `commands`), and
//! the device is exposed to consumers through `narf_tpm`'s
//! `TpmDevice` trait and registry. (Registry registration on probe
//! success is the keystone seam, #943/#934.)

extern crate alloc;

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use async_trait::async_trait;
use core::future::Future;
use core::pin::pin;
use core::sync::atomic::{AtomicBool, Ordering};
use core::task::{Context, Poll, Waker};
use narf_lib::tcb_arena::TcbArc;
use narf_tpm::{TpmDevice, TpmError as HighLevelTpmError, TpmInfo};

use narf_lib::mutex::{Mutex, MutexGuard};
use narf_lib::sync::IrqSafeSpinLock;
use narf_power::device_pm::{DevicePmError, DevicePmOps};

/// Platform-fixed locality 0 base for TPM 2.0 (PC Client PTP §5.2.1.1).
/// Used only as the fallback when the TPM2 ACPI table publishes no
/// usable control-area address.
pub const TPM_BASE_LOCALITY_0: u64 = 0xFED4_0000;

/// One locality / control area is 4 KiB (PC Client PTP §5.2).
const TPM_LOCALITY_LEN: u64 = 0x1000;

/// Size of each host-owned CRB buffer. 4 KiB covers the largest
/// TPM 2.0 command/response (TPM_BUFSIZE); CRB transfers are bounded
/// by the programmed size, so this is the transfer ceiling.
const CRB_BUFFER_LEN: usize = 4096;

/// CRB interface identification offset (PTP §6). bits[3:0]:
///   0x0 = CRB  0xF = TIS only.
pub(crate) const REG_INTERFACE_ID: u64 = 0x30;

// CRB control-area registers (offsets relative to the control-area
// base). Identical to drivers/tpm/src/crb.rs — see the module doc.
pub(crate) const REG_LOC_STATE: u64 = 0x00;
pub(crate) const REG_LOC_CTRL: u64 = 0x08;
pub(crate) const REG_CRB_CTRL_REQ: u64 = 0x40;
pub(crate) const REG_CRB_CTRL_STS: u64 = 0x44;
pub(crate) const REG_CRB_CTRL_CANCEL: u64 = 0x48;
pub(crate) const REG_CRB_CTRL_START: u64 = 0x4C;
pub(crate) const REG_CRB_CMD_SIZE: u64 = 0x58;
pub(crate) const REG_CRB_CMD_LO: u64 = 0x5C;
pub(crate) const REG_CRB_CMD_HI: u64 = 0x60;
pub(crate) const REG_CRB_RSP_SIZE: u64 = 0x68;
pub(crate) const REG_CRB_RSP_LO: u64 = 0x6C;
pub(crate) const REG_CRB_RSP_HI: u64 = 0x70;

pub(crate) const LOC_CTRL_REQ_ACCESS: u32 = 1 << 0;
pub(crate) const LOC_CTRL_RELINQUISH: u32 = 1 << 1;
pub(crate) const LOC_STATE_LOC_ASSIGNED: u32 = 1 << 1;

const CTRL_REQ_CMD_READY: u32 = 1 << 0;
const CTRL_REQ_GO_IDLE: u32 = 1 << 1;
const CTRL_STS_ERROR: u32 = 1 << 0;
const CTRL_STS_TPM_IDLE: u32 = 1 << 1;
const CTRL_START_GO: u32 = 1 << 0;

// TIS register layout (TIS v1.21 §5.6), offsets relative to the same
// window base.
pub(crate) const REG_TIS_ACCESS: u64 = 0x00;
pub(crate) const REG_TIS_STS: u64 = 0x18;
pub(crate) const REG_TIS_DATA_FIFO: u64 = 0x24;
pub(crate) const REG_TIS_DID_VID: u64 = 0xF00;

const TIS_ACCESS_REQUEST_USE: u8 = 1 << 1;
const TIS_ACCESS_ACTIVE: u8 = 1 << 5;
const TIS_STS_VALID: u8 = 1 << 7;
const TIS_STS_CMD_READY: u8 = 1 << 6;
const TIS_STS_DATA_AVAIL: u8 = 1 << 4;
const TIS_STS_GO: u8 = 1 << 5;
const TIS_STS_EXPECT: u8 = 1 << 3;
/// `TPM_STS_READ_ZERO`: bits that read as zero, unless nobody answers
/// (a locality that is not held reads 0xFF).
const TIS_STS_READ_ZERO: u8 = 0x23;

/// `TPM2_TIMEOUT_A`, `_B` and `_C` (include/linux/tpm_command.h).
const TIMEOUT_A_MS: u64 = 750;
const TIMEOUT_B_MS: u64 = 4_000;
const TIMEOUT_C_MS: u64 = 200;
/// `TPM_RETRY`: how often a command that got lost on its way is sent.
const TPM_RETRY: u32 = 50;
/// `TPM_VID_IFX`: Infineon, in the low half of DID_VID.
const TIS_VENDOR_INFINEON: u32 = 0x15D1;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TpmKind {
    Crb,
    Tis,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TpmError {
    NotPresent,
    LocalityTimeout,
    BusyTimeout,
    /// Retained for the `narf_tpm::TpmError` mapping. Probe no
    /// longer produces it: since #939 the CRB buffers are
    /// host-owned and host-programmed, so "firmware published no
    /// buffer" is not a failure mode.
    NoCommandBuffer,
    /// Host-side allocation of the CRB command/response buffers
    /// failed.
    BufferAlloc,
    BadResponse,
    /// The chip lost part of a command on its way (`-EIO`), or an
    /// Infineon chip did not say whether it has it (`-EAGAIN`).
    Io,
}

/// `usleep_range` between two looks at a CRB control register
/// (Linux `crb_wait_for_reg_32`).
const CRB_REG_POLL_US: (u64, u64) = (50, 100);
/// `usleep_range` between two looks at a command in progress (Linux
/// `tpm_msleep(TPM_TIMEOUT_POLL)`: one millisecond less
/// `TPM_TIMEOUT_RANGE_US`).
const COMMAND_POLL_US: (u64, u64) = (700, 1_000);
/// `usleep_range` between two looks at a TIS register (Linux
/// `TPM_TIMEOUT_USECS_MIN` / `TPM_TIMEOUT_USECS_MAX`).
const TIS_POLL_US: (u64, u64) = (100, 500);

/// Wait for `cond`, sleeping `every` (a `usleep_range`) between two
/// looks, as Linux's TPM drivers do: a status bit can take seconds
/// on real silicon, and the CPU is free meanwhile. Returns whether
/// `cond` held; it is evaluated once more after `deadline`. The
/// TSC-based `Deadline` uses `RDTSC` directly so the bound does not
/// depend on the timer wheel.
async fn poll_sleeping_until<F: FnMut() -> bool>(
    mut cond: F,
    deadline: narf_time::Deadline,
    every: (u64, u64),
) -> bool {
    loop {
        if cond() {
            return true;
        }
        if deadline.expired() {
            return cond();
        }
        narf_time::usleep_range(every.0, every.1).await;
    }
}

// ── One command at a time ───────────────────────────────────────────

/// How a command reaches the chip.
#[derive(Copy, Clone)]
pub(crate) enum Wire {
    /// The host-owned CRB buffers ([`submit_crb_over`]'s contract), and
    /// their addresses as the chip sees them.
    Crb {
        cmd: SendBufPtr,
        cmd_dma: u64,
        cmd_len: usize,
        rsp: SendBufPtr,
        rsp_dma: u64,
        rsp_len: usize,
    },
    /// The TIS data FIFO.
    Tis,
}

/// What the holder of the chip's mutex knows of the wire.
#[derive(Debug)]
pub(crate) struct ChipState {
    /// The chip may have a command in progress. Still set when the next
    /// submitter takes the mutex, that command never ended: its future
    /// was dropped before the chip answered, or the chip did not answer
    /// in time.
    in_command: bool,
}

impl ChipState {
    /// Put `cmd` on the wire and wait for the answer, after taking
    /// back a command that never ended and, if `buffers_lost`, telling a
    /// CRB chip where its buffers are.
    async fn transmit<R: CrbRegs>(
        &mut self,
        buffers_lost: &AtomicBool,
        regs: &R,
        wire: Wire,
        cmd: &[u8],
    ) -> Result<Vec<u8>, TpmError> {
        if self.in_command {
            cancel(regs, wire).await?;
            self.in_command = false;
        }
        match wire {
            Wire::Crb {
                cmd_dma,
                cmd_len,
                rsp_dma,
                rsp_len,
                ..
            } if buffers_lost.load(Ordering::Acquire) => {
                crb_request_locality(regs).await?;
                buffers_lost.store(false, Ordering::Release);
                crb_program_buffers(regs, cmd_dma, cmd_len as u32, rsp_dma, rsp_len as u32);
            }
            _ => {}
        }
        self.in_command = true;
        let resp = match wire {
            Wire::Crb {
                cmd: cmd_buf,
                cmd_len,
                rsp,
                rsp_len,
                ..
            } => submit_crb_over(regs, cmd_buf, cmd_len, rsp, rsp_len, cmd).await,
            Wire::Tis => submit_tis_over(regs, cmd).await,
        };
        // A chip that ran out of time was asked to cancel, but may
        // still be at it: the next command asks again and waits, or it
        // would take the answer of this one for its own.
        self.in_command = matches!(resp, Err(TpmError::BusyTimeout));
        resp
    }
}

/// Have the chip give up the command in progress (Linux `crb_cancel`)
/// and wait until it has. An error means that it still runs: no other
/// command may go out. A TIS chip needs nothing here: one that is still
/// at a command is not ready, and the commandReady that the next one then
/// starts with aborts it (Linux `tpm_tis_ready`, that driver's `cancel`).
async fn cancel<R: CrbRegs>(regs: &R, wire: Wire) -> Result<(), TpmError> {
    if matches!(wire, Wire::Tis) {
        return Ok(());
    }
    // A command that timed out gave the locality back, and without one
    // the control area is not ours to write.
    if regs.rd32(REG_LOC_STATE) & LOC_STATE_LOC_ASSIGNED == 0 {
        regs.wr32(REG_LOC_CTRL, LOC_CTRL_REQ_ACCESS);
    }
    let granted = poll_sleeping_until(
        || regs.rd32(REG_LOC_STATE) & LOC_STATE_LOC_ASSIGNED != 0,
        narf_time::Deadline::after_ms(750),
        CRB_REG_POLL_US,
    )
    .await;
    if !granted {
        return Err(TpmError::LocalityTimeout);
    }
    regs.wr32(REG_CRB_CTRL_CANCEL, 1);
    let given_up = poll_sleeping_until(
        || regs.rd32(REG_CRB_CTRL_START) & CTRL_START_GO == 0,
        narf_time::Deadline::after_ms(750),
        CRB_REG_POLL_US,
    )
    .await;
    if !given_up {
        crb_release(regs).await;
        return Err(TpmError::BusyTimeout);
    }
    Ok(())
}

/// Linux `chip->tpm_mutex` and the states `tpm_try_get_ops`
/// (drivers/char/tpm/tpm-chip.c) checks under it.
///
/// The chip has one command buffer (or FIFO), and `/dev/tpm0`,
/// `/dev/tpmrm0`, measured boot, attestation and the hwrng feeder
/// all submit to it: each holds the mutex from the locality request
/// to the locality release, so no two commands mix. It is a sleeping
/// lock, held across the waits for the chip.
#[derive(Debug)]
pub(crate) struct ChipOps {
    state: Mutex<ChipState>,
    /// `TPM_CHIP_FLAG_SUSPENDED`.
    suspended: AtomicBool,
    /// `chip->ops == NULL`: `tpm_class_shutdown` ran.
    shut_down: AtomicBool,
    /// The system slept: a CRB chip may no longer know where its buffers
    /// are. The next command tells it, once it has the chip.
    buffers_lost: AtomicBool,
}

impl ChipOps {
    pub(crate) const fn new() -> Self {
        Self {
            state: Mutex::new(ChipState { in_command: false }),
            suspended: AtomicBool::new(false),
            shut_down: AtomicBool::new(false),
            buffers_lost: AtomicBool::new(false),
        }
    }

    /// `tpm_try_get_ops`: wait for the chip, and refuse one that is
    /// suspended or shut down. Dropping the guard is `tpm_put_ops`.
    async fn try_get(&self) -> Result<MutexGuard<'_, ChipState>, TpmError> {
        let chip = self.state.lock().await;
        if self.suspended.load(Ordering::Acquire) || self.shut_down.load(Ordering::Acquire) {
            return Err(TpmError::NotPresent);
        }
        Ok(chip)
    }

    /// One whole command, from the locality request to its release.
    pub(crate) async fn submit<R: CrbRegs>(
        &self,
        regs: &R,
        wire: Wire,
        cmd: &[u8],
    ) -> Result<Vec<u8>, TpmError> {
        let mut chip = self.try_get().await?;
        chip.transmit(&self.buffers_lost, regs, wire, cmd).await
    }

    /// `tpm_pm_suspend` (drivers/char/tpm/tpm-interface.c): wait for
    /// the command in progress, have the chip save its state
    /// (TPM2_Shutdown(STATE)) and refuse commands until
    /// [`Self::resume`]. Whatever the Shutdown answers, the chip is
    /// suspended.
    pub(crate) async fn suspend<R: CrbRegs>(&self, regs: &R, wire: Wire) -> Result<(), TpmError> {
        let mut chip = self.try_get().await?;
        let cmd = narf_tpm::tpm2::shutdown(narf_tpm::tpm2::TPM_SU_STATE);
        let saved = chip
            .transmit(&self.buffers_lost, regs, wire, &cmd)
            .await
            .map(drop);
        self.mark_suspended();
        saved
    }

    /// Refuse commands until [`Self::resume`]. Linux too sets the flag
    /// without the mutex when it did not get the chip.
    fn mark_suspended(&self) {
        self.suspended.store(true, Ordering::Release);
    }

    /// `tpm_pm_resume`: the firmware has restored the TPM's state. As in
    /// Linux no register is touched: a kernel task that the suspend did not
    /// get the chip from may have a command in progress.
    ///
    /// Linux uses the CRB buffers the firmware set up. This driver sets up
    /// its own, so the chip has to hear of them again: it may have lost
    /// power, or, after a hibernation, still have the buffers of the kernel
    /// that restored the image. The next command does that, under the
    /// mutex.
    pub(crate) fn resume(&self) {
        self.buffers_lost.store(true, Ordering::Release);
        self.suspended.store(false, Ordering::Release);
    }

    /// `tpm_class_shutdown` (drivers/char/tpm/tpm-chip.c): wait for
    /// the command in progress, submit TPM2_Shutdown(CLEAR) and
    /// refuse every later command. Returns the chip's response.
    pub(crate) async fn shut_down<R: CrbRegs>(
        &self,
        regs: &R,
        wire: Wire,
    ) -> Result<Vec<u8>, TpmError> {
        let chip = self.state.lock().await;
        self.shut_down_held(chip, regs, wire).await
    }

    /// [`Self::shut_down`] of a chip whose mutex the caller has.
    async fn shut_down_held<R: CrbRegs>(
        &self,
        mut chip: MutexGuard<'_, ChipState>,
        regs: &R,
        wire: Wire,
    ) -> Result<Vec<u8>, TpmError> {
        if self.shut_down.load(Ordering::Acquire) {
            return Err(TpmError::NotPresent);
        }
        let cmd = narf_tpm::tpm2::shutdown(narf_tpm::tpm2::TPM_SU_CLEAR);
        let resp = chip.transmit(&self.buffers_lost, regs, wire, &cmd).await;
        self.shut_down.store(true, Ordering::Release);
        resp
    }

    /// The chip's mutex, for a kernel task that cannot sleep. Its CPU
    /// runs its other kernel tasks meanwhile, so that one of them that
    /// sleeps with a command in progress (the hwrng feeder) can finish
    /// it. Nothing else runs when the chip is free. `None` once
    /// `deadline` has passed.
    pub(crate) fn lock_running_others(
        &self,
        deadline: narf_time::Deadline,
    ) -> Option<MutexGuard<'_, ChipState>> {
        // Queued, not tried again and again: a feeder that reads without
        // a pause would have the mutex back at every look.
        let mut lock = pin!(self.state.lock());
        let mut cx = Context::from_waker(Waker::noop());
        loop {
            if let Poll::Ready(chip) = lock.as_mut().poll(&mut cx) {
                return Some(chip);
            }
            if deadline.expired() {
                return None;
            }
            let _ = narf_scheduler::poll_one_round_nested();
            core::hint::spin_loop();
        }
    }
}

// ── CRB register window + probe core ────────────────────────────────
//
// The probe sequence and both submit paths are written against a
// minimal register-window trait so kernel-test fixtures can drive
// them against a register-level model of the device (see
// `crate::tpm_fixture`) — the same split `drivers/tpm/src/crb.rs`
// uses with its `CrbMmio` trait. The production implementation is
// [`MmioCrbRegs`] over an ioremap'd window.

/// A register window over a TPM control area; offsets are
/// relative to the control-area base. The 32-bit accessors serve
/// the CRB control area and the probe core; the 8-bit accessors
/// serve the TIS register block (ACCESS / STS / DATA_FIFO are
/// byte-wide in TIS v1.21 §5.6).
pub(crate) trait CrbRegs {
    fn rd32(&self, offset: u64) -> u32;
    fn wr32(&self, offset: u64, value: u32);
    fn rd8(&self, offset: u64) -> u8;
    fn wr8(&self, offset: u64, value: u8);
}

/// Production [`CrbRegs`]: volatile MMIO over an ioremap'd window.
struct MmioCrbRegs {
    va: u64,
}

impl CrbRegs for MmioCrbRegs {
    fn rd32(&self, offset: u64) -> u32 {
        // SAFETY: `va` is the device window mapped at probe; `offset`
        // is a register offset inside the 4 KiB locality window.
        unsafe { core::ptr::read_volatile((self.va + offset) as *const u32) }
    }
    fn wr32(&self, offset: u64, value: u32) {
        // SAFETY: as `rd32`.
        unsafe { core::ptr::write_volatile((self.va + offset) as *mut u32, value) }
    }
    fn rd8(&self, offset: u64) -> u8 {
        // SAFETY: as `rd32`.
        unsafe { core::ptr::read_volatile((self.va + offset) as *const u8) }
    }
    fn wr8(&self, offset: u64, value: u8) {
        // SAFETY: as `rd32`.
        unsafe { core::ptr::write_volatile((self.va + offset) as *mut u8, value) }
    }
}

/// Identify the interface a control area exposes, from its
/// `INTF_ID` register. Fails cleanly (`NotPresent`) on an absent
/// window (all-zero / all-ones reads with no TIS `DID_VID` behind
/// them) and on an interface type the PTP does not define — the
/// pre-#939 probe guessed CRB for undefined types.
pub(crate) fn identify<R: CrbRegs>(regs: &R) -> Result<TpmKind, TpmError> {
    let intf = regs.rd32(REG_INTERFACE_ID);
    if intf == 0 || intf == u32::MAX {
        // INTF_ID not implemented (or a floating bus): a TIS part
        // still proves itself through DID_VID.
        let did_vid = regs.rd32(REG_TIS_DID_VID);
        if did_vid == 0 || did_vid == u32::MAX {
            return Err(TpmError::NotPresent);
        }
        return Ok(TpmKind::Tis);
    }
    match intf & 0xF {
        0x0 => Ok(TpmKind::Crb),
        0xF => {
            // TIS-only. Require a sane DID_VID as well, so a garbage
            // control area cannot alias a TIS detection.
            let did_vid = regs.rd32(REG_TIS_DID_VID);
            if did_vid == 0 || did_vid == u32::MAX {
                return Err(TpmError::NotPresent);
            }
            Ok(TpmKind::Tis)
        }
        _ => Err(TpmError::NotPresent),
    }
}

/// CRB bring-up sequence (PTP §6.5, mirroring
/// `drivers/tpm/src/crb.rs::acquire_locality` + `program_buffers`):
/// request locality 0, wait for `LOC_STATE.locAssigned`, then
/// program the six buffer registers with the host-owned buffers.
pub(crate) fn crb_acquire_and_program<R: CrbRegs>(
    regs: &R,
    cmd_phys: u64,
    cmd_size: u32,
    rsp_phys: u64,
    rsp_size: u32,
    locality_deadline: narf_time::Deadline,
) -> Result<(), TpmError> {
    regs.wr32(REG_LOC_CTRL, LOC_CTRL_REQ_ACCESS);
    let granted = narf_scheduler::responsive_spin_until(
        || regs.rd32(REG_LOC_STATE) & LOC_STATE_LOC_ASSIGNED != 0,
        locality_deadline,
    );
    if !granted {
        return Err(TpmError::LocalityTimeout);
    }
    crb_program_buffers(regs, cmd_phys, cmd_size, rsp_phys, rsp_size);
    Ok(())
}

/// Tell the chip where its buffers are, holding locality 0. The buffer
/// registers are host-programmed (module doc): write all six. Nothing is
/// read back as a precondition — firmware leaving them zero is the
/// normal, expected state.
fn crb_program_buffers<R: CrbRegs>(
    regs: &R,
    cmd_phys: u64,
    cmd_size: u32,
    rsp_phys: u64,
    rsp_size: u32,
) {
    regs.wr32(REG_CRB_CMD_SIZE, cmd_size);
    regs.wr32(REG_CRB_CMD_LO, cmd_phys as u32);
    regs.wr32(REG_CRB_CMD_HI, (cmd_phys >> 32) as u32);
    regs.wr32(REG_CRB_RSP_SIZE, rsp_size);
    regs.wr32(REG_CRB_RSP_LO, rsp_phys as u32);
    regs.wr32(REG_CRB_RSP_HI, (rsp_phys >> 32) as u32);
}

/// Request locality 0 and wait for the grant: 750 ms, TIMEOUT_A (Linux
/// `__crb_request_locality`).
async fn crb_request_locality<R: CrbRegs>(regs: &R) -> Result<(), TpmError> {
    regs.wr32(REG_LOC_CTRL, LOC_CTRL_REQ_ACCESS);
    let granted = poll_sleeping_until(
        || regs.rd32(REG_LOC_STATE) & LOC_STATE_LOC_ASSIGNED != 0,
        narf_time::Deadline::after_ms(TIMEOUT_A_MS),
        CRB_REG_POLL_US,
    )
    .await;
    if granted {
        Ok(())
    } else {
        Err(TpmError::LocalityTimeout)
    }
}

#[derive(Debug)]
pub struct Tpm {
    base: u64,
    kind: TpmKind,
    /// Kernel VA of the ioremap'd control-area / locality window at
    /// `base`. All register access for this device goes through it.
    regs_va: u64,
    /// The window is this device's until it drops.
    _window: narf_bus::MmioClaim,
    /// Host-owned CRB command buffer (CRB kind only). Allocated at
    /// probe and programmed into the `CMD_*` registers; kept alive
    /// for the device's lifetime.
    cmd_buf: Option<narf_io::DmaBuffer>,
    /// Host-owned CRB response buffer (CRB kind only).
    rsp_buf: Option<narf_io::DmaBuffer>,
    /// Device identity, cached at probe time by `query_info`
    /// (#941). Holds the unqueried defaults until `try_init_default`
    /// replaces them with the TPM's own GetCapability answer; a
    /// failed query leaves the defaults in place (identity is
    /// diagnostic, not a liveness gate — see `set_info`).
    info: IrqSafeSpinLock<TpmInfo>,
    /// Serializes the commands of every submitter.
    ops: ChipOps,
}

/// The identity `get_info` reports before the probe-time
/// GetCapability query lands (#941): the values the pre-#941 stub
/// returned, kept as the honest "not yet queried" default.
const UNQUERIED_INFO: TpmInfo = TpmInfo {
    manufacturer: 0,
    version: 2,
    spec_level: 159,
};

impl Tpm {
    /// Probe the TPM whose control area / locality window is at
    /// `base`. On success returns either a CRB or TIS implementation
    /// depending on what the silicon advertises.
    ///
    /// # Safety
    /// Caller asserts `base` is a 4 KiB MMIO window backed by a
    /// TPM 2.0 device.
    pub unsafe fn probe(base: u64) -> Result<Self, TpmError> {
        if !cfg!(target_arch = "x86_64") {
            // aarch64 CRB start methods are FF-A/SMC (TPM2 table
            // start methods 11/15), which have no transport in-tree
            // yet. Preserve the previous stub behaviour — probe
            // reports NotPresent — instead of touching a window we
            // cannot drive; see the module doc's scope note.
            return Err(TpmError::NotPresent);
        }
        // A discrete TPM's locality is MMIO, but a firmware TPM keeps its
        // control area in memory the firmware set aside, often ACPI NVS,
        // so this is the claim that takes both and refuses kernel memory.
        // SAFETY: caller-asserted window of this device.
        let window = unsafe { narf_bus::claim_firmware(base, TPM_LOCALITY_LEN, "MSFT0101") }
            .map_err(|_| TpmError::NotPresent)?;
        let regs_va = window.region().virt;
        let regs = MmioCrbRegs { va: regs_va };
        let kind = identify(&regs)?;
        match kind {
            TpmKind::Tis => Ok(Self {
                base,
                kind,
                regs_va,
                _window: window,
                cmd_buf: None,
                rsp_buf: None,
                info: IrqSafeSpinLock::new(UNQUERIED_INFO),
                ops: ChipOps::new(),
            }),
            TpmKind::Crb => {
                // Host-owned buffers, programmed into the chip by
                // `crb_acquire_and_program` (the CRB contract).
                let cmd_buf =
                    narf_io::alloc_staging(CRB_BUFFER_LEN, narf_lib::id::DomainId::DRIVER_0)
                        .map_err(|_| TpmError::BufferAlloc)?;
                let rsp_buf =
                    narf_io::alloc_staging(CRB_BUFFER_LEN, narf_lib::id::DomainId::DRIVER_0)
                        .map_err(|_| TpmError::BufferAlloc)?;
                crb_acquire_and_program(
                    &regs,
                    cmd_buf.phys_addr().raw(),
                    CRB_BUFFER_LEN as u32,
                    rsp_buf.phys_addr().raw(),
                    CRB_BUFFER_LEN as u32,
                    // 750 ms wall-clock — TCG TPM 2.0 Library spec
                    // TIMEOUT_A covers the locality grant.
                    narf_time::Deadline::after_ms(750),
                )?;
                Ok(Self {
                    base,
                    kind,
                    regs_va,
                    _window: window,
                    cmd_buf: Some(cmd_buf),
                    rsp_buf: Some(rsp_buf),
                    info: IrqSafeSpinLock::new(UNQUERIED_INFO),
                    ops: ChipOps::new(),
                })
            }
        }
    }

    pub fn kind(&self) -> TpmKind {
        self.kind
    }
    pub fn base(&self) -> u64 {
        self.base
    }

    fn regs(&self) -> MmioCrbRegs {
        MmioCrbRegs { va: self.regs_va }
    }

    /// Submit a TPM2 command (caller-encoded wire form starting
    /// with the 10-byte `TPM2_RC_HEADER`). Returns the response
    /// bytes (header + body).
    ///
    /// CRB path: writes the command into the host-owned
    /// command buffer programmed at probe, sets CRB_CTRL_START.GO,
    /// polls until the start bit clears, reads the response from
    /// the host-owned response buffer.
    ///
    /// TIS path: writes into the data FIFO, as many bytes at a time
    /// as it takes, checking EXPECT after each lot, sets STS.GO,
    /// drains the FIFO when DATA_AVAIL asserts.
    ///
    /// Async-shaped because the worst-case CRB / TIS poll budgets
    /// run up to 5 s on real silicon (RSA keygen, AMD PSP fTPM
    /// slow paths). A sync spin would block the executor for that
    /// entire window, starving every other task (FB drain, cursor
    /// pump, USB-HID supervisor, init). Each polling loop sleeps
    /// between MMIO reads, as Linux's do, so peers keep running.
    ///
    /// The submitters take turns ([`ChipOps`]); a chip that is
    /// suspended or shut down answers `NotPresent`.
    pub async fn submit(&self, cmd: &[u8]) -> Result<Vec<u8>, TpmError> {
        let wire = self.wire()?;
        let regs = self.regs();
        self.ops.submit(&regs, wire, cmd).await
    }

    fn wire(&self) -> Result<Wire, TpmError> {
        if self.kind == TpmKind::Tis {
            return Ok(Wire::Tis);
        }
        let (Some(cmd_buf), Some(rsp_buf)) = (self.cmd_buf.as_ref(), self.rsp_buf.as_ref()) else {
            // CRB device without its probe-time buffers: cannot
            // happen through `probe`; fail rather than guess.
            return Err(TpmError::BadResponse);
        };
        // The probe-time DMA buffers belong to whoever holds the
        // chip's mutex, which is what `SendBufPtr` asks for.
        Ok(Wire::Crb {
            cmd: SendBufPtr::new(cmd_buf.cpu_mut_ptr::<u8>()),
            cmd_dma: cmd_buf.phys_addr().raw(),
            cmd_len: cmd_buf.len(),
            rsp: SendBufPtr::new(rsp_buf.cpu_mut_ptr::<u8>()),
            rsp_dma: rsp_buf.phys_addr().raw(),
            rsp_len: rsp_buf.len(),
        })
    }

    /// Linux `tpm_pm_suspend`, before the devices lose power.
    async fn pm_suspend(&self) -> Result<(), TpmError> {
        let wire = self.wire()?;
        let regs = self.regs();
        self.ops.suspend(&regs, wire).await
    }

    /// Linux `tpm_class_shutdown`: TPM2_Shutdown(CLEAR), and no
    /// command after it.
    async fn shut_down(&self) -> Result<(), HighLevelTpmError> {
        let wire = self.wire().map_err(high_level_error)?;
        let regs = self.regs();
        shutdown_answer(self.ops.shut_down(&regs, wire).await)
    }

    /// [`Self::shut_down`] for a caller that cannot sleep; `None` if the
    /// chip did not come free in time.
    #[inline(never)]
    fn shut_down_in_place(
        &self,
        deadline: narf_time::Deadline,
    ) -> Option<Result<(), HighLevelTpmError>> {
        if narf_lib::context::in_irq() || narf_lib::context::in_trap_handler() {
            // No task may run from here.
            return spin_for_chip(self.shut_down(), deadline);
        }
        // The rounds are safe here: `reboot(2)`, which sleeps, lets every
        // task run at this point too. After a hibernation's snapshot,
        // where none may, the feeder is stopped and the user tasks are
        // frozen, so the chip is free and no round runs.
        let chip = self.ops.lock_running_others(deadline)?;
        let wire = match self.wire() {
            Ok(wire) => wire,
            Err(e) => return Some(Err(high_level_error(e))),
        };
        let regs = self.regs();
        spin_for_chip(self.ops.shut_down_held(chip, &regs, wire), deadline).map(shutdown_answer)
    }
}

/// What came of a TPM2_Shutdown: a non-zero response code is an error of
/// its own.
fn shutdown_answer(resp: Result<Vec<u8>, TpmError>) -> Result<(), HighLevelTpmError> {
    let resp = resp.map_err(high_level_error)?;
    let _ = narf_tpm::commands::ResponseParser::new(&resp)?;
    Ok(())
}

/// The longest a caller that cannot sleep, or that powers the machine
/// off, waits for the chip: one command of another submitter (at a CRB
/// chip's limits 7.25 s: locality 750 ms, ready 750 ms, command 5 s, idle
/// 750 ms) and its own.
const CHIP_WAIT_MS: u64 = 10_000;

/// Drive `chip_op` for a caller that cannot sleep: a device's suspend
/// callback, or a plain kernel task that must not let others run in the
/// middle of what it does. This CPU runs nothing else meanwhile, so an
/// operation that waits for a task of this CPU ends at `deadline`, with
/// `None`.
#[inline(never)]
fn spin_for_chip<F: Future>(chip_op: F, deadline: narf_time::Deadline) -> Option<F::Output> {
    // Outside any task the bridge's wait would poll the CPU's tasks.
    let _alone = narf_scheduler::sleep_pumps::block_nested();
    narf_scheduler::block_on_spin(narf_time::timeout(deadline, chip_op)).ok()
}

/// The transport's error as the `TpmDevice` trait reports it.
fn high_level_error(e: TpmError) -> HighLevelTpmError {
    match e {
        TpmError::NotPresent => HighLevelTpmError::NotPresent,
        TpmError::LocalityTimeout => HighLevelTpmError::LocalityTimeout,
        TpmError::BusyTimeout => HighLevelTpmError::BusyTimeout,
        TpmError::NoCommandBuffer => HighLevelTpmError::NoCommandBuffer,
        TpmError::BufferAlloc | TpmError::Io => HighLevelTpmError::HardwareError,
        TpmError::BadResponse => HighLevelTpmError::BadResponse,
    }
}

/// A `*mut u8` buffer pointer that may cross an `.await` inside
/// [`submit_crb_over`].
///
/// Raw pointers are `!Send`, which would poison the submit
/// future for the `#[async_trait]` `TpmDevice` surface (its
/// futures must be `Send`). The pointee is a caller-owned
/// command/response buffer under `submit_crb_over`'s safety
/// contract — exclusively owned for the call's duration and
/// backed by coherent DMA memory (production) or fixture-owned
/// memory (kernel tests); neither is tied to a particular
/// thread, so moving an in-flight submit between executor
/// threads is sound.
///
/// Callers wrap the pointer with [`SendBufPtr::new`] *before*
/// the call: an unwrapped `*mut u8` parameter would itself be
/// captured by the seam's future, poisoning it the same way —
/// wrapping inside the callee comes too late.
#[derive(Copy, Clone)]
pub(crate) struct SendBufPtr(*mut u8);

impl SendBufPtr {
    /// Wrap a caller-owned buffer pointer for the submit seam.
    /// The wrap is the caller's assertion of the contract
    /// [`submit_crb_over`] documents for the pointee:
    /// exclusively owned for the call's duration, backed by
    /// memory the device side may read/write, and not
    /// thread-affine.
    pub(crate) fn new(ptr: *mut u8) -> Self {
        Self(ptr)
    }
}

// SAFETY: see the type doc — the pointee buffer is exclusively
// owned for the call's duration and is not thread-affine.
unsafe impl Send for SendBufPtr {}

/// The CRB submit sequence (PTP §6.5) over an abstract register
/// window: request locality 0, set CMD_READY, copy the command into
/// the host-owned command buffer, kick CTRL_START.GO, poll for
/// completion (CANCEL on timeout), read the response out of the
/// host-owned response buffer, then return the device to idle
/// (`CTRL_REQ.goIdle`) and relinquish the locality — the per-command
/// discipline PTP §6.5.2 and Linux `tpm_crb.c` (`crb_go_idle()` +
/// `crb_relinquish_locality()`) implement, and the pre-#942 path
/// omitted: it acquired locality once at probe and held it for the
/// device's lifetime, and never wrote GO_IDLE. Factored out of
/// `Tpm` so kernel-test fixtures can drive the identical
/// sequence against a register-level device model (#946); the method
/// is a thin wrapper passing the device's probe-time DMA buffers.
///
/// # Safety
/// The pointers inside `cmd_buf` / `rsp_buf` must each point
/// at `*_len` bytes of memory the caller owns exclusively for
/// the call's duration and that the device side may read/write
/// (production passes its coherent DMA buffers). Wrapping a
/// pointer in [`SendBufPtr`] is the caller's assertion of
/// exactly this contract.
pub(crate) async fn submit_crb_over<R: CrbRegs>(
    regs: &R,
    cmd_buf: SendBufPtr,
    cmd_buf_len: usize,
    rsp_buf: SendBufPtr,
    rsp_buf_len: usize,
    cmd: &[u8],
) -> Result<Vec<u8>, TpmError> {
    if cmd.is_empty() || cmd.len() > cmd_buf_len {
        return Err(TpmError::BadResponse);
    }
    // 0. Request locality 0. Probe already acquired it once
    // (and programmed the buffers under it), so on the common
    // path this is a re-request of a held locality; a device
    // that lost the grant between commands — a peer locality
    // seized it, or the previous submit released it — is
    // re-acquired here instead of submitting without one.
    crb_request_locality(regs).await?;
    // 1. Set CMD_READY.
    regs.wr32(REG_CRB_CTRL_REQ, CTRL_REQ_CMD_READY);
    // Wait until idle clears (TPM is in command-ready state).
    // 750 ms TIMEOUT_A. Timeout ignored, mirroring prior
    // behaviour — the GO write below will fail loudly if the
    // TPM never left idle.
    let _ = poll_sleeping_until(
        || regs.rd32(REG_CRB_CTRL_STS) & CTRL_STS_TPM_IDLE == 0,
        narf_time::Deadline::after_ms(750),
        CRB_REG_POLL_US,
    )
    .await;
    // 2. Zero the cancel register, so that this command is not
    // cancelled with an earlier one (Linux `crb_send`), and write
    // the command into the host-owned command buffer.
    regs.wr32(REG_CRB_CTRL_CANCEL, 0);
    // SAFETY: the caller contract guarantees `cmd_buf` is valid
    // for `cmd_buf_len` bytes; `cmd.len()` was bounded by it
    // above.
    unsafe {
        for (i, b) in cmd.iter().enumerate() {
            core::ptr::write_volatile(cmd_buf.0.add(i), *b);
        }
    }
    // 3. Kick CRB_CTRL_START.GO.
    regs.wr32(REG_CRB_CTRL_START, CTRL_START_GO);
    // 4. Poll for start bit to self-clear (cmd complete).
    // 5 s wall-clock budget — TIMEOUT_C / TIMEOUT_D worst
    // cases (e.g. RSA keygen). Sleeps between MMIO reads so peer
    // tasks make progress during the wait.
    let done = poll_sleeping_until(
        || regs.rd32(REG_CRB_CTRL_START) & CTRL_START_GO == 0,
        narf_time::Deadline::after_ms(5_000),
        COMMAND_POLL_US,
    )
    .await;
    if !done {
        // Cancel the wedged command before reporting, mirroring
        // `drivers/tpm/src/crb.rs::run_command`, then release
        // the locality like every other exit below — a wedged
        // command must not leave the device held.
        regs.wr32(REG_CRB_CTRL_CANCEL, 1);
        crb_release(regs).await;
        return Err(TpmError::BusyTimeout);
    }
    if regs.rd32(REG_CRB_CTRL_STS) & CTRL_STS_ERROR != 0 {
        crb_release(regs).await;
        return Err(TpmError::BadResponse);
    }
    // 5. Read response from the host-owned response buffer. The
    //    size lives in bytes [2..6] of the response header
    //    (TPM2 §5.6 paragraphSize).
    let mut header = [0u8; 10];
    // SAFETY: the caller contract guarantees `rsp_buf` is valid
    // for `rsp_buf_len` bytes (4096 in production — at least the
    // 10-byte response header).
    unsafe {
        for (i, byte) in header.iter_mut().enumerate() {
            *byte = core::ptr::read_volatile(rsp_buf.0.add(i));
        }
    }
    let resp_size = u32::from_be_bytes([header[2], header[3], header[4], header[5]]);
    if resp_size < 10 || resp_size as usize > rsp_buf_len {
        crb_release(regs).await;
        return Err(TpmError::BadResponse);
    }
    let mut out = alloc::vec![0u8; resp_size as usize];
    for (i, byte) in out.iter_mut().enumerate() {
        // SAFETY: `resp_size <= rsp_buf_len` was checked above,
        // so every `i` addresses a byte inside the response
        // buffer.
        *byte = unsafe { core::ptr::read_volatile(rsp_buf.0.add(i)) };
    }
    // 6. Return the device to idle and relinquish the locality
    // (#942) — every exit after the acquire runs this, so no
    // command, success or failure, leaves the CRB block held.
    crb_release(regs).await;
    Ok(out)
}

/// Return a CRB device to idle and relinquish locality 0 (PTP
/// §6.5.2): write `CTRL_REQ.goIdle`, wait for `CTRL_STS.tpmIdle`
/// (750 ms TIMEOUT_A — the outcome is ignored, mirroring the
/// CMD_READY wait: a TPM that never reports idle still takes the
/// next command's CMD_READY write), then write
/// `LOC_CTRL.relinquish`. The next submit re-requests the
/// locality at its head, so a release here never strands a
/// later command.
async fn crb_release<R: CrbRegs>(regs: &R) {
    regs.wr32(REG_CRB_CTRL_REQ, CTRL_REQ_GO_IDLE);
    let _ = poll_sleeping_until(
        || regs.rd32(REG_CRB_CTRL_STS) & CTRL_STS_TPM_IDLE != 0,
        narf_time::Deadline::after_ms(750),
        CRB_REG_POLL_US,
    )
    .await;
    regs.wr32(REG_LOC_CTRL, LOC_CTRL_RELINQUISH);
}

/// The TIS submit sequence (TIS v1.21) over an abstract register
/// window: request locality 0, push the command into DATA_FIFO
/// ([`tis_send`]), issue STS.GO, then drain the response FIFO while
/// DATA_AVAIL asserts, and release the locality — the step the
/// pre-#942 path omitted (the function ended after the drain,
/// holding locality 0 across commands, which on real TIS silicon
/// stalls or fails the second and later commands). Every exit
/// after the locality request relinquishes it, success or failure,
/// so no command leaves the locality held. Factored out of
/// `Tpm` for the same fixture seam as [`submit_crb_over`]
/// (#946).
pub(crate) async fn submit_tis_over<R: CrbRegs>(regs: &R, cmd: &[u8]) -> Result<Vec<u8>, TpmError> {
    // 1. Request locality 0.
    regs.wr8(REG_TIS_ACCESS, TIS_ACCESS_REQUEST_USE);
    let granted = poll_sleeping_until(
        || regs.rd8(REG_TIS_ACCESS) & TIS_ACCESS_ACTIVE != 0,
        narf_time::Deadline::after_ms(TIMEOUT_A_MS),
        TIS_POLL_US,
    )
    .await;
    if !granted {
        tis_release(regs);
        return Err(TpmError::LocalityTimeout);
    }
    // 2.-3. Write the command into the FIFO.
    if let Err(e) = tis_send(regs, cmd).await {
        tis_release(regs);
        return Err(e);
    }
    // 4. Issue STS.GO.
    regs.wr8(REG_TIS_STS, TIS_STS_GO);
    // 5. Wait for STS.DATA_AVAIL. 5 s wall-clock budget —
    // TIMEOUT_C / TIMEOUT_D worst cases (RSA keygen etc.).
    let done = poll_sleeping_until(
        || {
            let s = tis_status(regs);
            s & (TIS_STS_VALID | TIS_STS_DATA_AVAIL) == (TIS_STS_VALID | TIS_STS_DATA_AVAIL)
        },
        narf_time::Deadline::after_ms(5_000),
        COMMAND_POLL_US,
    )
    .await;
    if !done {
        // `tpm_chip_cancel`: commandReady aborts the command.
        regs.wr8(REG_TIS_STS, TIS_STS_CMD_READY);
        tis_release(regs);
        return Err(TpmError::BusyTimeout);
    }
    // 6. Drain FIFO until DATA_AVAIL clears.
    let mut out: Vec<u8> = Vec::new();
    for _ in 0..0x4000u32 {
        let s = regs.rd8(REG_TIS_STS);
        if s & TIS_STS_DATA_AVAIL == 0 {
            break;
        }
        let b = regs.rd8(REG_TIS_DATA_FIFO);
        out.push(b);
        if out.len() > 0x1000 {
            regs.wr8(REG_TIS_STS, TIS_STS_CMD_READY);
            tis_release(regs);
            return Err(TpmError::BadResponse);
        }
    }
    // Ready for the next command, as at the end of Linux's `tpm_tis_recv`:
    // it finds the chip so, and need not ask for that right after it took
    // the locality.
    regs.wr8(REG_TIS_STS, TIS_STS_CMD_READY);
    // 7. Release locality (#942): write TPM_ACCESS.activeLocality
    // (TIS v1.21 §5.6 step 7; Linux `tpm_tis_release_locality`,
    // called after every recv). The next submit re-requests the
    // locality at its head, so a release here never strands a
    // later command.
    tis_release(regs);
    Ok(out)
}

/// Write `cmd` into the FIFO, from the start again if the chip lost a
/// part of it (Linux `tpm_tis_send_main`, up to its GO).
async fn tis_send<R: CrbRegs>(regs: &R, cmd: &[u8]) -> Result<(), TpmError> {
    for _ in 0..TPM_RETRY {
        match tis_send_data(regs, cmd).await {
            Err(TpmError::Io) => narf_time::usleep_range(TIS_POLL_US.0, TIS_POLL_US.1).await,
            sent => return sent,
        }
    }
    Err(TpmError::Io)
}

/// One attempt of [`tis_send`] (Linux `tpm_tis_send_data`). One that
/// failed leaves the chip ready, the bytes it got thrown away.
async fn tis_send_data<R: CrbRegs>(regs: &R, cmd: &[u8]) -> Result<(), TpmError> {
    let sent = tis_fill_fifo(regs, cmd).await;
    if sent.is_err() {
        regs.wr8(REG_TIS_STS, TIS_STS_CMD_READY);
    }
    sent
}

async fn tis_fill_fifo<R: CrbRegs>(regs: &R, cmd: &[u8]) -> Result<(), TpmError> {
    let Some((last, head)) = cmd.split_last() else {
        return Err(TpmError::BadResponse);
    };
    // commandReady must be set before the FIFO writes, or the device drops
    // the bytes (TIS §5.6, #942). A device in the middle of a command or a
    // response does not have it, and leaves that when it is asked to be
    // ready. One that is ready is not asked: Infineon's STS can stick when
    // commandReady follows the locality request too soon.
    if tis_status(regs) & TIS_STS_CMD_READY == 0 {
        regs.wr8(REG_TIS_STS, TIS_STS_CMD_READY);
        tis_wait_status(regs, TIS_STS_CMD_READY, TIMEOUT_B_MS).await?;
    }
    // As many bytes at a time as the chip has room for. After each lot
    // it says whether it expects more: EXPECT must stay set up to the
    // last byte, which clears it. Anything else means that bytes were
    // lost, and waiting does not bring them back.
    let mut rest = head;
    while !rest.is_empty() {
        let burst = tis_burst_count(regs).await?;
        let (lot, later) = rest.split_at(burst.min(rest.len()));
        for b in lot {
            regs.wr8(REG_TIS_DATA_FIFO, *b);
        }
        rest = later;
        tis_check_expect(regs, true).await?;
    }
    regs.wr8(REG_TIS_DATA_FIFO, *last);
    tis_check_expect(regs, false).await
}

/// Linux `tpm_tis_status`: STS, or 0 where nobody answers.
fn tis_status<R: CrbRegs>(regs: &R) -> u8 {
    let status = regs.rd8(REG_TIS_STS);
    if status & TIS_STS_READ_ZERO != 0 {
        0
    } else {
        status
    }
}

/// Linux `wait_for_tpm_stat`: wait for every bit of `mask` in STS.
async fn tis_wait_status<R: CrbRegs>(regs: &R, mask: u8, timeout_ms: u64) -> Result<(), TpmError> {
    let set = poll_sleeping_until(
        || tis_status(regs) & mask == mask,
        narf_time::Deadline::after_ms(timeout_ms),
        TIS_POLL_US,
    )
    .await;
    if set {
        Ok(())
    } else {
        Err(TpmError::BusyTimeout)
    }
}

/// Whether the chip expects more bytes of the command, as `more` says it
/// must.
async fn tis_check_expect<R: CrbRegs>(regs: &R, more: bool) -> Result<(), TpmError> {
    if let Err(e) = tis_wait_status(regs, TIS_STS_VALID, TIMEOUT_C_MS).await {
        // Linux `TPM_TIS_STATUS_VALID_RETRY`: an Infineon chip's STS can
        // stick without VALID. More time does not help, but sending the
        // command again does.
        let sticks = regs.rd32(REG_TIS_DID_VID) & 0xFFFF == TIS_VENDOR_INFINEON;
        return Err(if sticks { TpmError::Io } else { e });
    }
    if (tis_status(regs) & TIS_STS_EXPECT != 0) == more {
        Ok(())
    } else {
        Err(TpmError::Io)
    }
}

/// Linux `get_burstcount`: how many bytes the FIFO takes at once (bytes 1
/// and 2 of STS), waiting until it takes any.
async fn tis_burst_count<R: CrbRegs>(regs: &R) -> Result<usize, TpmError> {
    let mut burst = 0;
    let any = poll_sleeping_until(
        || {
            burst = (regs.rd32(REG_TIS_STS) >> 8) & 0xFFFF;
            burst != 0
        },
        narf_time::Deadline::after_ms(TIMEOUT_A_MS),
        TIS_POLL_US,
    )
    .await;
    if any {
        Ok(burst as usize)
    } else {
        Err(TpmError::BusyTimeout)
    }
}

/// Release TIS locality 0: write `TPM_ACCESS.activeLocality`,
/// which self-clears the bit in the TPM. A write when the
/// locality is not active is ignored by the device, so this is
/// safe on every exit path, including the locality-request
/// timeout.
fn tis_release<R: CrbRegs>(regs: &R) {
    regs.wr8(REG_TIS_ACCESS, TIS_ACCESS_ACTIVE);
}

impl Tpm {
    /// `TPM2_GetRandom(bytes_requested)` — convenience wrapper.
    /// Returns up to `bytes` bytes of random data. The TPM may
    /// return fewer than requested.
    pub async fn tpm2_get_random(&self, bytes: u16) -> Result<Vec<u8>, TpmError> {
        // The frame comes from the canonical codec in `narf_tpm`
        // (composition, #934) — this transport no longer hand-rolls
        // its own copy of the GetRandom encoding.
        let req = narf_tpm::tpm2::get_random(bytes);
        let resp = self.submit(&req).await?;
        if resp.len() < 12 {
            return Err(TpmError::BadResponse);
        }
        // resp[0..2] = tag, resp[2..6] = size, resp[6..10] = rc,
        // resp[10..12] = randomBytes.size, resp[12..] = data.
        let n = u16::from_be_bytes([resp[10], resp[11]]) as usize;
        if 12 + n > resp.len() {
            return Err(TpmError::BadResponse);
        }
        Ok(resp[12..12 + n].to_vec())
    }
}

impl Tpm {
    /// Cache the identity `query_info` read from the device
    /// (#941). Called by `try_init_default` on the probe success
    /// path, before the device is registered, so `get_info`
    /// answers with the TPM's own values from first visibility.
    pub fn set_info(&self, info: TpmInfo) {
        *self.info.lock() = info;
    }
}

#[async_trait]
impl TpmDevice for Tpm {
    fn get_info(&self) -> TpmInfo {
        // The probe-time GetCapability answer (#941), or the
        // unqueried defaults if the query failed at probe.
        *self.info.lock()
    }

    async fn submit_raw(&self, cmd: &[u8]) -> Result<Vec<u8>, HighLevelTpmError> {
        self.submit(cmd).await.map_err(high_level_error)
    }

    async fn get_random(&self, bytes: u16) -> Result<Vec<u8>, HighLevelTpmError> {
        self.tpm2_get_random(bytes)
            .await
            .map_err(|_| HighLevelTpmError::HardwareError)
    }

    async fn extend_pcr(&self, pcr: u32, digest: &[u8]) -> Result<(), HighLevelTpmError> {
        let req = build_pcr_extend_request(pcr, digest);
        let resp = self.submit_raw(&req).await?;
        // The old hand-rolled path discarded the response unread, so
        // even a well-framed TPM rejection (e.g. TPM_RC_VALUE) was
        // reported to measured boot as success. Validate it.
        validate_pcr_extend_response(&resp)
    }

    async fn read_pcr(&self, pcr: u32) -> Result<Vec<u8>, HighLevelTpmError> {
        // Canonical PCR_Read frame from `narf_tpm` (composition,
        // #934); this transport previously hand-rolled a third copy.
        let mut mask = [0u8; 3];
        if pcr < 24 {
            mask[(pcr / 8) as usize] |= 1 << (pcr % 8);
        }
        let req = narf_tpm::tpm2::pcr_read(narf_tpm::tpm2::TPM_ALG_SHA256, &mask);

        let resp = self.submit_raw(&req).await?;
        // Structural parse of the spec framing (Part 3 §22.6) via
        // the canonical parser. This path previously sliced the
        // digest off the response tail, which coincides with the
        // framing only for a single-PCR response (#1065).
        let parser = narf_tpm::commands::ResponseParser::new(&resp)?;
        parser.parse_pcr_read()
    }
}

/// Build the `TPM2_PCR_Extend` request submitted by `extend_pcr`.
///
/// The frame comes from the canonical `narf_tpm` builder — the
/// `TPM_ST_SESSIONS` + `TPM_RS_PW` encoding of TPM 2.0 Part 3
/// §22.2, identical in structure to
/// `drivers/tpm/src/tpm2/commands.rs::pcr_extend`. A hand-rolled
/// copy here previously emitted `TPM_ST_NO_SESSIONS` with a zero
/// authorizationSize (and a commandSize hardcoded to a 32-byte
/// digest): a real TPM parses the digest count as 0 and rejects
/// the command with `TPM_RC_VALUE` (#937). Factored out of the
/// trait method so the kernel-test fixture
/// (`smoke_tpm_pcr_extend_request_bytes`) can pin the exact wire
/// bytes at this seam without hardware.
pub fn build_pcr_extend_request(pcr: u32, digest: &[u8]) -> Vec<u8> {
    narf_tpm::commands::CommandBuilder::pcr_extend(pcr, digest)
}

/// Validate a `TPM2_PCR_Extend` response: a complete header, a
/// declared size that fits the buffer, and a zero response code.
///
/// Malformed or truncated responses fail clean with a typed error
/// (`BadResponse` for framing, `Rc(..)` for a TPM rejection) —
/// never a panic, never silent success. Factored out so the
/// negative fixture (`smoke_tpm_pcr_extend_response_validation`)
/// can pin the behaviour without hardware.
pub fn validate_pcr_extend_response(resp: &[u8]) -> Result<(), HighLevelTpmError> {
    // Checks length >= 10 and maps a non-zero RC to a typed error.
    let _ = narf_tpm::commands::ResponseParser::new(resp)?;
    // ResponseParser guarantees the 10-byte header is present.
    let size = u32::from_be_bytes([resp[2], resp[3], resp[4], resp[5]]) as usize;
    if size < 10 || size > resp.len() {
        return Err(HighLevelTpmError::BadResponse);
    }
    Ok(())
}

// ── Singleton ──────────────────────────────────────────────────────

static TPM: IrqSafeSpinLock<Option<Arc<Tpm>>> = IrqSafeSpinLock::new(None);

/// Firmware discovery for the default probe: the TPM2 ACPI table's
/// `control_address`, when the table publishes one we can drive.
///
/// Ensures the table is parsed first — `narf_acpi::parse_tpm2` has
/// no boot caller, so this initcall drives it from the RSDP the
/// boot-time SRAT parse cached (the parse is idempotent; a failure
/// just leaves the fixed-window fallback in place).
pub(crate) fn discovered_base() -> Option<u64> {
    if narf_acpi::tpm2_info().is_none() {
        if let Some(rsdp) = narf_acpi::cached_rsdp() {
            // SAFETY: `rsdp` comes from narf_acpi's own boot-parse
            // cache; parse_tpm2 walks the table chain through the
            // kernel phys map and only stores the parsed fields.
            let _ = unsafe { narf_acpi::parse_tpm2(rsdp) };
        }
    }
    let info = narf_acpi::tpm2_info()?;
    // Start methods publishing a memory-mapped control area at
    // `control_address`: 2 (ACPI start method), 6 (memory-mapped),
    // 7 (CRB), 8 (CRB with start method). At that address the
    // device's own INTF_ID decides CRB vs TIS in `probe`. Method 0
    // is NOT_ALLOWED; 11 (ARM SMC) and 15 (CRB with ARM FF-A) have
    // no transport in-tree and are deliberately not probed as MMIO.
    match info.start_method {
        2 | 6 | 7 | 8 if info.control_area_addr != 0 => Some(info.control_area_addr),
        _ => None,
    }
}

/// `ACPI_TPM2_COMMAND_BUFFER_WITH_PLUTON`: the TPM2 table's start
/// method of a Microsoft Pluton.
const START_METHOD_PLUTON: u32 = 13;

/// Whether the chip must not serve as an hwrng source
/// (`TPM_CHIP_FLAG_HWRNG_DISABLED`). `crb_acpi_probe`
/// (drivers/char/tpm/tpm_crb.c) sets it on an AMD CPU for every CRB
/// but a Pluton, the quirk for AMD's PA-410: reading random numbers
/// from the firmware TPM can stall the whole system. A discrete TPM
/// (TIS) on an AMD system stays a source, as in Linux.
pub(crate) fn hwrng_disabled(kind: TpmKind, amd: bool, start_method: u32) -> bool {
    kind == TpmKind::Crb && amd && start_method != START_METHOD_PLUTON
}

/// `boot_cpu_data.x86_vendor == X86_VENDOR_AMD`.
#[cfg(target_arch = "x86_64")]
fn boot_cpu_is_amd() -> bool {
    use narf_arch::x86_64::ident;
    ident::read().vendor == ident::Vendor::Amd
}

#[cfg(not(target_arch = "x86_64"))]
fn boot_cpu_is_amd() -> bool {
    false
}

/// Best-effort initialisation: probe the TPM2-table control area
/// when firmware published one, else the fixed locality-0 window.
/// Used from the Stage::Subsys initcall — silently no-ops on hosts
/// without a TPM. (`pub(crate)` so the discovery-composition
/// fixture can drive the same decision the initcall drives, #946.)
///
/// On a successful probe the device is started (TPM2_Startup,
/// #942), self-tested (TPM2_SelfTest, #942), and then published
/// through two handles on the SAME `Arc<Tpm>`: this crate's
/// singleton (backing `with_tpm` / `is_present` / `kind`) and
/// `narf_tpm::registry` — the dispatch target `frame::measure`
/// consults for hardware PCR extends. The same success path also
/// composes the userspace surface (#940): [`publish_userspace_surface`]
/// installs a transport over the registered device into the
/// `drivers/tpm` bridges, which instantiate `/dev/tpm0`,
/// `/dev/tpmrm0` and `/sys/class/tpm/tpm0`. Publication happens
/// exactly once, on the None→Some transition guarded by the early
/// return above, so a repeated initcall can never double-register
/// the device. The success path also registers the power-off /
/// reboot shutdown hook ([`tpm_shutdown_hook`], #942), which is
/// the device's teardown: TPM2_Shutdown(CLEAR) + unregister.
///
/// A probed device that fails Startup or SelfTest is published
/// through neither handle — `hardware_dispatch_active()` stays
/// honest — and the failure is logged on the console.
pub fn try_init_default() {
    if !cfg!(target_arch = "x86_64") {
        return;
    }
    if TPM.lock().is_some() {
        return;
    }
    let base = discovered_base().unwrap_or(TPM_BASE_LOCALITY_0);
    // SAFETY: boot-time exclusive access; `base` is either the
    // firmware-published TPM control area or the architectural
    // locality-0 window, and `probe` maps it before touching it.
    if let Ok(dev) = unsafe { Tpm::probe(base) } {
        let dev = narf_lib::sync::shared_arc(dev);
        // Lifecycle (#942): a powered-on TPM rejects every command
        // with TPM_RC_INITIALIZE until TPM2_Startup, and this is
        // the only production path that can submit it — measured
        // boot reaches the device through the registry at
        // Stage::Late and previously worked on the target laptops
        // only because firmware had started the TPM during POST.
        // Start the device here, before either handle is published,
        // so the registry contract ("a registered device is a
        // started device", narf-tpm spec §3.3) holds on firmware
        // paths that leave the TPM unstarted too. CLEAR is the
        // power-on form; a firmware-started TPM answers
        // TPM_RC_VALUE, which `TpmDevice::startup` folds into
        // success.
        //
        // The Stage::Subsys initcall runs synchronously on the BSP,
        // not inside an executor poll, no IrqSafeSpinLock is held
        // here (the TPM singleton guard above was dropped with its
        // statement), and nobody else has the chip yet, so its
        // mutex is free — `block_on_spin` is the correct bridge,
        // the same one the fixture seams use to drive these submit
        // paths.
        //
        // Each lifecycle step below fails closed: a device that
        // would not start, or that fails its self-test, is
        // published through neither handle — every command on it
        // would fail, so publishing it would let measured boot
        // claim a hardware anchor that cannot extend.
        if let Err(e) = narf_scheduler::block_on_spin(dev.startup(narf_tpm::StartupType::Clear)) {
            use core::fmt::Write as _;
            let _ = writeln!(
                narf_console::Writer,
                "  tpm: TPM2_Startup failed ({e:?}); device not registered"
            );
            return;
        }
        // Self-test (#942): the incremental form — only the tests
        // not yet run in this power cycle. A TPM in failure mode
        // answers TPM_RC_FAILURE here, at probe, instead of
        // failing every later command with an unexplained error.
        if let Err(e) = narf_scheduler::block_on_spin(dev.self_test(false)) {
            use core::fmt::Write as _;
            let _ = writeln!(
                narf_console::Writer,
                "  tpm: TPM2_SelfTest failed ({e:?}); device not registered"
            );
            return;
        }
        // Identity (#941): read the TPM's own
        // manufacturer / firmware / spec revision via
        // TPM2_GetCapability while the device is still
        // unpublished, so `get_info` answers with real
        // values from first visibility. A failed query is
        // not fatal — the device works without its
        // identity — so log it and keep the unqueried
        // defaults rather than withholding a started TPM.
        match narf_scheduler::block_on_spin(dev.query_info()) {
            Ok(info) => dev.set_info(info),
            Err(e) => {
                use core::fmt::Write as _;
                let _ = writeln!(
                    narf_console::Writer,
                    "  tpm: TPM2_GetCapability failed ({e:?}); device info defaults retained"
                );
            }
        }
        narf_tpm::registry::register(dev.clone());
        // Entropy (Linux `tpm_add_hwrng`): the chip becomes the
        // hwrng source `tpm-rng-N`, fed to the pool by the hwrng
        // core and served on /dev/hwrng while current — unless it
        // is an AMD fTPM (`tpm_is_hwrng_enabled`).
        let start_method = narf_acpi::tpm2_info().map_or(0, |t| t.start_method);
        if hwrng_disabled(dev.kind(), boot_cpu_is_amd(), start_method) {
            narf_console::write_str("  tpm: Disabling hwrng\n");
        } else {
            let dev_dyn: Arc<dyn narf_tpm::TpmDevice> = dev.clone();
            if let Err(e) = narf_tpm::hwrng::add(&dev_dyn) {
                use core::fmt::Write as _;
                let _ = writeln!(
                    narf_console::Writer,
                    "  tpm: hwrng registration failed ({e:?})"
                );
            }
        }
        // Userspace publication (#940): the devfs/sysfs
        // bridges, composed onto the same started device
        // the registry now dispatches through.
        publish_userspace_surface(dev.clone());
        // Attestation (#945): provision the AK now, while
        // the boot is already paying TPM latencies, so the
        // first quote request does not. Log-only on
        // failure — attestation is additive surface; a TPM
        // that cannot provision still registers, publishes,
        // and anchors measured boot. On a firmware-started
        // TPM whose AK a previous boot persisted, this is
        // one ReadPublic round-trip.
        if let Err(e) = narf_scheduler::block_on_spin(crate::tpm_attestation::ensure_ak(&*dev)) {
            use core::fmt::Write as _;
            let _ = writeln!(
                narf_console::Writer,
                "  tpm: AK provisioning failed ({e:?}); attestation unavailable"
            );
        }
        // Teardown (#942): the reboot / power-off shutdown hook
        // (Shutdown(CLEAR) + unregister) runs on every transition
        // out of this boot, so the device is never left registered
        // past the point its state is discarded.
        narf_power::system::register_shutdown_hook("tpm", tpm_shutdown_hook);
        // System sleep: the chip saves its state and takes no command
        // until the resume (Linux `crb_pm` / `tpm_tis_pm`).
        narf_power::device_pm::register_device_pm_ops(
            "tpm",
            TcbArc::new(TpmPm { dev: dev.clone() }),
        );
        *TPM.lock() = Some(dev);
    }
}

/// Power-off / reboot shutdown hook (#942): the TPM's teardown.
///
/// Runs with the system otherwise idle, after the persistent-log
/// flush, in reverse probe
/// order with the other device hooks (Linux `device_shutdown`).
/// The hook must be bounded: it waits for the command another
/// submitter has in progress, then for its own Shutdown (a
/// millisecond-scale command), and gives up after
/// [`CHIP_WAIT_MS`].
///
/// The order is the point, and Linux's (`tpm_class_shutdown`):
/// `TPM2_Shutdown(TPM_SU_CLEAR)` under the chip's mutex, after which
/// the chip refuses every command — a GetRandom the hwrng feeder
/// still asks for fails without reaching it, so its source needs no
/// removal — then
/// the unregisters — the registry (so `frame::measure` stops
/// dispatching hardware extends to a shut-down TPM), the devfs
/// transport (so `/dev/tpm0` writes fail cleanly instead of
/// submitting to a shut-down TPM), and the devfs nodes. CLEAR is
/// the power-off form: the machine is going away, so no state is
/// saved for a resume — Shutdown(STATE) belongs to the chip's
/// suspend callback ([`TpmPm`]), not to this hook. A refused Shutdown
/// still unregisters: a shut-down-or-gone TPM must not stay
/// dispatchable.
///
/// The sysfs node (`/sys/class/tpm/tpm0`) and the securityfs
/// event-log node go with the rest, through
/// `sysfs_bridge::unregister_sysfs_tpm0`.
fn tpm_shutdown_hook() {
    let Some(dev) = TPM.lock().take() else {
        return;
    };
    // Asleep where the caller can sleep (`reboot(2)`), so that a
    // command in progress on this CPU can finish; a plain kernel task
    // (the power button's) has its CPU run the others instead.
    let deadline = narf_time::Deadline::after_ms(CHIP_WAIT_MS);
    let outcome = if narf_filesystem::wait_sync_can_complete() {
        narf_filesystem::wait_sync(narf_time::timeout(deadline, dev.shut_down())).ok()
    } else {
        dev.shut_down_in_place(deadline)
    };
    if !matches!(outcome, Some(Ok(()))) {
        use core::fmt::Write as _;
        let _ = writeln!(
            narf_console::Writer,
            "  tpm: TPM2_Shutdown(CLEAR) failed ({outcome:?}) at power-off; unregistering anyway"
        );
    }
    let dev_dyn: Arc<dyn narf_tpm::TpmDevice> = dev;
    let _ = narf_tpm::registry::unregister(&dev_dyn);
    narf_drivers_tpm::devfs_bridge::unregister_transport();
    narf_drivers_tpm::devfs_bridge::unregister_dev_nodes();
    narf_drivers_tpm::sysfs_bridge::unregister_sysfs_tpm0();
}

/// The TPM's system-sleep callbacks (Linux `tpm_pm_suspend` /
/// `tpm_pm_resume`, drivers/char/tpm/tpm-interface.c). As with
/// `SIMPLE_DEV_PM_OPS` they serve hibernation too: the freeze before the
/// snapshot and the poweroff are the suspend, the thaw before the image
/// is written (its key is sealed through this chip) and the restore are
/// the resume. A hibernation that ends in suspend to RAM suspends the
/// chip as any other suspend does.
struct TpmPm {
    dev: Arc<Tpm>,
}

impl DevicePmOps for TpmPm {
    fn suspend(&self) -> Result<(), DevicePmError> {
        // The user tasks are frozen and the hwrng feeder is stopped, so
        // the chip is free. A kernel task that is not frozen may still have
        // it: if that task is of this CPU, this wait ends at the deadline,
        // and the task's command goes on after the resume.
        let deadline = narf_time::Deadline::after_ms(CHIP_WAIT_MS);
        let saved = spin_for_chip(self.dev.pm_suspend(), deadline);
        if !matches!(saved, Some(Ok(()))) {
            use core::fmt::Write as _;
            let _ = writeln!(
                narf_console::Writer,
                "  tpm: ignoring error {saved:?} while suspending"
            );
        }
        self.dev.ops.mark_suspended();
        Ok(())
    }

    fn resume(&self) -> Result<(), DevicePmError> {
        self.dev.ops.resume();
        Ok(())
    }
}

// ── Userspace publication (#940) ─────────────────────────────────────

/// Production `TpmTransport` for the `drivers/tpm` bridges: submits
/// through a registered `narf_tpm::TpmDevice`.
///
/// The bridge trait is synchronous (the devfs nodes submit inside
/// `FileOps::write`, mirroring Linux's tpm-dev write path) while
/// `TpmDevice::submit_raw` is async. The bridge point is
/// [`narf_filesystem::wait_sync`]: the writer sleeps while another
/// submitter has the chip and while the chip works, as Linux's does
/// in `tpm_try_get_ops` and `tpm_try_transmit`. A spin there would
/// keep the CPU from the very task whose command it waits for.
///
/// Hibernation seals its image key through here too, from a plain
/// kernel task, which cannot sleep, and between the snapshot and the
/// power-off, when no other task may run: what one changed then (a
/// journal commit, say) would not be in the image. There the CPU spins,
/// at most [`CHIP_WAIT_MS`]; the feeder is stopped and the user tasks
/// are frozen, so the chip is free.
///
/// No lock is held across the call: `devfs_bridge` clones the
/// transport `Arc` out of its slot before invoking `submit`, and the
/// response slot the node holds is its own per-fd lock taken only
/// after `submit` returns.
pub(crate) struct RegistryTransport {
    dev: Arc<dyn narf_tpm::TpmDevice>,
}

impl RegistryTransport {
    pub(crate) fn new(dev: Arc<dyn narf_tpm::TpmDevice>) -> Self {
        Self { dev }
    }
}

impl narf_drivers_tpm::devfs_bridge::TpmTransport for RegistryTransport {
    fn submit(&self, cmd: &[u8]) -> Result<Vec<u8>, ()> {
        let submit = self.dev.submit_raw(cmd);
        if narf_filesystem::wait_sync_can_complete() {
            return narf_filesystem::wait_sync(submit).map_err(|_| ());
        }
        let deadline = narf_time::Deadline::after_ms(CHIP_WAIT_MS);
        match spin_for_chip(submit, deadline) {
            Some(Ok(resp)) => Ok(resp),
            Some(Err(_)) | None => Err(()),
        }
    }
}

/// Publish the userspace TPM surface for a registered device:
/// `/dev/tpm0`, `/dev/tpmrm0` and `/sys/class/tpm/tpm0`, backed by
/// `dev` through the `drivers/tpm` bridges (#940).
///
/// Called exactly once per device, from `try_init_default`'s
/// success path — after TPM2_Startup and registry registration, so
/// the surface only ever exposes a started device (narf-tpm spec
/// §3.3). The bridges keep no second registry: the devfs nodes
/// submit through the transport slot this installs, and the sysfs
/// attributes query the same transport per read. The devfs nodes
/// are per-fd from here on — `sys_open` clones them through
/// `FileOps::open_instance`, so response state and the RM node's
/// transient-handle flush live and die with each fd.
pub fn publish_userspace_surface(dev: Arc<dyn narf_tpm::TpmDevice>) {
    let transport: Arc<dyn narf_drivers_tpm::devfs_bridge::TpmTransport> =
        Arc::new(RegistryTransport::new(dev));
    narf_drivers_tpm::devfs_bridge::register_transport(transport.clone());
    narf_drivers_tpm::devfs_bridge::register_dev_nodes();
    narf_drivers_tpm::sysfs_bridge::register_sysfs_tpm0(transport);
}

pub fn is_present() -> bool {
    TPM.lock().is_some()
}

pub fn kind() -> Option<TpmKind> {
    TPM.lock().as_ref().map(|t| t.kind())
}

pub fn with_tpm<R>(f: impl FnOnce(&Tpm) -> R) -> Option<R> {
    // Cloned out: `f` may wait for the device, which nobody may do under the
    // lock.
    let t = TPM.lock().clone();
    t.map(|t| f(&t))
}

/// Test-only: drop the singleton handle. The `narf_tpm::registry`
/// registration made at probe time is a second handle on the same
/// device; fixtures that need the full no-TPM state must also call
/// `narf_tpm::registry::__reset_for_test`.
#[doc(hidden)]
pub fn __reset_for_test() {
    *TPM.lock() = None;
}
