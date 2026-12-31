// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! HID-over-I2C client driver.
//!
//! Clean-room implementation. Public, non-GPL sources only:
//! - Microsoft "HID over I2C Protocol Specification" v1.0 (2012),
//!   the authoritative document — opcodes, command framing, RESET
//!   sentinel, descriptor layout.
//!   <https://learn.microsoft.com/en-us/previous-versions/windows/hardware/design/dn642101(v=vs.85)>
//!   <https://download.microsoft.com/download/7/d/d/7dd44bb7-2a7a-4505-ac1c-7227d3d96d5b/hid-over-i2c-protocol-spec-v1-0.docx>
//! - USB HID Class Spec v1.11 — for the Report Descriptor format
//!   the device echoes back via `wReportDescRegister`.
//!   <https://www.usb.org/sites/default/files/hid1_11.pdf>
//! - Microsoft "Plug and Play Support and Power Management for HID
//!   over I2C Devices" — the `_DSM` UUID
//!   (3CDFF6F7-4267-4555-AD05-B30A3D8938DE) that surfaces
//!   `wHIDDescRegister` in ACPI.
//!   <https://learn.microsoft.com/en-us/windows-hardware/drivers/hid/plug-and-play-support-and-power-management>
//!
//! What this driver does:
//! - Reads + parses the HID descriptor from `hid_desc_register`.
//! - Issues a RESET on `start()` (the device is required to clear
//!   its FIFO + raise INT to indicate a zero-length report; we
//!   poll the Input register a bounded number of times instead of
//!   waiting on the GPIO line, which is fine for bring-up).
//! - Sends SET_POWER(SLEEP) on `quiesce()`.
//! - Provides `read_input_report()` which the eventual input-event
//!   pump task calls in a loop. The first two bytes of any read
//!   from the Input register carry the length; length=0 means no
//!   report ready.
//! - GET_REPORT / SET_REPORT and plain output reports with Linux's
//!   framing (`drivers/hid/i2c-hid/i2c-hid-core.c`: one write+read
//!   transaction per GET, the 0x0F sentinel for report IDs >= 15, no ID
//!   byte for report 0), used for precision-touchpad mode, LEDs, and the
//!   raw requests of `crate::i2c_hid_transport`.
//!
//! Discovery vs. binding:
//! - The `register_initcalls` Stage::Device pass below logs every
//!   AMD FCH I2C controller + every PNP0C50 child it finds in the
//!   AML namespace. Automatic binding (PNP0C50 → controller via
//!   I2cSerialBus / GpioInt resource decode) needs `narf-aml`'s
//!   ResourceItem extended with those two descriptor types — flagged
//!   as a follow-up. Until then drivers are constructed by hand by
//!   the test suite or by a board-specific bring-up shim.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write;
use core::sync::atomic::{AtomicU32, AtomicU8, Ordering};

use narf_drivers::{Driver, DriverEnv, DriverFuture};
use narf_drivers_i2c::{I2cBus, I2cError, I2cOp};

use crate::i2c_hid_quirks::I2cHidQuirks;

// ── HID-over-I2C protocol constants ────────────────────────────────

/// Length of the HID descriptor as published by every spec-compliant
/// HID-over-I2C device. Vendor-specific extensions live past byte 30
/// but the core fields end here.
pub const HID_DESC_LENGTH: usize = 30;

/// Expected `bcdVersion` field (0x0100 = v1.00). Devices reporting
/// a higher minor are still acceptable — we only reject differing
/// majors.
pub const HID_PROTOCOL_VERSION: u16 = 0x0100;

// Command opcodes — Microsoft HID-over-I2C spec §7.2 table 7-2.
const CMD_OP_RESET: u8 = 0x01;
const CMD_OP_GET_REPORT: u8 = 0x02;
const CMD_OP_SET_REPORT: u8 = 0x03;
const CMD_OP_SET_POWER: u8 = 0x08;

// Report types — bits 4-5 of the command low byte.
const REPORT_TYPE_INPUT: u8 = 0x01;
const REPORT_TYPE_OUTPUT: u8 = 0x02;
const REPORT_TYPE_FEATURE: u8 = 0x03;

// SET_POWER values.
pub const POWER_ON: u8 = 0x00;
pub const POWER_SLEEP: u8 = 0x01;

/// Settle delay after a successful SET_POWER(ON), in ms. Linux
/// `i2c_hid_set_power` (`drivers/hid/i2c-hid/i2c-hid-core.c:843-845`)
/// sleeps 60 ms after every successful PWR_ON — "According to
/// Goodix Windows even waits 60 ms after (other?) PWR_ON requests.
/// Testing has confirmed that several devices will not work
/// properly without a delay after a PWR_ON request." The delay is
/// unconditional on the generic path there, so it lives here in
/// `set_power` (the funnel every PWR_ON goes through: probe
/// bring-up, PM resume, pump recovery re-bind) rather than at one
/// call site.
pub const POWER_ON_SETTLE_MS: u64 = 60;

/// `HID_MIN_BUFFER_SIZE` (`include/linux/hid.h:589`): the transfer buffer
/// i2c-hid starts with, before `i2c_hid_start` grows it to the largest
/// report the descriptor declares.
pub const HID_MIN_BUFFER_SIZE: usize = 64;

/// Decoded HID descriptor. Field names mirror the Microsoft spec so
/// cross-referencing the document is friction-free.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct HidDescriptor {
    pub w_hid_desc_length: u16,
    pub bcd_version: u16,
    pub w_report_desc_length: u16,
    pub w_report_desc_register: u16,
    pub w_input_register: u16,
    pub w_max_input_length: u16,
    pub w_output_register: u16,
    pub w_max_output_length: u16,
    pub w_command_register: u16,
    pub w_data_register: u16,
    pub w_vendor_id: u16,
    pub w_product_id: u16,
    pub w_version_id: u16,
}

impl HidDescriptor {
    /// Decode 30 bytes (LE) into a `HidDescriptor`. Returns
    /// `Err(I2cHidError::BadDescriptor)` if the buffer is short or
    /// if the leading length field is wrong (the device echoes its
    /// descriptor length back as the first u16 — a mismatch usually
    /// means we read from the wrong register or the bus is glitchy).
    pub fn parse(buf: &[u8]) -> Result<Self, I2cHidError> {
        if buf.len() < HID_DESC_LENGTH {
            return Err(I2cHidError::BadDescriptor);
        }
        let r16 = |off: usize| u16::from_le_bytes([buf[off], buf[off + 1]]);
        let len = r16(0);
        if len as usize != HID_DESC_LENGTH {
            return Err(I2cHidError::BadDescriptor);
        }
        let bcd = r16(2);
        if bcd >> 8 != HID_PROTOCOL_VERSION >> 8 {
            return Err(I2cHidError::BadDescriptor);
        }
        // A zero report-descriptor length can never parse into an
        // application usage (Linux `i2c_hid_parse` sizes the
        // descriptor buffer from it and `hid_parse_report` fails
        // on an empty descriptor); reject it here so the device
        // cannot bind as a touchpad with a 0-length descriptor
        // (issue #2812). Likewise `wMaxInputLength` must at least
        // carry the 2-byte length prefix every input report has.
        if r16(4) == 0 || r16(10) < 2 {
            return Err(I2cHidError::BadDescriptor);
        }
        Ok(Self {
            w_hid_desc_length: len,
            bcd_version: bcd,
            w_report_desc_length: r16(4),
            w_report_desc_register: r16(6),
            w_input_register: r16(8),
            w_max_input_length: r16(10),
            w_output_register: r16(12),
            w_max_output_length: r16(14),
            w_command_register: r16(16),
            w_data_register: r16(18),
            w_vendor_id: r16(20),
            w_product_id: r16(22),
            w_version_id: r16(24),
            // Bytes 26..30 are reserved.
        })
    }
}

/// Errors specific to the HID-over-I2C client.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum I2cHidError {
    /// Underlying bus transfer failed.
    Bus(I2cError),
    /// HID descriptor failed structural validation (length / version
    /// mismatch).
    BadDescriptor,
    /// `start()` was called before the descriptor was read; the
    /// driver doesn't know its operating registers yet.
    NotInitialised,
    /// `read_input_report` got a length field shorter than the 2-byte
    /// length prefix itself — the device returned garbage.
    ShortReport,
    /// Caller's buffer is too small for the next input report.
    BufferTooSmall,
    /// SET_POWER value out of spec (must be 0 or 1).
    BadPowerState,
    /// A report request i2c-hid refuses with `-EINVAL`: data longer than
    /// the transfer buffer, GET of an Output or SET of an Input report, a
    /// SET whose `buf[0]` is not the report ID, or a GET answered with
    /// another report's ID.
    InvalidRequest,
    /// A plain output report to a device with no output register
    /// (`wMaxOutputLength == 0`): `-ENOSYS`, which makes hidraw fall back
    /// to SET_REPORT.
    NoOutputRegister,
    /// I/O was attempted on a transport that was never started
    /// (or was stopped): Linux `i2c_hid_xfer` refuses with
    /// `-ENODEV` while `I2C_HID_STARTED` is clear (issue #2814).
    NotStarted,
    /// I/O was attempted on a transport that gave up: `bring_up`
    /// or `reset_transport` spent its bounded budget and marked
    /// the device dead (issue #2814). Only another `bring_up` /
    /// `reset_transport` can revive it.
    DeviceDead,
}

impl From<I2cError> for I2cHidError {
    fn from(e: I2cError) -> Self {
        I2cHidError::Bus(e)
    }
}

/// Bounded retry policy for I2C-HID bring-up and recovery (issue
/// #771). Every bound below is grounded in an in-tree precedent,
/// not invented here:
///
/// * `max_attempts = 3` — USB CCID's `MAX_RETRIES = 3`
///   (`drivers/usb/src/ccid.rs`): the tree's standing bound for
///   "transient bus errors before escalating".
/// * Backoff shape — start 100 ms, double per attempt, cap
///   30 000 ms — the i40e port-recovery loop
///   (`drivers/net/i40e/src/i40e/runtime.rs`).
///
/// The pump's report-loop recovery (`PumpRecovery`, in
/// `i2c_hid_bind`) reuses the same shape: transient bus errors
/// back off, then escalate to RESET, then give up boundedly.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RetryPolicy {
    /// Total attempts per operation (first try + retries).
    pub max_attempts: u32,
    /// Backoff before the first retry; doubled per attempt.
    pub base_backoff_ms: u64,
    /// Cap on any single backoff.
    pub max_backoff_ms: u64,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 3,
            base_backoff_ms: 100,
            max_backoff_ms: 30_000,
        }
    }
}

impl RetryPolicy {
    /// Backoff before retry number `attempt` (0-based: 0 is the
    /// wait after the first failure). Doubling, saturating, capped
    /// — the i40e shape.
    pub fn backoff_ms(&self, attempt: u32) -> u64 {
        let doubled = self.base_backoff_ms.saturating_mul(1u64 << attempt.min(62));
        doubled.min(self.max_backoff_ms)
    }
}

/// Transport lifecycle state (issue #2814): NARF's equivalent of
/// Linux's `I2C_HID_STARTED` flag (`drivers/hid/i2c-hid/i2c-hid-core.c`,
/// `i2c_hid_start` sets it, `i2c_hid_stop` clears it, `i2c_hid_xfer`
/// refuses I/O while it is clear), plus the give-up state Linux
/// reaches in `i2c_hid_hw_reset` when the reset budget is spent.
///
/// Only the steady-state transfer methods (`read_input_report`,
/// `get_report`, `set_or_send_report`, `read_report_descriptor`)
/// are gated on [`I2cHidState::Started`]. The lifecycle primitives
/// (`read_descriptor`, `reset`, `reset_with_retry`, `set_power`)
/// are ungated by design — Linux's init / hw-reset paths bypass
/// `i2c_hid_xfer` too, and `bring_up` / `reset_transport` need
/// them to *reach* `Started` in the first place.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum I2cHidState {
    /// Never started, or stopped: transfer I/O is refused with
    /// [`I2cHidError::NotStarted`].
    Unstarted,
    /// `bring_up` / `reset_transport` succeeded: transfer I/O is
    /// allowed.
    Started,
    /// Give-up: `bring_up` / `reset_transport` spent its bounded
    /// budget. Transfer I/O is refused with
    /// [`I2cHidError::DeviceDead`] until a later `bring_up` /
    /// `reset_transport` succeeds — the driver never spins on a
    /// wedged device, and never silently stops either: the dead
    /// state is observable via [`I2cHidDriver::state`].
    Failed,
}

/// Steady-state transfer attempts per operation (first try +
/// retries). Grounded in the same tree precedent as
/// [`RetryPolicy::default`]: USB CCID's `MAX_RETRIES = 3`, the
/// standing bound for "transient bus errors before escalating".
/// Retries are immediate (no sleep) — Linux `i2c_hid_xfer`
/// re-issues without delay; the backoff lives one layer up, in
/// the pump's `PumpRecovery` and in `reset_with_retry`.
pub const XFER_MAX_ATTEMPTS: u32 = 3;

/// Atomic encoding of [`I2cHidState`] (the driver is shared
/// across `&self` methods, so the state lives in atomics rather
/// than behind a lock — no guard is ever held across an `.await`).
const STATE_UNSTARTED: u8 = 0;
const STATE_STARTED: u8 = 1;
const STATE_FAILED: u8 = 2;

/// Atomic encoding of the last power state `set_power` put the
/// device in (`POWER_ON` / `POWER_SLEEP`); `POWER_UNKNOWN` is the
/// initial value and the value `reset()` leaves behind, since a
/// RESET leaves the device's power state unknown until the next
/// `SET_POWER`.
const POWER_UNKNOWN: u8 = 0xff;

/// Whether a bus error is transient in Linux's `i2c_hid_xfer`
/// sense (`-EAGAIN` / `-EIO`): arbitration loss, controller
/// abort, bus-busy and timeout are re-issued; a NAK (device
/// absent, `-ENXIO`), bad hardware, unsupported transfer,
/// malformed request and protocol errors are not — retrying
/// those cannot succeed.
fn is_transient_bus_error(e: I2cError) -> bool {
    matches!(
        e,
        I2cError::ArbLost | I2cError::Abort(_) | I2cError::Busy | I2cError::Timeout
    )
}

/// One HID-over-I2C device sitting on an I2C bus at a 7-bit slave
/// address. Cheap to construct; the real work happens in `start()`
/// (descriptor read + RESET + protocol bring-up).
#[derive(Debug)]
pub struct I2cHidDriver {
    bus: Arc<dyn I2cBus>,
    addr: u8,
    hid_desc_register: u16,
    /// `Some` after `start()` succeeds — the descriptor is the
    /// driver's source of truth for the four operating registers.
    descriptor: Option<HidDescriptor>,
    /// `ihid->bufsize`: the largest report a GET/SET_REPORT moves.
    bufsize: usize,
    /// Transport lifecycle state (issue #2814).
    state: AtomicU8,
    /// Last power state `set_power` recorded (issue #2814).
    power_state: AtomicU8,
}

impl I2cHidDriver {
    pub fn new(bus: Arc<dyn I2cBus>, addr: u8, hid_desc_register: u16) -> Self {
        Self {
            bus,
            addr,
            hid_desc_register,
            descriptor: None,
            bufsize: HID_MIN_BUFFER_SIZE,
            state: AtomicU8::new(STATE_UNSTARTED),
            power_state: AtomicU8::new(POWER_UNKNOWN),
        }
    }

    /// Current transport lifecycle state (issue #2814).
    pub fn state(&self) -> I2cHidState {
        match self.state.load(Ordering::Acquire) {
            STATE_STARTED => I2cHidState::Started,
            STATE_FAILED => I2cHidState::Failed,
            _ => I2cHidState::Unstarted,
        }
    }

    /// Whether transfer I/O is currently allowed (`state() ==
    /// Started`).
    pub fn is_started(&self) -> bool {
        self.state() == I2cHidState::Started
    }

    fn set_state(&self, state: I2cHidState) {
        let v = match state {
            I2cHidState::Unstarted => STATE_UNSTARTED,
            I2cHidState::Started => STATE_STARTED,
            I2cHidState::Failed => STATE_FAILED,
        };
        self.state.store(v, Ordering::Release);
    }

    fn mark_failed(&self) {
        self.set_state(I2cHidState::Failed);
    }

    /// Mirror a start another handle already performed on this
    /// device (issue #2814). The pump's `bring_up` starts the
    /// device; the hidraw transport holds a second driver handle
    /// over the same bus + descriptor, and that handle must
    /// reflect the started device or its I/O trips the STARTED
    /// gate. Never revives a `Failed` transport — only
    /// `bring_up` / `reset_transport` can do that.
    pub fn mark_started(&self) {
        if self.state() == I2cHidState::Unstarted {
            self.set_state(I2cHidState::Started);
        }
    }

    /// `i2c_hid_stop` (`i2c-hid-core.c`): clear STARTED so
    /// transfer I/O is refused until the next start. No
    /// production caller yet (there is no remove path — audit
    /// G33); the remove path will call this before unregistering.
    /// A `Failed` transport stays failed: stopping a dead device
    /// must not revive it.
    pub fn stop(&self) {
        if self.state() == I2cHidState::Started {
            self.set_state(I2cHidState::Unstarted);
        }
    }

    /// The STARTED gate (issue #2814): transfer I/O is refused
    /// while the transport is not `Started` — `NotStarted` before
    /// any start (or after `stop()`), `DeviceDead` after give-up.
    fn check_started(&self) -> Result<(), I2cHidError> {
        match self.state() {
            I2cHidState::Started => Ok(()),
            I2cHidState::Unstarted => Err(I2cHidError::NotStarted),
            I2cHidState::Failed => Err(I2cHidError::DeviceDead),
        }
    }

    /// One bus transfer with Linux `i2c_hid_xfer`'s bounded retry
    /// (issue #2814): transient errors (`-EAGAIN` / `-EIO`
    /// equivalents, see [`is_transient_bus_error`]) are re-issued
    /// up to [`XFER_MAX_ATTEMPTS`] total attempts; anything else
    /// fails immediately. Used by the steady-state transfer
    /// methods only — bring-up / reset keep their own #771
    /// bounded retry (`reset_with_retry`) so the two budgets do
    /// not multiply.
    async fn xfer(&self, ops: &mut [I2cOp<'_>]) -> Result<(), I2cHidError> {
        let mut last = I2cHidError::Bus(I2cError::Timeout);
        for _ in 0..XFER_MAX_ATTEMPTS.max(1) {
            match self.bus.transfer(self.addr, ops).await {
                Ok(()) => return Ok(()),
                Err(e) => {
                    let mapped = I2cHidError::Bus(e);
                    if !is_transient_bus_error(e) {
                        return Err(mapped);
                    }
                    last = mapped;
                }
            }
        }
        Err(last)
    }

    /// Size the transfer buffer for the descriptor's largest report, as
    /// `i2c_hid_start` does (never below [`HID_MIN_BUFFER_SIZE`]).
    pub fn set_bufsize(&mut self, bufsize: usize) {
        self.bufsize = bufsize.max(HID_MIN_BUFFER_SIZE);
    }

    /// `ihid->bufsize`.
    pub fn bufsize(&self) -> usize {
        self.bufsize
    }

    /// The i2c-hid quirk set for this device (issue #2813),
    /// looked up from the HID descriptor VID:PID in Linux
    /// `i2c_hid_quirks[]` ([`crate::i2c_hid_quirks`]). Empty
    /// before any descriptor read — callers that run before
    /// `read_descriptor` (or `from_descriptor`) get no quirks,
    /// matching a Linux device whose identity is not known yet.
    fn quirks(&self) -> I2cHidQuirks {
        match self.descriptor {
            Some(d) => crate::i2c_hid_quirks::quirks_for(d.w_vendor_id, d.w_product_id),
            None => I2cHidQuirks::empty(),
        }
    }

    /// Read + decode the HID descriptor. Idempotent — repeated calls
    /// re-read from the device, which is what the RESET sequence
    /// expects (the descriptor is allowed to change after reset).
    pub async fn read_descriptor(&mut self) -> Result<HidDescriptor, I2cHidError> {
        let reg = self.hid_desc_register.to_le_bytes();
        let mut buf = [0u8; HID_DESC_LENGTH];
        let mut ops = [I2cOp::Write(&reg), I2cOp::Read(&mut buf)];
        self.bus.transfer(self.addr, &mut ops).await?;
        let desc = HidDescriptor::parse(&buf)?;
        self.descriptor = Some(desc);
        Ok(desc)
    }

    /// Issue a RESET command. The device should respond by clearing
    /// its FIFO and raising INT once with a zero-length report. We
    /// wait for that sentinel by polling the Input register; on
    /// hardware that drives a GPIO interrupt line, the wait is
    /// near-instant (the device asserts within ~µs).
    ///
    /// Completion wait (issue #2819, Linux `i2c_hid_finish_hwreset`,
    /// `drivers/hid/i2c-hid/i2c-hid-core.c`, torvalds/linux
    /// v7.4-rc5): the poll is time-budgeted to 1000 ms — the same
    /// budget as Linux's `wait_event_timeout(..., 1000 ms)` — with
    /// a 10 ms interval, instead of a fixed poll count that could
    /// elapse in microseconds on a slow device.
    ///
    /// Failure cleanup (issue #2819, Linux `i2c_hid_start_hwreset`,
    /// same file): if the RESET command itself fails to go out,
    /// the device is put back to sleep (`SET_POWER(SLEEP)`) before
    /// the error is returned, so a failed reset never leaves the
    /// device powered on. The cleanup is best-effort — a wedged
    /// bus fails it too — and the original RESET error is what
    /// the caller sees, exactly as Linux returns the reset
    /// error. A bus error (or timeout) *after* the RESET landed,
    /// in the sentinel poll, gets no cleanup: the device accepted
    /// the reset, and Linux's finish path likewise sleeps nothing
    /// on a missed acknowledgement.
    pub async fn reset(&self) -> Result<(), I2cHidError> {
        // A RESET leaves the device's power state unknown until
        // the next SET_POWER — record that up front so a later
        // `set_power` cannot short-circuit on a stale state.
        self.power_state.store(POWER_UNKNOWN, Ordering::Release);
        let desc = self.descriptor.ok_or(I2cHidError::NotInitialised)?;
        // Linux i2c_hid_start_hwreset powers the device before RESET. A
        // sleeping touchpad cannot reliably accept the reset command.
        self.set_power(POWER_ON).await?;
        if let Err(e) = write_command(
            &*self.bus,
            self.addr,
            desc.w_command_register,
            CMD_OP_RESET,
            0,
        )
        .await
        {
            // RESET never reached the device: put it back to sleep
            // (Linux `i2c_hid_start_hwreset` failure cleanup) and
            // return the original error.
            let _ = self.set_power(POWER_SLEEP).await;
            return Err(e);
        }
        // `I2C_HID_QUIRK_NO_IRQ_AFTER_RESET` (issue #2813, Linux
        // `i2c_hid_finish_hwreset`): the device never raises the
        // reset-completion IRQ, so there is no sentinel to wait
        // for — sleep 100 ms and report success instead of
        // burning the full 1000 ms poll and failing.
        if self.quirks().contains(I2cHidQuirks::NO_IRQ_AFTER_RESET) {
            narf_time::sleep_ms(100).await;
            return Ok(());
        }
        // Input is a receive-only transaction, including reset completion.
        // Consume a complete input packet so a nonzero report is not left
        // half-read. Only a zero length acknowledges RESET; length two is
        // an empty normal report. Poll cooperatively for at most one second.
        let mut report =
            alloc::vec![0u8; usize::from(desc.w_max_input_length).max(2).min(self.bufsize)];
        let deadline = narf_time::Deadline::after_ms(1000);
        loop {
            let mut ops = [I2cOp::Read(&mut report)];
            self.bus.transfer(self.addr, &mut ops).await?;
            if u16::from_le_bytes([report[0], report[1]]) == 0 {
                return Ok(());
            }
            if deadline.expired() {
                break;
            }
            narf_time::sleep_ms(10).await;
        }
        // Reset took too long — surface as a bus timeout. Caller
        // typically retries once before giving up on the device.
        Err(I2cHidError::Bus(I2cError::Timeout))
    }

    /// RESET with bounded retry + backoff (issue #771). Attempts
    /// `reset()` up to `policy.max_attempts` times, sleeping
    /// `policy.backoff_ms(attempt)` between attempts. Returns the
    /// first success, or the last error once the budget is spent.
    /// A device that cannot RESET after this is wedged; callers
    /// must not loop on it forever.
    pub async fn reset_with_retry(&self, policy: &RetryPolicy) -> Result<(), I2cHidError> {
        let mut last_err = I2cHidError::Bus(I2cError::Timeout);
        for attempt in 0..policy.max_attempts.max(1) {
            match self.reset().await {
                Ok(()) => return Ok(()),
                Err(e) => {
                    last_err = e;
                    if attempt + 1 < policy.max_attempts.max(1) {
                        narf_time::sleep_ms(policy.backoff_ms(attempt)).await;
                    }
                }
            }
        }
        Err(last_err)
    }

    /// Post-reset wakeup (Linux `i2c_hid_finish_hwreset`,
    /// `i2c-hid-core.c:506-529`): `SET_POWER(ON)` after RESET,
    /// skipped entirely for `I2C_HID_QUIRK_NO_WAKEUP_AFTER_RESET`
    /// devices (Elan, issue #2848 — "sending the wakeup after
    /// reset actually breaks ELAN touchscreen controller").
    /// The gate is explicit here rather than incidental: the
    /// pre-reset preamble in [`Self::reset`] already records
    /// `POWER_ON`, so today the same-state short-circuit in
    /// [`Self::set_power`] would suppress the frame anyway, but
    /// the quirk must keep holding if that ever changes.
    pub async fn wakeup_after_reset(&self) -> Result<(), I2cHidError> {
        if self.quirks().contains(I2cHidQuirks::NO_WAKEUP_AFTER_RESET) {
            return Ok(());
        }
        self.set_power(POWER_ON).await
    }

    /// `i2c_hid_reset` (`drivers/hid/i2c-hid/i2c-hid-core.c:1418`,
    /// issue #2814): the transport reset entry point — send
    /// `I2C_HID_CMD_RESET` with bounded retry, then re-run init
    /// (re-read the HID descriptor, which may change across a
    /// reset) and re-issue `SET_POWER(ON)` best-effort, exactly
    /// as `bring_up` does. On success the transport is `Started`
    /// again; on failure it is `Failed` (dead) — further transfer
    /// I/O is refused with `DeviceDead` until a later
    /// `bring_up` / `reset_transport` succeeds.
    ///
    /// This is the entry point the resume path drives for a
    /// `RESET_ON_RESUME` device (issue #2816; every other device
    /// is only powered on): it replaces the old
    /// reset-then-power-on inline sequence with one call whose
    /// state transitions are explicit. It does NOT restore
    /// device mode (PTP / Elan absolute / RMI session) — callers
    /// that need mode after a reset re-apply it themselves, as
    /// the PM resume path does for PTP.
    pub async fn reset_transport(
        &mut self,
        policy: &RetryPolicy,
    ) -> Result<HidDescriptor, I2cHidError> {
        if let Err(e) = self.reset_with_retry(policy).await {
            self.mark_failed();
            return Err(e);
        }
        let desc = match self.read_descriptor().await {
            Ok(d) => d,
            Err(e) => {
                self.mark_failed();
                return Err(e);
            }
        };
        if let Err(e) = self.wakeup_after_reset().await {
            let _ = writeln!(
                narf_console::Writer,
                "  i2c-hid: reset_transport SET_POWER(ON) failed ({:?}); continuing, device may stay asleep",
                e
            );
        }
        self.set_state(I2cHidState::Started);
        Ok(desc)
    }

    /// Full bring-up: descriptor read + RESET (bounded retry) +
    /// POWER_ON. Returns the descriptor on success.
    ///
    /// SET_POWER failure is best-effort: some devices ignore it
    /// and still report, so a failed POWER_ON is logged and does
    /// not fail bring-up (pre-#771 behaviour preserved). A
    /// descriptor or RESET failure fails bring-up — a device that
    /// cannot be identified or reset cannot be driven, and the
    /// caller must give up boundedly rather than limp on with a
    /// wedged device.
    ///
    /// State (issue #2814): success marks the transport
    /// `Started` (`i2c_hid_start`); failure marks it `Failed`
    /// (dead) so later transfer I/O is refused with `DeviceDead`
    /// instead of retried forever against a wedged device.
    pub async fn bring_up(&mut self, policy: &RetryPolicy) -> Result<HidDescriptor, I2cHidError> {
        let desc = match self.read_descriptor().await {
            Ok(d) => d,
            Err(e) => {
                self.mark_failed();
                return Err(e);
            }
        };
        if let Err(e) = self.reset_with_retry(policy).await {
            self.mark_failed();
            return Err(e);
        }
        if let Err(e) = self.wakeup_after_reset().await {
            let _ = writeln!(
                narf_console::Writer,
                "  i2c-hid: SET_POWER(ON) failed ({:?}); continuing, device may stay asleep",
                e
            );
        }
        self.set_state(I2cHidState::Started);
        Ok(desc)
    }

    /// Read one input report into `buf`. Returns the number of bytes
    /// of *report payload* (i.e. excluding the 2-byte length prefix).
    /// Returns 0 when the device has nothing to report — caller
    /// should yield + retry, or wait on the GPIO interrupt if wired.
    ///
    /// Gated on `Started` and retried on transient bus errors
    /// (issue #2814): an unstarted or dead transport refuses
    /// with `NotStarted` / `DeviceDead` before touching the bus.
    pub async fn read_input_report(&self, buf: &mut [u8]) -> Result<usize, I2cHidError> {
        self.check_started()?;
        let desc = self.descriptor.ok_or(I2cHidError::NotInitialised)?;
        let max_len = desc.w_max_input_length as usize;
        // First 2 bytes are length. Read into a small local buffer
        // bounded by w_max_input_length to avoid surprising the
        // controller's max-burst limit.
        let mut total = alloc::vec![0; max_len.max(2).min(self.bufsize)];
        // HID input is i2c_master_recv: writing wInputRegister here would
        // start an unrelated host write before consuming the pending report.
        let mut ops = [I2cOp::Read(&mut total)];
        self.xfer(&mut ops).await?;
        let mut len = u16::from_le_bytes([total[0], total[1]]) as usize;
        if len == 0 {
            return Ok(0);
        }
        let quirks = self.quirks();
        // `I2C_HID_QUIRK_BOGUS_IRQ` (issue #2813, Linux
        // `i2c_hid_get_input`): an IRQ with no data behind it
        // (`ret_size == 0xffff`) is dropped, not an error.
        if len == 0xffff && quirks.contains(I2cHidQuirks::BOGUS_IRQ) {
            return Ok(0);
        }
        // `I2C_HID_QUIRK_BAD_INPUT_SIZE` (issue #2813, Linux
        // `i2c_hid_get_input`): the device reports a bogus
        // length — clamp to the bytes actually read instead of
        // dropping the report as short.
        if len < 2 || len > total.len() {
            if quirks.contains(I2cHidQuirks::BAD_INPUT_SIZE) {
                len = total.len();
            } else {
                return Err(I2cHidError::ShortReport);
            }
        }
        let payload = len - 2;
        if payload > buf.len() {
            return Err(I2cHidError::BufferTooSmall);
        }
        if 2 + payload > total.len() {
            return Err(I2cHidError::ShortReport);
        }
        buf[..payload].copy_from_slice(&total[2..2 + payload]);
        Ok(payload)
    }

    /// Read the device's full Report Descriptor (used by the HID
    /// parser to learn the structure of each Input report). Returned
    /// vector is exactly `w_report_desc_length` bytes.
    ///
    /// Gated on `Started` and retried on transient bus errors
    /// (issue #2814).
    pub async fn read_report_descriptor(&self) -> Result<Vec<u8>, I2cHidError> {
        self.check_started()?;
        let desc = self.descriptor.ok_or(I2cHidError::NotInitialised)?;
        let mut out = alloc::vec![0; desc.w_report_desc_length as usize];
        let reg = desc.w_report_desc_register.to_le_bytes();
        let mut ops = [I2cOp::Write(&reg), I2cOp::Read(&mut out)];
        self.xfer(&mut ops).await?;
        Ok(out)
    }

    /// SET_POWER opcode. Caller passes [`POWER_ON`] or
    /// [`POWER_SLEEP`]; anything else is rejected. After a
    /// successful POWER_ON the device gets [`POWER_ON_SETTLE_MS`]
    /// to come up (Linux `i2c_hid_set_power`); a failed POWER_ON
    /// returns before the sleep, matching Linux (`if (!ret &&
    /// power_state == I2C_HID_PWR_ON) msleep(60)`).
    ///
    /// Transition validation (issue #2814, Linux
    /// `i2c_hid_set_power`): a request for the power state the
    /// device is already in is a no-op success — no command
    /// reaches the bus. The recorded state is only updated on a
    /// successful transfer, and `reset()` clears it to unknown.
    pub async fn set_power(&self, state: u8) -> Result<(), I2cHidError> {
        if state != POWER_ON && state != POWER_SLEEP {
            return Err(I2cHidError::BadPowerState);
        }
        if self.power_state.load(Ordering::Acquire) == state {
            return Ok(());
        }
        let desc = self.descriptor.ok_or(I2cHidError::NotInitialised)?;
        write_command(
            &*self.bus,
            self.addr,
            desc.w_command_register,
            CMD_OP_SET_POWER,
            state,
        )
        .await?;
        self.power_state.store(state, Ordering::Release);
        if state == POWER_ON {
            narf_time::sleep_ms(POWER_ON_SETTLE_MS).await;
        }
        Ok(())
    }

    /// SET_POWER(ON) for a device that may be in a deep sleep. As in Linux
    /// `i2c_hid_set_power`, it gets a second one after 400 us: some devices wake up
    /// at the first and do not acknowledge it.
    pub async fn wake_up(&self) -> Result<(), I2cHidError> {
        if self.set_power(POWER_ON).await.is_ok() {
            return Ok(());
        }
        narf_time::usleep_range(400, 500).await;
        self.set_power(POWER_ON).await
    }

    /// The end of `i2c_hid_core_register_hid`: a device with
    /// `I2C_HID_QUIRK_RE_POWER_ON` gets another SET_POWER(ON) once it is set up.
    /// "At least some QTEC devices need this after initialization".
    pub async fn power_on_after_probe(&self) -> Result<(), I2cHidError> {
        if !self.quirks().contains(I2cHidQuirks::RE_POWER_ON) {
            return Ok(());
        }
        // Send it, though the device is on.
        self.power_state.store(POWER_UNKNOWN, Ordering::Release);
        self.wake_up().await
    }

    /// `i2c_hid_get_report` (`drivers/hid/i2c-hid/i2c-hid-core.c:257`):
    /// GET_REPORT of `report_type` (1 Input, 3 Feature) for `report_id`
    /// as ONE transaction — [command register][encoded command][data
    /// register], then a repeated-START read of the 2-byte length and the
    /// report from the data register. Fills `recv` with the report as the
    /// device sends it (report ID first for numbered reports), cut to
    /// `bufsize - 2`, and returns its length; an empty response is 0.
    pub async fn get_report(
        &self,
        report_type: u8,
        report_id: u8,
        recv: &mut [u8],
    ) -> Result<usize, I2cHidError> {
        self.check_started()?;
        let desc = self.descriptor.ok_or(I2cHidError::NotInitialised)?;
        let mut cmd = Vec::with_capacity(7);
        cmd.extend_from_slice(&desc.w_command_register.to_le_bytes());
        encode_command(&mut cmd, CMD_OP_GET_REPORT, report_type, report_id);
        // "Because command can be either 2 or 3 bytes destination for the
        // data register may be not aligned."
        cmd.extend_from_slice(&desc.w_data_register.to_le_bytes());
        // "In addition to report data device will supply data length in
        // the first 2 bytes of the response, so adjust."
        let recv_len = recv.len().min(self.bufsize - 2);
        let mut raw = alloc::vec![0u8; recv_len + 2];
        let mut ops = [I2cOp::Write(&cmd), I2cOp::Read(&mut raw)];
        self.xfer(&mut ops).await?;
        let ret_count = u16::from_le_bytes([raw[0], raw[1]]) as usize;
        // "Check for empty report response"
        if ret_count <= 2 {
            return Ok(0);
        }
        let n = recv_len.min(ret_count - 2);
        recv[..n].copy_from_slice(&raw[2..2 + n]);
        // "device returned incorrect report"
        if report_id != 0 && n != 0 && recv[0] != report_id {
            return Err(I2cHidError::InvalidRequest);
        }
        Ok(n)
    }

    /// `i2c_hid_set_or_send_report` (`i2c-hid-core.c:344`): `data` (no
    /// report ID) as report `report_id` of `report_type` (2 Output,
    /// 3 Feature) — through SET_REPORT on the command and data registers
    /// when `do_set`, else as a plain output report written to
    /// `wOutputRegister`. Framing is `i2c_hid_format_report`'s: a 2-byte
    /// length, the report ID only when it is non-zero, the data. Returns
    /// `data.len()`.
    pub async fn set_or_send_report(
        &self,
        report_type: u8,
        report_id: u8,
        data: &[u8],
        do_set: bool,
    ) -> Result<usize, I2cHidError> {
        self.check_started()?;
        let desc = self.descriptor.ok_or(I2cHidError::NotInitialised)?;
        if data.len() > self.bufsize {
            return Err(I2cHidError::InvalidRequest);
        }
        if !do_set && desc.w_max_output_length == 0 {
            return Err(I2cHidError::NoOutputRegister);
        }
        let mut buf = Vec::<u8>::with_capacity(12 + data.len());
        if do_set {
            buf.extend_from_slice(&desc.w_command_register.to_le_bytes());
            encode_command(&mut buf, CMD_OP_SET_REPORT, report_type, report_id);
            buf.extend_from_slice(&desc.w_data_register.to_le_bytes());
        } else {
            // "With simple "send report" all data goes into the output
            // register."
            buf.extend_from_slice(&desc.w_output_register.to_le_bytes());
        }
        let length = 2 + usize::from(report_id != 0) + data.len();
        buf.extend_from_slice(&(length as u16).to_le_bytes());
        if report_id != 0 {
            buf.push(report_id);
        }
        buf.extend_from_slice(data);
        let mut ops = [I2cOp::Write(&buf)];
        self.xfer(&mut ops).await?;
        Ok(data.len())
    }

    /// Issue a GET_REPORT for a FEATURE report by ID. Returns the report
    /// as the device sent it (report ID first for a numbered report), at
    /// most `bufsize - 2` bytes.
    pub async fn get_feature_report(&self, report_id: u8) -> Result<Vec<u8>, I2cHidError> {
        let mut out = alloc::vec![0u8; self.bufsize - 2];
        let n = self
            .get_report(REPORT_TYPE_FEATURE, report_id, &mut out)
            .await?;
        out.truncate(n);
        Ok(out)
    }

    /// SET_REPORT for a FEATURE report by ID + payload. The device
    /// receives the bytes verbatim and applies them according to the
    /// Report Descriptor for that ID.
    pub async fn set_feature_report(
        &self,
        report_id: u8,
        payload: &[u8],
    ) -> Result<(), I2cHidError> {
        self.set_or_send_report(REPORT_TYPE_FEATURE, report_id, payload, true)
            .await
            .map(|_| ())
    }

    /// SET_REPORT for an OUTPUT report by ID + payload — the
    /// transport for keyboard LED state (the descriptor's LED-page
    /// Output report; see `narf_hid::keyboard::detect_led_output`).
    /// Framing is identical to the Feature form with the Output
    /// report type (Microsoft HID-over-I2C §7.2 command table).
    pub async fn set_output_report(
        &self,
        report_id: u8,
        payload: &[u8],
    ) -> Result<(), I2cHidError> {
        self.set_or_send_report(REPORT_TYPE_OUTPUT, report_id, payload, true)
            .await
            .map(|_| ())
    }

    /// `i2c_hid_get_raw_report` (`i2c-hid-core.c:658`), the GET half of
    /// `hid_hw_raw_request`: `buf[0]` receives the report ID — stashed by
    /// hand for an unnumbered report, whose response carries none — and
    /// the result counts it.
    pub async fn get_raw_report(
        &self,
        report_type: narf_input::hid_device::ReportType,
        report_id: u8,
        buf: &mut [u8],
    ) -> Result<usize, I2cHidError> {
        use narf_input::hid_device::ReportType;
        let wire = match report_type {
            ReportType::Output => return Err(I2cHidError::InvalidRequest),
            ReportType::Feature => REPORT_TYPE_FEATURE,
            ReportType::Input => REPORT_TYPE_INPUT,
        };
        if report_id != 0 {
            return self.get_report(wire, report_id, buf).await;
        }
        let Some((first, rest)) = buf.split_first_mut() else {
            return Err(I2cHidError::InvalidRequest);
        };
        *first = 0;
        let n = self.get_report(wire, 0, rest).await?;
        Ok(if n > 0 { n + 1 } else { 0 })
    }

    /// `i2c_hid_output_raw_report` (`i2c-hid-core.c:690`): `buf[0]` is
    /// the report ID, stripped before framing; the result counts it.
    /// `do_set` picks SET_REPORT over the output register.
    pub async fn output_raw_report(
        &self,
        report_type: narf_input::hid_device::ReportType,
        buf: &[u8],
        do_set: bool,
    ) -> Result<usize, I2cHidError> {
        use narf_input::hid_device::ReportType;
        let wire = match report_type {
            ReportType::Input => return Err(I2cHidError::InvalidRequest),
            ReportType::Feature => REPORT_TYPE_FEATURE,
            ReportType::Output => REPORT_TYPE_OUTPUT,
        };
        let Some((&report_id, data)) = buf.split_first() else {
            return Err(I2cHidError::InvalidRequest);
        };
        self.set_or_send_report(wire, report_id, data, do_set)
            .await
            .map(|n| n + 1)
    }

    /// Cached descriptor — `None` before `read_descriptor()` succeeds.
    pub fn descriptor(&self) -> Option<HidDescriptor> {
        self.descriptor
    }

    /// The bus this driver talks on. System-PM snapshots the bus +
    /// address + descriptor so the suspend/resume hooks can drive
    /// the device without owning the pump's driver instance.
    pub fn bus(&self) -> &Arc<dyn I2cBus> {
        &self.bus
    }

    /// 7-bit slave address of this device.
    pub fn addr(&self) -> u8 {
        self.addr
    }

    /// HID descriptor register address (from `_DSM` or the 0x0001
    /// fallback) — needed to rebuild a driver from a snapshot.
    pub fn hid_desc_register(&self) -> u16 {
        self.hid_desc_register
    }

    /// Build a driver around an already-known descriptor. The
    /// system-PM resume path uses this: after RESET the pump's
    /// descriptor snapshot is still the register map (the pump
    /// itself assumes the same), so the hook can issue RESET +
    /// SET_POWER(ON) + PTP mode restore without a bus read first —
    /// a sleeping device may not answer a descriptor read until
    /// it has been woken with SET_POWER(ON), which itself needs
    /// the command register from the descriptor.
    pub fn from_descriptor(
        bus: Arc<dyn I2cBus>,
        addr: u8,
        hid_desc_register: u16,
        descriptor: HidDescriptor,
    ) -> Self {
        Self {
            bus,
            addr,
            hid_desc_register,
            descriptor: Some(descriptor),
            bufsize: HID_MIN_BUFFER_SIZE,
            // Unstarted: a snapshot handle has not started the
            // device. The PM resume path starts it via
            // `reset_transport`; the bind path marks the hidraw
            // transport's handle started via `mark_started`
            // (the pump already started the device).
            state: AtomicU8::new(STATE_UNSTARTED),
            power_state: AtomicU8::new(POWER_UNKNOWN),
        }
    }

    /// Largest input report the device may send, from the HID
    /// descriptor's `wMaxInputLength`. Falls back to 64 before
    /// the descriptor is read — the RMI4-over-HID session sizes
    /// its read-drain buffer off this.
    pub fn max_input_length(&self) -> usize {
        self.descriptor
            .map(|d| d.w_max_input_length as usize)
            .unwrap_or(64)
    }
}

/// `i2c_hid_encode_command` (`i2c-hid-core.c:240`): the report type in the
/// high nibble and the report ID in the low one, then the opcode — except
/// that an ID of 15 or more takes the 0x0F sentinel nibble and follows the
/// opcode as a third byte.
fn encode_command(buf: &mut Vec<u8>, opcode: u8, report_type: u8, report_id: u8) {
    if report_id < 0x0F {
        buf.push((report_type << 4) | report_id);
        buf.push(opcode);
    } else {
        buf.push((report_type << 4) | 0x0F);
        buf.push(opcode);
        buf.push(report_id);
    }
}

/// Single helper for the no-data commands (RESET, SET_POWER). The
/// command encoding is identical: write [cmd_addr_lo, cmd_addr_hi,
/// data_byte, opcode] to the slave.
async fn write_command(
    bus: &dyn I2cBus,
    addr: u8,
    cmd_register: u16,
    opcode: u8,
    data: u8,
) -> Result<(), I2cHidError> {
    let cr = cmd_register.to_le_bytes();
    let buf = [cr[0], cr[1], data, opcode];
    let mut ops = [I2cOp::Write(&buf)];
    bus.transfer(addr, &mut ops).await?;
    Ok(())
}

// ── Lifecycle as a `narf-drivers` Driver ───────────────────────────

impl Driver for I2cHidDriver {
    fn start<'a>(&'a mut self, _env: DriverEnv<'a>) -> DriverFuture<'a> {
        Box::pin(async move {
            // Bring-up is bounded-retry now (issue #771): the old
            // code swallowed a single-shot RESET failure silently.
            // The trait contract returns `()` so a terminal
            // failure is logged, not returned — the pump path
            // (`i2c_hid_bind`) is the live bring-up and does get
            // the error.
            match self.bring_up(&RetryPolicy::default()).await {
                Ok(_) => {}
                Err(e) => {
                    let _ = writeln!(
                        narf_console::Writer,
                        "  i2c-hid: bring-up failed after bounded retries ({:?}); device not started",
                        e
                    );
                }
            }
        })
    }

    fn quiesce<'a>(&'a mut self) -> DriverFuture<'a> {
        Box::pin(async move {
            let _ = self.set_power(POWER_SLEEP).await;
        })
    }
}

// ── Discovery / logging ────────────────────────────────────────────

/// How many I2C adapters there were at the last look for devices.
static ADAPTERS_SEEN: AtomicU32 = AtomicU32::new(0);

fn bind_devices() -> usize {
    ADAPTERS_SEEN.store(narf_drivers_i2c::registered_bus_count(), Ordering::Release);
    crate::i2c_hid_bind::bind_all()
}

pub fn register_initcalls() {
    use narf_init::{InitResult, Stage};
    // AML walks for PNP0C50 + vendor _CID matches across a real-HW
    // DSDT regularly take 500-2000 ms — false-positives the
    // default budget. Bump explicitly to 3 s.
    narf_init::register_with_budget(
        Stage::Device,
        "i2c-hid-probe",
        || {
            // Discovery + logging pass: enumerate every PNP0C50 child +
            // log the I2C controllers already brought up by
            // `amd-fch-i2c`. The actual driver-instance construction +
            // pump-task spawn happens in `i2c-hid-bind` below, which
            // runs after this pass so the per-child `_CRS` summary lands
            // before the bind log line.

            let buses = narf_drivers_i2c::registered_buses();
            let _ = writeln!(
                narf_console::Writer,
                "  i2c-hid: {} I2C bus(es) registered",
                buses.len()
            );
            for bus in &buses {
                let _ = writeln!(narf_console::Writer, "    bus: {}", bus.name());
            }

            let mut hid_count = 0usize;
            for child in narf_aml::find_all_devices_by_hid("PNP0C50") {
                hid_count += 1;
                let _ = writeln!(
                    narf_console::Writer,
                    "  i2c-hid: PNP0C50 child {}",
                    child.path
                );
                report_crs(&child.path);
            }
            if hid_count == 0 {
                let _ = writeln!(narf_console::Writer, "  i2c-hid: no PNP0C50 children found");
            }
            InitResult::Ok
        },
        3000,
    );
    narf_init::register_with_budget(
        Stage::Device,
        "i2c-hid-bind",
        || {
            let n = bind_devices();
            let _ = writeln!(
                narf_console::Writer,
                "  i2c-hid-bind: {} HID-over-I2C device(s) bound",
                n
            );
            if n == 0 {
                InitResult::NotPresent
            } else {
                InitResult::Ok
            }
        },
        3000,
    );
    // A device whose adapter comes later waits for it (-EPROBE_DEFER).
    narf_bus::register_deferred_probe("i2c-hid", || {
        if narf_drivers_i2c::registered_bus_count() == ADAPTERS_SEEN.load(Ordering::Acquire) {
            return 0;
        }
        bind_devices()
    });
    // System-PM hook for the devices the bind pass records
    // (SET_POWER SLEEP on prepare; on resume POWER_ON — RESET
    // first only for RESET_ON_RESUME devices — + PTP mode
    // restore). The hook is a no-op over an empty
    // device list until a pump records its device; see
    // `i2c_hid_pm`.
    crate::i2c_hid_pm::register_pm();
}

/// Evaluate `<path>._CRS` and print each resource item we recognize.
/// For a HID child the relevant bits are I2cSerialBus (slave addr +
/// parent bus) and GpioInt (interrupt pin) — both currently fall
/// through to the `Unknown` arm because the AML resource decoder
/// doesn't support them yet. Logging still surfaces the raw tag so
/// the gap is visible.
fn report_crs(path: &str) {
    use narf_aml::resource::ResourceItem;
    match narf_aml::prt_crs::evaluate_crs_for(path) {
        Ok(items) => {
            for item in &items {
                match item {
                    ResourceItem::Memory32Fixed { base, length, .. } => {
                        let _ = writeln!(
                            narf_console::Writer,
                            "    _CRS: Memory32Fixed base={:#010x} length={:#x}",
                            base,
                            length
                        );
                    }
                    ResourceItem::ExtendedIrq { flags, gsis } => {
                        let _ = writeln!(
                            narf_console::Writer,
                            "    _CRS: ExtendedIrq flags={:#x} gsis={:?}",
                            flags,
                            gsis
                        );
                    }
                    ResourceItem::I2cSerialBus {
                        slave_address,
                        connection_speed,
                        resource_source,
                        ..
                    } => {
                        let _ = writeln!(
                            narf_console::Writer,
                            "    _CRS: I2cSerialBus addr={:#04x} speed={}Hz src={:?}",
                            slave_address,
                            connection_speed,
                            resource_source
                        );
                    }
                    ResourceItem::GpioInt {
                        level_triggered,
                        polarity,
                        pins,
                        resource_source,
                        ..
                    } => {
                        let _ = writeln!(
                            narf_console::Writer,
                            "    _CRS: GpioInt {{trig={}, pol={}, pins={:?}, src={:?}}}",
                            if *level_triggered { "level" } else { "edge" },
                            polarity,
                            pins,
                            resource_source
                        );
                    }
                    ResourceItem::GpioIo {
                        pins,
                        resource_source,
                        ..
                    } => {
                        let _ = writeln!(
                            narf_console::Writer,
                            "    _CRS: GpioIo pins={:?} src={:?}",
                            pins,
                            resource_source
                        );
                    }
                    ResourceItem::Unknown { tag, payload } => {
                        let _ = writeln!(
                            narf_console::Writer,
                            "    _CRS: Unknown tag={:#04x} len={}",
                            tag,
                            payload.len()
                        );
                    }
                    other => {
                        let _ = writeln!(narf_console::Writer, "    _CRS: {:?}", other);
                    }
                }
            }
        }
        Err(e) => {
            let _ = writeln!(narf_console::Writer, "    _CRS: evaluate failed ({:?})", e);
        }
    }
}
