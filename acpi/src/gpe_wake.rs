// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Fixed-FADT-GPE wake leases for the platform power owner.
//!
//! A lease preserves an existing runtime enable and never replaces the AML
//! GPE handler. Its armed mask is suitable for the SCI's allocation-free
//! hard-IRQ observer. It does not turn a firmware _PRW into device authority.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use narf_lib::sync::SharedRegistryLock;

use super::GpeBlockInfo;

const MAX_GPES: usize = 128;

/// How a GPE is dispatched and cleared (ACPICA's `ACPI_GPE_DISPATCH_TYPE` and
/// `ACPI_GPE_XRUPT_TYPE_MASK`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum GpeDispatch {
    /// A handler that keeps the GPE enabled and has its status cleared before
    /// it looks at the device (`ACPI_GPE_DISPATCH_RAW_HANDLER`): the EC's.
    Raw,
    /// An `_Exx` method: off while the method runs, status cleared before it.
    Edge,
    /// An `_Lxx` method, a notify list, or nothing: off while it is served,
    /// status cleared after that.
    Level,
}

#[derive(Copy, Clone, Debug)]
struct Slot {
    claimed: bool,
    runtime_enabled: bool,
    /// ACPICA `gpe_event_info->runtime_count`: the [`acpi_enable_gpe`]
    /// references held by ACPI device wakeup (`__acpi_device_wakeup_enable`).
    run_refs: u8,
    /// ACPICA `ACPI_GPE_CAN_WAKE` ([`acpi_mark_gpe_for_wake`]).
    can_wake: bool,
    /// ACPICA `enable_for_wake` ([`acpi_set_gpe_wake_mask`]).
    wake: bool,
    /// ACPICA `mask_for_run` ([`acpi_mask_gpe`]): run-time enable-register
    /// writes are skipped, so the GPE stays off whatever its references.
    masked: bool,
    /// The SCI handler turned the GPE off and [`finish_dispatch`] has not
    /// turned it on again. The kind is the one the SCI handler went by.
    dispatching: Option<GpeDispatch>,
    /// [`acpi_set_gpe`] turned it off: its handler polls the device meanwhile.
    polled: bool,
}

impl Slot {
    const EMPTY: Self = Self {
        claimed: false,
        runtime_enabled: false,
        run_refs: 0,
        can_wake: false,
        wake: false,
        masked: false,
        dispatching: None,
        polled: false,
    };

    /// ACPICA `disable_for_dispatch`: off for now, whatever its references.
    const fn held_off(&self) -> bool {
        self.dispatching.is_some() || self.polled
    }

    /// Whether the GPE is enabled while the system runs (ACPICA
    /// `enable_for_run`): a runtime enable, an ACPI reference or a lease.
    const fn runs(&self) -> bool {
        self.runtime_enabled || self.run_refs > 0 || self.claimed
    }

    /// Whether the GPE may wake the system from a sleep state (ACPICA
    /// `enable_for_wake`): the wake mask or a retained wake lease.
    const fn wakes(&self) -> bool {
        self.wake || self.claimed
    }
}

static CONTROL: SharedRegistryLock<[Slot; MAX_GPES]> =
    SharedRegistryLock::new([Slot::EMPTY; MAX_GPES]);
/// Only the wake GPEs are on ([`enable_all_wakeup_gpes`]): ACPICA's
/// `enable_mask` holds `enable_for_wake`, not `enable_for_run`. Written under
/// `CONTROL`.
static WAKE_ONLY: AtomicBool = AtomicBool::new(false);
static ARMED: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];
// FADT parsing is a boot-time operation. Tokens also retain the exact block
// identity so a reparse can never make cleanup target a different register.

#[cfg(target_arch = "x86_64")]
pub(super) unsafe fn read_port(port: u16) -> u8 {
    #[cfg(feature = "kernel-test")]
    if let Some((pointer, _)) = test_port(port) {
        // SAFETY: the scoped test registration retains this exact byte.
        return unsafe { pointer.read_volatile() };
    }
    // SAFETY: the caller validated the FADT byte-port GAS and geometry.
    unsafe { narf_arch::x86_64::io_port::inb(port) }
}

#[cfg(target_arch = "x86_64")]
pub(super) unsafe fn write_port(port: u16, value: u8) {
    #[cfg(feature = "kernel-test")]
    if let Some((pointer, write)) = test_port(port) {
        // SAFETY: the scoped registration owns this exact byte. Status
        // bytes emulate W1C; enable bytes can model lost enable writes.
        unsafe {
            let next = match write {
                TestWrite::Status => pointer.read_volatile() & !value,
                TestWrite::Enable(stuck, _) => value & !stuck,
            };
            let old = pointer.read_volatile();
            pointer.write_volatile(next);
            if let TestWrite::Enable(_, Some((mask, callback))) = write {
                if old & mask == 0 && next & mask != 0 {
                    callback();
                }
            }
        }
        return;
    }
    // SAFETY: caller validated the byte-port GAS and ownership contract.
    unsafe { narf_arch::x86_64::io_port::outb(port, value) };
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum WakeGpeError {
    Unsupported,
    Busy,
    Stale,
    Readback,
    /// The GPE is not one that can wake the system.
    NotWake,
}

/// Opaque, retained register ownership. Dropping the token does not change
/// hardware. The power owner retains it across failures until `release`
/// succeeds under current platform authority.
#[derive(Debug)]
pub struct WakeGpe {
    number: u32,
    block: GpeBlockInfo,
    active: bool,
    enabled: bool,
}

impl WakeGpe {
    pub fn number(&self) -> u32 {
        self.number
    }

    /// Enable-register readback from claim. A false result retains the
    /// lease for explicit cleanup; it must never authorize system sleep.
    pub fn enabled(&self) -> bool {
        self.active && self.enabled
    }
}

fn register_block(number: u32) -> Option<GpeBlockInfo> {
    if !cfg!(target_arch = "x86_64") {
        return None;
    }
    let mut found = None;
    for candidate in [super::gpe0_block(), super::gpe1_block()]
        .into_iter()
        .flatten()
    {
        if !super::gpe_byte_ports_valid(candidate) {
            continue;
        }
        let count = u32::from(candidate.byte_count) * 4;
        if number >= candidate.base_gsi && number - candidate.base_gsi < count {
            if found.is_some() {
                // Overlapping FADT blocks cannot establish a unique route.
                return None;
            }
            found = Some(candidate);
        }
    }
    found
}

fn block(number: u32) -> Option<GpeBlockInfo> {
    (number < MAX_GPES as u32)
        .then(|| register_block(number))
        .flatten()
}

pub fn supported(number: u32) -> bool {
    block(number).is_some()
}

fn same_block(a: GpeBlockInfo, b: GpeBlockInfo) -> bool {
    a.address == b.address
        && a.byte_count == b.byte_count
        && a.base_gsi == b.base_gsi
        && a.address_space == b.address_space
        && a.bit_offset == b.bit_offset
        && a.access_size == b.access_size
}

#[cfg(target_arch = "x86_64")]
fn ports(block: GpeBlockInfo, number: u32) -> (u16, u16, u8) {
    let bit = number - block.base_gsi;
    let status = block.address + u64::from(bit / 8);
    (
        status as u16,
        (status + u64::from(block.byte_count / 2)) as u16,
        1 << (bit % 8),
    )
}

/// Claim and enable one real fixed-FADT GPE. No handler is installed here.
///
/// # Safety
/// The platform power owner must invoke this only within its current Power
/// authority, after validating the device's actual _PRW. It must retain the
/// returned token through terminal cleanup; PCI endpoint authority alone
/// does not authorize this shared platform register.
pub unsafe fn claim(number: u32) -> Result<WakeGpe, WakeGpeError> {
    // SAFETY: unchanged caller contract; no observation preparation needed.
    unsafe { claim_with_prepare(number, || {}) }
}

/// Prepare generation observations under exclusive CONTROL, after Busy
/// refusal and before ARMED/enable. A second claimant cannot clear old hits.
///
/// # Safety
/// The claim contract applies. prepare must be atomic-only, nonblocking,
/// and must not access GPE controls or recursively invoke this module.
pub unsafe fn claim_with_prepare(
    number: u32,
    prepare: impl FnOnce(),
) -> Result<WakeGpe, WakeGpeError> {
    let descriptor = block(number).ok_or(WakeGpeError::Unsupported)?;
    let mut slots = CONTROL.lock();
    let slot = &mut slots[number as usize];
    if slot.claimed {
        return Err(WakeGpeError::Busy);
    }
    prepare();
    #[cfg(target_arch = "x86_64")]
    let enabled = {
        let (status_port, enable_port, bit) = ports(descriptor, number);
        // SAFETY: block() validated byte-port GAS geometry; CONTROL
        // serializes enable-byte read/modify/write with runtime enables.
        unsafe {
            let old = read_port(enable_port);
            // An ACPI wakeup reference owns the bit it set; it is not a
            // runtime enable the release must later restore. The bit of a
            // GPE that is masked, being served or polled is off whatever
            // its runtime enable.
            if slot.run_refs == 0 && !slot.masked && !slot.held_off() {
                slot.runtime_enabled = old & bit != 0;
            }
            slot.claimed = true;
            ARMED[number as usize / 64].fetch_or(1 << (number % 64), Ordering::Release);
            // acpi_hw_low_set_gpe writes nothing for a masked GPE, so the
            // lease reads back disabled.
            if !slot.masked {
                if !slot.runtime_enabled && slot.run_refs == 0 {
                    // Preserve a pending shared runtime GPE; clear stale
                    // status only when this source was disabled before our
                    // claim.
                    write_port(status_port, bit);
                }
                write_port(enable_port, old | bit);
            }
            let enabled = read_port(enable_port) & bit != 0;
            if !enabled {
                ARMED[number as usize / 64].fetch_and(!(1 << (number % 64)), Ordering::Release);
            }
            enabled
        }
    };
    #[cfg(not(target_arch = "x86_64"))]
    let enabled = false;
    Ok(WakeGpe {
        number,
        block: descriptor,
        active: true,
        enabled,
    })
}

/// Restore the prior runtime enable. Failure retains the live token.
///
/// # Safety
/// The caller must invoke this within current platform Power authority and
/// must own `token`; concurrent FADT reparse is forbidden while leases live.
pub unsafe fn release(token: &mut WakeGpe) -> Result<(), WakeGpeError> {
    // SAFETY: unchanged exact-token/current-authority caller contract.
    unsafe { release_with_complete(token, || {}) }
}

/// Consume retiring observations under CONTROL before the slot is handed
/// to a successor. An inactive token never calls complete.
///
/// # Safety
/// The release contract applies. complete must be atomic-only, nonblocking
/// and must not re-enter GPE controls/register operations.
pub unsafe fn release_with_complete(
    token: &mut WakeGpe,
    complete: impl FnOnce(),
) -> Result<(), WakeGpeError> {
    if !token.active {
        return Ok(());
    }
    let descriptor = block(token.number).ok_or(WakeGpeError::Stale)?;
    if !same_block(descriptor, token.block) {
        return Err(WakeGpeError::Stale);
    }
    let mut slots = CONTROL.lock();
    let slot = &mut slots[token.number as usize];
    if !slot.claimed {
        return Err(WakeGpeError::Stale);
    }
    #[cfg(target_arch = "x86_64")]
    {
        let (_, enable_port, bit) = ports(descriptor, token.number);
        // A masked GPE's bit is already off and is not written.
        if !slot.masked {
            // SAFETY: same bounded GAS byte and CONTROL serialization as
            // claim.
            unsafe {
                let old = read_port(enable_port);
                // While it is served, finish_dispatch turns it on again.
                let on = (slot.runtime_enabled || slot.run_refs > 0) && !slot.held_off();
                let new = if on { old | bit } else { old & !bit };
                write_port(enable_port, new);
                if (read_port(enable_port) & bit != 0) != on {
                    return Err(WakeGpeError::Readback);
                }
            }
        }
    }
    complete();
    slot.claimed = false;
    token.active = false;
    token.enabled = false;
    ARMED[token.number as usize / 64].fetch_and(!(1 << (token.number % 64)), Ordering::Release);
    Ok(())
}

/// Existing runtime GPE enable, serialized with wake leases. Called by
/// `acpi::enable_gpe`; an enable requested during a wake lease survives its
/// later release. Invalid or unsupported GAS geometry performs no I/O.
pub(super) fn enable_runtime(number: u32) {
    let Some(descriptor) = register_block(number) else {
        return;
    };
    let mut slots = CONTROL.lock();
    let mut masked = false;
    if number < MAX_GPES as u32 {
        slots[number as usize].runtime_enabled = true;
        masked = slots[number as usize].masked;
    }
    #[cfg(target_arch = "x86_64")]
    if !masked {
        let (_, enable_port, bit) = ports(descriptor, number);
        // SAFETY: bounded port and serialized byte read/modify/write.
        unsafe {
            let old = read_port(enable_port);
            write_port(enable_port, old | bit);
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    let _ = masked;
    #[cfg(not(target_arch = "x86_64"))]
    let _ = descriptor;
}

/// ACPICA `acpi_enable_gpe` (`acpi_ev_add_gpe_reference(gpe, TRUE)`): one
/// more runtime reference. The first clears a stale status and sets the
/// enable bit; [`WakeGpeError::Busy`] is ACPICA's `AE_LIMIT` at 255
/// references, [`WakeGpeError::Unsupported`] a GPE outside every valid
/// FADT byte-port block (`AE_BAD_PARAMETER`).
pub fn acpi_enable_gpe(number: u32) -> Result<(), WakeGpeError> {
    add_reference(number, true)
}

/// `acpi_ev_add_gpe_reference(gpe, FALSE)`, as `acpi_ev_initialize_gpe_block`
/// takes one for every GPE with a method that cannot wake: an event that is
/// latched already is kept for the method. Errors as [`acpi_enable_gpe`].
pub fn enable_method_gpe(number: u32) -> Result<(), WakeGpeError> {
    add_reference(number, false)
}

fn add_reference(number: u32, clear_on_enable: bool) -> Result<(), WakeGpeError> {
    let descriptor = block(number).ok_or(WakeGpeError::Unsupported)?;
    let mut slots = CONTROL.lock();
    let slot = &mut slots[number as usize];
    if slot.run_refs == u8::MAX {
        return Err(WakeGpeError::Busy);
    }
    slot.run_refs += 1;
    if slot.run_refs == 1 {
        #[cfg(target_arch = "x86_64")]
        {
            let (status_port, enable_port, bit) = ports(descriptor, number);
            // SAFETY: block() validated byte-port GAS geometry; CONTROL
            // serializes the enable byte with leases and runtime enables.
            unsafe {
                let old = read_port(enable_port);
                if clear_on_enable && old & bit == 0 {
                    // acpi_hw_clear_gpe (clear_on_enable) for a GPE that
                    // was off; a pending shared runtime event is kept.
                    write_port(status_port, bit);
                }
                // acpi_hw_low_set_gpe skips the write for a masked GPE.
                if !slot.masked {
                    write_port(enable_port, old | bit);
                }
            }
        }
        #[cfg(not(target_arch = "x86_64"))]
        let _ = (descriptor, clear_on_enable);
    }
    Ok(())
}

/// ACPICA `acpi_disable_gpe` (`acpi_ev_remove_gpe_reference`): drop one
/// runtime reference; the last clears the enable bit unless a runtime
/// enable or a wake lease still needs it. [`WakeGpeError::Stale`] is
/// `AE_LIMIT` (no reference held).
pub fn acpi_disable_gpe(number: u32) -> Result<(), WakeGpeError> {
    let descriptor = block(number).ok_or(WakeGpeError::Unsupported)?;
    let mut slots = CONTROL.lock();
    let slot = &mut slots[number as usize];
    if slot.run_refs == 0 {
        return Err(WakeGpeError::Stale);
    }
    slot.run_refs -= 1;
    if !slot.runs() && !slot.masked {
        #[cfg(target_arch = "x86_64")]
        {
            let (_, enable_port, bit) = ports(descriptor, number);
            // SAFETY: as acpi_enable_gpe.
            unsafe {
                let old = read_port(enable_port);
                write_port(enable_port, old & !bit);
            }
        }
        #[cfg(not(target_arch = "x86_64"))]
        let _ = descriptor;
    }
    Ok(())
}

/// ACPICA `acpi_mark_gpe_for_wake(NULL, number)`: the GPE may wake the system,
/// so [`acpi_set_gpe_wake_mask`] accepts it. A device's `_PRW` does this for its
/// GPE (`acpi_setup_gpe_for_wake`).
pub fn acpi_mark_gpe_for_wake(number: u32) -> Result<(), WakeGpeError> {
    block(number).ok_or(WakeGpeError::Unsupported)?;
    CONTROL.lock()[number as usize].can_wake = true;
    Ok(())
}

/// ACPICA `acpi_set_gpe_wake_mask(NULL, number, ACPI_GPE_ENABLE /
/// ACPI_GPE_DISABLE)`: the GPE's `enable_for_wake` bit, written to the
/// hardware only by [`enable_all_wakeup_gpes`] before a sleep state.
/// [`WakeGpeError::NotWake`] is `AE_TYPE`, for a GPE nothing marked with
/// [`acpi_mark_gpe_for_wake`].
pub fn acpi_set_gpe_wake_mask(number: u32, enable: bool) -> Result<(), WakeGpeError> {
    block(number).ok_or(WakeGpeError::Unsupported)?;
    let slot = &mut CONTROL.lock()[number as usize];
    if !slot.can_wake {
        return Err(WakeGpeError::NotWake);
    }
    slot.wake = enable;
    Ok(())
}

/// Drop one run-time reference the way `acpi_disable_gpe` drops ACPICA's
/// single `runtime_count`: an [`acpi_enable_gpe`] reference first, else the
/// run-time enable of `acpi::enable_gpe` (the EC's). The last one turns the
/// enable bit off unless a wake lease or the mask keeps it as it is.
/// [`WakeGpeError::Stale`] when neither is held (`AE_LIMIT`).
pub fn drop_runtime_reference(number: u32) -> Result<(), WakeGpeError> {
    let descriptor = block(number).ok_or(WakeGpeError::Unsupported)?;
    let mut slots = CONTROL.lock();
    let slot = &mut slots[number as usize];
    if slot.run_refs > 0 {
        drop(slots);
        return acpi_disable_gpe(number);
    }
    if !slot.runtime_enabled {
        return Err(WakeGpeError::Stale);
    }
    slot.runtime_enabled = false;
    if !slot.runs() && !slot.masked {
        #[cfg(target_arch = "x86_64")]
        {
            let (_, enable_port, bit) = ports(descriptor, number);
            // SAFETY: as acpi_enable_gpe.
            unsafe {
                let old = read_port(enable_port);
                write_port(enable_port, old & !bit);
            }
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    let _ = descriptor;
    Ok(())
}

/// ACPICA `acpi_mask_gpe` (`acpi_ev_mask_gpe`): masking turns the enable
/// bit off and keeps every run-time enable write from reaching it;
/// unmasking turns it back on when the GPE has a run-time enable.
/// [`WakeGpeError::Stale`] when it already is in that state
/// (`AE_BAD_PARAMETER`).
pub fn acpi_mask_gpe(number: u32, masked: bool) -> Result<(), WakeGpeError> {
    let descriptor = block(number).ok_or(WakeGpeError::Unsupported)?;
    let mut slots = CONTROL.lock();
    let slot = &mut slots[number as usize];
    if slot.masked == masked {
        return Err(WakeGpeError::Stale);
    }
    if masked {
        // acpi_hw_low_set_gpe(DISABLE) before the mask bit is set.
        #[cfg(target_arch = "x86_64")]
        {
            let (_, enable_port, bit) = ports(descriptor, number);
            // SAFETY: as acpi_enable_gpe.
            unsafe {
                let old = read_port(enable_port);
                write_port(enable_port, old & !bit);
            }
        }
        slot.masked = true;
    } else {
        slot.masked = false;
        if slot.runs() && !slot.held_off() {
            #[cfg(target_arch = "x86_64")]
            {
                let (_, enable_port, bit) = ports(descriptor, number);
                // SAFETY: as acpi_enable_gpe.
                unsafe {
                    let old = read_port(enable_port);
                    write_port(enable_port, old | bit);
                }
            }
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    let _ = descriptor;
    Ok(())
}

/// ACPICA `acpi_set_gpe(NULL, number, ACPI_GPE_ENABLE / ACPI_GPE_DISABLE)`: a
/// raw handler's switch between the interrupt and polling its device. The
/// references stay as they are; while off, nothing but the opposite call and a
/// first reference turns the GPE on. A masked GPE stays off.
pub fn acpi_set_gpe(number: u32, enable: bool) -> Result<(), WakeGpeError> {
    let descriptor = block(number).ok_or(WakeGpeError::Unsupported)?;
    let mut slots = CONTROL.lock();
    let slot = &mut slots[number as usize];
    slot.polled = !enable;
    #[cfg(target_arch = "x86_64")]
    if !slot.masked {
        let (_, enable_port, bit) = ports(descriptor, number);
        // SAFETY: as acpi_enable_gpe.
        unsafe {
            let old = read_port(enable_port);
            write_port(enable_port, if enable { old | bit } else { old & !bit });
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    let _ = descriptor;
    Ok(())
}

/// ACPICA `acpi_clear_gpe`: write 1 to the GPE's status bit.
pub fn acpi_clear_gpe(number: u32) -> Result<(), WakeGpeError> {
    let descriptor = block(number).ok_or(WakeGpeError::Unsupported)?;
    let _slots = CONTROL.lock();
    #[cfg(target_arch = "x86_64")]
    {
        let (status_port, _, bit) = ports(descriptor, number);
        // SAFETY: bounded status byte; W1C leaves the other bits alone.
        unsafe { write_port(status_port, bit) };
    }
    #[cfg(not(target_arch = "x86_64"))]
    let _ = descriptor;
    Ok(())
}

/// ACPICA `acpi_hw_get_gpe_status` without `HAS_HANDLER` (the dispatch
/// table is `narf_aml::gpe`'s): `ENABLED` for a run-time enable, `MASKED`,
/// `WAKE_ENABLED` for the wake mask, `ENABLE_SET` / `STATUS_SET` from the
/// registers. `None` for a GPE outside every valid FADT byte-port block.
pub fn gpe_status(number: u32) -> Option<u32> {
    use super::events::{
        ACPI_EVENT_FLAG_ENABLED, ACPI_EVENT_FLAG_ENABLE_SET, ACPI_EVENT_FLAG_MASKED,
        ACPI_EVENT_FLAG_STATUS_SET, ACPI_EVENT_FLAG_WAKE_ENABLED,
    };
    let descriptor = block(number)?;
    let slots = CONTROL.lock();
    let slot = slots[number as usize];
    let mut flags = 0;
    for (on, flag) in [
        (slot.runs(), ACPI_EVENT_FLAG_ENABLED),
        (slot.masked, ACPI_EVENT_FLAG_MASKED),
        (slot.wakes(), ACPI_EVENT_FLAG_WAKE_ENABLED),
    ] {
        if on {
            flags |= flag;
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        let (status_port, enable_port, bit) = ports(descriptor, number);
        // SAFETY: bounded byte ports; reads have no side effects.
        let (enable, status) = unsafe { (read_port(enable_port), read_port(status_port)) };
        if enable & bit != 0 {
            flags |= ACPI_EVENT_FLAG_ENABLE_SET;
        }
        if status & bit != 0 {
            flags |= ACPI_EVENT_FLAG_STATUS_SET;
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    let _ = (
        descriptor,
        ACPI_EVENT_FLAG_ENABLE_SET,
        ACPI_EVENT_FLAG_STATUS_SET,
    );
    Some(flags)
}

/// The SCI handler's look at one GPE: `acpi_ev_detect_gpe` and the register
/// half of `acpi_ev_gpe_dispatch`. Hard IRQ; `block` passed
/// `gpe_byte_ports_valid` and holds `number`.
///
/// Returns whether it is to be served, that is, whether it is latched and on
/// and so can have raised the interrupt. Unless `kind` is [`GpeDispatch::Raw`]
/// the GPE is off from here until [`finish_dispatch`]: a level source that
/// stays asserted would otherwise raise the interrupt again at once, before the
/// task that serves it can run. A GPE that is off is left alone, latched or
/// not.
#[cfg(target_arch = "x86_64")]
pub fn begin_dispatch_irq(block: GpeBlockInfo, number: u32, kind: GpeDispatch) -> bool {
    let (status_port, enable_port, bit) = ports(block, number);
    let mut slots = CONTROL.lock();
    // SAFETY: the caller's block bounds both ports; CONTROL serializes the
    // enable byte with every other writer; status is W1C.
    unsafe {
        let enable = read_port(enable_port);
        if enable & bit == 0 || read_port(status_port) & bit == 0 {
            return false;
        }
        let Some(slot) = slots.get_mut(number as usize) else {
            // Nothing serves a GPE this high: off for good.
            write_port(enable_port, enable & !bit);
            write_port(status_port, bit);
            return true;
        };
        if kind != GpeDispatch::Raw {
            write_port(enable_port, enable & !bit);
            slot.dispatching = Some(kind);
        }
        if kind != GpeDispatch::Level {
            write_port(status_port, bit);
        }
        true
    }
}

/// ACPICA `acpi_ev_finish_gpe`, once the method or the notify handlers have
/// run: clear a level GPE's status and turn the GPE on again if it still has a
/// runtime enable, or, while only the wake GPEs are on, if it is one of those
/// (`ACPI_GPE_CONDITIONAL_ENABLE`). Does nothing for a GPE
/// [`begin_dispatch_irq`] did not turn off.
///
/// `claimed` is false when nothing serves the GPE. It then loses its runtime
/// enable and stays off, so that a pointless event does not keep firing, until
/// something enables it again; an ACPI reference or a wake lease that wants it
/// keeps it on. Returns whether it was left off for that reason.
pub fn finish_dispatch(number: u32, claimed: bool) -> bool {
    let Some(descriptor) = block(number) else {
        return false;
    };
    let mut slots = CONTROL.lock();
    let slot = &mut slots[number as usize];
    let Some(kind) = slot.dispatching.take() else {
        return false;
    };
    let off = !claimed && slot.run_refs == 0 && !slot.claimed;
    if off {
        slot.runtime_enabled = false;
    }
    let wanted = if WAKE_ONLY.load(Ordering::Acquire) {
        slot.wakes()
    } else {
        slot.runs()
    };
    let on = wanted && !slot.masked && !slot.polled;
    #[cfg(target_arch = "x86_64")]
    {
        let (status_port, enable_port, bit) = ports(descriptor, number);
        // SAFETY: as acpi_enable_gpe.
        unsafe {
            if kind == GpeDispatch::Level {
                write_port(status_port, bit);
            }
            if on {
                write_port(enable_port, read_port(enable_port) | bit);
            }
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    let _ = (descriptor, kind, on);
    off
}

/// The runtime reference count of `number` (`gpe_event_info->runtime_count`).
pub fn runtime_refs(number: u32) -> u8 {
    if number >= MAX_GPES as u32 {
        return 0;
    }
    CONTROL.lock()[number as usize].run_refs
}

/// Whether `number` is in the wake mask (`enable_for_wake`), from
/// [`acpi_set_gpe_wake_mask`] or a retained wake lease.
pub fn in_wake_mask(number: u32) -> bool {
    number < MAX_GPES as u32 && CONTROL.lock()[number as usize].wakes()
}

/// Write every enable byte of every valid FADT block from `mask(slot)`.
/// `clear_status` clears every status byte first (W1C all ones). `wake_only`
/// says that these are the wake GPEs.
fn write_all_enables(clear_status: bool, wake_only: bool, mask: impl Fn(&Slot) -> bool) {
    let slots = CONTROL.lock();
    WAKE_ONLY.store(wake_only, Ordering::Release);
    for candidate in [super::gpe0_block(), super::gpe1_block()]
        .into_iter()
        .flatten()
    {
        if !super::gpe_byte_ports_valid(candidate) {
            continue;
        }
        let half = u64::from(candidate.byte_count / 2);
        for byte in 0..half {
            let mut value = 0u8;
            for bit in 0..8u32 {
                let number = candidate.base_gsi + byte as u32 * 8 + bit;
                if number < MAX_GPES as u32 && mask(&slots[number as usize]) {
                    value |= 1 << bit;
                }
            }
            #[cfg(target_arch = "x86_64")]
            // SAFETY: gpe_byte_ports_valid bounds every port of the block;
            // CONTROL serializes the enable bytes with leases and enables.
            unsafe {
                let status = (candidate.address + byte) as u16;
                if clear_status {
                    write_port(status, 0xff);
                }
                write_port((candidate.address + half + byte) as u16, value);
            }
            #[cfg(not(target_arch = "x86_64"))]
            let _ = (value, clear_status);
        }
    }
}

/// ACPICA `acpi_hw_disable_all_gpes` (`acpi_disable_all_gpes`): every
/// enable byte cleared (`acpi_hw_disable_gpe_block`), then every status
/// byte (`acpi_hw_clear_gpe_block`). The software enables are kept, so
/// [`enable_all_runtime_gpes`] can bring them back.
pub fn disable_all_gpes() {
    write_all_enables(true, false, |_| false);
}

/// ACPICA `acpi_hw_enable_all_wakeup_gpes`: only the wake mask enabled
/// (`acpi_hw_enable_wakeup_gpe_block`), right before SLP_EN.
pub fn enable_all_wakeup_gpes() {
    write_all_enables(false, true, Slot::wakes);
}

/// ACPICA `acpi_hw_enable_all_runtime_gpes` (`acpi_enable_all_runtime_gpes`):
/// the runtime set enabled again after a sleep transition did not happen.
pub fn enable_all_runtime_gpes() {
    // `enable_for_run & ~mask_for_run`. One that its handler polls stays off
    // as well: that handler turns it on again.
    write_all_enables(false, false, |slot| {
        slot.runs() && !slot.masked && !slot.polled
    });
}

/// ACPICA `acpi_hw_clear_gpe_block` over every block.
pub fn clear_all_gpe_status() {
    let _slots = CONTROL.lock();
    for candidate in [super::gpe0_block(), super::gpe1_block()]
        .into_iter()
        .flatten()
    {
        if !super::gpe_byte_ports_valid(candidate) {
            continue;
        }
        for byte in 0..u64::from(candidate.byte_count / 2) {
            #[cfg(target_arch = "x86_64")]
            // SAFETY: bounded by gpe_byte_ports_valid; status bytes are W1C.
            unsafe {
                write_port((candidate.address + byte) as u16, 0xff)
            };
            #[cfg(not(target_arch = "x86_64"))]
            let _ = byte;
        }
    }
}

/// ACPICA `acpi_any_gpe_status_set(skip)` (`acpi_hw_check_all_gpes`): whether a
/// GPE other than `skip` is latched and on, and so can have raised the SCI.
pub fn any_gpe_status_set(skip: Option<u32>) -> bool {
    let _slots = CONTROL.lock();
    #[cfg(target_arch = "x86_64")]
    for candidate in [super::gpe0_block(), super::gpe1_block()]
        .into_iter()
        .flatten()
    {
        if !super::gpe_byte_ports_valid(candidate) {
            continue;
        }
        let half = u64::from(candidate.byte_count / 2);
        for byte in 0..half {
            let status = candidate.address + byte;
            // SAFETY: bounded by gpe_byte_ports_valid; reads have no side
            // effects.
            let mut active =
                unsafe { read_port(status as u16) & read_port((status + half) as u16) };
            let first = candidate.base_gsi + byte as u32 * 8;
            if let Some(bit) = skip.and_then(|n| n.checked_sub(first)).filter(|&b| b < 8) {
                active &= !(1 << bit);
            }
            if active != 0 {
                return true;
            }
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    let _ = skip;
    false
}

/// Hard-IRQ read, atomics only. The platform SCI handler calls the power
/// wake observer for an armed bit before deferring ordinary AML processing.
pub fn armed(number: u32) -> bool {
    number < MAX_GPES as u32
        && ARMED[number as usize / 64].load(Ordering::Acquire) & (1 << (number % 64)) != 0
}

/// Allocation-free intersection of recorded GPE bits with currently held
/// wake leases. A released/replaced route cannot keep a later park awake.
pub fn any_armed(bits: [u64; 2]) -> bool {
    ARMED[0].load(Ordering::Acquire) & bits[0] != 0
        || ARMED[1].load(Ordering::Acquire) & bits[1] != 0
}

#[cfg(all(feature = "kernel-test", target_arch = "x86_64"))]
#[derive(Copy, Clone, Debug)]
struct TestPorts {
    base: u16,
    pointer: usize,
    length: usize,
    stuck_enable: u8,
    enable_hook: Option<(u8, fn())>,
}

#[cfg(all(feature = "kernel-test", target_arch = "x86_64"))]
static TEST_PORTS: SharedRegistryLock<Option<TestPorts>> = SharedRegistryLock::new(None);

#[cfg(all(feature = "kernel-test", target_arch = "x86_64"))]
#[derive(Copy, Clone)]
enum TestWrite {
    Status,
    Enable(u8, Option<(u8, fn())>),
}

#[cfg(all(feature = "kernel-test", target_arch = "x86_64"))]
fn test_port(port: u16) -> Option<(*mut u8, TestWrite)> {
    let registration = (*TEST_PORTS.lock())?;
    let offset = port.checked_sub(registration.base)? as usize;
    if offset >= registration.length {
        return None;
    }
    let write = if offset < registration.length / 2 {
        TestWrite::Status
    } else {
        TestWrite::Enable(registration.stuck_enable, registration.enable_hook)
    };
    Some(((registration.pointer + offset) as *mut u8, write))
}

/// Scoped byte-register fixture; absent from the production feature graph.
/// Does not install a SCI, Power grant, _PRW or firmware method.
#[cfg(all(feature = "kernel-test", target_arch = "x86_64"))]
#[derive(Debug)]
pub struct TestGpeRegisters<'a> {
    bytes: &'a mut [u8],
    blocks: [Option<GpeBlockInfo>; 2],
    slots: [Slot; MAX_GPES],
    armed: [u64; 2],
}

#[cfg(all(feature = "kernel-test", target_arch = "x86_64"))]
impl TestGpeRegisters<'_> {
    pub fn byte(&self, offset: usize) -> u8 {
        assert!(offset < self.bytes.len());
        // SAFETY: this guard owns the borrowed byte array for its lifetime.
        unsafe { self.bytes.as_ptr().add(offset).read_volatile() }
    }

    pub fn set_byte(&mut self, offset: usize, value: u8) {
        assert!(offset < self.bytes.len());
        // SAFETY: checked byte within the guard's exclusive borrowed array.
        unsafe { self.bytes.as_mut_ptr().add(offset).write_volatile(value) };
    }

    pub fn set_stuck_enable(&mut self, mask: u8) {
        if let Some(registration) = TEST_PORTS.lock().as_mut() {
            registration.stuck_enable = mask;
        }
    }

    /// Model an IRQ at the exact enable transition. Callback must be an
    /// atomic-only observer; CONTROL is held and GPE re-entry is forbidden.
    pub fn set_enable_hook(&mut self, mask: u8, callback: Option<fn()>) {
        if let Some(registration) = TEST_PORTS.lock().as_mut() {
            registration.enable_hook = callback.map(|callback| (mask, callback));
        }
    }
}

/// Register a scoped FADT block and W1C byte-register model.
///
/// # Safety
/// Kernel tests must serialize this global fixture against real FADT
/// reparsing and other GPE fixtures. No production wake lease may be live.
#[cfg(all(feature = "kernel-test", target_arch = "x86_64"))]
pub unsafe fn __test_registers(
    block: GpeBlockInfo,
    bytes: &mut [u8],
) -> Result<TestGpeRegisters<'_>, WakeGpeError> {
    if !super::gpe_byte_ports_valid(block) || bytes.len() != block.byte_count as usize {
        return Err(WakeGpeError::Unsupported);
    }
    let mut slots = CONTROL.lock();
    let mut registration = TEST_PORTS.lock();
    if registration.is_some() || slots.iter().any(|slot| slot.claimed) {
        return Err(WakeGpeError::Busy);
    }
    let old_blocks = [super::gpe0_block(), super::gpe1_block()];
    let old_slots = *slots;
    let old_armed = [
        ARMED[0].load(Ordering::Acquire),
        ARMED[1].load(Ordering::Acquire),
    ];
    *slots = [Slot::EMPTY; MAX_GPES];
    *registration = Some(TestPorts {
        base: block.address as u16,
        pointer: bytes.as_mut_ptr() as usize,
        length: bytes.len(),
        stuck_enable: 0,
        enable_hook: None,
    });
    *super::GPE0_BLOCK.lock() = Some(block);
    *super::GPE1_BLOCK.lock() = None;
    ARMED[0].store(0, Ordering::Release);
    ARMED[1].store(0, Ordering::Release);
    Ok(TestGpeRegisters {
        bytes,
        blocks: old_blocks,
        slots: old_slots,
        armed: old_armed,
    })
}

#[cfg(all(feature = "kernel-test", target_arch = "x86_64"))]
impl Drop for TestGpeRegisters<'_> {
    fn drop(&mut self) {
        *CONTROL.lock() = self.slots;
        WAKE_ONLY.store(false, Ordering::Release);
        *super::GPE0_BLOCK.lock() = self.blocks[0];
        *super::GPE1_BLOCK.lock() = self.blocks[1];
        ARMED[0].store(self.armed[0], Ordering::Release);
        ARMED[1].store(self.armed[1], Ordering::Release);
        *TEST_PORTS.lock() = None;
    }
}

#[cfg(feature = "kernel-test")]
#[path = "gpe_wake_tests.rs"]
mod tests;
