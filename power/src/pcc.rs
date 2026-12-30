// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! PCC (Platform Communication Channel) channels, for the PCC OpRegion
//! handler and for the registers of the CPPC ([`crate::cppc_acpi`]).
//!
//! A PCCT subspace is a shared-memory mailbox to the platform: the OS
//! fills the shared memory after its 4-byte signature, rings the
//! doorbell, and the platform answers in place and flags the command
//! complete (ACPI 6.5 §14). `OperationRegion(X, PCC, id, len)` names
//! subspace `id`; `narf-aml` keeps the region's buffer and calls
//! [`region_handler`] when AML writes the command word, as ACPICA does.
//!
//! References: Linux `drivers/mailbox/pcc.c` (register masks, send,
//! completion and error check) and `drivers/acpi/acpi_pcc.c` (the
//! OpRegion handler: copy `length` bytes after the signature, send,
//! wait `500 * latency`, copy back).
//!
//! The CPPC sends a command word instead of a buffer and polls for its end
//! ([`PccChannel::start`], [`PccChannel::finish`]), as Linux's `cppc_acpi.c`
//! does: the types 0 to 2 say it in the shared memory, type 3 in a register.
//! A subspace of type 4 is for the platform's own messages.
//!
//! LINUX-GAP: for an OpRegion Linux waits for the subspace's completion
//! interrupt and refuses a channel without one; narf polls the Command
//! Complete Check register instead, so it serves only subspaces that have
//! one (the extended types 3 and 4). The PCC-based hwmon and thermal drivers
//! are not here.

extern crate alloc;

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_acpi::{PccGas, PccReg, PccSubspace};
use narf_aml::oregion::{FieldAccessError, OpRegionInfo};
use narf_arch::mmio;
use narf_bus::PortRegion;
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::sync::SharedRegistryLock;

/// Bytes of the shared-memory signature the OpRegion skips
/// (`PCC_SIGNATURE_SIZE`).
pub const PCC_SIGNATURE_SIZE: usize = 4;
/// The signature of subspace 0. The number of the subspace is in the lowest byte.
const PCC_SIGNATURE: u32 = 0x5043_4300;
/// Linux `PCC_CMD_WAIT_RETRIES_NUM`: the timeout is this many nominal
/// latencies.
const PCC_CMD_WAIT_RETRIES_NUM: u64 = 500;

/// Where a generic subspace has the command, the status and the communication
/// space (`struct acpi_pcct_shared_memory`).
const GENERIC_COMMAND: usize = 4;
const GENERIC_STATUS: usize = 6;
const GENERIC_SPACE: usize = 8;
/// `PCC_STATUS_CMD_COMPLETE` and `PCC_STATUS_ERROR`.
const STATUS_COMPLETE: u16 = 1 << 0;
const STATUS_ERROR: u16 = 1 << 2;
/// The same of an extended one (`struct acpi_pcct_ext_pcc_shared_memory`).
const EXTENDED_FLAGS: usize = 4;
const EXTENDED_LENGTH: usize = 8;
const EXTENDED_COMMAND: usize = 12;
const EXTENDED_SPACE: usize = 16;

/// GAS address spaces a PCC register can live in.
const GAS_SYSTEM_MEMORY: u8 = 0;
const GAS_SYSTEM_IO: u8 = 1;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PccError {
    /// No PCCT subspace with that ID, or it has no shared memory.
    NoChannel,
    /// The request does not fit after the signature.
    TooLarge,
    /// A register lives in an address space narf cannot reach, or the
    /// subspace has no Command Complete Check register to poll.
    Unsupported,
    /// The platform did not flag completion in time (`AE_TIME`).
    Timeout,
    /// The platform set a bit of the Error Status register.
    Platform,
}

/// Access to one subspace's shared memory and registers. Production
/// maps them; the smoke models a platform.
pub trait PccIo: Send + Sync {
    fn read_shmem(&self, offset: usize, out: &mut [u8]);
    fn write_shmem(&self, offset: usize, data: &[u8]);
    fn read_reg(&self, gas: &PccGas) -> Option<u64>;
    fn write_reg(&self, gas: &PccGas, value: u64) -> Option<()>;
}

/// One PCC subspace (Linux `struct pcc_chan_info`).
pub struct PccChannel {
    sub: PccSubspace,
    io: Box<dyn PccIo>,
    busy: AtomicBool,
}

impl core::fmt::Debug for PccChannel {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PccChannel")
            .field("sub", &self.sub)
            .finish_non_exhaustive()
    }
}

impl PccChannel {
    pub fn new(sub: PccSubspace, io: Box<dyn PccIo>) -> Self {
        Self {
            sub,
            io,
            busy: AtomicBool::new(false),
        }
    }

    pub fn subspace(&self) -> &PccSubspace {
        &self.sub
    }

    /// Linux `pcc_chan_reg_read_modify_write`: keep `preserve` bits, OR
    /// in `set`. An absent register is skipped.
    fn read_modify_write(&self, reg: &PccReg) -> Result<(), PccError> {
        if !reg.gas.is_present() {
            return Ok(());
        }
        let v = self.io.read_reg(&reg.gas).ok_or(PccError::Unsupported)?;
        self.io
            .write_reg(&reg.gas, (v & reg.preserve) | reg.set)
            .ok_or(PccError::Unsupported)
    }

    /// Linux `pcc_mbox_cmd_complete_check` for an initiator subspace.
    fn complete(&self) -> Result<bool, PccError> {
        let reg = &self.sub.cmd_complete;
        let v = self.io.read_reg(&reg.gas).ok_or(PccError::Unsupported)?;
        Ok(v & reg.status != 0)
    }

    /// Linux `pcc_mbox_error_check_and_clear`.
    fn error_check_and_clear(&self) -> Result<(), PccError> {
        let reg = &self.sub.error_status;
        if !reg.gas.is_present() {
            return Ok(());
        }
        let v = self.io.read_reg(&reg.gas).ok_or(PccError::Unsupported)?;
        if v & reg.status != 0 {
            let _ = self.io.write_reg(&reg.gas, v & reg.preserve);
            return Err(PccError::Platform);
        }
        Ok(())
    }

    /// How long to wait for completion: `PCC_CMD_WAIT_RETRIES_NUM`
    /// nominal latencies, at least 1 ms (`acpi_pcc_address_space_setup`).
    pub fn timeout_ms(&self) -> u64 {
        (PCC_CMD_WAIT_RETRIES_NUM * u64::from(self.sub.latency_us))
            .div_ceil(1000)
            .max(1)
    }

    /// Send `buffer` through the subspace and read the platform's answer
    /// back into it (`acpi_pcc_address_space_handler`).
    pub fn send(&self, buffer: &mut [u8]) -> Result<(), PccError> {
        let room = (self.sub.shmem_length as usize).saturating_sub(PCC_SIGNATURE_SIZE);
        if buffer.len() > room {
            return Err(PccError::TooLarge);
        }
        if !self.sub.cmd_complete.gas.is_present() {
            return Err(PccError::Unsupported);
        }
        let _guard = self.lock()?;
        self.io.write_shmem(PCC_SIGNATURE_SIZE, buffer);
        // pcc_send_data: update the command, then ring the doorbell.
        self.read_modify_write(&self.sub.cmd_update)?;
        self.read_modify_write(&self.sub.doorbell)?;
        let mut failed = None;
        let done = narf_scheduler::responsive_spin_until(
            || match self.complete() {
                Ok(done) => done,
                Err(e) => {
                    failed = Some(e);
                    true
                }
            },
            narf_time::Deadline::after_ms(self.timeout_ms()),
        );
        if let Some(e) = failed {
            return Err(e);
        }
        if !done {
            return Err(PccError::Timeout);
        }
        // pcc_mbox_irq's acknowledgement and error check.
        self.read_modify_write(&self.sub.platform_ack)?;
        self.error_check_and_clear()?;
        self.io.read_shmem(PCC_SIGNATURE_SIZE, buffer);
        Ok(())
    }

    /// Whether [`Self::start`] works: the OS starts the commands of this subspace.
    pub fn takes_commands(&self) -> bool {
        match self.sub.kind {
            0..=2 => true,
            3 => self.sub.cmd_complete.gas.is_present(),
            _ => false,
        }
    }

    /// Have the platform do `command` with the communication space
    /// (`send_pcc_cmd` from the write of the command on). The space is the
    /// platform's until [`Self::finish`].
    pub fn start(&self, command: u16) -> Result<(), PccError> {
        match self.sub.kind {
            0..=2 => {
                self.io.write_shmem(GENERIC_COMMAND, &command.to_le_bytes());
                self.io.write_shmem(GENERIC_STATUS, &0u16.to_le_bytes());
            }
            3 => {
                // The length is that of the command and the space.
                let length = self
                    .sub
                    .shmem_length
                    .saturating_sub(EXTENDED_COMMAND as u64);
                let words = [
                    (EXTENDED_FLAGS, 0),
                    (EXTENDED_LENGTH, length as u32),
                    (EXTENDED_COMMAND, u32::from(command)),
                ];
                for (offset, word) in words {
                    self.io.write_shmem(offset, &word.to_le_bytes());
                }
            }
            _ => return Err(PccError::Unsupported),
        }
        self.read_modify_write(&self.sub.cmd_update)?;
        self.read_modify_write(&self.sub.doorbell)
    }

    /// Wait until the platform is done with the command of [`Self::start`]
    /// (`check_pcc_chan`). `Platform` if it says that the command failed.
    pub fn finish(&self) -> Result<(), PccError> {
        let extended = self.sub.kind == 3;
        let status = || {
            let mut status = [0; 2];
            self.io.read_shmem(GENERIC_STATUS, &mut status);
            u16::from_le_bytes(status)
        };
        let done = || match extended {
            true => self.complete().unwrap_or(false),
            false => status() & STATUS_COMPLETE != 0,
        };
        if !narf_scheduler::responsive_spin_until(
            done,
            narf_time::Deadline::after_ms(self.timeout_ms()),
        ) {
            return Err(PccError::Timeout);
        }
        self.read_modify_write(&self.sub.platform_ack)?;
        if extended {
            return self.error_check_and_clear();
        }
        match status() & STATUS_ERROR {
            0 => Ok(()),
            _ => Err(PccError::Platform),
        }
    }

    /// Where the communication space holds `address`, if `len` bytes fit.
    fn space_offset(&self, address: u64, len: usize) -> Option<usize> {
        let start = if self.sub.kind == 3 {
            EXTENDED_SPACE
        } else {
            GENERIC_SPACE
        };
        let offset = usize::try_from(address).ok()?.checked_add(start)?;
        let end = offset.checked_add(len)?;
        (end as u64 <= self.sub.shmem_length).then_some(offset)
    }

    /// Whether the communication space holds `len` bytes at `address`.
    pub fn has_space(&self, address: u64, len: usize) -> bool {
        self.space_offset(address, len).is_some()
    }

    /// Read from the communication space. `None` outside of it.
    pub fn read_space(&self, address: u64, out: &mut [u8]) -> Option<()> {
        let offset = self.space_offset(address, out.len())?;
        self.io.read_shmem(offset, out);
        Some(())
    }

    /// Write to the communication space. `None` outside of it.
    pub fn write_space(&self, address: u64, data: &[u8]) -> Option<()> {
        let offset = self.space_offset(address, data.len())?;
        self.io.write_shmem(offset, data);
        Some(())
    }

    fn lock(&self) -> Result<BusyGuard<'_>, PccError> {
        let free = || {
            self.busy
                .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
        };
        if !free()
            && !narf_scheduler::responsive_spin_until(
                free,
                narf_time::Deadline::after_ms(self.timeout_ms()),
            )
        {
            return Err(PccError::Timeout);
        }
        Ok(BusyGuard(&self.busy))
    }
}

struct BusyGuard<'a>(&'a AtomicBool);

impl Drop for BusyGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

// ── Mapped channels ──────────────────────────────────────────────────

/// Shared memory and memory-space registers mapped with `ioremap`.
struct MappedIo {
    shmem: u64,
    shmem_len: usize,
    /// (physical address, virtual address) of each mapped register.
    regs: Vec<(u64, u64)>,
}

fn reg_bytes(gas: &PccGas) -> Option<usize> {
    match gas.bit_width {
        8 => Some(1),
        16 => Some(2),
        32 => Some(4),
        64 => Some(8),
        _ => None,
    }
}

/// Map a range the PCCT names: `acpi_os_ioremap`. It is device registers or
/// memory the firmware kept, which may be ACPI RAM; a table that names
/// memory the kernel uses is refused. Nothing is reserved, as in Linux:
/// subspaces may share a doorbell register, each writing its own bits, and
/// [`CHANNELS`] is what gives a subspace one user.
///
/// # Safety
/// The PCCT gives `phys..phys + len` to this subspace.
unsafe fn map_pcct(phys: u64, len: u64) -> Option<u64> {
    // SAFETY: forwarded.
    let region = unsafe { narf_bus::map_firmware_shared(phys, len) }.ok()?;
    Some(region.virt)
}

impl MappedIo {
    fn map(sub: &PccSubspace) -> Result<Self, PccError> {
        if sub.shmem_base == 0 || sub.shmem_length < PCC_SIGNATURE_SIZE as u64 {
            return Err(PccError::NoChannel);
        }
        // SAFETY: the PCCT hands this range to the OS as the subspace's
        // shared memory.
        let shmem =
            unsafe { map_pcct(sub.shmem_base, sub.shmem_length) }.ok_or(PccError::NoChannel)?;
        let mut regs = Vec::new();
        for reg in [
            &sub.doorbell,
            &sub.platform_ack,
            &sub.cmd_complete,
            &sub.cmd_update,
            &sub.error_status,
        ] {
            let gas = &reg.gas;
            if !gas.is_present() {
                continue;
            }
            let len = reg_bytes(gas).ok_or(PccError::Unsupported)?;
            match gas.space_id {
                GAS_SYSTEM_MEMORY => {
                    // SAFETY: a PCCT register the platform defines for
                    // this subspace.
                    let m = unsafe { map_pcct(gas.address, len as u64) }
                        .ok_or(PccError::Unsupported)?;
                    regs.push((gas.address, m));
                }
                GAS_SYSTEM_IO if cfg!(target_arch = "x86_64") && len <= 4 => {}
                _ => return Err(PccError::Unsupported),
            }
        }
        Ok(Self {
            shmem,
            shmem_len: sub.shmem_length as usize,
            regs,
        })
    }

    fn va(&self, gas: &PccGas) -> Option<u64> {
        self.regs
            .iter()
            .find(|(p, _)| *p == gas.address)
            .map(|(_, v)| *v)
    }
}

impl MappedIo {
    /// The address of `len` bytes that are read or written at once, as a register
    /// in the shared memory: a word that is aligned.
    fn word(&self, offset: usize, len: usize) -> Option<u64> {
        let fits = offset + len <= self.shmem_len;
        let address = self.shmem + offset as u64;
        let aligned = matches!(len, 2 | 4 | 8) && address % len as u64 == 0;
        (fits && aligned).then_some(address)
    }
}

impl PccIo for MappedIo {
    fn read_shmem(&self, offset: usize, out: &mut [u8]) {
        if let Some(va) = self.word(offset, out.len()) {
            // SAFETY: an aligned word inside the mapped shared memory.
            unsafe {
                match out.len() {
                    2 => out
                        .copy_from_slice(&core::ptr::read_volatile(va as *const u16).to_ne_bytes()),
                    4 => out
                        .copy_from_slice(&core::ptr::read_volatile(va as *const u32).to_ne_bytes()),
                    _ => out
                        .copy_from_slice(&core::ptr::read_volatile(va as *const u64).to_ne_bytes()),
                }
            }
            return;
        }
        for (i, b) in out.iter_mut().enumerate() {
            if offset + i < self.shmem_len {
                // SAFETY: inside the mapped shared memory.
                *b = unsafe {
                    core::ptr::read_volatile((self.shmem + (offset + i) as u64) as *const u8)
                };
            }
        }
    }

    fn write_shmem(&self, offset: usize, data: &[u8]) {
        if let Some(va) = self.word(offset, data.len()) {
            // SAFETY: an aligned word inside the mapped shared memory.
            unsafe {
                if let Ok(word) = data.try_into() {
                    core::ptr::write_volatile(va as *mut u16, u16::from_ne_bytes(word));
                } else if let Ok(word) = data.try_into() {
                    core::ptr::write_volatile(va as *mut u32, u32::from_ne_bytes(word));
                } else if let Ok(word) = data.try_into() {
                    core::ptr::write_volatile(va as *mut u64, u64::from_ne_bytes(word));
                }
            }
            return;
        }
        for (i, b) in data.iter().enumerate() {
            if offset + i < self.shmem_len {
                // SAFETY: inside the mapped shared memory.
                unsafe {
                    core::ptr::write_volatile((self.shmem + (offset + i) as u64) as *mut u8, *b)
                };
            }
        }
    }

    fn read_reg(&self, gas: &PccGas) -> Option<u64> {
        let len = reg_bytes(gas)?;
        if gas.space_id == GAS_SYSTEM_IO {
            return port_read(gas.address, len);
        }
        let va = self.va(gas)?;
        // The register says what the shared memory holds, so the access is ordered
        // with those to it.
        // SAFETY: a register mapped in `map` with its full width.
        Some(unsafe {
            match len {
                1 => u64::from(mmio::read8(va)),
                2 => u64::from(mmio::read16(va)),
                4 => u64::from(mmio::read32(va)),
                _ => mmio::read64(va),
            }
        })
    }

    fn write_reg(&self, gas: &PccGas, value: u64) -> Option<()> {
        let len = reg_bytes(gas)?;
        if gas.space_id == GAS_SYSTEM_IO {
            return port_write(gas.address, len, value);
        }
        let va = self.va(gas)?;
        // SAFETY: as for `read_reg`.
        unsafe {
            match len {
                1 => mmio::write8(va, value as u8),
                2 => mmio::write16(va, value as u16),
                4 => mmio::write32(va, value as u32),
                _ => mmio::write64(va, value),
            }
        }
        Some(())
    }
}

/// A PCCT register in I/O space. Two channels may name the same doorbell, and
/// Linux reserves none of these either (`acpi_os_read_port`).
fn port_register(address: u64, len: usize) -> Option<PortRegion> {
    if !cfg!(target_arch = "x86_64") {
        return None;
    }
    let port = u16::try_from(address).ok()?;
    // SAFETY: the platform reads a doorbell whoever rings it, and a channel
    // touches only the bits that the PCCT gives it.
    let ports = unsafe { PortRegion::shared(port, len as u32) };
    ports.contains(0, len as u32).then_some(ports)
}

fn port_read(address: u64, len: usize) -> Option<u64> {
    let port = port_register(address, len)?;
    // SAFETY: a PCCT register in I/O space.
    Some(unsafe {
        match len {
            1 => u64::from(port.read8(0)),
            2 => u64::from(port.read16(0)),
            4 => u64::from(port.read32(0)),
            _ => return None,
        }
    })
}

fn port_write(address: u64, len: usize, value: u64) -> Option<()> {
    let port = port_register(address, len)?;
    // SAFETY: a PCCT register in I/O space.
    unsafe {
        match len {
            1 => port.write8(0, value as u8),
            2 => port.write16(0, value as u16),
            4 => port.write32(0, value as u32),
            _ => return None,
        }
    }
    Some(())
}

// ── Channel table and the OpRegion handler ───────────────────────────

/// Channels opened so far, by subspace ID (Linux `pcc_mbox_request_channel`).
static CHANNELS: SharedRegistryLock<Vec<(u8, Arc<PccChannel>)>> =
    SharedRegistryLock::new(Vec::new());

/// The channel for subspace `id`, mapping it on first use.
pub fn channel(id: u8) -> Result<Arc<PccChannel>, PccError> {
    if let Some((_, c)) = CHANNELS.lock().iter().find(|(i, _)| *i == id) {
        return Ok(c.clone());
    }
    let sub = narf_acpi::pcc_subspace(id).ok_or(PccError::NoChannel)?;
    let chan = Arc::new(PccChannel::new(sub, Box::new(MappedIo::map(&sub)?)));
    // `pcc_mbox_validate_signature`: a wrong one is no reason not to use it.
    let mut signature = [0; PCC_SIGNATURE_SIZE];
    chan.io.read_shmem(0, &mut signature);
    let (found, expected) = (u32::from_le_bytes(signature), PCC_SIGNATURE | u32::from(id));
    if found != expected {
        let _ = writeln!(
            narf_console::Writer,
            "  PCC subspace {id} invalid signature {found:#x} expected {expected:#x}"
        );
    }
    let mut table = CHANNELS.lock();
    if let Some((_, c)) = table.iter().find(|(i, _)| *i == id) {
        return Ok(c.clone());
    }
    table.push((id, chan.clone()));
    Ok(chan)
}

/// The PCC region handler (`acpi_pcc_address_space_handler`): the region
/// offset is the subspace ID and `buffer` the region's internal buffer.
pub fn region_handler(region: &OpRegionInfo, buffer: &mut [u8]) -> Result<(), FieldAccessError> {
    let id = u8::try_from(region.offset).map_err(|_| FieldAccessError::Unsupported)?;
    let chan = channel(id).map_err(|_| FieldAccessError::Unsupported)?;
    chan.send(buffer).map_err(|e| match e {
        PccError::Timeout => FieldAccessError::Timeout,
        _ => FieldAccessError::Unsupported,
    })
}

#[doc(hidden)]
pub fn __set_channel_for_test(id: u8, chan: Option<Arc<PccChannel>>) {
    let mut table = CHANNELS.lock();
    table.retain(|(i, _)| *i != id);
    if let Some(c) = chan {
        table.push((id, c));
    }
}

/// Install the PCC OpRegion handler (Linux `acpi_init_pcc`).
pub fn init() {
    narf_aml::oregion::register_pcc_region_handler_in_domain(
        region_handler,
        narf_lib::id::DomainId::ACPI,
    );
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "pcc_tests.rs"]
mod tests;
