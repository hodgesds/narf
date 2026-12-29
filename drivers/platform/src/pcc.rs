// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! PCC (Platform Communication Channel) channels and the PCC OpRegion
//! handler.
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
//! LINUX-GAP: Linux waits for the subspace's completion interrupt and
//! refuses a channel without one; narf has no PCC interrupt plumbing yet
//! and polls the Command Complete Check register instead, so it serves
//! only subspaces that have one (the extended types 3 and 4). Other PCC
//! clients (CPPC, the PCC-based hwmon and thermal drivers) are not here.

extern crate alloc;

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_acpi::{PccGas, PccReg, PccSubspace};
use narf_aml::oregion::{FieldAccessError, OpRegionInfo};
use narf_bus::PortRegion;
use narf_lib::sync::SharedRegistryLock;

/// Bytes of the shared-memory signature the OpRegion skips
/// (`PCC_SIGNATURE_SIZE`).
pub const PCC_SIGNATURE_SIZE: usize = 4;
/// Linux `PCC_CMD_WAIT_RETRIES_NUM`: the timeout is this many nominal
/// latencies.
const PCC_CMD_WAIT_RETRIES_NUM: u64 = 500;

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

impl PccIo for MappedIo {
    fn read_shmem(&self, offset: usize, out: &mut [u8]) {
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
        // SAFETY: a register mapped in `map` with its full width.
        Some(unsafe {
            match len {
                1 => u64::from(core::ptr::read_volatile(va as *const u8)),
                2 => u64::from(core::ptr::read_volatile(va as *const u16)),
                4 => u64::from(core::ptr::read_volatile(va as *const u32)),
                _ => core::ptr::read_volatile(va as *const u64),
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
                1 => core::ptr::write_volatile(va as *mut u8, value as u8),
                2 => core::ptr::write_volatile(va as *mut u16, value as u16),
                4 => core::ptr::write_volatile(va as *mut u32, value as u32),
                _ => core::ptr::write_volatile(va as *mut u64, value),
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
