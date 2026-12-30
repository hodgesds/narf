// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! IPMI system interface (KCS) and the ACPI IPMI OpRegion handler.
//!
//! Finds the BMC's Keyboard Controller Style interface the way Linux
//! `ipmi_si` does, from an ACPI `IPI0001` device with `_IFT == 1`
//! (ipmi_si_platform.c) or else the SMBIOS type 38 record
//! (ipmi_dmi.c). It checks the BMC answers Get Device ID and then
//! installs the handler for `OperationRegion(X, IPMI, …)`, which
//! Linux's `acpi_ipmi` provides: an IPMI field write sends the
//! request whose NetFn and command are the region address and returns
//! the BMC's response in the same buffer.
//!
//! The KCS transfer follows Linux `ipmi_kcs_sm.c` (IPMI v2.0 §9.15),
//! run polled to completion rather than from a timer.
//!
//! LINUX-GAP: BT, SMIC and SSIF interfaces, memory-mapped KCS, the
//! SPMI table, PCI-discovered BMCs, the default-port probe, interrupt
//! driven transfers and the `/dev/ipmi0` message handler are not here
//! yet; only in-kernel requests (the OpRegion) use the interface.

extern crate alloc;

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_aml::oregion::{FieldAccessError, OpRegionInfo, SerialAccess, IPMI_BUFFER_SIZE};
use narf_aml::resource::ResourceItem;
use narf_bus::PortClaim;
use narf_console::Writer;
use narf_lib::sync::SharedRegistryLock;

// ── KCS registers (IPMI v2.0 §9.4, §9.7) ─────────────────────────────

/// Status register bits.
const STATUS_OBF: u8 = 0x01;
const STATUS_IBF: u8 = 0x02;
/// Status register state field, bits 7..6.
const STATE_IDLE: u8 = 0;
const STATE_READ: u8 = 1;
const STATE_WRITE: u8 = 2;

/// Control codes.
const KCS_GET_STATUS_ABORT: u8 = 0x60;
const KCS_WRITE_START: u8 = 0x61;
const KCS_WRITE_END: u8 = 0x62;
const KCS_READ_BYTE: u8 = 0x68;

/// Linux `IPMI_MAX_MSG_LENGTH` (`MAX_KCS_READ_SIZE` / `MAX_KCS_WRITE_SIZE`).
pub const IPMI_MAX_MSG_LENGTH: usize = 272;
/// Linux `IBF_RETRY_TIMEOUT` / `OBF_RETRY_TIMEOUT`: 5 s.
const WAIT_TIMEOUT_MS: u64 = 5000;
/// Linux `MAX_ERROR_RETRIES`.
const MAX_ERROR_RETRIES: u32 = 2;

/// Completion codes (include/uapi/linux/ipmi_msgdefs.h).
pub const IPMI_CC_TIMEOUT: u8 = 0xC3;
pub const IPMI_CC_RESPONSE_TRUNCATED: u8 = 0xCA;
pub const IPMI_CC_UNSPECIFIED: u8 = 0xFF;

/// NetFn App, Get Device ID (IPMI v2.0 §20.1).
const NETFN_APP: u8 = 0x06;
const CMD_GET_DEVICE_ID: u8 = 0x01;

/// The two KCS registers. Production reads I/O ports; the smoke drives
/// a BMC model.
pub trait KcsIo: Send + Sync {
    fn status(&self) -> u8;
    fn command(&self, code: u8);
    fn data_in(&self) -> u8;
    fn data_out(&self, value: u8);
}

/// KCS registers in I/O space: data at `base`, status/command at
/// `base + spacing` (Linux `port_inb` / `port_outb`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PortKcs {
    pub base: u16,
    pub spacing: u16,
}

impl PortKcs {
    /// Claim both ports (`ipmi_si_port_setup`), each by itself, because
    /// firmware may give what lies between them to another device.
    fn claim(self) -> Option<ClaimedKcs> {
        let status = self.base.checked_add(self.spacing)?;
        // The bus prints who has a port.
        let port = |base| narf_bus::claim_ports(base, 1, "ipmi_si").ok();
        Some(ClaimedKcs {
            data: port(self.base)?,
            status: port(status)?,
        })
    }
}

/// The two ports of a [`PortKcs`], which this driver holds.
struct ClaimedKcs {
    data: PortClaim,
    status: PortClaim,
}

impl KcsIo for ClaimedKcs {
    fn status(&self) -> u8 {
        // SAFETY: the BMC's status port, from _CRS or SMBIOS type 38.
        unsafe { self.status.region().read8(0) }
    }
    fn command(&self, code: u8) {
        // SAFETY: the BMC's command port, as above.
        unsafe { self.status.region().write8(0, code) }
    }
    fn data_in(&self) -> u8 {
        // SAFETY: the BMC's data port, as above.
        unsafe { self.data.region().read8(0) }
    }
    fn data_out(&self, value: u8) {
        // SAFETY: as above.
        unsafe { self.data.region().write8(0, value) }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum KcsError {
    /// The status register reads all ones: nothing decodes the port
    /// (Linux `kcs_detect`).
    NotPresent,
    /// IBF or OBF did not change within the 5 s limit.
    Timeout,
    /// The interface left the KCS state machine and error recovery
    /// gave up (Linux `KCS_HOSED`).
    Hosed,
    /// The request is empty or longer than `IPMI_MAX_MSG_LENGTH`.
    BadRequest,
}

fn state_of(status: u8) -> u8 {
    status >> 6
}

/// Wait for IBF to clear and return the status that showed it.
fn wait_ibf(io: &dyn KcsIo) -> Result<u8, KcsError> {
    let mut status = io.status();
    if status & STATUS_IBF == 0 {
        return Ok(status);
    }
    let done = narf_scheduler::responsive_spin_until(
        || {
            status = io.status();
            status & STATUS_IBF == 0
        },
        narf_time::Deadline::after_ms(WAIT_TIMEOUT_MS),
    );
    if done {
        Ok(status)
    } else {
        Err(KcsError::Timeout)
    }
}

/// Wait for OBF to be set.
fn wait_obf(io: &dyn KcsIo) -> Result<(), KcsError> {
    if io.status() & STATUS_OBF != 0 {
        return Ok(());
    }
    let done = narf_scheduler::responsive_spin_until(
        || io.status() & STATUS_OBF != 0,
        narf_time::Deadline::after_ms(WAIT_TIMEOUT_MS),
    );
    if done {
        Ok(())
    } else {
        Err(KcsError::Timeout)
    }
}

/// Linux `clear_obf`: drop a stale output byte.
fn clear_obf(io: &dyn KcsIo, status: u8) {
    if status & STATUS_OBF != 0 {
        let _ = io.data_in();
    }
}

/// One attempt at the write and read phases. `Ok(None)` asks for
/// error recovery (the interface was in the wrong state).
fn attempt(io: &dyn KcsIo, req: &[u8], rsp: &mut [u8]) -> Result<Option<usize>, KcsError> {
    // KCS_START_OP.
    let status = wait_ibf(io)?;
    if state_of(status) != STATE_IDLE {
        return Ok(None);
    }
    clear_obf(io, status);
    io.command(KCS_WRITE_START);
    // KCS_WAIT_WRITE_START.
    let status = wait_ibf(io)?;
    if state_of(status) != STATE_WRITE {
        return Ok(None);
    }
    let _ = io.data_in();
    let (last, body) = req.split_last().ok_or(KcsError::BadRequest)?;
    for &b in body {
        // KCS_WAIT_WRITE.
        io.data_out(b);
        let status = wait_ibf(io)?;
        if state_of(status) != STATE_WRITE {
            return Ok(None);
        }
        clear_obf(io, status);
    }
    io.command(KCS_WRITE_END);
    // KCS_WAIT_WRITE_END.
    let status = wait_ibf(io)?;
    if state_of(status) != STATE_WRITE {
        return Ok(None);
    }
    clear_obf(io, status);
    io.data_out(*last);
    // KCS_WAIT_READ.
    let mut pos = 0usize;
    let mut truncated = false;
    loop {
        let status = wait_ibf(io)?;
        match state_of(status) {
            STATE_READ => {
                wait_obf(io)?;
                // read_next_byte.
                let b = io.data_in();
                if pos < rsp.len() {
                    rsp[pos] = b;
                    pos += 1;
                } else {
                    truncated = true;
                }
                io.data_out(KCS_READ_BYTE);
            }
            STATE_IDLE => {
                // Some BMCs never write the final dummy byte; take it
                // if it is there (Linux comment in KCS_WAIT_READ).
                clear_obf(io, io.status());
                // get_kcs_result: a response too long for the buffer
                // keeps its header and reports "truncated".
                if truncated && rsp.len() >= 3 {
                    rsp[2] = IPMI_CC_RESPONSE_TRUNCATED;
                    return Ok(Some(3));
                }
                return Ok(Some(pos));
            }
            _ => return Ok(None),
        }
    }
}

/// Linux KCS_ERROR0..3: abort whatever the BMC is doing and bring it
/// back to idle. `false` when it would not follow.
fn recover(io: &dyn KcsIo) -> Result<bool, KcsError> {
    // KCS_ERROR0.
    let status = wait_ibf(io)?;
    clear_obf(io, status);
    io.command(KCS_GET_STATUS_ABORT);
    // KCS_ERROR1.
    let status = wait_ibf(io)?;
    clear_obf(io, status);
    io.data_out(0);
    // KCS_ERROR2.
    let status = wait_ibf(io)?;
    if state_of(status) != STATE_READ {
        return Ok(false);
    }
    wait_obf(io)?;
    let _ = io.data_in();
    io.data_out(KCS_READ_BYTE);
    // KCS_ERROR3.
    let status = wait_ibf(io)?;
    if state_of(status) != STATE_IDLE {
        return Ok(false);
    }
    wait_obf(io)?;
    let _ = io.data_in();
    Ok(true)
}

/// Run one KCS transaction: send `req` (NetFn/LUN, command, data) and
/// read the response into `rsp`, returning its length.
pub fn kcs_transaction(io: &dyn KcsIo, req: &[u8], rsp: &mut [u8]) -> Result<usize, KcsError> {
    if req.len() < 2 || req.len() > IPMI_MAX_MSG_LENGTH {
        return Err(KcsError::BadRequest);
    }
    if io.status() == 0xFF {
        return Err(KcsError::NotPresent);
    }
    let mut retries = 0u32;
    loop {
        if let Some(n) = attempt(io, req, rsp)? {
            return Ok(n);
        }
        // start_error_recovery.
        retries += 1;
        if retries > MAX_ERROR_RETRIES {
            return Err(KcsError::Hosed);
        }
        if !recover(io)? {
            return Err(KcsError::Hosed);
        }
    }
}

/// One BMC behind a KCS interface. Requests are serialised.
pub struct Bmc {
    io: Box<dyn KcsIo>,
    busy: AtomicBool,
}

impl core::fmt::Debug for Bmc {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Bmc").finish_non_exhaustive()
    }
}

/// A BMC response: completion code and data (Linux `ipmi_recv_msg`
/// `msg.data`, which starts with the completion code).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IpmiResponse {
    /// Completion code, then response data.
    pub data: Vec<u8>,
}

impl Bmc {
    pub fn new(io: Box<dyn KcsIo>) -> Self {
        Self {
            io,
            busy: AtomicBool::new(false),
        }
    }

    /// Send `netfn`/`cmd` with `data` to the BMC (LUN 0) and return
    /// its response. A response that does not echo the request's
    /// NetFn and command, or is shorter than three bytes, is turned
    /// into completion code 0xFF as the Linux message handler does.
    pub fn request(&self, netfn: u8, cmd: u8, data: &[u8]) -> Result<IpmiResponse, KcsError> {
        if data.len() + 2 > IPMI_MAX_MSG_LENGTH {
            return Err(KcsError::BadRequest);
        }
        let mut req = Vec::with_capacity(data.len() + 2);
        req.push(netfn << 2);
        req.push(cmd);
        req.extend_from_slice(data);
        let mut rsp = alloc::vec![0u8; IPMI_MAX_MSG_LENGTH];
        let n = {
            let _guard = self.lock()?;
            kcs_transaction(&*self.io, &req, &mut rsp)?
        };
        if n < 3 || rsp[0] >> 2 != (netfn | 1) || rsp[1] != cmd {
            return Ok(IpmiResponse {
                data: alloc::vec![IPMI_CC_UNSPECIFIED],
            });
        }
        Ok(IpmiResponse {
            data: rsp[2..n].to_vec(),
        })
    }

    fn lock(&self) -> Result<BusyGuard<'_>, KcsError> {
        let free = || {
            self.busy
                .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
        };
        if !free()
            && !narf_scheduler::responsive_spin_until(
                free,
                narf_time::Deadline::after_ms(WAIT_TIMEOUT_MS),
            )
        {
            return Err(KcsError::Timeout);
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

static BMC: SharedRegistryLock<Option<Arc<Bmc>>> = SharedRegistryLock::new(None);

/// The probed BMC, if any.
pub fn bmc() -> Option<Arc<Bmc>> {
    BMC.lock().clone()
}

// ── Discovery ────────────────────────────────────────────────────────

/// Where the interface came from (Linux `si_addr_source`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Source {
    Acpi,
    Smbios,
}

/// `_IFT` value for KCS.
const IFT_KCS: u64 = 1;
/// SMBIOS type 38 interface type for KCS (Linux `IPMI_DMI_TYPE_KCS`).
const DMI_TYPE_KCS: u8 = 0x01;

/// KCS ports from an `IPI0001` device's `_CRS`: the first I/O range is
/// the data port and a second one sets the spacing (Linux
/// `ipmi_get_info_from_resources`, `DEFAULT_REGSPACING` = 1).
pub fn ports_from_resources(items: &[ResourceItem]) -> Option<PortKcs> {
    let mut ios = items.iter().filter_map(|it| match *it {
        ResourceItem::Io { min, length, .. } if length > 0 => Some(min),
        ResourceItem::FixedIo { base, length } if length > 0 => Some(base),
        _ => None,
    });
    let base = ios.next()?;
    let spacing = match ios.next() {
        Some(second) if second > base => second - base,
        _ => 1,
    };
    Some(PortKcs { base, spacing })
}

/// KCS ports from an SMBIOS type 38 record (Linux `dmi_decode_ipmi`).
/// `None` for another interface type, a memory-mapped interface or a
/// zero address.
pub fn ports_from_smbios(rec: &narf_firmware_smbios::SmbiosIpmiDevice) -> Option<PortKcs> {
    if rec.interface_type != DMI_TYPE_KCS || rec.base_address == 0 {
        return None;
    }
    // A version 2 record sets bit 0 for I/O space and keeps the odd
    // address bit and the register spacing in byte 0x10; narf leaves
    // that byte zero for a short record, which Linux reads as I/O
    // with byte spacing.
    if rec.base_modifier != 0 && rec.base_address & 1 == 0 {
        return None;
    }
    let mut base = (rec.base_address & 0xFFFE) as u16;
    base |= u16::from((rec.base_modifier >> 4) & 1);
    let spacing = match (rec.base_modifier >> 6) & 3 {
        0 => 1,
        1 => 4,
        2 => 16,
        _ => return None,
    };
    Some(PortKcs { base, spacing })
}

fn discover() -> Option<(PortKcs, Source)> {
    for node in narf_aml::find_all_devices_by_hid("IPI0001") {
        if narf_aml::device_status(&node.path).is_ok_and(|sta| sta & 1 == 0) {
            continue;
        }
        let ift = alloc::format!("{}._IFT", node.path);
        match narf_aml::eval::evaluate_method(&ift, &[]) {
            Ok(narf_aml::Value::Integer(IFT_KCS)) => {}
            _ => continue,
        }
        let Ok(items) = narf_aml::prt_crs::evaluate_crs_for(&node.path) else {
            continue;
        };
        if let Some(ports) = ports_from_resources(&items) {
            return Some((ports, Source::Acpi));
        }
    }
    let rec = narf_firmware_smbios::ipmi_device()?;
    ports_from_smbios(&rec).map(|p| (p, Source::Smbios))
}

/// Check the BMC answers Get Device ID, then make it the system's BMC
/// and install the IPMI OpRegion handler (Linux `try_smi_init` then
/// `acpi_ipmi`'s `new_smi` watcher).
pub fn attach(bmc: Bmc) -> Result<IpmiResponse, KcsError> {
    let id = bmc.request(NETFN_APP, CMD_GET_DEVICE_ID, &[])?;
    if id.data.first() != Some(&0) {
        return Err(KcsError::Hosed);
    }
    *BMC.lock() = Some(Arc::new(bmc));
    narf_aml::oregion::register_ipmi_region_handler_in_domain(
        region_handler,
        narf_lib::id::DomainId::ACPI,
    );
    Ok(id)
}

fn probe() {
    let Some((ports, source)) = discover() else {
        return;
    };
    let Some(io) = ports.claim() else {
        return;
    };
    match attach(Bmc::new(Box::new(io))) {
        Ok(id) => {
            let fw = (
                id.data.get(3).copied().unwrap_or(0),
                id.data.get(4).copied().unwrap_or(0),
            );
            let _ = writeln!(
                Writer,
                "  ipmi: KCS BMC at {:#x} spacing {} ({:?}), firmware {}.{:02x}",
                ports.base,
                ports.spacing,
                source,
                fw.0 & 0x7F,
                fw.1
            );
        }
        Err(e) => {
            let _ = writeln!(
                Writer,
                "  ipmi: KCS at {:#x} ({:?}) did not answer: {:?}",
                ports.base, source, e
            );
        }
    }
}

// ── IPMI OpRegion (Linux drivers/acpi/acpi_ipmi.c) ───────────────────

/// `acpi_ipmi` status byte values.
pub const ACPI_IPMI_OK: u8 = 0x00;
pub const ACPI_IPMI_TIMEOUT: u8 = 0x10;
pub const ACPI_IPMI_UNKNOWN: u8 = 0x07;
/// `ACPI_IPMI_MAX_MSG_LENGTH`.
const ACPI_IPMI_MAX_MSG_LENGTH: usize = 64;

/// Fill an IPMI field buffer from a BMC answer (Linux
/// `ipmi_msg_handler` plus `acpi_format_ipmi_response`).
pub fn format_response(result: Result<IpmiResponse, KcsError>, buffer: &mut [u8]) {
    let rsp = match result {
        Ok(rsp) => rsp,
        Err(KcsError::Timeout) => {
            buffer[0] = ACPI_IPMI_TIMEOUT;
            return;
        }
        Err(_) => {
            buffer[0] = ACPI_IPMI_UNKNOWN;
            return;
        }
    };
    if rsp.data.len() > ACPI_IPMI_MAX_MSG_LENGTH {
        buffer[0] = ACPI_IPMI_UNKNOWN;
        return;
    }
    if rsp.data.len() == 1 && rsp.data[0] != 0 {
        buffer[0] = if rsp.data[0] == IPMI_CC_TIMEOUT {
            ACPI_IPMI_TIMEOUT
        } else {
            ACPI_IPMI_UNKNOWN
        };
        return;
    }
    buffer[0] = ACPI_IPMI_OK;
    buffer[1] = rsp.data.len() as u8;
    buffer[2..2 + rsp.data.len()].copy_from_slice(&rsp.data);
}

/// The IPMI region handler (`acpi_ipmi_space_handler`). Reads are not
/// part of the protocol (`AE_TYPE`); a write sends `buffer[2..]`, of
/// `buffer[1]` bytes, as the request for NetFn `address >> 8` and
/// command `address & 0xFF`.
pub fn region_handler(
    _region: &OpRegionInfo,
    access: SerialAccess,
    buffer: &mut [u8],
) -> Result<(), FieldAccessError> {
    if !access.write || buffer.len() < IPMI_BUFFER_SIZE {
        return Err(FieldAccessError::Unsupported);
    }
    let Some(bmc) = bmc() else {
        return Err(FieldAccessError::Unsupported);
    };
    let len = usize::from(buffer[1]);
    if len > ACPI_IPMI_MAX_MSG_LENGTH {
        return Err(FieldAccessError::Unsupported);
    }
    let netfn = ((access.address >> 8) & 0xFF) as u8;
    let cmd = (access.address & 0xFF) as u8;
    let data: Vec<u8> = buffer[2..2 + len].to_vec();
    format_response(bmc.request(netfn, cmd, &data), buffer);
    Ok(())
}

#[doc(hidden)]
pub fn __set_bmc_for_test(bmc: Option<Arc<Bmc>>) -> Option<Arc<Bmc>> {
    core::mem::replace(&mut *BMC.lock(), bmc)
}

/// Register the IPMI driver.
pub fn register_initcalls() {
    use narf_init::{InitResult, Stage};
    // The ACPI namespace and SMBIOS are both parsed by Device stage.
    narf_init::register(Stage::Device, "ipmi-si", || {
        probe();
        if bmc().is_some() {
            InitResult::Ok
        } else {
            InitResult::NotPresent
        }
    });
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "ipmi_tests.rs"]
mod tests;
