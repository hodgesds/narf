// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! SMBus OperationRegion handler.
//!
//! `OperationRegion(X, SMBus, …)` fields carry the ACPI 6.5 §13 buffer
//! protocol: the region offset word holds the 7-bit target address in
//! bits 15..8 and the command code in bits 7..0, the field's
//! `AccessAs` attribute picks the SMBus protocol, and the 34-byte
//! buffer is Status, Length, Data[32]. `narf-aml` builds that buffer
//! (ACPICA `exserial.c`); this handler runs the transaction on the
//! SMBus adapter whose ACPI companion encloses the region and writes
//! the result back.
//!
//! LINUX-GAP (ahead of Linux): no Linux driver installs an
//! `ACPI_ADR_SPACE_SMBUS` handler, so on Linux these fields fail with
//! `AE_NOT_EXIST`. ACPICA's exserial.c defines the buffer layout but
//! the bus side is left to the OS; this is narf's.

extern crate alloc;

use alloc::sync::Arc;

use narf_aml::oregion::{FieldAccessError, OpRegionInfo, SerialAccess, SMBUS_BUFFER_SIZE};

use crate::smbus::{SmbusOp, SMBUS_BLOCK_MAX};
use crate::{I2cBus, I2cError};

/// `AccessAs` attribute values for SMBus fields (ACPI 6.5 §19.6.2,
/// ACPICA `AML_FIELD_ATTRIB_*`). Bit 7 asks for PEC.
pub mod attrib {
    pub const QUICK: u8 = 0x02;
    pub const SEND_RECEIVE: u8 = 0x04;
    pub const BYTE: u8 = 0x06;
    pub const WORD: u8 = 0x08;
    pub const BLOCK: u8 = 0x0A;
    pub const PEC: u8 = 0x80;
}

/// SMBus status codes returned in buffer byte 0 (ACPI 6.5 §12.9,
/// the SMBus host controller status values the OpRegion protocol
/// reuses).
pub mod status {
    pub const OK: u8 = 0x00;
    pub const UNKNOWN_FAILURE: u8 = 0x07;
    pub const ADDRESS_NACK: u8 = 0x10;
    pub const DEVICE_ERROR: u8 = 0x11;
    pub const TIMEOUT: u8 = 0x18;
    pub const UNSUPPORTED_PROTOCOL: u8 = 0x19;
    pub const BUSY: u8 = 0x1A;
}

/// Install the handler. Idempotent; it resolves adapters on every
/// access, so it can go in before any SMBus host has probed.
pub fn install() {
    narf_aml::oregion::register_smbus_region_handler_in_domain(
        handle,
        narf_lib::id::DomainId::DRIVER_3,
    );
}

/// The SMBus region handler (`SerialRegionHandler`).
pub fn handle(
    region: &OpRegionInfo,
    access: SerialAccess,
    buffer: &mut [u8],
) -> Result<(), FieldAccessError> {
    if buffer.len() < SMBUS_BUFFER_SIZE {
        return Err(FieldAccessError::Unsupported);
    }
    let Some(bus) = adapter_for(&region.path) else {
        // No SMBus host owns this region's scope: report it in the
        // status byte, as a host with nothing at that address would,
        // rather than abort the method.
        buffer[0] = status::UNKNOWN_FAILURE;
        buffer[1] = 0;
        return Ok(());
    };
    let addr = ((access.address >> 8) & 0x7F) as u8;
    let cmd = (access.address & 0xFF) as u8;
    let protocol = access.attrib.attribute & !attrib::PEC;
    if access.attrib.attribute & attrib::PEC != 0 {
        // The adapter interface has no PEC knob yet; say so rather
        // than run the transfer unchecked.
        buffer[0] = status::UNSUPPORTED_PROTOCOL;
        buffer[1] = 0;
        return Ok(());
    }
    let (st, len) = transact(&bus, addr, cmd, protocol, access.write, buffer);
    buffer[0] = st;
    if st == status::OK || !access.write {
        buffer[1] = len;
    }
    Ok(())
}

/// The registered adapter whose ACPI companion is the closest
/// ancestor of `region_path` (ACPICA installs a space handler on a
/// device node and serves the regions beneath it).
fn adapter_for(region_path: &str) -> Option<Arc<dyn I2cBus>> {
    let mut best: Option<(usize, Arc<dyn I2cBus>)> = None;
    for bus in crate::registry::list() {
        let Some(companion) = bus.acpi_companion() else {
            continue;
        };
        let inside = region_path.len() > companion.len()
            && region_path.starts_with(companion.as_str())
            && region_path.as_bytes()[companion.len()] == b'.';
        if inside && best.as_ref().is_none_or(|(n, _)| companion.len() > *n) {
            best = Some((companion.len(), bus));
        }
    }
    best.map(|(_, bus)| bus)
}

/// Run one transaction; returns (status, length) and fills
/// `buffer[2..]` for reads.
fn transact(
    bus: &Arc<dyn I2cBus>,
    addr: u8,
    cmd: u8,
    protocol: u8,
    write: bool,
    buffer: &mut [u8],
) -> (u8, u8) {
    let run = |op: SmbusOp<'_>| -> Result<(), I2cError> {
        let bus = bus.clone();
        narf_scheduler::block_on_any(async move { bus.smbus_xfer(addr, op).await })
    };
    let result = match (protocol, write) {
        (attrib::QUICK, w) => run(SmbusOp::Quick { read: !w }).map(|()| 0),
        (attrib::SEND_RECEIVE, true) => run(SmbusOp::SendByte { value: buffer[2] }).map(|()| 1),
        (attrib::SEND_RECEIVE, false) => {
            let mut v = 0u8;
            run(SmbusOp::ReceiveByte { out: &mut v }).map(|()| {
                buffer[2] = v;
                1
            })
        }
        (attrib::BYTE, true) => run(SmbusOp::WriteByteData {
            cmd,
            value: buffer[2],
        })
        .map(|()| 1),
        (attrib::BYTE, false) => {
            let mut v = 0u8;
            run(SmbusOp::ReadByteData { cmd, out: &mut v }).map(|()| {
                buffer[2] = v;
                1
            })
        }
        (attrib::WORD, true) => {
            let value = u16::from_le_bytes([buffer[2], buffer[3]]);
            run(SmbusOp::WriteWordData { cmd, value }).map(|()| 2)
        }
        (attrib::WORD, false) => {
            let mut v = 0u16;
            run(SmbusOp::ReadWordData { cmd, out: &mut v }).map(|()| {
                buffer[2..4].copy_from_slice(&v.to_le_bytes());
                2
            })
        }
        (attrib::BLOCK, true) => {
            let n = usize::from(buffer[1]);
            if n == 0 || n > SMBUS_BLOCK_MAX {
                return (status::UNKNOWN_FAILURE, 0);
            }
            let mut data = [0u8; SMBUS_BLOCK_MAX];
            data[..n].copy_from_slice(&buffer[2..2 + n]);
            run(SmbusOp::WriteBlockData {
                cmd,
                data: &data[..n],
            })
            .map(|()| n as u8)
        }
        (attrib::BLOCK, false) => {
            let mut out = [0u8; SMBUS_BLOCK_MAX];
            let mut len = 0usize;
            run(SmbusOp::ReadBlockData {
                cmd,
                out: &mut out,
                len: &mut len,
            })
            .map(|()| {
                let n = len.min(SMBUS_BLOCK_MAX);
                buffer[2..2 + n].copy_from_slice(&out[..n]);
                n as u8
            })
        }
        // Process calls, raw bytes and anything else the adapter
        // interface cannot express.
        _ => return (status::UNSUPPORTED_PROTOCOL, 0),
    };
    match result {
        Ok(len) => (status::OK, len),
        Err(e) => (error_status(e), 0),
    }
}

/// Map an adapter error onto the SMBus status byte.
pub fn error_status(e: I2cError) -> u8 {
    match e {
        I2cError::Nack => status::ADDRESS_NACK,
        I2cError::Timeout => status::TIMEOUT,
        I2cError::Busy | I2cError::ArbLost => status::BUSY,
        I2cError::Unsupported => status::UNSUPPORTED_PROTOCOL,
        I2cError::Abort(_) | I2cError::Protocol => status::DEVICE_ERROR,
        _ => status::UNKNOWN_FAILURE,
    }
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "smbus_region_tests.rs"]
mod tests;
