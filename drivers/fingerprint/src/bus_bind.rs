// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! SPI/I2C fingerprint reader binding (issue #924).
//!
//! The non-USB half of the fingerprint class: readers the firmware
//! describes on an SPI or I2C bus instead of USB. Binding is real
//! bus-core binding, not a descriptor table:
//!
//! - SPI: an `spi_driver` registered with `drivers/spi`'s client
//!   core, matched by Devicetree `compatible` (`fpc,fpc1020`, the
//!   downstream/Android binding for the Fingerprint Cards SPI
//!   sensor) or ACPI HID (`GXFP5187` Goodix SPI, `BF63112`
//!   Betterlife SPI — both reported in libfprint's tracker as
//!   SPI-bus ACPI devices with no driver binding). The client core
//!   creates the `SpiClient` from the DT child / ACPI
//!   `SpiSerialBus` description; probe claims the one-reader seat
//!   through [`crate::binding::validate_binding`].
//! - I2C: clients instantiated by the I2C core from ACPI
//!   `I2cSerialBus` descriptions whose kind names a reader
//!   ([`I2C_READER_KINDS`]) are bound at initcall/deferred-probe
//!   time and marked bound on the client.
//!
//! Transfers are live bus transfers: [`spi_transfer`] runs one
//! CS-low transaction through the client's exclusive claimed
//! session, [`i2c_read_register`] / [`i2c_write_register`] run
//! repeated-start register transactions on the bound client's
//! adapter. What does NOT happen here is a vendor protocol: as
//! with USB (libfprint model), enroll/capture/match bytes belong
//! to the userspace daemon; the kernel binds the reader and moves
//! framed bytes. No register map is invented for any chip.

extern crate alloc;

use alloc::sync::Arc;
use core::fmt::Write as _;

use narf_bus::ProbeError;
use narf_drivers_i2c::client::I2cClient;
use narf_drivers_i2c::{I2cError, I2cOp};
use narf_drivers_spi::client::{SpiClient, SpiDriver};
use narf_drivers_spi::SpiError;
use narf_lib::sync::IrqSafeSpinLock;

use crate::binding::{validate_binding, BoardBuses, BoardDescription, Transport};

/// Devicetree compatibles this driver claims on SPI.
pub const SPI_OF_MATCH: &[&str] = &["fpc,fpc1020"];
/// ACPI HIDs this driver claims on SPI.
pub const SPI_ACPI_MATCH: &[&str] = &["GXFP5187", "BF63112"];
/// I2C client kinds (`i2c_board_info.type` / ACPI modalias) that
/// name a fingerprint reader.
pub const I2C_READER_KINDS: &[&str] = &["fpc1020", "GXFP5187", "BF63112"];

/// The one bound non-USB reader (one biometric device per seat).
#[derive(Debug)]
enum BoundReader {
    Spi(Arc<SpiClient>),
    I2c(Arc<I2cClient>),
}

static BOUND: IrqSafeSpinLock<Option<BoundReader>> = IrqSafeSpinLock::new(None);

/// Snapshot of the bound reader for the session layer / logs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoundInfo {
    pub transport: Transport,
    /// SPI chip-select or I2C 7-bit address.
    pub bus_address: u8,
    /// Bus/controller name the reader sits on.
    pub bus_name: alloc::string::String,
}

pub fn bound() -> Option<BoundInfo> {
    BOUND.lock().as_ref().map(|b| match b {
        BoundReader::Spi(c) => BoundInfo {
            transport: Transport::Spi,
            bus_address: c.cs(),
            bus_name: alloc::string::String::from(c.bus().name()),
        },
        BoundReader::I2c(c) => BoundInfo {
            transport: Transport::I2c,
            bus_address: c.addr(),
            bus_name: alloc::string::String::from(c.bus().name()),
        },
    })
}

fn claim_seat(reader: BoundReader, description: BoardDescription) -> Result<(), ProbeError> {
    let mut slot = BOUND.lock();
    validate_binding(
        Some(description),
        BoardBuses {
            usb: false,
            spi: true,
            i2c: true,
        },
        slot.is_some(),
    )
    .map_err(|_| ProbeError::NotForThisDriver)?;
    *slot = Some(reader);
    Ok(())
}

fn spi_probe(client: &Arc<SpiClient>) -> Result<(), ProbeError> {
    claim_seat(
        BoundReader::Spi(client.clone()),
        BoardDescription {
            transport: Transport::Spi,
            spi_chip_select: Some(client.cs()),
            i2c_address: None,
            has_interrupt: client.acpi_irq().is_some() || client.of_node().is_some(),
            match_on_chip: false,
        },
    )?;
    let _ = writeln!(
        narf_console::Writer,
        "fingerprint: bound SPI reader {} on {} cs{}",
        client.modalias(),
        client.bus().name(),
        client.cs()
    );
    Ok(())
}

/// Register the SPI driver and bind any already-instantiated I2C
/// reader clients. Called from the crate initcall; the SPI client
/// core offers existing and future clients to the driver, and the
/// deferred-probe hook re-offers I2C clients as adapters appear.
pub fn register() {
    narf_drivers_spi::client::register_driver(SpiDriver {
        name: "fingerprint-spi",
        of_match: SPI_OF_MATCH,
        acpi_match: SPI_ACPI_MATCH,
        id_table: &["fpc1020"],
        probe: spi_probe,
    });
    narf_bus::register_deferred_probe("fingerprint-i2c", bind_i2c_clients);
    let _ = bind_i2c_clients();
}

/// Bind every unbound I2C client whose kind names a reader.
/// Returns how many bound (0 or 1: one reader per seat).
pub fn bind_i2c_clients() -> usize {
    let mut n = 0;
    for kind in I2C_READER_KINDS {
        for client in narf_drivers_i2c::client::clients_of_kind(kind) {
            if client.is_bound() {
                continue;
            }
            let description = BoardDescription {
                transport: Transport::I2c,
                spi_chip_select: None,
                i2c_address: Some(client.addr()),
                has_interrupt: client.acpi_irq().is_some(),
                match_on_chip: false,
            };
            if claim_seat(BoundReader::I2c(client.clone()), description).is_ok() {
                client.mark_bound();
                let _ = writeln!(
                    narf_console::Writer,
                    "fingerprint: bound I2C reader {} on {} addr {:#04x}",
                    client.kind(),
                    client.bus().name(),
                    client.addr()
                );
                n += 1;
            }
        }
    }
    n
}

/// One CS-low SPI transaction with the bound reader: `write`
/// clocked out, then `read` clocked in, through the exclusive
/// claimed session. `Err` when no SPI reader is bound.
pub fn spi_transfer(write: &[u8], read: &mut [u8]) -> Result<(), SpiError> {
    let client = {
        let slot = BOUND.lock();
        match slot.as_ref() {
            Some(BoundReader::Spi(c)) => c.clone(),
            _ => return Err(SpiError::BadHardware),
        }
    };
    let mut session = client.claim().map_err(|_| SpiError::BadHardware)?;
    session.transaction(write, read)
}

/// Repeated-start register read from the bound I2C reader.
pub async fn i2c_read_register(register: u8, buf: &mut [u8]) -> Result<(), I2cError> {
    let client = bound_i2c()?;
    let reg = [register];
    let mut ops = [I2cOp::Write(&reg), I2cOp::Read(buf)];
    client.bus().transfer(client.addr(), &mut ops).await
}

/// Register write to the bound I2C reader (`register` + `data`
/// in one transfer).
pub async fn i2c_write_register(register: u8, data: &[u8]) -> Result<(), I2cError> {
    let client = bound_i2c()?;
    let mut frame = alloc::vec::Vec::with_capacity(data.len() + 1);
    frame.push(register);
    frame.extend_from_slice(data);
    let mut ops = [I2cOp::Write(&frame)];
    client.bus().transfer(client.addr(), &mut ops).await
}

fn bound_i2c() -> Result<Arc<I2cClient>, I2cError> {
    let slot = BOUND.lock();
    match slot.as_ref() {
        Some(BoundReader::I2c(c)) => Ok(c.clone()),
        _ => Err(I2cError::Nack),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn match_tables_name_real_readers() {
        assert!(SPI_OF_MATCH.contains(&"fpc,fpc1020"));
        assert!(SPI_ACPI_MATCH.contains(&"GXFP5187"));
        assert!(I2C_READER_KINDS.contains(&"fpc1020"));
        // No USB VID/PID leaks into the bus tables.
        assert!(SPI_OF_MATCH.iter().all(|c| c.contains(',')));
    }
}
