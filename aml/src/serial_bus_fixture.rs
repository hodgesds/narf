// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! AML for a few devices behind serial buses, for smokes.
//!
//! The I2C, SPI and serdev smokes need a namespace whose devices have a
//! `_CRS` with `SerialBus` descriptors. [`load`] parses one into a
//! [`crate::__test_namespace_scope`] and returns the scan of it.

extern crate alloc;

use alloc::vec::Vec;

use crate::acpi_scan::AcpiDevice;

/// `op` followed by a PkgLength (ACPI 6.5 §20.2.4) covering `body`.
fn pkg(op: &[u8], body: &[u8]) -> Vec<u8> {
    let mut n = 1;
    while n < 4 && body.len() + n >= [1 << 6, 1 << 12, 1 << 20][n - 1] {
        n += 1;
    }
    let total = body.len() + n;
    let mut out = op.to_vec();
    if n == 1 {
        out.push(total as u8);
    } else {
        out.push(((n - 1) << 6) as u8 | (total & 0xf) as u8);
        for i in 0..n - 1 {
            out.push((total >> (4 + 8 * i)) as u8);
        }
    }
    out.extend_from_slice(body);
    out
}

fn string(s: &str) -> Vec<u8> {
    [&[0x0d], s.as_bytes(), &[0]].concat()
}

fn buffer(bytes: &[u8]) -> Vec<u8> {
    let size = (bytes.len() as u16).to_le_bytes();
    pkg(&[0x11], &[&[0x0b], size.as_slice(), bytes].concat())
}

fn package(elements: &[Vec<u8>]) -> Vec<u8> {
    pkg(
        &[0x12],
        &[[elements.len() as u8].as_slice(), &elements.concat()].concat(),
    )
}

/// `Name (seg, value)`.
fn name(seg: &[u8; 4], value: &[u8]) -> Vec<u8> {
    [&[0x08], seg.as_slice(), value].concat()
}

/// `Device (seg) { Name (_HID, "hid") body }`.
pub fn device(seg: &[u8; 4], hid: &str, body: &[Vec<u8>]) -> Vec<u8> {
    pkg(
        &[0x5b, 0x82],
        &[seg.to_vec(), name(b"_HID", &string(hid)), body.concat()].concat(),
    )
}

/// `Name (_STA, status)`.
pub fn sta(status: u8) -> Vec<u8> {
    name(b"_STA", &[0x0a, status])
}

/// `Name (_CRS, ResourceTemplate () { descriptors })`.
pub fn crs(descriptors: &[Vec<u8>]) -> Vec<u8> {
    name(
        b"_CRS",
        &buffer(&[descriptors.concat(), [0x79, 0].to_vec()].concat()),
    )
}

/// `Name (_DSD, ..)` with the device property `compatible`.
pub fn dsd_compatible(compatible: &[&str]) -> Vec<u8> {
    let value = match compatible {
        [one] => string(one),
        many => package(&many.iter().map(|c| string(c)).collect::<Vec<_>>()),
    };
    let property = package(&[string("compatible"), value]);
    let uuid = buffer(&crate::serial_bus::DEVICE_PROPERTIES_UUID);
    name(b"_DSD", &package(&[uuid, package(&[property])]))
}

fn serial_bus(kind: u8, flags: u16, data: &[u8], source: &str) -> Vec<u8> {
    // Revision, source index, bus type, consumer, type flags, type
    // revision, type data length.
    let mut body = alloc::vec![1, 0, kind, 2];
    body.extend_from_slice(&flags.to_le_bytes());
    body.push(1);
    body.extend_from_slice(&(data.len() as u16).to_le_bytes());
    body.extend_from_slice(data);
    body.extend_from_slice(source.as_bytes());
    body.push(0);
    let mut out = alloc::vec![0x8e];
    out.extend_from_slice(&(body.len() as u16).to_le_bytes());
    out.extend_from_slice(&body);
    out
}

/// `SpiSerialBusV2`: SPI mode 0 to 3, 8-bit words, chip select active low.
pub fn spi(device_selection: u16, hz: u32, mode: u8, source: &str) -> Vec<u8> {
    let mut data = hz.to_le_bytes().to_vec();
    data.extend_from_slice(&[8, mode & 1, mode >> 1 & 1]);
    data.extend_from_slice(&device_selection.to_le_bytes());
    serial_bus(2, 0, &data, source)
}

/// `UartSerialBusV2`: 8 data bits, 1 stop bit, no parity, hardware flow
/// control when `flow`.
pub fn uart(baud: u32, flow: bool, source: &str) -> Vec<u8> {
    let mut data = baud.to_le_bytes().to_vec();
    // RX and TX FIFO sizes, parity, lines in use.
    data.extend_from_slice(&[32, 0, 32, 0, 0, 0xc0]);
    // Data bits 6:4 = 3 (eight), stop bits 3:2 = 1 (one), flow control 1:0.
    serial_bus(3, 0x34 | u16::from(flow), &data, source)
}

/// `GpioIo` naming one pin, output only.
pub fn gpio_io(pin: u16, source: &str) -> Vec<u8> {
    let mut body = alloc::vec![1, 1];
    body.extend_from_slice(&1u16.to_le_bytes()); // consumer
    body.extend_from_slice(&2u16.to_le_bytes()); // output only
    body.push(3); // no pull
    body.extend_from_slice(&[0; 4]); // drive strength, debounce
    body.extend_from_slice(&23u16.to_le_bytes()); // pin table
    body.push(0);
    body.extend_from_slice(&25u16.to_le_bytes()); // resource source
    let vendor = 25 + source.len() as u16 + 1;
    body.extend_from_slice(&vendor.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&pin.to_le_bytes());
    body.extend_from_slice(source.as_bytes());
    body.push(0);
    let mut out = alloc::vec![0x8c];
    out.extend_from_slice(&(body.len() as u16).to_le_bytes());
    out.extend_from_slice(&body);
    out
}

/// Parse `Scope (\_SB) { devices }` into the current (test) namespace and
/// scan it. `None` when it does not parse.
pub fn load(devices: &[Vec<u8>]) -> Option<Vec<AcpiDevice>> {
    let body = pkg(&[0x10], &[b"\\_SB_".to_vec(), devices.concat()].concat());
    crate::__parse_body_for_test(&body, "\\").ok()?;
    Some(crate::acpi_scan::scan_namespace(None))
}
