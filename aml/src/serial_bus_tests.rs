// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What the I2C, SPI and serdev cores share: resource sources, driver
//! identity, the enumerated mark, and the SerialBus descriptors decoded
//! from real `_CRS` buffers.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};

use super::*;
use crate::serial_bus_fixture as asl;

fn check(ok: bool, what: &'static str) -> Result<(), &'static str> {
    ok.then_some(()).ok_or(what)
}

fn result(r: Result<(), &'static str>) -> TestResult {
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}

fn fixture() -> Vec<Vec<u8>> {
    vec![
        asl::device(b"SPI1", "NRFT0100", &[]),
        asl::device(b"UAR1", "NRFT0101", &[]),
        asl::device(
            b"FLSH",
            "PRP0001",
            &[
                asl::dsd_compatible(&["winbond,w25q128", "jedec,spi-nor"]),
                asl::crs(&[asl::spi(1, 25_000_000, 3, "\\_SB.SPI1")]),
            ],
        ),
        asl::device(
            b"BTH0",
            "BCM2E7E",
            &[asl::crs(&[
                asl::uart(3_000_000, true, "^UAR1"),
                asl::gpio_io(12, "\\_SB.GPO0"),
            ])],
        ),
        asl::device(b"GONE", "NRFT0102", &[asl::sta(0)]),
        asl::device(b"IGNO", "CSC3551", &[]),
    ]
}

/// `ResourceSource` lookups, `_HID` / `PRP0001` matching, modaliases and
/// presence, on a scanned namespace.
fn smoke_serial_bus_identity_and_sources() -> TestResult {
    // SAFETY: kernel smokes serialize namespace use.
    let _scope = unsafe { crate::__test_namespace_scope() };
    result((|| {
        let devices = asl::load(&fixture()).ok_or("fixture parse")?;
        let find = |id: &str| {
            devices
                .iter()
                .find(|d| d.ids.iter().any(|i| i == id))
                .ok_or("fixture device not scanned")
        };
        let flash = find("PRP0001")?;
        let bt = find("BCM2E7E")?;
        check(
            resolve_resource_source("\\_SB.BTH0", "^UAR1").as_deref() == Some("\\_SB.UAR1")
                && resolve_resource_source("\\_SB.BTH0", "\\_SB_.UAR1").as_deref()
                    == Some("\\_SB.UAR1"),
            "relative or padded resource source",
        )?;
        check(
            resolve_resource_source("\\_SB.BTH0", "\\_SB.NONE").is_none(),
            "a source that does not exist resolved",
        )?;
        let id = AcpiIdentity::of(flash);
        check(
            id.compatible == ["winbond,w25q128", "jedec,spi-nor"] && id.modalias() == "w25q128",
            "PRP0001 compatible or modalias",
        )?;
        check(
            id.matches(&[], &["jedec,spi-nor"]) && !id.matches(&["BCM2E7E"], &["spi-nand"]),
            "PRP0001 matching",
        )?;
        let id = AcpiIdentity::of(bt);
        check(
            id.compatible.is_empty()
                && id.modalias() == "BCM2E7E"
                && id.matches(&["BCM2E7E"], &[])
                && !id.matches(&[], &["BCM2E7E"]),
            "_HID identity",
        )?;
        check(
            enumerated_by_parent(bt) && status_present(bt),
            "a present serial device refused",
        )?;
        check(
            find("NRFT0102").map_or(true, |d| !status_present(d)),
            "an absent device present",
        )?;
        check(
            !enumerated_by_parent(find("CSC3551")?),
            "a platform-enumerated device accepted",
        )
    })())
}
kernel_test_in!("aml/serial_bus", smoke_serial_bus_identity_and_sources);

/// The SPI, UART and GPIO descriptors as `rsserial.c` and `rsmisc.c` decode
/// them.
fn smoke_serial_bus_descriptors() -> TestResult {
    // SAFETY: kernel smokes serialize namespace use.
    let _scope = unsafe { crate::__test_namespace_scope() };
    result((|| {
        asl::load(&fixture()).ok_or("fixture parse")?;
        let items = crate::prt_crs::evaluate_crs_for("\\_SB.FLSH").map_err(|_| "flash _CRS")?;
        check(
            matches!(
                &items[0],
                ResourceItem::SpiSerialBus {
                    device_selection: 1,
                    wire_mode_3wire: false,
                    device_polarity_high: false,
                    data_bit_length: 8,
                    clock_phase: 1,
                    clock_polarity: 1,
                    connection_speed: 25_000_000,
                    resource_source,
                    ..
                } if resource_source == "\\_SB.SPI1"
            ),
            "SpiSerialBus",
        )?;
        let items = crate::prt_crs::evaluate_crs_for("\\_SB.BTH0").map_err(|_| "UART _CRS")?;
        check(
            matches!(
                &items[0],
                ResourceItem::UartSerialBus {
                    baud_rate: 3_000_000,
                    parity: 0,
                    flow_control: 1,
                    stop_bits: 1,
                    data_bits: 3,
                    endianness_big: false,
                    resource_source,
                    ..
                } if resource_source == "^UAR1"
            ),
            "UartSerialBus",
        )?;
        check(
            matches!(
                &items[1],
                ResourceItem::GpioIo { pins, resource_source, .. }
                    if *pins == [12] && resource_source == "\\_SB.GPO0"
            ),
            "GpioIo",
        )
    })())
}
kernel_test_in!("aml/serial_bus", smoke_serial_bus_descriptors);

/// `acpi_device_set_enumerated`: one bus core creates a device; only it
/// clears the mark again.
fn smoke_serial_bus_enumerated_once() -> TestResult {
    let handle = String::from("\\_SB.NRFX.ONCE");
    let r = (|| {
        check(
            set_enumerated(&handle, SerialBusKind::Spi),
            "first enumeration refused",
        )?;
        check(
            !set_enumerated(&handle, SerialBusKind::I2c)
                && enumerated(&handle) == Some(SerialBusKind::Spi),
            "a second bus took the device",
        )?;
        clear_enumerated(&handle, SerialBusKind::I2c);
        check(
            enumerated(&handle).is_some(),
            "another bus cleared the mark",
        )?;
        clear_enumerated(&handle, SerialBusKind::Spi);
        check(enumerated(&handle).is_none(), "mark not cleared")
    })();
    clear_enumerated(&handle, SerialBusKind::Spi);
    result(r)
}
kernel_test_in!("aml/serial_bus", smoke_serial_bus_enumerated_once);
