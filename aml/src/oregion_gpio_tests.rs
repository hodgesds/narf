// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! GeneralPurposeIo Field units and their `Connection()`.
//!
//! ACPICA reference (drivers/acpi/acpica, v7.4-rc7): dsfield.c
//! `AML_INT_CONNECTION_OP` (inline buffer or named template, pin index
//! restarts at each Connection and counts Field units after it),
//! evregion.c `acpi_ev_address_space_dispatch` (a GPIO handler gets the
//! pin index as address and the unit's bit length as width) and
//! exserial.c `acpi_ex_read_gpio` / `acpi_ex_write_gpio`.

use super::*;
use crate::Value;
use narf_kernel_test::{kernel_test_in, TestResult};

type Call = (String, Vec<u8>, u16, u16, Option<u64>);

static CALLS: IrqSafeSpinLock<Vec<Call>> = IrqSafeSpinLock::new(Vec::new());

fn record(
    region_path: &str,
    connection: &[u8],
    pin_index: u16,
    bits: u16,
    write: Option<u64>,
) -> Result<u64, FieldAccessError> {
    CALLS.lock().push((
        String::from(region_path),
        connection.to_vec(),
        pin_index,
        bits,
        write,
    ));
    Ok(0b1)
}

fn pkg_length(total: usize) -> Vec<u8> {
    assert!(total < 4096);
    if total < 64 {
        alloc::vec![total as u8]
    } else {
        alloc::vec![0x40 | (total as u8 & 0x0F), (total >> 4) as u8]
    }
}

fn pkg_wrap(prefix: &[u8], body: &[u8]) -> Vec<u8> {
    let len = if body.len() + 1 < 64 {
        body.len() + 1
    } else {
        body.len() + 2
    };
    let mut v = prefix.to_vec();
    v.extend_from_slice(&pkg_length(len));
    v.extend_from_slice(body);
    v
}

/// `GpioIo(Exclusive, PullDefault, 0, 0, IoRestrictionOutputOnly,
/// "\GPI0") { pins }` as a resource template (with EndTag).
fn gpio_io_template(pins: &[u16]) -> Vec<u8> {
    let source = b"\\GPI0\0";
    let pin_off: u16 = 23;
    let res_off = pin_off + 2 * pins.len() as u16;
    let vendor_off = res_off + source.len() as u16;
    let mut payload = alloc::vec![1u8, 1, 0, 0]; // rev, conn type IO, general flags
    payload.extend_from_slice(&2u16.to_le_bytes()); // IoRestrictionOutputOnly
    payload.push(0); // pin config
    payload.extend_from_slice(&0u16.to_le_bytes()); // drive strength
    payload.extend_from_slice(&0u16.to_le_bytes()); // debounce
    payload.extend_from_slice(&pin_off.to_le_bytes());
    payload.push(0);
    payload.extend_from_slice(&res_off.to_le_bytes());
    payload.extend_from_slice(&vendor_off.to_le_bytes());
    payload.extend_from_slice(&0u16.to_le_bytes());
    for pin in pins {
        payload.extend_from_slice(&pin.to_le_bytes());
    }
    payload.extend_from_slice(source);
    let mut v = alloc::vec![0x8C];
    v.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    v.extend_from_slice(&payload);
    v.extend_from_slice(&[0x79, 0x00]);
    v
}

/// DefBuffer with a ByteConst size.
fn buffer(bytes: &[u8]) -> Vec<u8> {
    let mut body = alloc::vec![0x0A, bytes.len() as u8];
    body.extend_from_slice(bytes);
    pkg_wrap(&[0x11], &body)
}

fn fixture(inline: &[u8], named: &[u8]) -> Vec<u8> {
    let mut dev = b"GPI0".to_vec();
    // OperationRegion(GPOR, GeneralPurposeIo, Zero, One)
    dev.extend_from_slice(&[0x5B, 0x80, b'G', b'P', b'O', b'R', 0x08, 0x00, 0x01]);
    // Name(CONN, Buffer() { template })
    dev.extend_from_slice(&[0x08, b'C', b'O', b'N', b'N']);
    dev.extend_from_slice(&buffer(named));
    // Field(GPOR, ByteAcc, NoLock, Preserve) {
    //     Connection(GpioIo(...){5, 6}), PWEN, 1, RSTN, 1,
    //     Connection(CONN), PIN2, 2 }
    let mut list = b"GPOR".to_vec();
    list.push(0x01);
    list.push(0x02);
    list.extend_from_slice(&buffer(inline));
    list.extend_from_slice(b"PWEN\x01RSTN\x01");
    list.extend_from_slice(b"\x02CONN");
    list.extend_from_slice(b"PIN2\x02");
    dev.extend_from_slice(&pkg_wrap(&[0x5B, 0x81], &list));
    // Method(WPWR, 1) { Store(Arg0, PWEN) }
    dev.extend_from_slice(&pkg_wrap(&[0x14], b"WPWR\x01\x70\x68PWEN"));
    // Method(RRST, 0) { Return(RSTN) }
    dev.extend_from_slice(&pkg_wrap(&[0x14], b"RRST\x00\xA4RSTN"));
    pkg_wrap(&[0x5B, 0x82], &dev)
}

fn check() -> Result<(), &'static str> {
    let inline = gpio_io_template(&[5, 6]);
    let named = gpio_io_template(&[0x20, 0x21]);
    crate::__reset_for_test();
    CALLS.lock().clear();
    crate::__parse_body_for_test(&fixture(&inline, &named), "\\")
        .map_err(|_| "gpio opregion: fixture parse failed")?;

    let conn = |path| field_connection(path).ok_or("gpio opregion: connection missing");
    let pwen = conn("\\GPI0.PWEN")?;
    let rstn = conn("\\GPI0.RSTN")?;
    let pin2 = conn("\\GPI0.PIN2")?;
    if pwen.connection != FieldConnection::Inline(inline.iter().copied().collect())
        || pwen.pin_index != 0
    {
        return Err("gpio opregion: inline Connection() bytes / first pin index");
    }
    if rstn.connection != pwen.connection || rstn.pin_index != 1 {
        return Err("gpio opregion: second unit after a Connection() is pin index 1");
    }
    if pin2.connection
        != FieldConnection::Named(narf_lib::tcb_arena::TcbString::copy_from_str("\\GPI0.CONN"))
        || pin2.pin_index != 0
    {
        return Err("gpio opregion: named Connection() resets the pin index");
    }
    // Field bit offsets are unchanged by Connection().
    if field_for("\\GPI0.RSTN").map(|f| f.bit_offset) != Some(1)
        || field_for("\\GPI0.PIN2").map(|f| f.bit_offset) != Some(2)
    {
        return Err("gpio opregion: Connection() moved the field bit cursor");
    }

    // No handler: the previous stub behaviour stays.
    if write_field("\\GPI0.PWEN", 1).is_err() || read_field("\\GPI0.PWEN") != Ok(0) {
        return Err("gpio opregion: without a handler GPIO fields keep the stub");
    }
    if !CALLS.lock().is_empty() {
        return Err("gpio opregion: no handler means no call");
    }

    register_gpio_region_handler(record);
    crate::eval::evaluate_method("\\GPI0.WPWR", &[Value::Integer(1)])
        .map_err(|_| "gpio opregion: Store to a GPIO field failed")?;
    if crate::eval::evaluate_method("\\GPI0.RRST", &[]) != Ok(Value::Integer(1)) {
        return Err("gpio opregion: read did not return the handler's value");
    }
    if write_field("\\GPI0.PIN2", 0xFF).is_err() {
        return Err("gpio opregion: named-connection write failed");
    }
    let calls = CALLS.lock().clone();
    let region = String::from("\\GPI0.GPOR");
    let want: [Call; 3] = [
        (region.clone(), inline.clone(), 0, 1, Some(1)),
        (region.clone(), inline, 1, 1, None),
        (region, named, 0, 2, Some(0b11)),
    ];
    if calls != want {
        return Err("gpio opregion: handler got the wrong connection, pin index or value");
    }
    Ok(())
}

fn smoke_aml_gpio_opregion_connection_fields() -> TestResult {
    // SAFETY: the kernel-test runner serializes smokes; nothing else
    // parses or evaluates AML while this scope holds the namespace. The
    // scope also sets aside the boot GPIO region handler and restores it.
    let _namespace = unsafe { crate::__test_namespace_scope() };
    let result = check();
    crate::__reset_for_test();
    CALLS.lock().clear();
    match result {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("aml/oregion", smoke_aml_gpio_opregion_connection_fields);
