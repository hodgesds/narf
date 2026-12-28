// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! SMBus and IPMI Field units: the serial-bus buffer protocol.
//!
//! ACPICA reference (drivers/acpi/acpica, v7.4-rc7): exserial.c
//! `acpi_ex_read_serial_bus` / `acpi_ex_write_serial_bus` (fixed-size
//! Status/Length/Data buffer, 34 bytes for SMBus and 66 for IPMI; a write
//! copies the source in and returns the same buffer), exstore.c (the
//! Store result is that buffer), dsfield.c / psargs.c (`AccessAs`
//! attribute and access length) and evregion.c (address = region offset
//! + field byte offset).

use super::*;
use crate::Value;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::SharedRegistryLock;

/// (space, address, write, attribute, access length, first 4 bytes in).
type Call = (RegionSpace, u64, bool, u8, u8, [u8; 4]);

static CALLS: SharedRegistryLock<Vec<Call>> = SharedRegistryLock::new(Vec::new());

fn record(region: &OpRegionInfo, access: SerialAccess, buffer: &mut [u8]) {
    let mut head = [0u8; 4];
    head.copy_from_slice(&buffer[..4]);
    CALLS.lock().push((
        region.space,
        access.address,
        access.write,
        access.attrib.attribute,
        access.attrib.access_length,
        head,
    ));
}

fn smbus(
    region: &OpRegionInfo,
    access: SerialAccess,
    buffer: &mut [u8],
) -> Result<(), FieldAccessError> {
    if buffer.len() != SMBUS_BUFFER_SIZE {
        return Err(FieldAccessError::Unsupported);
    }
    record(region, access, buffer);
    buffer[0] = 0; // status: OK
    if !access.write {
        buffer[1] = 1;
        buffer[2] = 0xA5;
    }
    buffer[3] = 0x77; // marks the buffer as the handler's
    Ok(())
}

fn ipmi(
    region: &OpRegionInfo,
    access: SerialAccess,
    buffer: &mut [u8],
) -> Result<(), FieldAccessError> {
    if buffer.len() != IPMI_BUFFER_SIZE || !access.write {
        return Err(FieldAccessError::Unsupported);
    }
    record(region, access, buffer);
    // Get Device ID response: completion code, device id, revision.
    buffer[..5].copy_from_slice(&[0, 3, 0x00, 0x20, 0x01]);
    Ok(())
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

/// DefBuffer of `size` bytes, initialized with `init`.
fn buffer(size: u8, init: &[u8]) -> Vec<u8> {
    let mut body = alloc::vec![0x0A, size];
    body.extend_from_slice(init);
    pkg_wrap(&[0x11], &body)
}

fn fixture() -> Vec<u8> {
    // Device(SMB0) {
    //   OperationRegion(SMBD, SMBus, 0x4200, 0x100)
    //   Field(SMBD, BufferAcc, NoLock, Preserve) {
    //     Offset(0x10), AccessAs(BufferAcc, AttribByte), BYT0, 8,
    //     AccessAs(BufferAcc, AttribBytes(4)), BLK0, 8 }
    //   Name(BUFF, Buffer(34) {})
    //   Method(WBYT, 1) { Store(Store(Arg0, BYT0), BUFF) Return(BUFF) }
    //   Method(RBYT, 0) { Return(BYT0) }
    //   Method(WINT, 0) { Store(One, BYT0) }
    //   Method(WBLK, 1) { Store(Arg0, BLK0) } }
    let mut smb = b"SMB0".to_vec();
    smb.extend_from_slice(&[
        0x5B, 0x80, b'S', b'M', b'B', b'D', 0x04, 0x0B, 0x00, 0x42, 0x0B, 0x00, 0x01,
    ]);
    let mut list = b"SMBD".to_vec();
    list.push(0x05);
    list.push(0x00);
    list.extend_from_slice(&pkg_length(0x80));
    list.extend_from_slice(&[0x01, 0x05, 0x06]);
    list.extend_from_slice(b"BYT0\x08");
    list.extend_from_slice(&[0x03, 0x05, 0x0B, 0x04]);
    list.extend_from_slice(b"BLK0\x08");
    smb.extend_from_slice(&pkg_wrap(&[0x5B, 0x81], &list));
    smb.extend_from_slice(b"\x08BUFF");
    smb.extend_from_slice(&buffer(34, &[]));
    smb.extend_from_slice(&pkg_wrap(&[0x14], b"WBYT\x01\x70\x70\x68BYT0BUFF\xA4BUFF"));
    smb.extend_from_slice(&pkg_wrap(&[0x14], b"RBYT\x00\xA4BYT0"));
    smb.extend_from_slice(&pkg_wrap(&[0x14], b"WINT\x00\x70\x01BYT0"));
    smb.extend_from_slice(&pkg_wrap(&[0x14], b"WBLK\x01\x70\x68BLK0"));
    let mut out = pkg_wrap(&[0x5B, 0x82], &smb);

    // Device(BMC0) {
    //   OperationRegion(IPMR, IPMI, 0x0600, 0x100)
    //   Field(IPMR, BufferAcc, NoLock, Preserve) { Offset(0x01), GDID, 8 }
    //   Name(REQ0, Buffer(2) { 0, 0 })
    //   Method(QDID, 0) { Return(Store(REQ0, GDID)) } }
    let mut bmc = b"BMC0".to_vec();
    bmc.extend_from_slice(&[
        0x5B, 0x80, b'I', b'P', b'M', b'R', 0x07, 0x0B, 0x00, 0x06, 0x0B, 0x00, 0x01,
    ]);
    let mut list = b"IPMR".to_vec();
    list.extend_from_slice(&[0x05, 0x00, 0x08]);
    list.extend_from_slice(b"GDID\x08");
    bmc.extend_from_slice(&pkg_wrap(&[0x5B, 0x81], &list));
    bmc.extend_from_slice(b"\x08REQ0");
    bmc.extend_from_slice(&buffer(2, &[0, 0]));
    bmc.extend_from_slice(&pkg_wrap(&[0x14], b"QDID\x00\xA4\x70REQ0GDID"));
    out.extend_from_slice(&pkg_wrap(&[0x5B, 0x82], &bmc));
    out
}

fn buffer_value(v: Result<Value, crate::AmlError>) -> Option<crate::shared::SharedVec<u8>> {
    match v {
        Ok(Value::Buffer(bytes)) => Some(bytes),
        _ => None,
    }
}

fn check() -> Result<(), &'static str> {
    crate::__reset_for_test();
    CALLS.lock().clear();
    crate::__parse_body_for_test(&fixture(), "\\").map_err(|_| "serial: fixture parse failed")?;

    let byte = FieldAccessAttrib {
        attribute: 0x06,
        access_length: 0,
    };
    let bytes4 = FieldAccessAttrib {
        attribute: 0x0B,
        access_length: 4,
    };
    if field_access_attrib("\\SMB0.BYT0") != Some(byte)
        || field_access_attrib("\\SMB0.BLK0") != Some(bytes4)
        || field_access_attrib("\\BMC0.GDID").is_some()
    {
        return Err("serial: AccessAs attribute / access length not recorded");
    }

    // No handler: the previous stub behaviour stays.
    if is_serial_field("\\SMB0.BYT0") || read_field_value("\\SMB0.BYT0") != Ok(Value::Integer(0)) {
        return Err("serial: without a handler SMBus fields keep the stub");
    }

    register_smbus_region_handler(smbus);
    register_ipmi_region_handler(ipmi);
    if !is_serial_field("\\SMB0.BYT0") || !is_serial_field("\\BMC0.GDID") {
        return Err("serial: handler installed but field not treated as serial");
    }

    // Read: a 34-byte buffer straight from the handler.
    let read = buffer_value(crate::eval::evaluate_method("\\SMB0.RBYT", &[]))
        .ok_or("serial: SMBus read did not return a Buffer")?;
    if read.len() != SMBUS_BUFFER_SIZE || read[..4] != [0, 1, 0xA5, 0x77] {
        return Err("serial: SMBus read buffer is not the handler's");
    }

    // Store(Store(Arg0, BYT0), BUFF): the request goes in, the
    // handler's buffer comes back out.
    let out = buffer_value(crate::eval::evaluate_method(
        "\\SMB0.WBYT",
        &[Value::Buffer(crate::shared::shared_bytes(&[0, 1, 0x3C]))],
    ))
    .ok_or("serial: Store(Store(BUFF, FLD), BUFF) failed")?;
    if out.len() != SMBUS_BUFFER_SIZE || out[..4] != [0, 1, 0x3C, 0x77] {
        return Err("serial: Store result is not the bidirectional buffer");
    }

    // An Integer source is an operand-type error (ACPICA AE_AML_OPERAND_TYPE).
    if crate::eval::evaluate_method("\\SMB0.WINT", &[]).is_ok() {
        return Err("serial: Integer store to an SMBus field must fail");
    }

    // Statement-level store with an extended AccessAs.
    crate::eval::evaluate_method(
        "\\SMB0.WBLK",
        &[Value::Buffer(crate::shared::shared_bytes(&[0, 4, 1, 2]))],
    )
    .map_err(|_| "serial: SMBus block write failed")?;

    // IPMI: Return(Store(REQ0, GDID)) gives the 66-byte response.
    let rsp = buffer_value(crate::eval::evaluate_method("\\BMC0.QDID", &[]))
        .ok_or("serial: IPMI store did not return a Buffer")?;
    if rsp.len() != IPMI_BUFFER_SIZE || rsp[..5] != [0, 3, 0x00, 0x20, 0x01] {
        return Err("serial: IPMI response buffer is not the handler's");
    }

    let want: [Call; 4] = [
        (RegionSpace::SmBus, 0x4210, false, 0x06, 0, [0; 4]),
        (RegionSpace::SmBus, 0x4210, true, 0x06, 0, [0, 1, 0x3C, 0]),
        (RegionSpace::SmBus, 0x4211, true, 0x0B, 4, [0, 4, 1, 2]),
        (RegionSpace::Ipmi, 0x0601, true, 0, 0, [0; 4]),
    ];
    if *CALLS.lock() != want {
        return Err("serial: handler got the wrong address, direction, attribute or request");
    }
    Ok(())
}

fn smoke_aml_smbus_ipmi_field_buffers() -> TestResult {
    // SAFETY: the kernel-test runner serializes smokes; nothing else
    // parses or evaluates AML while this scope holds the namespace. The
    // scope also sets aside the boot SMBus/IPMI region handlers and
    // restores them.
    let _namespace = unsafe { crate::__test_namespace_scope() };
    let result = check();
    crate::__reset_for_test();
    CALLS.lock().clear();
    match result {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("aml/oregion", smoke_aml_smbus_ipmi_field_buffers);
