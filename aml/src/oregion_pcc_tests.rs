// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! PCC Field units: the region's internal buffer and the command write.
//!
//! ACPICA reference (drivers/acpi/acpica, v7.4-rc7): dsfield.c (one
//! zeroed buffer of the region's length per PCC region), exfield.c
//! (reads come from that buffer at the field's byte offset; writes go
//! into it, and a write at `MASTER_SUBSPACE_COMMAND` offsets 8..=11
//! runs the handler on the whole buffer) and evregion.c (the region
//! offset is the PCC subspace ID).

use super::*;
use crate::Value;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::SharedRegistryLock;

/// (subspace, buffer the handler got).
static CALLS: SharedRegistryLock<Vec<(u64, Vec<u8>)>> = SharedRegistryLock::new(Vec::new());

/// A platform that doubles DAT0 into DAT1 and sets the complete flag.
fn pcc(region: &OpRegionInfo, buffer: &mut [u8]) -> Result<(), FieldAccessError> {
    CALLS.lock().push((region.offset, buffer.to_vec()));
    let dat0 = u32::from_le_bytes([buffer[12], buffer[13], buffer[14], buffer[15]]);
    buffer[16..24].copy_from_slice(&(u64::from(dat0) * 2).to_le_bytes());
    buffer[0] |= 1;
    Ok(())
}

/// `prefix` then a PkgLength (one or two bytes) and `body`.
fn pkg_wrap(prefix: &[u8], body: &[u8]) -> Vec<u8> {
    let mut v = prefix.to_vec();
    if body.len() + 1 < 64 {
        v.push((body.len() + 1) as u8);
    } else {
        let len = body.len() + 2;
        assert!(len < 4096);
        v.push(0x40 | (len & 0x0F) as u8);
        v.push((len >> 4) as u8);
    }
    v.extend_from_slice(body);
    v
}

fn fixture() -> Vec<u8> {
    // Device(PCC0) {
    //   OperationRegion(PCCR, PCC, 2, 0x20)
    //   Field(PCCR, DWordAcc, NoLock, Preserve) {
    //     FLGS, 32, LENG, 32, COMD, 32, DAT0, 32, DAT1, 64 }
    //   Method(SEND, 1) {
    //     Store(Arg0, DAT0) Store(0x10, LENG) Store(0x07, COMD)
    //     Return(DAT1) }
    //   Method(RLEN, 0) { Return(LENG) }
    //   Method(RFLG, 0) { Return(FLGS) } }
    let mut dev = b"PCC0".to_vec();
    dev.extend_from_slice(&[
        0x5B, 0x80, b'P', b'C', b'C', b'R', 0x0A, 0x0A, 0x02, 0x0A, 0x20,
    ]);
    let mut list = b"PCCR".to_vec();
    list.push(0x03);
    list.extend_from_slice(b"FLGS\x20LENG\x20COMD\x20DAT0\x20DAT1\x40\x04");
    dev.extend_from_slice(&pkg_wrap(&[0x5B, 0x81], &list));
    dev.extend_from_slice(&pkg_wrap(
        &[0x14],
        b"SEND\x01\x70\x68DAT0\x70\x0A\x10LENG\x70\x0A\x07COMD\xA4DAT1",
    ));
    dev.extend_from_slice(&pkg_wrap(&[0x14], b"RLEN\x00\xA4LENG"));
    dev.extend_from_slice(&pkg_wrap(&[0x14], b"RFLG\x00\xA4FLGS"));
    pkg_wrap(&[0x5B, 0x82], &dev)
}

fn int(v: Result<Value, crate::AmlError>) -> Option<u64> {
    match v {
        Ok(Value::Integer(i)) => Some(i),
        _ => None,
    }
}

fn check() -> Result<(), &'static str> {
    crate::__reset_for_test();
    CALLS.lock().clear();
    crate::__parse_body_for_test(&fixture(), "\\").map_err(|_| "pcc: fixture parse failed")?;
    if !is_pcc_field("\\PCC0.COMD") {
        return Err("pcc: COMD not seen as a PCC field");
    }

    // No handler: writes are kept in the internal buffer and read back.
    let r = int(crate::eval::evaluate_method(
        "\\PCC0.SEND",
        &[Value::Integer(0x21)],
    ));
    if r != Some(0) {
        return Err("pcc: without a handler DAT1 should stay zero");
    }
    if int(crate::eval::evaluate_method("\\PCC0.RLEN", &[])) != Some(0x10) {
        return Err("pcc: LENG did not read back from the internal buffer");
    }

    register_pcc_region_handler(pcc);
    let r = int(crate::eval::evaluate_method(
        "\\PCC0.SEND",
        &[Value::Integer(0x21)],
    ));
    if r != Some(0x42) {
        return Err("pcc: DAT1 is not the platform's answer");
    }
    if int(crate::eval::evaluate_method("\\PCC0.RFLG", &[])) != Some(1) {
        return Err("pcc: handler's buffer not kept");
    }
    // Only the COMD write reached the handler, with the whole buffer.
    let calls = CALLS.lock().clone();
    let mut want = alloc::vec![0u8; 0x20];
    want[4] = 0x10;
    want[8] = 0x07;
    want[12] = 0x21;
    if calls.len() != 1 || calls[0].0 != 2 || calls[0].1 != want {
        return Err("pcc: handler not called once with subspace 2 and the buffer");
    }
    Ok(())
}

fn smoke_aml_pcc_field_buffer() -> TestResult {
    // SAFETY: the kernel-test runner serializes smokes; nothing else
    // parses or evaluates AML while this scope holds the namespace. The
    // scope also sets aside the boot PCC handler and buffers.
    let _namespace = unsafe { crate::__test_namespace_scope() };
    let result = check();
    crate::__reset_for_test();
    CALLS.lock().clear();
    match result {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("aml/oregion", smoke_aml_pcc_field_buffer);
