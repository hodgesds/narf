//! Compiled regressions for typed Fields and the common extraction routine.
//!
//! Linux reference: b90c984d615e8ce2af96f5b1411a962d83fed2ad,
//! drivers/acpi/acpica/exfield.c::acpi_ex_read_data_from_field and
//! exfldio.c::acpi_ex_extract_from_field define the independently synthesized
//! typed-field/unaligned extraction cases below; no firmware blob is copied.

use super::*;
use crate::{AmlError, Value};
use narf_kernel_test::{kernel_test_in, TestResult};

fn packed_wide_field_and_unaligned_integer() -> TestResult {
    let bytes = *b"MODEL1234567890\0X";
    for width in [1, 2, 4, 8] {
        let read = |offset: u64| -> Result<u64, FieldAccessError> {
            let mut value = 0;
            for index in 0..width {
                value |=
                    u64::from(*bytes.get(offset as usize + index).unwrap_or(&0)) << (index * 8);
            }
            Ok(value)
        };
        if extract_field_bits(0, 128, width, read).ok() != Some(bytes[..16].to_vec()) {
            return TestResult::Fail("aligned 128-bit string field bytes");
        }
        let actual = extract_field_bits(5, 128, width, read);
        let expected: Vec<u8> = (0..16)
            .map(|index| (bytes[index] >> 5) | (bytes[index + 1] << 3))
            .collect();
        if actual.ok() != Some(expected) {
            return TestResult::Fail("unaligned 128-bit string field bytes");
        }
        let expected = (u128::from_le_bytes(bytes[..16].try_into().unwrap()) >> 5) as u64;
        let actual = extract_field_bits(5, 64, width, read).map(|bytes| {
            bytes
                .iter()
                .enumerate()
                .fold(0, |n, (i, b)| n | (u64::from(*b) << (i * 8)))
        });
        if actual != Ok(expected) {
            return TestResult::Fail("unaligned 64-bit field lost ninth byte");
        }
    }
    if extract_field_bits(0, (MAX_FIELD_VALUE_BYTES as u64 + 1) * 8, 1, |_| {
        panic!("oversized field performed IO")
    }) != Err(FieldAccessError::TooWide)
    {
        return TestResult::Fail("wide Field allocation cap");
    }
    if extract_field_bits(0, 128, 1, |_| Err(FieldAccessError::Unsupported))
        != Err(FieldAccessError::Unsupported)
    {
        return TestResult::Fail("field read failure was replaced with bytes");
    }
    if extract_field_bits(u64::MAX - 2, 16, 1, |_| {
        panic!("overflowed field performed IO")
    }) != Err(FieldAccessError::Unsupported)
    {
        return TestResult::Fail("field extent overflow");
    }
    TestResult::Pass
}
kernel_test_in!("aml/field-value", packed_wide_field_and_unaligned_integer);

fn actual_field_value_and_method_preserve_type() -> TestResult {
    // SAFETY: serialized namespace and region fixture, restoring on Drop.
    let _scope = unsafe { crate::__test_namespace_scope() };
    let frame = match narf_memory::frame::alloc_frame() {
        Ok(frame) => frame,
        Err(_) => return TestResult::Fail("field fixture frame allocation"),
    };
    let address = frame.start_address();
    let bytes = *b"MODEL1234567890\0X";
    // SAFETY: this frame is exclusively owned by the fixture.
    unsafe {
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), address.kernel_mut_ptr::<u8>(), bytes.len());
    }
    register_region(OpRegionInfo {
        path: narf_lib::tcb_arena::TcbString::copy_from_str("\\STRR"),
        space: RegionSpace::SystemMemory,
        offset: address.raw(),
        length: bytes.len() as u64,
    });
    for (path, offset, length, kind) in [
        ("\\WIDE", 0, 128, 1),
        ("\\UNAL", 5, 128, 4),
        ("\\INTG", 5, 64, 4),
        ("\\BADD", 16, 128, 1),
    ] {
        register_field(FieldInfo {
            path: path.into(),
            region_path: narf_lib::tcb_arena::TcbString::copy_from_str("\\STRR"),
            bit_offset: offset,
            bit_length: length,
            access_kind: kind,
            lock_rule: false,
            update_rule: 0,
            index_field: None,
            bank_field: None,
        });
        crate::push_field_node(path.into());
    }
    // Method(WGET,0) { Return(WIDE) } exercises the real evaluator's typed
    // Field read, rather than a fixture-only copy of its branching rule.
    let parsed = crate::__parse_body_for_test(
        &[
            0x14, 11, b'W', b'G', b'E', b'T', 0, 0xa4, b'W', b'I', b'D', b'E',
        ],
        "\\",
    );
    let wide = read_field_value("\\WIDE");
    let integer = read_field_value("\\INTG");
    let scalar_rejects = read_field("\\WIDE");
    let method = crate::eval::evaluate_method_value("\\WGET", &[]);
    let bounds = read_field_value("\\BADD");
    // QWord accesses must fit the declared region, not merely the field bits.
    let unaligned = read_field_value("\\UNAL");
    narf_memory::frame::free_frame(frame);
    if parsed.is_err()
        || wide != Ok(Value::Buffer(crate::shared::shared_bytes(&bytes[..16])))
        || method != Ok(Value::Buffer(crate::shared::shared_bytes(&bytes[..16])))
    {
        return TestResult::Fail("typed wide Field or method return");
    }
    let expected = (u128::from_le_bytes(bytes[..16].try_into().unwrap()) >> 5) as u64;
    if integer != Ok(Value::Integer(expected)) || scalar_rejects != Err(FieldAccessError::TooWide) {
        return TestResult::Fail("existing scalar Field contract changed");
    }
    if bounds != Err(FieldAccessError::Unsupported)
        || unaligned != Err(FieldAccessError::Unsupported)
    {
        return TestResult::Fail("wide Field access escaped region extent");
    }
    if crate::eval::evaluate_method_value("\\NONE", &[]) != Err(AmlError::MethodNotFound) {
        return TestResult::Fail("field scope corruption");
    }
    TestResult::Pass
}
kernel_test_in!(
    "aml/field-value",
    actual_field_value_and_method_preserve_type
);

/// #2745: an EC transaction that times out fails the EmbeddedControl
/// access and the method (`AE_TIME`, as Linux's `acpi_ec_space_handler`
/// returns for `-ETIME`) instead of reading as a live zero, while a
/// platform with no EC keeps its legacy zero read / silent write.
fn ec_timeout_fails_the_access_not_a_zero_read() -> TestResult {
    let stalled = |offset: u8| {
        if offset == 0x31 {
            Err(FieldAccessError::Timeout)
        } else {
            Ok(0xA0 | offset)
        }
    };
    if ec_unit_read(0x30, 2, stalled) != Err(FieldAccessError::Timeout) {
        return TestResult::Fail("timed-out EC byte read as data");
    }
    if ec_unit_read(0x2E, 2, stalled) != Ok(0xAF_AE) {
        return TestResult::Fail("healthy EC word read");
    }
    if ec_unit_read(0x30, 4, |_| Err(FieldAccessError::Unsupported)) != Ok(0) {
        return TestResult::Fail("EC-less platform lost its zero read");
    }
    let mut written = Vec::new();
    let write = ec_unit_write(0x40, 2, 0xBEEF, |offset, byte| {
        written.push((offset, byte));
        if offset == 0x40 {
            Ok(())
        } else {
            Err(FieldAccessError::Timeout)
        }
    });
    if write != Err(FieldAccessError::Timeout) || written != [(0x40, 0xEF), (0x41, 0xBE)] {
        return TestResult::Fail("timed-out EC write reported success");
    }
    if ec_unit_write(0x40, 2, 0xBEEF, |_, _| Err(FieldAccessError::Unsupported)) != Ok(()) {
        return TestResult::Fail("EC-less platform write stopped being a no-op");
    }
    if AmlError::from(FieldAccessError::Timeout) != AmlError::Timeout
        || AmlError::from(FieldAccessError::Unsupported) != AmlError::FieldAccess
        || AmlError::from(FieldAccessError::NoField) != AmlError::FieldAccess
    {
        return TestResult::Fail("field error did not keep the EC timeout distinct");
    }
    TestResult::Pass
}
kernel_test_in!(
    "aml/field-value",
    ec_timeout_fails_the_access_not_a_zero_read
);

/// #2766: an EmbeddedControl access unit is ONE EC span, as in Linux's
/// `acpi_ec_space_handler` (drivers/acpi/ec.c): the shared transaction
/// gate is held across every byte transaction of the unit, a multi-byte
/// unit (`bits > 8`) is bracketed by BE_EC … BD_EC — BD_EC also after a
/// byte times out — and a single-byte unit issues no burst commands. A
/// failed burst command does not fail the access.
fn ec_multi_byte_unit_is_one_gated_burst_span() -> TestResult {
    use core::cell::RefCell;

    let gate_held = || try_acquire_ec_txn_gate().is_none();
    let log: RefCell<Vec<(&str, u8, bool)>> = RefCell::new(Vec::new());
    let record =
        |what: &'static str, offset: u8| log.borrow_mut().push((what, offset, gate_held()));
    let enable = || {
        record("BE", 0);
        Ok(())
    };
    let disable = || {
        record("BD", 0);
        Ok(())
    };
    let read = |offset: u8| {
        record("RD", offset);
        if offset == 0x31 {
            Err(FieldAccessError::Timeout)
        } else {
            Ok(0xA0 | offset)
        }
    };

    if ec_unit_span(2, enable, disable, || ec_unit_read(0x2E, 2, read)) != Ok(0xAF_AE) {
        return TestResult::Fail("multi-byte EC unit misread");
    }
    if *log.borrow()
        != [
            ("BE", 0, true),
            ("RD", 0x2E, true),
            ("RD", 0x2F, true),
            ("BD", 0, true),
        ]
    {
        return TestResult::Fail("multi-byte EC unit was not one gated BE_EC..BD_EC span");
    }
    if gate_held() {
        return TestResult::Fail("EC span leaked the transaction gate");
    }

    log.borrow_mut().clear();
    if ec_unit_span(2, enable, disable, || ec_unit_read(0x30, 2, read))
        != Err(FieldAccessError::Timeout)
    {
        return TestResult::Fail("timed-out byte inside a burst span read as data");
    }
    if *log.borrow()
        != [
            ("BE", 0, true),
            ("RD", 0x30, true),
            ("RD", 0x31, true),
            ("BD", 0, true),
        ]
    {
        return TestResult::Fail("timed-out EC span left burst mode enabled");
    }

    log.borrow_mut().clear();
    if ec_unit_span(1, enable, disable, || ec_unit_read(0x2E, 1, read)) != Ok(0xAE) {
        return TestResult::Fail("single-byte EC unit misread");
    }
    if *log.borrow() != [("RD", 0x2E, true)] {
        return TestResult::Fail("single-byte EC unit issued burst commands");
    }

    let mut written = Vec::new();
    let write = ec_unit_span(
        2,
        || Err(FieldAccessError::Timeout),
        || Err(FieldAccessError::Timeout),
        || {
            ec_unit_write(0x40, 2, 0xBEEF, |offset, byte| {
                written.push((offset, byte, gate_held()));
                Ok(())
            })
        },
    );
    if write != Ok(()) || written != [(0x40, 0xEF, true), (0x41, 0xBE, true)] {
        return TestResult::Fail("failed burst command failed a healthy EC write");
    }
    if gate_held() {
        return TestResult::Fail("EC write span leaked the transaction gate");
    }
    TestResult::Pass
}
kernel_test_in!(
    "aml/field-value",
    ec_multi_byte_unit_is_one_gated_burst_span
);
