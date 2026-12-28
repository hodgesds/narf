// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
use alloc::vec;

fn method_completion_and_uninitialized_locals_are_not_integer_zero() -> TestResult {
    // SAFETY: serialized test owns the scoped namespace and register tables.
    let _namespace = unsafe { crate::__test_namespace_scope() };
    let mut body = b"\x08NUMB\x0a\x07".to_vec();
    body.extend_from_slice(&method(b"UNIN", 0, &[0xa4, 0x60]));
    body.extend_from_slice(&method(b"INIT", 0, &[0x70, 0, 0x60, 0xa4, 0x60]));
    body.extend_from_slice(&method(b"VOID", 0, &[0xa3]));
    body.extend_from_slice(&method(b"VSTM", 0, b"VOID"));
    body.extend_from_slice(&method(b"VEXP", 0, b"\xa4VOID"));
    body.extend_from_slice(&method(b"VSTR", 0, b"\x70VOIDNUMB"));
    let conditional = package(&[0xa0], b"VOID\x70\x01NUMB");
    body.extend_from_slice(&method(b"VPRD", 0, &conditional));
    if parse(&device(b"ZRV0", &body)).is_err() {
        return TestResult::Fail("strict completion fixture parse failed");
    }
    if evaluate_method("\\ZRV0.UNIN", &[]) != Err(Error::Uninitialized)
        || evaluate_method("\\ZRV0.INIT", &[]) != Ok(Completion::Value(Value::Integer(0)))
        || evaluate_method("\\ZRV0.VOID", &[]) != Ok(Completion::Void)
        || evaluate_method("\\ZRV0.VSTM", &[]) != Ok(Completion::Void)
    {
        return TestResult::Fail("uninitialized Local or void completion became explicit Integer0");
    }
    for path in ["\\ZRV0.VEXP", "\\ZRV0.VSTR", "\\ZRV0.VPRD"] {
        if evaluate_method(path, &[]) != Err(Error::NoReturnValue) {
            return TestResult::Fail("void helper supplied a Store, predicate or Return operand");
        }
    }
    if evaluate_object("\\ZRV0.VOID", &[]) != Err(Error::NoReturnValue)
        || evaluate_object("\\ZRV0.NUMB", &[]) != Ok(Value::Integer(7))
    {
        return TestResult::Fail("void data object or rejected void Store changed target value");
    }
    TestResult::Pass
}
kernel_test_in!(
    "aml/strict",
    method_completion_and_uninitialized_locals_are_not_integer_zero
);

fn logical_true_and_fixed_name_stores_preserve_supported_aml_semantics() -> TestResult {
    // SAFETY: serialized scope owns all Name/method/Field references here.
    let _namespace = unsafe { crate::__test_namespace_scope() };
    let mut body = b"\x08NUMB\x0a\x07\x08TEXT\x0dkeep\x00\x08BUFF".to_vec();
    body.extend_from_slice(&package(&[0x11], &[0x0a, 2, 0xa5, 0x5a]));
    body.extend_from_slice(&method(b"MIXD", 0, b"\xa4\x93\x01\x0d1\x00"));
    let mut package_equal = vec![0xa4, 0x93];
    package_equal.extend_from_slice(&package(&[0x12], &[1, 1]));
    package_equal.extend_from_slice(&package(&[0x12], &[1, 1]));
    body.extend_from_slice(&method(b"PKGE", 0, &package_equal));
    body.extend_from_slice(&method(b"EQST", 0, b"\xa4\x93\x0dsame\x00\x0dsame\x00"));
    let mut buffer_equal = vec![0xa4, 0x93];
    buffer_equal.extend_from_slice(&package(&[0x11], &[0x0a, 2, 0xa5, 0x5a]));
    buffer_equal.extend_from_slice(&package(&[0x11], &[0x0a, 2, 0xa5, 0x5a]));
    body.extend_from_slice(&method(b"EQBF", 0, &buffer_equal));
    body.extend_from_slice(&method(b"EQIN", 0, &[0xa4, 0x93, 1, 1]));
    // And(LEqual(1,1),0x80,NullTarget) is0x80 only when AML TRUE
    // is all ones. Boolean1 would silently clear the required bit.
    body.extend_from_slice(&method(
        b"ANDT",
        0,
        &[0xa4, 0x7b, 0x93, 1, 1, 0x0a, 0x80, 0],
    ));
    body.extend_from_slice(&method(b"NOTT", 0, &[0xa4, 0x92, 0]));
    body.extend_from_slice(&method(b"LORT", 0, &[0xa4, 0x91, 0, 1]));
    body.extend_from_slice(&method(b"SNAM", 0, b"\x70\x01TEXT"));
    body.extend_from_slice(&method(b"INAM", 0, b"\x70\x0d7\x00NUMB"));
    let mut buffer_store = vec![0x70];
    buffer_store.extend_from_slice(&package(&[0x11], &[1, 0]));
    buffer_store.extend_from_slice(b"BUFF");
    body.extend_from_slice(&method(b"BNAM", 0, &buffer_store));
    if parse(&device(b"ZRV1", &body)).is_err() {
        return TestResult::Fail("strict logical/store fixture parse failed");
    }
    for path in [
        "\\ZRV1.EQST",
        "\\ZRV1.EQBF",
        "\\ZRV1.EQIN",
        "\\ZRV1.NOTT",
        "\\ZRV1.LORT",
    ] {
        if evaluate_method(path, &[]) != Ok(Completion::Value(Value::Integer(u64::MAX))) {
            return TestResult::Fail(
                "supported logical TRUE was not the actual AML all-ones value",
            );
        }
    }
    if evaluate_method("\\ZRV1.ANDT", &[]) != Ok(Completion::Value(Value::Integer(0x80))) {
        return TestResult::Fail("logical TRUE lost a bitwise control mask");
    }
    for path in [
        "\\ZRV1.MIXD",
        "\\ZRV1.PKGE",
        "\\ZRV1.SNAM",
        "\\ZRV1.INAM",
        "\\ZRV1.BNAM",
    ] {
        if evaluate_method(path, &[]) != Err(Error::Unsupported) {
            return TestResult::Fail("unsupported comparison/converting Store fabricated a result");
        }
    }
    if evaluate_object("\\ZRV1.NUMB", &[]) != Ok(Value::Integer(7))
        || evaluate_object("\\ZRV1.TEXT", &[]) != Ok(Value::String("keep".into()))
        || evaluate_object("\\ZRV1.BUFF", &[])
            != Ok(Value::Buffer(crate::shared::shared_bytes(&[0xa5, 0x5a])))
    {
        return TestResult::Fail(
            "refused fixed-target Store changed type, content or buffer length",
        );
    }
    TestResult::Pass
}
kernel_test_in!(
    "aml/strict",
    logical_true_and_fixed_name_stores_preserve_supported_aml_semantics
);

fn dsdt_revision_establishes_the_strict_integer_profile() -> TestResult {
    // SAFETY: this scope owns namespace/OpRegion parsing and restores the
    // previous real DSDT profile before returning to the test runner.
    let _namespace = unsafe { crate::__test_namespace_scope() };
    for revision in [1u8, 2] {
        crate::__reset_for_test();
        let mut aml = b"\x08VALU\x01".to_vec();
        for (name, body) in [
            // Return (Ones); Return (LTrue): `LEqual (One, One)`.
            (b"ONES", &b"\xa4\xff"[..]),
            (b"TRUE", b"\xa4\x93\x01\x01"),
            // Return (Add (0xFFFFFFFF, 2)), (Subtract (0, 1)), (Not (1)).
            (b"ADDT", b"\xa4\x72\x0c\xff\xff\xff\xff\x0a\x02\x00"),
            (b"SUBT", b"\xa4\x74\x00\x01\x00"),
            (b"NOTT", b"\xa4\x80\x01\x00"),
            // Store (Multiply (0x80000001, 2), Local0), Return (Local0).
            (b"LOCL", b"\x77\x0c\x01\x00\x00\x80\x0a\x02\x60\xa4\x60"),
            // Return (0x0000000500000007).
            (b"QWRD", b"\xa4\x0e\x07\x00\x00\x00\x05\x00\x00\x00"),
            // Return (ShiftLeft (3, 31)).
            (b"SHFT", b"\xa4\x79\x0a\x03\x0a\x1f\x00"),
        ] {
            aml.extend_from_slice(&method(name, 0, body));
        }
        aml.extend_from_slice(&method(b"ARGS", 1, b"\xa4\x68"));
        let aml = device(b"ZREV", &aml);
        let mut table = vec![0u8; 36];
        table[..4].copy_from_slice(b"DSDT");
        table[4..8].copy_from_slice(&((36 + aml.len()) as u32).to_le_bytes());
        table[8] = revision;
        table.extend_from_slice(&aml);
        // The table walk verifies the ACPI checksum (§5.2.6): every
        // byte, the checksum byte included, sums to zero.
        let sum = table.iter().fold(0u8, |acc, b| acc.wrapping_add(*b));
        table[9] = 0u8.wrapping_sub(sum);
        let physical = narf_memory::PhysAddr::from_kernel_ptr(table.as_ptr()).raw();
        // SAFETY: complete owned SDT/header/body covered by the kernel direct
        // map; walk_aml_table copies all referenced code before it returns.
        if unsafe { crate::walk_aml_table(physical, "\\") }.is_err() {
            return TestResult::Fail("actual DSDT revision fixture could not be parsed");
        }
        if evaluate_object("\\ZREV.VALU", &[]) != Ok(Value::Integer(1)) {
            return TestResult::Fail("a DSDT of known revision was not evaluated");
        }
        // Each value under 32-bit and under 64-bit Integers.
        for (name, narrow, wide) in [
            ("ONES", 0xFFFF_FFFF, u64::MAX),
            ("TRUE", 0xFFFF_FFFF, u64::MAX),
            ("ADDT", 1, 0x1_0000_0001),
            ("SUBT", 0xFFFF_FFFF, u64::MAX),
            ("NOTT", 0xFFFF_FFFE, u64::MAX - 1),
            ("LOCL", 2, 0x1_0000_0002),
            ("QWRD", 7, 0x5_0000_0007),
            ("SHFT", 0x8000_0000, 0x1_8000_0000),
        ] {
            let want = if revision == 1 { narrow } else { wide };
            let path = alloc::format!("\\ZREV.{name}");
            if evaluate_object(&path, &[]) != Ok(Value::Integer(want)) {
                return TestResult::Fail(
                    "strict integer width was guessed instead of using actual DSDT revision",
                );
            }
        }
        let want = if revision == 1 { 9 } else { 0x7_0000_0009 };
        let args = [Value::Integer(0x7_0000_0009)];
        if evaluate_object("\\ZREV.ARGS", &args) != Ok(Value::Integer(want)) {
            return TestResult::Fail("a method argument has the wrong integer width");
        }
    }
    crate::__reset_for_test();
    if parse(&device(b"ZREV", b"\x08VALU\x01")).is_err()
        || evaluate_object("\\ZREV.VALU", &[]) != Err(Error::Unsupported)
    {
        return TestResult::Fail("unknown DSDT width silently enabled64-bit strict evaluation");
    }
    TestResult::Pass
}
kernel_test_in!(
    "aml/strict",
    dsdt_revision_establishes_the_strict_integer_profile
);
