// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smoke tests for narf-efi.

#![cfg(any(test, feature = "kernel-test"))]

extern crate alloc;
use narf_kernel_test::{kernel_test_in, TestResult};

// ── EFI_TIME ──────────────────────────────────────────────────────

fn smoke_efi_time_round_trip() -> TestResult {
    use crate::time::{EfiTime, EFI_UNSPECIFIED_TIMEZONE};
    let t = EfiTime {
        year: 2026,
        month: 5,
        day: 7,
        hour: 14,
        minute: 35,
        second: 22,
        nanosecond: 123_456_789,
        time_zone: EFI_UNSPECIFIED_TIMEZONE,
        daylight: 0,
    };
    let r = EfiTime::decode(&t.encode()).expect("decode");
    if r != t {
        return TestResult::Fail("EFI_TIME round-trip");
    }
    TestResult::Pass
}
kernel_test_in!("efi/time", smoke_efi_time_round_trip);

fn smoke_efi_time_rejects_out_of_range() -> TestResult {
    use crate::time::{EfiTime, TimeError};
    let mut buf = [0u8; 16];
    buf[0..2].copy_from_slice(&2026u16.to_le_bytes());
    buf[2] = 13; // month out of range
    buf[3] = 1;
    match EfiTime::decode(&buf) {
        Err(TimeError::OutOfRange) => TestResult::Pass,
        _ => TestResult::Fail("month=13 must be rejected"),
    }
}
kernel_test_in!("efi/time", smoke_efi_time_rejects_out_of_range);

// ── ResetType ─────────────────────────────────────────────────────

fn smoke_efi_reset_type_round_trip() -> TestResult {
    use crate::reset::EfiResetType;
    let cases = [
        EfiResetType::Cold,
        EfiResetType::Warm,
        EfiResetType::Shutdown,
        EfiResetType::PlatformSpecific,
    ];
    for c in cases {
        let v = c as u32;
        if EfiResetType::from_u32(v) != Some(c) {
            return TestResult::Fail("EfiResetType round-trip");
        }
    }
    if EfiResetType::from_u32(99).is_some() {
        return TestResult::Fail("99 must not be a valid reset type");
    }
    TestResult::Pass
}
kernel_test_in!("efi/reset", smoke_efi_reset_type_round_trip);

// ── Variable name encoding ───────────────────────────────────────

fn smoke_variable_name_ucs2_encode_decode() -> TestResult {
    use crate::variable::{decode_name, encode_name};
    let s = "BootOrder";
    let buf = encode_name(s);
    if buf.len() != (s.len() + 1) * 2 {
        return TestResult::Fail("UCS-2 length wrong");
    }
    if buf[0] != b'B' || buf[1] != 0 {
        return TestResult::Fail("first char wrong");
    }
    if buf[buf.len() - 2..] != [0, 0] {
        return TestResult::Fail("missing NUL terminator");
    }
    if decode_name(&buf) != s {
        return TestResult::Fail("decode round-trip");
    }
    TestResult::Pass
}
kernel_test_in!("efi/variable", smoke_variable_name_ucs2_encode_decode);

// ── Variable Attributes ──────────────────────────────────────────

fn smoke_variable_attribute_constants() -> TestResult {
    use crate::variable::attr;
    // SecureBoot variables are NV+RT+BS+AUTH (timed-based auth).
    let secure_db = attr::NON_VOLATILE
        | attr::BOOTSERVICE_ACCESS
        | attr::RUNTIME_ACCESS
        | attr::TIME_BASED_AUTHENTICATED_WRITE_ACCESS;
    if secure_db != 0x27 {
        return TestResult::Fail("SecureBoot db attribute set wrong");
    }
    TestResult::Pass
}
kernel_test_in!("efi/variable", smoke_variable_attribute_constants);

// ── EFI_SIGNATURE_LIST walker ────────────────────────────────────

fn smoke_signature_list_parses_two_entries() -> TestResult {
    use crate::variable::{parse_signature_list, EFI_CERT_SHA256_GUID};
    use alloc::vec::Vec;
    // Build a SignatureList with two SHA-256 entries.
    // SignatureType = SHA256
    // SignatureListSize = 28 + 0 + 2*(16+32) = 124
    // SignatureHeaderSize = 0
    // SignatureSize = 16+32 = 48
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(&EFI_CERT_SHA256_GUID.0);
    buf.extend_from_slice(&124u32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&48u32.to_le_bytes());
    // Entry 0: owner GUID + 32 bytes of payload (0xAA repeated)
    let owner0 = [0u8; 16];
    buf.extend_from_slice(&owner0);
    buf.extend_from_slice(&[0xAAu8; 32]);
    // Entry 1: owner GUID + 32 bytes of payload (0xBB repeated)
    let owner1 = [0xFFu8; 16];
    buf.extend_from_slice(&owner1);
    buf.extend_from_slice(&[0xBBu8; 32]);

    let (h, entries) = parse_signature_list(&buf).expect("parse");
    if h.entry_count() != 2 {
        return TestResult::Fail("entry count wrong");
    }
    if entries.len() != 2 {
        return TestResult::Fail("walked entry count wrong");
    }
    if entries[0].data.len() != 32 || entries[0].data[0] != 0xAA {
        return TestResult::Fail("entry 0 data wrong");
    }
    if entries[1].owner.0 != owner1 {
        return TestResult::Fail("entry 1 owner wrong");
    }
    TestResult::Pass
}
kernel_test_in!("efi/variable", smoke_signature_list_parses_two_entries);

// ── UEFI boot options (LoadOption + device path) ─────────────────

fn smoke_load_option_encode_decode_round_trip() -> TestResult {
    use crate::variable::{build_device_path, Guid, HdPartition, LoadOption, LOAD_OPTION_ACTIVE};
    use alloc::string::String;
    use alloc::vec::Vec;
    // Fixed inputs so the wire bytes are a golden vector.
    let part = HdPartition {
        number: 1,
        start_lba: 2048,
        size_blocks: 0x0010_0000,
        guid: Guid::new(
            0x1234_5678,
            0x9abc,
            0xdef0,
            [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88],
        ),
    };
    let path = build_device_path(&part, "\\EFI\\NARF\\narf.efi");
    if path.len() != 88 {
        return TestResult::Fail("device path length wrong");
    }
    let opt = LoadOption {
        attributes: LOAD_OPTION_ACTIVE,
        description: String::from("NARF"),
        file_path_list: path.clone(),
        optional_data: Vec::new(),
    };
    if opt.encoded_len() != 104 {
        return TestResult::Fail("encoded length wrong");
    }
    // Expected bytes, built field by field from the spec layout.
    let mut want: Vec<u8> = Vec::new();
    want.extend_from_slice(&1u32.to_le_bytes()); // Attributes
    want.extend_from_slice(&88u16.to_le_bytes()); // FilePathListLength
    want.extend_from_slice(b"N\0A\0R\0F\0\0\0"); // Description "NARF" + NUL
    want.extend_from_slice(&path);
    let got = opt.encode();
    if got != want {
        return TestResult::Fail("LoadOption wire bytes wrong");
    }
    let back = LoadOption::decode(&got).expect("decode");
    if back != opt {
        return TestResult::Fail("LoadOption round-trip mismatch");
    }
    // encode_into: exact buffer works, one byte short fails.
    let mut buf = [0u8; 104];
    match opt.encode_into(&mut buf) {
        Ok(104) if buf[..] == got[..] => {}
        _ => return TestResult::Fail("encode_into exact buffer wrong"),
    }
    let mut short = [0u8; 103];
    if opt.encode_into(&mut short).is_ok() {
        return TestResult::Fail("encode_into short buffer must fail");
    }
    // Trailing bytes after the FilePathList are optional data.
    let mut with_opt = opt.clone();
    with_opt.optional_data = [0xAA, 0xBB].to_vec();
    if with_opt.encoded_len() != 106 {
        return TestResult::Fail("optional-data length wrong");
    }
    let back = LoadOption::decode(&with_opt.encode()).expect("decode");
    if back.optional_data != [0xAA, 0xBB] {
        return TestResult::Fail("optional data lost");
    }
    TestResult::Pass
}
kernel_test_in!("efi/variable", smoke_load_option_encode_decode_round_trip);

fn smoke_load_option_rejects_malformed() -> TestResult {
    use crate::variable::{build_device_path, Guid, HdPartition, LoadOption, LoadOptionError};
    use alloc::string::String;
    use alloc::vec::Vec;
    if !matches!(LoadOption::decode(&[]), Err(LoadOptionError::Short)) {
        return TestResult::Fail("empty input must be Short");
    }
    if !matches!(LoadOption::decode(&[0u8; 7]), Err(LoadOptionError::Short)) {
        return TestResult::Fail("7-byte input must be Short");
    }
    // Description with no NUL terminator.
    let mut no_nul = Vec::new();
    no_nul.extend_from_slice(&1u32.to_le_bytes());
    no_nul.extend_from_slice(&4u16.to_le_bytes());
    no_nul.extend_from_slice(b"A\0A\0A\0A\0");
    if !matches!(
        LoadOption::decode(&no_nul),
        Err(LoadOptionError::DescriptionNotTerminated)
    ) {
        return TestResult::Fail("unterminated description must fail");
    }
    // FilePathListLength past the end of the buffer.
    let good = LoadOption {
        attributes: 1,
        description: String::from("X"),
        file_path_list: Vec::new(),
        optional_data: Vec::new(),
    };
    let mut too_long = good.encode();
    too_long[4..6].copy_from_slice(&0xFFFFu16.to_le_bytes());
    if !matches!(
        LoadOption::decode(&too_long),
        Err(LoadOptionError::BadFilePathListLength)
    ) {
        return TestResult::Fail("overlong FilePathListLength must fail");
    }
    // Device path with no end node.
    let part = HdPartition {
        number: 1,
        start_lba: 2048,
        size_blocks: 0x0010_0000,
        guid: Guid::new(0x1234_5678, 0x9abc, 0xdef0, [0u8; 8]),
    };
    let mut no_end = build_device_path(&part, "\\EFI\\NARF\\narf.efi");
    no_end.truncate(no_end.len() - 4);
    let mut raw = Vec::new();
    raw.extend_from_slice(&1u32.to_le_bytes());
    raw.extend_from_slice(&(no_end.len() as u16).to_le_bytes());
    raw.extend_from_slice(b"X\0\0\0");
    raw.extend_from_slice(&no_end);
    if !matches!(
        LoadOption::decode(&raw),
        Err(LoadOptionError::BadDevicePath)
    ) {
        return TestResult::Fail("device path without end node must fail");
    }
    // Odd-length BootOrder.
    use crate::variable::decode_boot_order;
    if decode_boot_order(&[1, 0, 2]).is_ok() {
        return TestResult::Fail("odd-length BootOrder must fail");
    }
    TestResult::Pass
}
kernel_test_in!("efi/variable", smoke_load_option_rejects_malformed);

fn smoke_device_path_builder_layout() -> TestResult {
    use crate::variable::{
        build_device_path, build_device_path_into, validate_device_path, Guid, HdPartition,
        LoadOptionError,
    };
    let guid = Guid::new(
        0x1234_5678,
        0x9abc,
        0xdef0,
        [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88],
    );
    let part = HdPartition {
        number: 1,
        start_lba: 2048,
        size_blocks: 0x0010_0000,
        guid,
    };
    let path = build_device_path(&part, "\\EFI\\NARF\\narf.efi");
    if path.len() != 88 {
        return TestResult::Fail("device path length wrong");
    }
    // HD node (42 bytes).
    if path[0..4] != [0x04, 0x01, 0x2A, 0x00] {
        return TestResult::Fail("HD node header wrong");
    }
    if path[4..8] != 1u32.to_le_bytes() {
        return TestResult::Fail("partition number wrong");
    }
    if path[8..16] != 2048u64.to_le_bytes() {
        return TestResult::Fail("partition start wrong");
    }
    if path[16..24] != 0x0010_0000u64.to_le_bytes() {
        return TestResult::Fail("partition size wrong");
    }
    if path[24..40] != guid.0 {
        return TestResult::Fail("partition GUID wrong");
    }
    if path[40] != 0x02 || path[41] != 0x02 {
        return TestResult::Fail("HD format/signature type wrong");
    }
    // FilePath node: type 4 / subtype 4, length 42, path + NUL.
    if path[42..46] != [0x04, 0x04, 0x2A, 0x00] {
        return TestResult::Fail("FilePath node header wrong");
    }
    if path[46..48] != [b'\\', 0] || path[48..50] != [b'E', 0] {
        return TestResult::Fail("FilePath text wrong");
    }
    // End node.
    if path[84..88] != [0x7f, 0xff, 0x04, 0x00] {
        return TestResult::Fail("end node wrong");
    }
    if !validate_device_path(&path) {
        return TestResult::Fail("built path must validate");
    }
    if validate_device_path(&path[..84]) {
        return TestResult::Fail("path without end node must not validate");
    }
    // No-alloc form matches, and a short buffer fails.
    let mut buf = [0u8; 88];
    match build_device_path_into(&part, "\\EFI\\NARF\\narf.efi", &mut buf) {
        Ok(88) if buf[..] == path[..] => {}
        _ => return TestResult::Fail("build_device_path_into mismatch"),
    }
    let mut short = [0u8; 87];
    if !matches!(
        build_device_path_into(&part, "\\EFI\\NARF\\narf.efi", &mut short),
        Err(LoadOptionError::TooSmall)
    ) {
        return TestResult::Fail("short builder buffer must fail");
    }
    TestResult::Pass
}
kernel_test_in!("efi/variable", smoke_device_path_builder_layout);

fn smoke_boot_order_codecs() -> TestResult {
    use crate::variable::{
        boot_variable_name, decode_boot_order, encode_boot_next, encode_boot_order,
        parse_boot_number,
    };
    if encode_boot_order(&[1, 0, 3]) != [1, 0, 0, 0, 3, 0] {
        return TestResult::Fail("BootOrder encoding wrong");
    }
    match decode_boot_order(&[1, 0, 0, 0, 3, 0]) {
        Ok(v) if v.as_slice() == [1, 0, 3] => {}
        _ => return TestResult::Fail("BootOrder decoding wrong"),
    }
    if encode_boot_next(5) != [5, 0] {
        return TestResult::Fail("BootNext encoding wrong");
    }
    if boot_variable_name(0x1a) != "Boot001A" || boot_variable_name(0) != "Boot0000" {
        return TestResult::Fail("Boot#### naming wrong");
    }
    if parse_boot_number("Boot001A") != Some(0x1a) {
        return TestResult::Fail("Boot#### parsing wrong");
    }
    for bad in [
        "BootOrder",
        "BootNext",
        "BootZZZZ",
        "Boot001",
        "Boot00010",
        "boot0001",
    ] {
        if parse_boot_number(bad).is_some() {
            return TestResult::Fail("non-Boot#### name must not parse");
        }
    }
    TestResult::Pass
}
kernel_test_in!("efi/variable", smoke_boot_order_codecs);

// ── CRC-32/IEEE for table-header verification ────────────────────

fn smoke_crc32_known_vector() -> TestResult {
    use crate::system_table::crc32_ieee;
    // Standard ASCII test vector: "123456789" → CRC32 = 0xCBF43926.
    if crc32_ieee(b"123456789") != 0xCBF4_3926 {
        return TestResult::Fail("CRC32(\"123456789\") wrong");
    }
    if crc32_ieee(b"") != 0 {
        return TestResult::Fail("CRC32(\"\") must be 0");
    }
    TestResult::Pass
}
kernel_test_in!("efi/system-table", smoke_crc32_known_vector);

fn smoke_table_header_verifies_signature_and_checksum() -> TestResult {
    use crate::system_table::{crc32_ieee, signature, TableHeader, TableHeaderError};
    // Build a synthetic 24-byte header. Compute CRC32 over the
    // 24 bytes with the CRC field zeroed, store it back in.
    let mut buf = [0u8; 24];
    buf[0..8].copy_from_slice(&signature::SYSTEM_TABLE.to_le_bytes());
    buf[8..12].copy_from_slice(&((2u32 << 16) | 100).to_le_bytes()); // 2.10
    buf[12..16].copy_from_slice(&24u32.to_le_bytes()); // header size
    let mut tmp = buf;
    for val in tmp[16..20].iter_mut() {
        *val = 0;
    }
    let crc = crc32_ieee(&tmp);
    buf[16..20].copy_from_slice(&crc.to_le_bytes());
    let h = TableHeader::decode(&buf).expect("decode");
    h.verify(signature::SYSTEM_TABLE, &buf).expect("verify");
    if h.major_revision() != 2 || h.minor_revision() != 100 {
        return TestResult::Fail("revision decode");
    }
    // Tamper a byte to confirm the check fails.
    let mut bad = buf;
    bad[0] ^= 0x10;
    let h2 = TableHeader::decode(&bad).expect("decode");
    match h2.verify(signature::SYSTEM_TABLE, &bad) {
        Err(TableHeaderError::BadSignature) => TestResult::Pass,
        _ => TestResult::Fail("tampered signature must fail"),
    }
}
kernel_test_in!(
    "efi/system-table",
    smoke_table_header_verifies_signature_and_checksum
);

/// The table signatures equal the UEFI 2.10 §4 / EDK2 `UefiSpec.h`
/// values, checked against the spec's hex literals AND the raw
/// firmware bytes. The runtime-services constant once read
/// "RMTNSERV", and every fake table in this crate was built from
/// that same constant, so no test noticed that real firmware
/// (AMI 2.11 on a B650I AORUS ULTRA) never validated.
fn smoke_table_signatures_match_uefi_spec() -> TestResult {
    use crate::system_table::signature;
    // EFI_SYSTEM_TABLE_SIGNATURE / EFI_BOOT_SERVICES_SIGNATURE /
    // EFI_RUNTIME_SERVICES_SIGNATURE, UEFI 2.10 §4.3–§4.5.
    if signature::SYSTEM_TABLE != 0x5453_5953_2049_4249 {
        return TestResult::Fail("EFI_SYSTEM_TABLE_SIGNATURE != 0x5453595320494249");
    }
    if signature::BOOT_SERVICES != 0x5652_4553_544F_4F42 {
        return TestResult::Fail("EFI_BOOT_SERVICES_SIGNATURE != 0x56524553544F4F42");
    }
    if signature::RUNTIME_SERVICES != 0x5652_4553_544E_5552 {
        return TestResult::Fail("EFI_RUNTIME_SERVICES_SIGNATURE != 0x56524553544E5552");
    }
    // What firmware actually stores at offset 0 of the table.
    let firmware_bytes: [u8; 8] = [0x52, 0x55, 0x4E, 0x54, 0x53, 0x45, 0x52, 0x56];
    if signature::RUNTIME_SERVICES.to_le_bytes() != firmware_bytes {
        return TestResult::Fail("runtime signature bytes are not \"RUNTSERV\"");
    }
    TestResult::Pass
}
kernel_test_in!("efi/system-table", smoke_table_signatures_match_uefi_spec);

// ── deep efi/time + efi/reset coverage ────────────────────────────

fn smoke_efi_time_decode_rejects_short_buffer() -> TestResult {
    use crate::time::{EfiTime, TimeError};
    if EfiTime::decode(&[0u8; 15]) != Err(TimeError::Short) {
        return TestResult::Fail("< 16 bytes didn't surface Short");
    }
    TestResult::Pass
}
kernel_test_in!("efi/time", smoke_efi_time_decode_rejects_short_buffer);

fn smoke_efi_time_rejects_year_outside_range() -> TestResult {
    use crate::time::{EfiTime, TimeError};
    let bad = EfiTime {
        year: 1800,
        month: 1,
        day: 1,
        ..EfiTime::default()
    };
    if EfiTime::decode(&bad.encode()) != Err(TimeError::OutOfRange) {
        return TestResult::Fail("year=1800 accepted");
    }
    let bad = EfiTime {
        year: 10_000,
        month: 1,
        day: 1,
        ..EfiTime::default()
    };
    if EfiTime::decode(&bad.encode()) != Err(TimeError::OutOfRange) {
        return TestResult::Fail("year=10000 accepted");
    }
    TestResult::Pass
}
kernel_test_in!("efi/time", smoke_efi_time_rejects_year_outside_range);

fn smoke_efi_time_rejects_month_day_hour_minute() -> TestResult {
    use crate::time::{EfiTime, TimeError};
    let base = EfiTime {
        year: 2025,
        month: 1,
        day: 1,
        ..EfiTime::default()
    };
    let bad = EfiTime { month: 0, ..base };
    if EfiTime::decode(&bad.encode()) != Err(TimeError::OutOfRange) {
        return TestResult::Fail("month=0 accepted");
    }
    let bad = EfiTime { month: 13, ..base };
    if EfiTime::decode(&bad.encode()) != Err(TimeError::OutOfRange) {
        return TestResult::Fail("month=13 accepted");
    }
    let bad = EfiTime { day: 0, ..base };
    if EfiTime::decode(&bad.encode()) != Err(TimeError::OutOfRange) {
        return TestResult::Fail("day=0 accepted");
    }
    let bad = EfiTime { day: 32, ..base };
    if EfiTime::decode(&bad.encode()) != Err(TimeError::OutOfRange) {
        return TestResult::Fail("day=32 accepted");
    }
    let bad = EfiTime { hour: 24, ..base };
    if EfiTime::decode(&bad.encode()) != Err(TimeError::OutOfRange) {
        return TestResult::Fail("hour=24 accepted");
    }
    let bad = EfiTime { minute: 60, ..base };
    if EfiTime::decode(&bad.encode()) != Err(TimeError::OutOfRange) {
        return TestResult::Fail("minute=60 accepted");
    }
    let bad = EfiTime { second: 60, ..base };
    if EfiTime::decode(&bad.encode()) != Err(TimeError::OutOfRange) {
        return TestResult::Fail("second=60 accepted");
    }
    let bad = EfiTime {
        nanosecond: 1_000_000_000,
        ..base
    };
    if EfiTime::decode(&bad.encode()) != Err(TimeError::OutOfRange) {
        return TestResult::Fail("nanosecond=10^9 accepted");
    }
    TestResult::Pass
}
kernel_test_in!("efi/time", smoke_efi_time_rejects_month_day_hour_minute);

fn smoke_efi_time_unspecified_timezone_sentinel() -> TestResult {
    use crate::time::EFI_UNSPECIFIED_TIMEZONE;
    if EFI_UNSPECIFIED_TIMEZONE != 0x07FF {
        return TestResult::Fail("EFI_UNSPECIFIED_TIMEZONE drifted from 0x07FF");
    }
    TestResult::Pass
}
kernel_test_in!("efi/time", smoke_efi_time_unspecified_timezone_sentinel);

fn smoke_efi_time_capabilities_decode() -> TestResult {
    use crate::time::{EfiTimeCapabilities, TimeError};
    let mut buf = [0u8; 12];
    buf[0..4].copy_from_slice(&1000u32.to_le_bytes());
    buf[4..8].copy_from_slice(&50_000u32.to_le_bytes());
    buf[8] = 1;
    let caps = EfiTimeCapabilities::decode(&buf).expect("decode");
    if caps.resolution != 1000 || caps.accuracy != 50_000 || !caps.sets_to_zero {
        return TestResult::Fail("EfiTimeCapabilities field decode wrong");
    }
    if EfiTimeCapabilities::decode(&[0u8; 11]) != Err(TimeError::Short) {
        return TestResult::Fail("< 12 bytes didn't surface Short");
    }
    TestResult::Pass
}
kernel_test_in!("efi/time", smoke_efi_time_capabilities_decode);

fn smoke_efi_reset_type_variants_distinct() -> TestResult {
    use crate::reset::EfiResetType;
    let all = [
        EfiResetType::Cold,
        EfiResetType::Warm,
        EfiResetType::Shutdown,
        EfiResetType::PlatformSpecific,
    ];
    for (i, a) in all.iter().enumerate() {
        for (j, b) in all.iter().enumerate() {
            if i != j && a == b {
                return TestResult::Fail("EfiResetType variants collapsed");
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!("efi/reset", smoke_efi_reset_type_variants_distinct);

// ── TCG2 event log ──────────────────────────────────────────────
//
// Fixtures are built byte-by-byte from the spec layouts (TCG EFI
// Protocol Spec + PC Client §9–§10), never by calling the decoder
// under test — a fixture and its decoder must not be able to agree
// on a wrong constant.

fn tcg2_push_u16(v: &mut alloc::vec::Vec<u8>, x: u16) {
    v.extend_from_slice(&x.to_le_bytes());
}
fn tcg2_push_u32(v: &mut alloc::vec::Vec<u8>, x: u32) {
    v.extend_from_slice(&x.to_le_bytes());
}
fn tcg2_push_u64(v: &mut alloc::vec::Vec<u8>, x: u64) {
    v.extend_from_slice(&x.to_le_bytes());
}

/// `TCG_EfiSpecIdEventStruct` body, per the spec layout:
/// signature[16], platformClass u32, minor/major/errata/uintnSize
/// u8s, numberOfAlgorithms u32, {algId u16, digestSize u16} pairs,
/// vendorInfoSize u8 (0 here, no vendor info).
fn tcg2_spec_id_body(algs: &[(u16, u16)]) -> alloc::vec::Vec<u8> {
    let mut v = alloc::vec::Vec::new();
    // The signature is 16 bytes: the 15 ASCII bytes plus the NUL
    // terminator the TCG spec counts in TCG_SPECID_SIG. A 15-byte
    // signature shifts every later field one byte early and the
    // parser rejects the log (TooManyAlgorithms at the nAlgs field).
    v.extend_from_slice(b"Spec ID Event03\0");
    tcg2_push_u32(&mut v, 0); // platformClass: CLIENT
    v.push(0); // specVersionMinor
    v.push(2); // specVersionMajor
    v.push(2); // specErrata
    v.push(2); // uintnSize
    tcg2_push_u32(&mut v, algs.len() as u32);
    for &(alg, size) in algs {
        tcg2_push_u16(&mut v, alg);
        tcg2_push_u16(&mut v, size);
    }
    v.push(0); // vendorInfoSize
    v
}

/// The Spec ID event as the log's first record: a legacy
/// `TCG_PCR_EVENT` (pcrIndex, eventType `EV_NO_ACTION`, 20 zero
/// digest bytes, eventSize, event).
fn tcg2_spec_id_record(algs: &[(u16, u16)]) -> alloc::vec::Vec<u8> {
    let body = tcg2_spec_id_body(algs);
    let mut v = alloc::vec::Vec::new();
    tcg2_push_u32(&mut v, 0); // pcrIndex
    tcg2_push_u32(&mut v, 0x0000_0003); // EV_NO_ACTION
    v.extend_from_slice(&[0u8; 20]); // digest (zero)
    tcg2_push_u32(&mut v, body.len() as u32);
    v.extend_from_slice(&body);
    v
}

/// One `TCG_PCR_EVENT2` record: pcrIndex, eventType, digestCount,
/// (algId, digest) pairs, eventSize, event.
fn tcg2_event2_record(
    pcr: u32,
    event_type: u32,
    digests: &[(u16, &[u8])],
    event: &[u8],
) -> alloc::vec::Vec<u8> {
    let mut v = alloc::vec::Vec::new();
    tcg2_push_u32(&mut v, pcr);
    tcg2_push_u32(&mut v, event_type);
    tcg2_push_u32(&mut v, digests.len() as u32);
    for &(alg, digest) in digests {
        tcg2_push_u16(&mut v, alg);
        v.extend_from_slice(digest);
    }
    tcg2_push_u32(&mut v, event.len() as u32);
    v.extend_from_slice(event);
    v
}

fn smoke_tcg2_guid_byte_order() -> TestResult {
    use crate::tcg2::{EFI_TCG2_FINAL_EVENTS_TABLE_GUID, LINUX_EFI_TPM_EVENT_LOG_GUID};
    // EFI_GUID wire order: data1/data2/data3 little-endian, then
    // the 8 tail bytes verbatim. This pins the order the
    // configuration-table walk compares against — a swapped field
    // silently finds no table.
    if EFI_TCG2_FINAL_EVENTS_TABLE_GUID.0
        != [
            0x96, 0xd0, 0x2e, 0x1e, 0xe2, 0x30, 0x54, 0x42, 0xbd, 0x89, 0x86, 0x3b, 0xbe, 0xf8,
            0x23, 0x25,
        ]
    {
        return TestResult::Fail("final-events GUID bytes wrong");
    }
    if LINUX_EFI_TPM_EVENT_LOG_GUID.0
        != [
            0xb0, 0x9c, 0x79, 0xb7, 0xa2, 0xec, 0x43, 0x49, 0x96, 0x67, 0x1f, 0xae, 0x07, 0xb7,
            0x47, 0xfa,
        ]
    {
        return TestResult::Fail("Linux event-log GUID bytes wrong");
    }
    TestResult::Pass
}
kernel_test_in!("efi/tcg2", smoke_tcg2_guid_byte_order);

fn smoke_tcg2_table_headers_decode() -> TestResult {
    use crate::tcg2::{decode_final_events_table_header, decode_linux_tpm_event_log_header};
    let mut fin = alloc::vec::Vec::new();
    tcg2_push_u64(&mut fin, 1); // Version
    tcg2_push_u64(&mut fin, 3); // NumberOfEvents
    match decode_final_events_table_header(&fin) {
        Some(h) if h.version == 1 && h.number_of_events == 3 => {}
        _ => return TestResult::Fail("final-events header decode wrong"),
    }
    let mut bad = fin.clone();
    bad[0] = 2; // Version 2: not understood
    if decode_final_events_table_header(&bad).is_some() {
        return TestResult::Fail("final-events version 2 accepted");
    }
    if decode_final_events_table_header(&fin[..15]).is_some() {
        return TestResult::Fail("short final-events header accepted");
    }
    let mut log = alloc::vec::Vec::new();
    tcg2_push_u32(&mut log, 0x1234); // size
    tcg2_push_u32(&mut log, 0x40); // final_events_preboot_size
    log.push(2); // version = TCG2
    match decode_linux_tpm_event_log_header(&log) {
        Some(h) if h.size == 0x1234 && h.final_events_preboot_size == 0x40 && h.version == 2 => {}
        _ => return TestResult::Fail("Linux event-log header decode wrong"),
    }
    let mut sha1_only = log.clone();
    sha1_only[8] = 1; // version = TCG_1_2: no SHA-256 bank
    if decode_linux_tpm_event_log_header(&sha1_only).is_some() {
        return TestResult::Fail("SHA-1-only event-log header accepted");
    }
    TestResult::Pass
}
kernel_test_in!("efi/tcg2", smoke_tcg2_table_headers_decode);

fn smoke_tcg2_log_parses_spec_stream() -> TestResult {
    use crate::tcg2::{parse_tcg2_log, SPEC_ID_SIGNATURE};
    let algs = [(0x0004u16, 20u16), (0x000Bu16, 32u16)];
    let mut log = tcg2_spec_id_record(&algs);
    // EV_S_CRTM_VERSION (0x8) into PCR 0, SHA-1 + SHA-256 digests.
    log.extend_from_slice(&tcg2_event2_record(
        0,
        0x0000_0008,
        &[(0x0004, &[0x11u8; 20]), (0x000B, &[0x22u8; 32])],
        b"v1.0",
    ));
    // EV_SEPARATOR (0x4) into PCR 0.
    log.extend_from_slice(&tcg2_event2_record(
        0,
        0x0000_0004,
        &[(0x0004, &[0x33u8; 20]), (0x000B, &[0x44u8; 32])],
        &[4, 0, 0, 0],
    ));
    // EV_NO_ACTION into PCR 7, zero digests.
    log.extend_from_slice(&tcg2_event2_record(
        7,
        0x0000_0003,
        &[(0x0004, &[0u8; 20]), (0x000B, &[0u8; 32])],
        b"note",
    ));
    let (info, events) = match parse_tcg2_log(&log) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("valid TCG2 log rejected"),
    };
    if info.number_of_algorithms != 2 || !info.has_sha256 {
        return TestResult::Fail("Spec ID info wrong");
    }
    if events.len() != 4 {
        return TestResult::Fail("expected Spec ID + 3 records");
    }
    // Record 0 is the Spec ID event itself: never extended.
    if events[0].event_type != 0x0000_0003 || events[0].sha256_digest.is_some() {
        return TestResult::Fail("Spec ID record misparsed");
    }
    if &events[0].event[0..16] != SPEC_ID_SIGNATURE {
        return TestResult::Fail("Spec ID signature not carried");
    }
    if events[1].sha256_digest != Some([0x22u8; 32]) || events[1].event != b"v1.0" {
        return TestResult::Fail("first EVENT2 record misparsed");
    }
    if events[2].event_type != 0x0000_0004 || events[2].sha256_digest != Some([0x44u8; 32]) {
        return TestResult::Fail("separator record misparsed");
    }
    if events[3].pcr != 7 || events[3].sha256_digest != Some([0u8; 32]) {
        return TestResult::Fail("NO_ACTION record misparsed");
    }
    // A zero-padded tail ends the log cleanly (Linux rule).
    let mut padded = log.clone();
    padded.extend_from_slice(&[0u8; 24]);
    match parse_tcg2_log(&padded) {
        Ok((_, evs)) if evs.len() == 4 => TestResult::Pass,
        _ => TestResult::Fail("zero-padded tail rejected"),
    }
}
kernel_test_in!("efi/tcg2", smoke_tcg2_log_parses_spec_stream);

fn smoke_tcg2_log_rejects_malformed() -> TestResult {
    use crate::tcg2::{parse_tcg2_log, Tcg2LogError};
    let algs = [(0x0004u16, 20u16), (0x000Bu16, 32u16)];
    let good = tcg2_spec_id_record(&algs);
    let rec = tcg2_event2_record(
        0,
        0x0000_0008,
        &[(0x0004, &[0x11u8; 20]), (0x000B, &[0x22u8; 32])],
        b"v1.0",
    );
    // Bad Spec ID signature.
    let mut bad_sig = good.clone();
    bad_sig[32] = b'X';
    if parse_tcg2_log(&bad_sig) != Err(Tcg2LogError::BadSpecIdSignature) {
        return TestResult::Fail("bad Spec ID signature accepted");
    }
    // SHA-1-only algorithm list: no SHA-256 bank to replay.
    let sha1_only = tcg2_spec_id_record(&[(0x0004u16, 20u16)]);
    if parse_tcg2_log(&sha1_only) != Err(Tcg2LogError::NoSha256Bank) {
        return TestResult::Fail("SHA-1-only log accepted");
    }
    // Digest count (1) != numberOfAlgorithms (2), on a copy: the
    // truncation case below needs the well-formed record.
    let mut log = good.clone();
    let mut bad_count = rec.clone();
    bad_count[8..12].copy_from_slice(&1u32.to_le_bytes());
    log.extend_from_slice(&bad_count);
    if parse_tcg2_log(&log) != Err(Tcg2LogError::BadDigestCount) {
        return TestResult::Fail("digest-count mismatch accepted");
    }
    // Truncated tail.
    let mut truncated = good.clone();
    truncated.extend_from_slice(&rec[..rec.len() - 3]);
    if parse_tcg2_log(&truncated) != Err(Tcg2LogError::Short) {
        return TestResult::Fail("truncated record accepted");
    }
    // PCR out of range.
    let mut bad_pcr = good.clone();
    bad_pcr.extend_from_slice(&tcg2_event2_record(
        24,
        0x0000_0008,
        &[(0x0004, &[0x11u8; 20]), (0x000B, &[0x22u8; 32])],
        b"x",
    ));
    if parse_tcg2_log(&bad_pcr) != Err(Tcg2LogError::BadPcrIndex) {
        return TestResult::Fail("PCR 24 accepted");
    }
    TestResult::Pass
}
kernel_test_in!("efi/tcg2", smoke_tcg2_log_rejects_malformed);

fn smoke_tcg2_final_events_parse() -> TestResult {
    use crate::tcg2::{parse_final_events, Tcg2LogError};
    let first = tcg2_event2_record(
        5,
        0x8000_0007, // EV_EFI_ACTION
        &[(0x0004, &[0x55u8; 20]), (0x000B, &[0x66u8; 32])],
        b"Exit Boot Services Invocation",
    );
    let second = tcg2_event2_record(
        5,
        0x8000_0007,
        &[(0x0004, &[0x77u8; 20]), (0x000B, &[0x88u8; 32])],
        b"Exit Boot Services Returned with Success",
    );
    let mut body = alloc::vec::Vec::new();
    body.extend_from_slice(&first);
    body.extend_from_slice(&second);
    // Exact count, Spec ID count known from the main log.
    match parse_final_events(&body, 2, Some(2), 0) {
        Ok(evs) if evs.len() == 2 && evs[0].sha256_digest == Some([0x66u8; 32]) => {}
        _ => return TestResult::Fail("final-events parse wrong"),
    }
    // Without the main log's Spec ID anchor, single-bank records
    // still parse.
    let single = tcg2_event2_record(5, 0x8000_0007, &[(0x000B, &[0x99u8; 32])], b"x");
    match parse_final_events(&single, 1, None, 0) {
        Ok(evs) if evs.len() == 1 => {}
        _ => return TestResult::Fail("anchorless final-events parse wrong"),
    }
    // `final_events_preboot_size`: the first record is already in
    // the main log and must be skipped, never replayed twice.
    match parse_final_events(&body, 2, Some(2), first.len()) {
        Ok(evs) if evs.len() == 1 && evs[0].sha256_digest == Some([0x88u8; 32]) => {}
        _ => return TestResult::Fail("preboot dedup skip wrong"),
    }
    // A prefix that lands mid-record is corrupt, not a skip.
    if parse_final_events(&body, 2, Some(2), 5) != Err(Tcg2LogError::BadPrebootSize) {
        return TestResult::Fail("mid-record preboot skip accepted");
    }
    // A prefix longer than the table overruns it.
    if parse_final_events(&body, 2, Some(2), body.len() + 1) != Err(Tcg2LogError::BadPrebootSize) {
        return TestResult::Fail("overrunning preboot skip accepted");
    }
    // Fewer records than NumberOfEvents.
    if parse_final_events(&body, 3, Some(2), 0) != Err(Tcg2LogError::Short) {
        return TestResult::Fail("short final table accepted");
    }
    // Digest count disagrees with the anchor.
    if parse_final_events(&body, 2, Some(1), 0) != Err(Tcg2LogError::BadDigestCount) {
        return TestResult::Fail("final-events digest-count mismatch accepted");
    }
    // A non-NO_ACTION record without a SHA-256 digest cannot replay.
    let no_sha256 = tcg2_event2_record(5, 0x8000_0007, &[(0x0004, &[0x11u8; 20])], b"x");
    if parse_final_events(&no_sha256, 1, None, 0) != Err(Tcg2LogError::NoSha256Bank) {
        return TestResult::Fail("SHA-256-less final event accepted");
    }
    TestResult::Pass
}
kernel_test_in!("efi/tcg2", smoke_tcg2_final_events_parse);

fn smoke_tcg2_event_size_checks_log_header() -> TestResult {
    use crate::tcg2::{calc_tpm2_event_size, SpecIdDigestSizes};
    // `__calc_tpm2_event_size` sizes a record only against a real log
    // header: PCR 0, EV_NO_ACTION, a zero SHA-1 digest, then the Spec
    // ID event.
    let algs = [(0x0004u16, 20u16), (0x000Bu16, 32u16)];
    let head = tcg2_spec_id_record(&algs);
    let rec = tcg2_event2_record(
        7,
        0x8000_0001,
        &[(0x0004, &[0x11u8; 20]), (0x000B, &[0x22u8; 32])],
        b"SecureBoot",
    );
    let read = |at: u64, buf: &mut [u8]| match rec.get(at as usize..at as usize + buf.len()) {
        Some(src) => {
            buf.copy_from_slice(src);
            true
        }
        None => false,
    };
    let Some(sizes) = SpecIdDigestSizes::from_log_head(&head) else {
        return TestResult::Fail("a log header with a Spec ID event sizes records");
    };
    if calc_tpm2_event_size(&sizes, 0, &read) != Some(rec.len() as u64) {
        return TestResult::Fail("the record is sized through its event");
    }
    for (at, value, why) in [
        (0usize, 1u8, "a header on PCR 1 is not a log header"),
        (4, 4, "an EV_SEPARATOR header is not a log header"),
        (8, 0xff, "a non-zero header digest is not a log header"),
        (32, b'X', "the Spec ID signature is checked"),
    ] {
        let mut bad = head.clone();
        bad[at] = value;
        if SpecIdDigestSizes::from_log_head(&bad).is_some() {
            return TestResult::Fail(why);
        }
    }
    TestResult::Pass
}
kernel_test_in!("efi/tcg2", smoke_tcg2_event_size_checks_log_header);
