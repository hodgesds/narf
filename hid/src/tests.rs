// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smoke tests for narf-hid.

#![cfg(any(test, feature = "kernel-test"))]

extern crate alloc;

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::descriptor::{parse, FieldFlags, FieldKind};
use crate::ptp::{build_mode_feature_report, decode_input, detect, mode};
use crate::report::{array_active_usages, extract, pack};
use crate::usage::{digitizer, generic_desktop, keyboard};

// ── Item-format walker basics ─────────────────────────────────────

fn smoke_hid_descriptor_truncated_blob_rejected() -> TestResult {
    // Prefix says size=2 (bSize=2 → 2 data bytes) but only 1 byte
    // follows.
    let blob = [0x06, 0x01];
    match parse(&blob) {
        Err(crate::DescriptorError::Truncated) => TestResult::Pass,
        _ => TestResult::Fail("truncated short item must be rejected"),
    }
}
kernel_test_in!("hid", smoke_hid_descriptor_truncated_blob_rejected);

fn smoke_hid_descriptor_unbalanced_end_collection_rejected() -> TestResult {
    // Single End-Collection (0xC0) with no preceding Collection.
    let blob = [0xC0];
    match parse(&blob) {
        Err(crate::DescriptorError::UnbalancedEndCollection) => TestResult::Pass,
        _ => TestResult::Fail("orphan End-Collection must be rejected"),
    }
}
kernel_test_in!(
    "hid",
    smoke_hid_descriptor_unbalanced_end_collection_rejected
);

/// `hid_parser_global` and `hid_add_field` (`hid-core.c`): elements of up to
/// 256 bits, up to `HID_MAX_USAGES` of them, and reports of up to
/// `HID_MAX_BUFFER_SIZE` bytes with their id. A descriptor over any of them is
/// refused as a whole.
fn smoke_hid_descriptor_size_limits() -> TestResult {
    use crate::descriptor::MAX_REPORT_BYTES;
    use crate::DescriptorError;

    /// Report 1: `items` feature items of `count` elements of `size` bits.
    fn feature(size: u32, count: u32, items: usize) -> alloc::vec::Vec<u8> {
        let mut blob = alloc::vec![0x85, 0x01, 0x77];
        blob.extend_from_slice(&size.to_le_bytes());
        blob.push(0x97);
        blob.extend_from_slice(&count.to_le_bytes());
        for _ in 0..items {
            blob.extend_from_slice(&[0xB1, 0x02]);
        }
        blob
    }
    for (size, count, items, bytes) in [
        (8, 256, 1, 256),
        (256, 1, 1, 32),
        (1, 12288, 1, 1536),
        (8, 5461, 3, MAX_REPORT_BYTES),
        // Nothing that has a size.
        (0, 12288, 1, 0),
    ] {
        let Ok(parsed) = parse(&feature(size, count, items)) else {
            return TestResult::Fail("a report within the limits was refused");
        };
        if parsed.report_body_bits(1, FieldKind::Feature).div_ceil(8) != bytes {
            return TestResult::Fail("wrong length of a report within the limits");
        }
    }
    for (size, count, items) in [
        (257, 1, 1),
        (u32::MAX, 1, 1),
        (1, 12289, 1),
        (1, u32::MAX, 1),
        (256, 12288, 1),
        (8, 5461, 4),
        (256, 64, 8),
        // Refused where it is declared, whether or not a report uses it.
        (257, 0, 0),
        (0, 12289, 0),
    ] {
        if parse(&feature(size, count, items)) != Err(DescriptorError::ReportTooLarge) {
            return TestResult::Fail("a report over the limits was taken");
        }
    }
    // Reports count separately, by id and by kind.
    let mut blob = feature(8, 5461, 3);
    blob.extend_from_slice(&[0x81, 0x02, 0x85, 0x02, 0xB1, 0x02]);
    if parse(&blob).is_err() {
        return TestResult::Fail("two reports were counted as one");
    }
    TestResult::Pass
}
kernel_test_in!("hid", smoke_hid_descriptor_size_limits);

/// A field that says it holds more than the report carries is a short report,
/// whatever its count.
fn smoke_hid_extract_checks_length_first() -> TestResult {
    use crate::ReportError;

    let blob = [0x75, 0x08, 0x95, 0x04, 0x81, 0x02];
    let mut field = parse(&blob).expect("parse").fields.remove(0);
    if extract(&field, &[1, 2, 3, 4]) != Ok(alloc::vec![1, 2, 3, 4]) {
        return TestResult::Fail("a field that fits was not read");
    }
    if extract(&field, &[1, 2, 3]) != Err(ReportError::Short) {
        return TestResult::Fail("a short report was taken");
    }
    field.report_count = u32::MAX;
    if extract(&field, &[0; 64]) != Err(ReportError::Short) {
        return TestResult::Fail("a field longer than the report was taken");
    }
    field.report_count = 0;
    if extract(&field, &[]) != Ok(alloc::vec::Vec::new()) {
        return TestResult::Fail("an empty field was refused");
    }
    TestResult::Pass
}
kernel_test_in!("hid", smoke_hid_extract_checks_length_first);

/// What `hid_open_report` refuses besides sizes, each beside the descriptor
/// that differs from it in the one item and is taken.
fn smoke_hid_descriptor_refusals() -> TestResult {
    use crate::DescriptorError::{
        InvalidLogicalRange, InvalidReportId, LongItem, PushPopUnderflow, PushTooDeep, Truncated,
        UnbalancedDelimiter, UnclosedCollection, UnknownGlobalItem,
    };
    let cases: &[(&[u8], crate::DescriptorError, &'static str)] = &[
        (&[], Truncated, "an empty descriptor is refused"),
        (
            &[0xFE, 0x02, 0x55, 0x11, 0x22, 0x05, 0x01],
            LongItem,
            "a long item is refused",
        ),
        (&[0xF4], LongItem, "tag 15 of any type is a long item"),
        (&[0x85, 0x00], InvalidReportId, "Report ID 0 is refused"),
        (
            &[0x86, 0x00, 0x01],
            InvalidReportId,
            "Report ID 256 is refused",
        ),
        (
            &[0x05, 0x01, 0x09, 0x02, 0xA1, 0x01],
            UnclosedCollection,
            "an open collection at the end is refused",
        ),
        (
            &[0x15, 0x05, 0x25, 0x04, 0x75, 0x08, 0x95, 0x01, 0x81, 0x02],
            InvalidLogicalRange,
            "a maximum below the minimum is refused",
        ),
        (
            &[0x15, 0xFF, 0x25, 0xFE, 0x75, 0x08, 0x95, 0x01, 0x81, 0x02],
            InvalidLogicalRange,
            "a signed maximum below the minimum is refused",
        ),
        (
            &[0xA9, 0x01, 0xA9, 0x01],
            UnbalancedDelimiter,
            "a delimited set within another is refused",
        ),
        (
            &[0xA9, 0x00],
            UnbalancedDelimiter,
            "a set closed that was not open is refused",
        ),
        (
            &[0xA9, 0x01],
            UnbalancedDelimiter,
            "a set open at the end is refused",
        ),
        (&[0xC4], UnknownGlobalItem, "Global tag 12 is refused"),
        (&[0xB4], PushPopUnderflow, "Pop alone is refused"),
        (
            &[0xA4, 0xA4, 0xA4, 0xA4, 0xA4],
            PushTooDeep,
            "a fifth Push is refused",
        ),
    ];
    for &(blob, error, why) in cases {
        if parse(blob) != Err(error) {
            return TestResult::Fail(why);
        }
    }
    let taken: &[(&[u8], &'static str)] = &[
        (&[0x85, 0xFF], "Report ID 255 is taken"),
        (&[0xA4, 0xA4, 0xA4, 0xA4], "four Push items are taken"),
        (&[0x0C], "an item of the reserved type is skipped"),
        (&[0xD0], "a Main item nobody knows is skipped"),
        (
            &[0x15, 0x00, 0x25, 0xFF, 0x75, 0x08, 0x95, 0x01, 0x81, 0x02],
            "a maximum of 0xFF after a minimum of 0 is 255",
        ),
    ];
    for &(blob, why) in taken {
        if parse(blob).is_err() {
            return TestResult::Fail(why);
        }
    }
    // Deeper than any device goes, and closed again.
    let mut deep = [0xA1, 0x02].repeat(40);
    deep.extend_from_slice(&[0xC0; 40]);
    if parse(&deep).is_err() {
        return TestResult::Fail("40 nested collections are taken");
    }
    TestResult::Pass
}
kernel_test_in!("hid", smoke_hid_descriptor_refusals);

/// `hid_parser_local` and `hid_lookup_collection`: the first delimited set of
/// usages counts, a range stops at `HID_MAX_USAGES`, and a field knows the
/// innermost collection of each kind.
fn smoke_hid_descriptor_usages_and_collections() -> TestResult {
    let blob: &[u8] = &[
        0x05, 0x0D, // Digitizer
        0x09, 0x04, 0xA1, 0x01, // Touch Screen, Application
        0x09, 0x22, 0xA1, 0x02, // Finger, Logical
        0x09, 0x20, 0xA1, 0x00, // Stylus, Physical
        0x75, 0x08, 0x95, 0x02, // two bytes
        0xA9, 0x01, 0x09, 0x30, 0xA9, 0x00, // {Tip Pressure}
        0xA9, 0x01, 0x09, 0x31, 0xA9, 0x00, // {Barrel Pressure}
        0x81, 0x02, //
        0x19, 0x01, 0x2A, 0xFF, 0x7F, // Usage 1 to 0x7FFF
        0x81, 0x02, 0xC0, 0xC0, 0xC0,
    ];
    let Ok(parsed) = parse(blob) else {
        return TestResult::Fail("the descriptor must parse");
    };
    let [delimited, range] = &parsed.fields[..] else {
        return TestResult::Fail("two input items make two fields");
    };
    let linux = &delimited.as_linux;
    if linux.usage_ranges != [(0x0D, 0x30, 0x30)] {
        return TestResult::Fail("only the first delimited set of usages counts");
    }
    if (linux.application, linux.logical, linux.physical)
        != ((0x0D, 0x04), (0x0D, 0x22), (0x0D, 0x20))
    {
        return TestResult::Fail("collections are looked up by their kind");
    }
    if range.as_linux.usage_ranges != [(0x0D, 1, 12288)] {
        return TestResult::Fail("a range of usages stops at HID_MAX_USAGES");
    }
    if parsed.max_report_len(FieldKind::Input) != 4 {
        return TestResult::Fail("the input report is four bytes long and has no id");
    }
    TestResult::Pass
}
kernel_test_in!("hid", smoke_hid_descriptor_usages_and_collections);

/// `HID_MAX_FIELDS`: the 257th field of a report only takes its place in it.
fn smoke_hid_descriptor_field_limit() -> TestResult {
    let mut blob = alloc::vec![0x05, 0x09, 0x75, 0x08, 0x95, 0x01];
    for _ in 0..258 {
        blob.extend_from_slice(&[0x09, 0x01, 0x81, 0x02]);
    }
    let Ok(parsed) = parse(&blob) else {
        return TestResult::Fail("the descriptor must parse");
    };
    let fields = parsed
        .fields
        .iter()
        .filter(|f| !f.flags.contains(FieldFlags::CONSTANT))
        .count();
    if fields != 256 {
        return TestResult::Fail("a report has at most 256 fields");
    }
    if parsed.report_body_bits(0, FieldKind::Input) != 258 * 8 {
        return TestResult::Fail("the fields left out keep their place in the report");
    }
    TestResult::Pass
}
kernel_test_in!("hid", smoke_hid_descriptor_field_limit);

/// `hid_field_extract`: an element of more than 32 bits gives its first 32.
fn smoke_hid_extract_long_element() -> TestResult {
    let blob = [0x05, 0x09, 0x09, 0x01, 0x75, 0x28, 0x95, 0x02, 0x81, 0x02];
    let Ok(parsed) = parse(&blob) else {
        return TestResult::Fail("the descriptor must parse");
    };
    match extract(&parsed.fields[0], &[1, 0, 0, 0, 9, 2, 0, 0, 0, 9]) {
        Ok(values) if values == [1, 2] => TestResult::Pass,
        _ => TestResult::Fail("40 bit elements must read as their first 32 bits"),
    }
}
kernel_test_in!("hid", smoke_hid_extract_long_element);

fn smoke_hid_descriptor_collections_recorded() -> TestResult {
    // Two Application Collections — Generic Desktop Pointer, then
    // vendor page 0xFF00 — each with one Input field. Every Usage
    // pending at each Collection open must be recorded in
    // `collections` (the set Linux's group scan inspects, issue
    // #1718), including a collection whose Usage list holds two
    // entries: both are recorded, not just the first.
    let blob = [
        0x05, 0x01, // Usage Page (Generic Desktop)
        0x09, 0x01, // Usage (Pointer)
        0x09, 0x02, // Usage (Mouse)
        0xA1, 0x01, // Collection (Application)
        0x85, 0x01, //   Report ID (1)
        0x75, 0x08, //   Report Size (8)
        0x95, 0x01, //   Report Count (1)
        0x81, 0x02, //   Input (Data, Variable, Absolute)
        0xC0, // End Collection
        0x06, 0x00, 0xFF, // Usage Page (Vendor 0xFF00)
        0x09, 0x01, // Usage (0x01)
        0xA1, 0x01, // Collection (Application)
        0x85, 0x02, //   Report ID (2)
        0x75, 0x08, //   Report Size (8)
        0x95, 0x01, //   Report Count (1)
        0x81, 0x02, //   Input (Data, Variable, Absolute)
        0xC0, // End Collection
    ];
    let d = parse(&blob).expect("parse");
    if d.collections != alloc::vec![(0x01, 0x01), (0x01, 0x02), (0xFF00, 0x01)] {
        return TestResult::Fail(
            "collections must hold every Usage pending at each Collection open",
        );
    }
    // The top-level apps still record only the first Usage of each
    // Application Collection.
    if d.top_level_apps != alloc::vec![(0x01, 0x01), (0xFF00, 0x01)] {
        return TestResult::Fail("top_level_apps must hold the first Usage of each top-level app");
    }
    TestResult::Pass
}
kernel_test_in!("hid", smoke_hid_descriptor_collections_recorded);

fn smoke_hid_descriptor_sensor_collection_recorded() -> TestResult {
    // Linux `hid_scan_collection()` (`drivers/hid/hid-core.c:862-870`,
    // torvalds/linux v7.4-rc5) assigns HID_GROUP_SENSOR_HUB when a
    // Collection opens with the global Usage Page in force equal to
    // the Sensor page (0x20) and a Physical (0x00) or Application
    // (0x01) kind. Only the global page counts — a Sensor usage
    // carried inside a Generic Desktop collection must not trip
    // the flag — and only Physical / Application kinds count.
    fn sensor_flag(blob: &[u8]) -> bool {
        parse(blob).expect("parse").has_sensor_collection
    }
    // Sensor Application collection: flag set.
    let sensor_app: [u8; 7] = [
        0x05, 0x20, // Usage Page (Sensor)
        0x09, 0x01, // Usage (0x01)
        0xA1, 0x01, // Collection (Application)
        0xC0, // End Collection
    ];
    if !sensor_flag(&sensor_app) {
        return TestResult::Fail("Sensor Application collection must set has_sensor_collection");
    }
    // Sensor Physical collection: flag set.
    let sensor_phys: [u8; 7] = [
        0x05, 0x20, // Usage Page (Sensor)
        0x09, 0x01, // Usage (0x01)
        0xA1, 0x00, // Collection (Physical)
        0xC0, // End Collection
    ];
    if !sensor_flag(&sensor_phys) {
        return TestResult::Fail("Sensor Physical collection must set has_sensor_collection");
    }
    // Sensor Logical collection: flag clear (kind not counted).
    let sensor_logical: [u8; 7] = [
        0x05, 0x20, // Usage Page (Sensor)
        0x09, 0x01, // Usage (0x01)
        0xA1, 0x02, // Collection (Logical)
        0xC0, // End Collection
    ];
    if sensor_flag(&sensor_logical) {
        return TestResult::Fail("Sensor Logical collection must not set has_sensor_collection");
    }
    // Sensor usage (4-byte extended form) inside a Generic Desktop
    // Application collection: flag clear — the global page in
    // force is Generic Desktop, not Sensor.
    let sensor_usage_gd: [u8; 10] = [
        0x05, 0x01, // Usage Page (Generic Desktop)
        0x0B, 0x01, 0x00, 0x20, 0x00, // Usage (Sensor page, id 0x01)
        0xA1, 0x01, // Collection (Application)
        0xC0, // End Collection
    ];
    if sensor_flag(&sensor_usage_gd) {
        return TestResult::Fail(
            "Sensor usage inside a Generic Desktop collection must not set has_sensor_collection",
        );
    }
    // Plain Generic Desktop collection: flag clear.
    let gd_app: [u8; 7] = [
        0x05, 0x01, // Usage Page (Generic Desktop)
        0x09, 0x01, // Usage (Pointer)
        0xA1, 0x01, // Collection (Application)
        0xC0, // End Collection
    ];
    if sensor_flag(&gd_app) {
        return TestResult::Fail("Generic Desktop collection must not set has_sensor_collection");
    }
    TestResult::Pass
}
kernel_test_in!("hid", smoke_hid_descriptor_sensor_collection_recorded);

fn smoke_hid_descriptor_unit_exponent_encodings() -> TestResult {
    // One Input field under a Unit Exponent item with the given
    // encoding; returns the field's decoded exponent.
    fn exponent_of(item: &[u8]) -> i32 {
        let mut blob: alloc::vec::Vec<u8> = alloc::vec![
            0x05, 0x01, // Usage Page (Generic Desktop)
            0x09, 0x30, // Usage (X)
            0xA1, 0x01, // Collection (Application)
            0x15, 0x00, // Logical Minimum (0)
            0x26, 0xFF, 0x7F, // Logical Maximum (32767)
            0x75, 0x10, // Report Size (16)
            0x95, 0x01, // Report Count (1)
        ];
        blob.extend_from_slice(item); // Unit Exponent
        blob.extend_from_slice(&[0x81, 0x02, 0xC0]); // Input; End Collection
        let d = parse(&blob).expect("parse");
        assert_eq!(d.fields.len(), 1);
        d.fields[0].unit_exp
    }
    // Nibble form (HID Descriptor Tool / field devices): 0x0D = −3.
    if exponent_of(&[0x55, 0x0D]) != -3 {
        return TestResult::Fail("nibble unit exponent 0x0D must decode as -3");
    }
    if exponent_of(&[0x55, 0x08]) != -8 {
        return TestResult::Fail("nibble unit exponent 0x08 must decode as -8");
    }
    if exponent_of(&[0x55, 0x05]) != 5 {
        return TestResult::Fail("unit exponent 0x05 must decode as 5");
    }
    if exponent_of(&[0x55, 0x00]) != 0 {
        return TestResult::Fail("unit exponent 0x00 must decode as 0");
    }
    // Spec form: plain signed integer — −7 as a byte is 0xF9.
    if exponent_of(&[0x55, 0xF9]) != -7 {
        return TestResult::Fail("byte unit exponent 0xF9 must decode as -7");
    }
    // Spec form for the same value the nibble form above encodes:
    // −3 as a byte is 0xFD, and must land on the same exponent.
    if exponent_of(&[0x55, 0xFD]) != -3 {
        return TestResult::Fail("byte unit exponent 0xFD must decode as -3");
    }
    // Spec form, 2-byte: −7 as i16 LE.
    if exponent_of(&[0x56, 0xF9, 0xFF]) != -7 {
        return TestResult::Fail("2-byte unit exponent -7 must decode as -7");
    }
    TestResult::Pass
}
kernel_test_in!("hid", smoke_hid_descriptor_unit_exponent_encodings);

// ── Boot keyboard descriptor ──────────────────────────────────────
//
// Verbatim from HID 1.11 Appendix B.1. The descriptor declares:
//   - 8 modifier bits   (Usage Min LCtrl..RGui, 1 bit × 8)
//   - 1 reserved byte
//   - 5 LED bits + 3 padding (output)
//   - 6-byte key array (8-bit indices into the keyboard usage page)

fn smoke_hid_descriptor_parses_boot_keyboard() -> TestResult {
    // HID 1.11 §B.1.
    let blob: [u8; 63] = [
        0x05, 0x01, // Usage Page (Generic Desktop)
        0x09, 0x06, // Usage (Keyboard)
        0xA1, 0x01, // Collection (Application)
        0x05, 0x07, //   Usage Page (Keyboard)
        0x19, 0xE0, //   Usage Minimum (LeftControl)
        0x29, 0xE7, //   Usage Maximum (RightGUI)
        0x15, 0x00, //   Logical Minimum (0)
        0x25, 0x01, //   Logical Maximum (1)
        0x75, 0x01, //   Report Size (1)
        0x95, 0x08, //   Report Count (8)
        0x81, 0x02, //   Input (Data, Var, Abs)  — modifier byte
        0x95, 0x01, //   Report Count (1)
        0x75, 0x08, //   Report Size (8)
        0x81, 0x01, //   Input (Const) — reserved byte
        0x95, 0x05, //   Report Count (5)
        0x75, 0x01, //   Report Size (1)
        0x05, 0x08, //   Usage Page (LEDs)
        0x19, 0x01, //   Usage Min (NumLock)
        0x29, 0x05, //   Usage Max (Kana)
        0x91, 0x02, //   Output (Data, Var, Abs)  — LEDs
        0x95, 0x01, //   Report Count (1)
        0x75, 0x03, //   Report Size (3)
        0x91, 0x01, //   Output (Const) — LED padding
        0x95, 0x06, //   Report Count (6)
        0x75, 0x08, //   Report Size (8)
        0x15, 0x00, //   Logical Min (0)
        0x25, 0x65, //   Logical Max (101)
        0x05, 0x07, //   Usage Page (Keyboard)
        0x19, 0x00, //   Usage Min (0)
        0x29, 0x65, //   Usage Max (Keyboard Application)
        0x81, 0x00, //   Input (Data, Array, Abs) — key array
        0xC0, // End Collection
    ];
    let d = parse(&blob).expect("parse");
    if d.has_report_ids {
        return TestResult::Fail("boot keyboard does not use report IDs");
    }
    if d.top_level_apps.len() != 1
        || d.top_level_apps[0] != (generic_desktop::PAGE, generic_desktop::KEYBOARD)
    {
        return TestResult::Fail("expected 1 top-level Keyboard application collection");
    }
    let inputs: alloc::vec::Vec<_> = d
        .fields
        .iter()
        .filter(|f| f.kind == FieldKind::Input)
        .collect();
    if inputs.len() != 3 {
        return TestResult::Fail("expected 3 Input fields");
    }
    // Modifier: 8 bits × 1
    let mods = inputs[0];
    if !(mods.report_size == 1 && mods.report_count == 8 && mods.bit_offset == 0) {
        return TestResult::Fail("modifier field shape wrong");
    }
    if !mods.flags.contains(FieldFlags::VARIABLE) {
        return TestResult::Fail("modifier byte must be Variable");
    }
    // Reserved: 1 × 8 bits, Constant.
    let reserved = inputs[1];
    if !(reserved.flags.contains(FieldFlags::CONSTANT)
        && reserved.report_size == 8
        && reserved.report_count == 1
        && reserved.bit_offset == 8)
    {
        return TestResult::Fail("reserved byte shape wrong");
    }
    // Key array: 6 × 8 bits, Array (VARIABLE clear).
    let keys = inputs[2];
    if keys.flags.contains(FieldFlags::VARIABLE) {
        return TestResult::Fail("key array must be Array, not Variable");
    }
    if !(keys.report_size == 8 && keys.report_count == 6 && keys.bit_offset == 16) {
        return TestResult::Fail("key array shape wrong");
    }
    if keys.usage_page != keyboard::PAGE {
        return TestResult::Fail("key array usage page must be Keyboard");
    }
    TestResult::Pass
}
kernel_test_in!("hid", smoke_hid_descriptor_parses_boot_keyboard);

// ── Bit extraction ───────────────────────────────────────────────

fn smoke_hid_report_extract_bits_unsigned() -> TestResult {
    // Construct a synthetic field: 8 modifier bits at offset 0, then
    // an 8-bit reserved byte, then 6 × 8-bit keys (matches the boot
    // kbd modifier field with 8 elements of 1 bit).
    let blob: [u8; 17] = [
        0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, //
        0x05, 0x07, 0x19, 0xE0, 0x29, 0xE7, //
        0x15, 0x00, 0x25, 0x01, //
        0xC0, //
    ];
    // Hand-built, simpler: just use parse and ask for an artificial
    // modifier-only descriptor.
    let _ = blob;
    let blob: [u8; 21] = [
        0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, //
        0x05, 0x07, 0x19, 0xE0, 0x29, 0xE7, //
        0x15, 0x00, 0x25, 0x01, //
        0x75, 0x01, 0x95, 0x08, 0x81, //
    ];
    // Above doesn't have terminating data byte for Input; trim back
    // and add it.
    let _ = blob;
    let blob: [u8; 23] = [
        0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0x05, 0x07, 0x19, 0xE0, 0x29, 0xE7, 0x15, 0x00, 0x25,
        0x01, 0x75, 0x01, 0x95, 0x08, 0x81, 0x02, 0xC0,
    ];
    let d = parse(&blob).expect("parse");
    let f = &d.fields[0];
    // Wire byte 0 = 0b1010_0101 → bit 0=1, bit 1=0, bit 2=1, bit 3=0,
    // bit 4=0, bit 5=1, bit 6=0, bit 7=1.
    let body = [0xA5u8];
    let v = extract(f, &body).expect("extract");
    let expected = [1, 0, 1, 0, 0, 1, 0, 1];
    if v != expected {
        return TestResult::Fail("extracted bits don't match LSB-first wire");
    }
    TestResult::Pass
}
kernel_test_in!("hid", smoke_hid_report_extract_bits_unsigned);

fn smoke_hid_report_extract_signed_8bit() -> TestResult {
    // Build a descriptor whose single Input field is one 8-bit
    // signed value (Logical -127..127), like the dx of a boot mouse.
    let blob: [u8; 21] = [
        0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, // GD/Mouse Application
        0x09, 0x30, // Usage X
        0x15, 0x81, // Logical Min (-127)
        0x25, 0x7F, // Logical Max (127)
        0x75, 0x08, // Report Size 8
        0x95, 0x01, // Report Count 1
        0x81, 0x06, // Input(Data,Var,Rel)
        0xC0, // End Collection
        0x00, 0x00, // padding so length is right
    ];
    // Trim trailing padding — we don't actually need it, but the
    // descriptor was sized to a multiple of 7. The parser must
    // tolerate trailing zero items (size 0 / type 0 / tag 0 = main
    // Input with no data; harmless because no report_size set yet).
    // Just parse the meaningful prefix:
    let d = parse(&blob[..19]).expect("parse");
    let f = &d.fields[0];
    if f.logical_min != -127 || f.logical_max != 127 || f.report_size != 8 {
        return TestResult::Fail("X field shape wrong");
    }
    // dx = -2 → 0xFE.
    let body = [0xFEu8];
    let v = extract(f, &body).expect("extract");
    if v != [-2] {
        return TestResult::Fail("signed extract wrong");
    }
    // dx = +5.
    let v = extract(f, &[0x05]).expect("extract");
    if v != [5] {
        return TestResult::Fail("signed positive extract wrong");
    }
    TestResult::Pass
}
kernel_test_in!("hid", smoke_hid_report_extract_signed_8bit);

fn smoke_hid_report_extract_short_buffer_errors() -> TestResult {
    // Same 8-bit signed field; pass an empty body.
    let blob: [u8; 19] = [
        0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x09, 0x30, 0x15, 0x81, 0x25, 0x7F, 0x75, 0x08, 0x95,
        0x01, 0x81, 0x06, 0xC0,
    ];
    let d = parse(&blob).expect("parse");
    let f = &d.fields[0];
    match extract(f, &[]) {
        Err(crate::ReportError::Short) => TestResult::Pass,
        _ => TestResult::Fail("empty body must error"),
    }
}
kernel_test_in!("hid", smoke_hid_report_extract_short_buffer_errors);

// ── Pack / unpack round-trip ─────────────────────────────────────

fn smoke_hid_report_pack_unpack_roundtrip() -> TestResult {
    // 4-bit field count=2 starting at offset 0.
    let blob: [u8; 19] = [
        0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, // GD / Mouse
        0x15, 0x00, 0x25, 0x0F, // Logical 0..15
        0x75, 0x04, 0x95, 0x02, // size 4, count 2
        0x09, 0x30, // Usage X
        0x81, 0x02, // Input (Data,Var,Abs)
        0xC0, // End Collection
    ];
    let d = parse(&blob).expect("parse");
    let f = &d.fields[0];
    let mut body = [0u8; 1];
    pack(f, &mut body, &[0x0A, 0x05]).expect("pack");
    if body[0] != 0x5A {
        return TestResult::Fail("packed bytes wrong (LSB-first packing)");
    }
    let v = extract(f, &body).expect("extract");
    if v != [0x0A, 0x05] {
        return TestResult::Fail("round-trip mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("hid", smoke_hid_report_pack_unpack_roundtrip);

// ── Array-active-usages helper ────────────────────────────────────

fn smoke_hid_array_active_usages_dedup_zeros() -> TestResult {
    // Build the boot-kbd key array: 6 × 8-bit values, logical 0..101,
    // usage min 0 / max 101 on Usage Page Keyboard.
    let blob: [u8; 28] = [
        0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, // GD/Keyboard application
        0x05, 0x07, // Usage Page (Keyboard)
        0x19, 0x00, 0x29, 0x65, // Usage Min..Max (0..101)
        0x15, 0x00, 0x25, 0x65, // Logical Min..Max (0..101)
        0x75, 0x08, 0x95, 0x06, // size 8, count 6
        0x81, 0x00, // Input (Data, Array, Abs)
        0xC0, // End Collection
        0, 0, 0, 0, 0, // padding (ignored)
    ];
    let d = parse(&blob[..23]).expect("parse");
    let f = &d.fields[0];
    if f.flags.contains(FieldFlags::VARIABLE) {
        return TestResult::Fail("array field must be Array, not Variable");
    }
    let body = [0x04, 0x00, 0x05, 0x00, 0x00, 0x00];
    let active = array_active_usages(f, &body).expect("active");
    // Two non-zero entries: 0x04 (A) and 0x05 (B).
    if active.len() != 2 {
        return TestResult::Fail("expected 2 active usages");
    }
    if active[0] != (keyboard::PAGE, 0x04) || active[1] != (keyboard::PAGE, 0x05) {
        return TestResult::Fail("active usage decode wrong");
    }
    TestResult::Pass
}
kernel_test_in!("hid", smoke_hid_array_active_usages_dedup_zeros);

// ── Keyboard profile detect + decode + usage→KEY_* ────────────────

fn smoke_hid_keyboard_detect_locates_collection() -> TestResult {
    use crate::keyboard;
    let blob = keyboard::__boot_keyboard_descriptor_blob();
    let d = parse(blob).expect("parse");
    let profile = match keyboard::detect(&d) {
        Some(p) => p,
        None => return TestResult::Fail("boot keyboard collection not detected"),
    };
    // No report ids in the boot descriptor.
    if profile.input_report_id != 0 {
        return TestResult::Fail("boot keyboard uses no report id");
    }
    // Key array: 6 slots of 8 bits at bit offset 16 (after the 8-bit
    // modifier byte + 8-bit reserved byte).
    if profile.keys.report_count != 6 || profile.keys.report_size != 8 {
        return TestResult::Fail("key array shape wrong");
    }
    if profile.keys.bit_offset != 16 {
        return TestResult::Fail("key array must follow modifier+reserved bytes");
    }
    // Modifier bitmap must have been located.
    let mods = match &profile.modifiers {
        Some(m) => m,
        None => return TestResult::Fail("modifier field not located"),
    };
    if mods.report_count != 8 || mods.bit_offset != 0 {
        return TestResult::Fail("modifier field shape wrong");
    }
    TestResult::Pass
}
kernel_test_in!("hid", smoke_hid_keyboard_detect_locates_collection);

fn smoke_hid_keyboard_led_output_profile() -> TestResult {
    use crate::keyboard;
    let blob = keyboard::__boot_keyboard_descriptor_blob();
    let d = parse(blob).expect("parse");
    // HID 1.11 §B.1 boot descriptor: the LED Output field is five
    // 1-bit Variable items on the LED page (Usage Min 1 = Num Lock
    // … Max 5 = Kana) at body offset 0, then 3 bits of constant
    // padding — one body byte total.
    let p = match keyboard::detect_led_output(&d) {
        Some(p) => p,
        None => return TestResult::Fail("boot keyboard LED output not detected"),
    };
    if p.report_id != 0 {
        return TestResult::Fail("boot keyboard LED output uses no report id");
    }
    if p.num_bit != Some(0) || p.caps_bit != Some(1) || p.scroll_bit != Some(2) {
        return TestResult::Fail("LED bits must follow HID usage order Num/Caps/Scroll");
    }
    if p.body_len != 1 {
        return TestResult::Fail("boot LED output body must be exactly one byte");
    }
    // Encoding pins (HID usage order, NOT the Linux LED-code order):
    // Num=bit0, Caps=bit1, Scroll=bit2.
    if keyboard::encode_led_output(&p, true, false, false) != [0x01] {
        return TestResult::Fail("Num Lock must encode as body byte 0x01");
    }
    if keyboard::encode_led_output(&p, false, true, false) != [0x02] {
        return TestResult::Fail("Caps Lock must encode as body byte 0x02");
    }
    if keyboard::encode_led_output(&p, false, false, true) != [0x04] {
        return TestResult::Fail("Scroll Lock must encode as body byte 0x04");
    }
    if keyboard::encode_led_output(&p, true, false, true) != [0x05] {
        return TestResult::Fail("Num+Scroll must encode as body byte 0x05");
    }
    if keyboard::encode_led_output(&p, true, true, true) != [0x07] {
        return TestResult::Fail("all three locks must encode as body byte 0x07");
    }
    if keyboard::encode_led_output(&p, false, false, false) != [0x00] {
        return TestResult::Fail("all locks off must encode as body byte 0x00");
    }
    TestResult::Pass
}
kernel_test_in!("hid", smoke_hid_keyboard_led_output_profile);

fn smoke_hid_keyboard_usage_to_keycode_spot_checks() -> TestResult {
    use crate::keyboard::{hid_usage_to_keycode, modifier_bit_to_keycode};
    // (HID usage, expected Linux KEY_* code) — cross-checked against
    // include/uapi/linux/input-event-codes.h.
    let cases: &[(u16, u16)] = &[
        (0x04, 30),  // a  → KEY_A
        (0x05, 48),  // b  → KEY_B
        (0x1D, 44),  // z  → KEY_Z
        (0x1E, 2),   // 1  → KEY_1
        (0x27, 11),  // 0  → KEY_0
        (0x28, 28),  // Enter
        (0x29, 1),   // Esc
        (0x2A, 14),  // Backspace
        (0x2B, 15),  // Tab
        (0x2C, 57),  // Space
        (0x3A, 59),  // F1
        (0x45, 88),  // F12
        (0x4F, 106), // Right arrow
        (0x50, 105), // Left arrow
        (0x51, 108), // Down arrow
        (0x52, 103), // Up arrow
        (0x4A, 102), // Home
        (0x4D, 107), // End
        (0x53, 69),  // NumLock
        (0x62, 82),  // KP0
        (0xE0, 29),  // LeftCtrl
        (0xE1, 42),  // LeftShift
        (0xE3, 125), // LeftMeta / GUI
        (0xE7, 126), // RightMeta / GUI
    ];
    for &(usage, want) in cases {
        match hid_usage_to_keycode(usage) {
            Some(got) if got == want => {}
            other => {
                let _ = other;
                return TestResult::Fail("usage→KEY_* mismatch");
            }
        }
    }
    // Reserved / rollover-error usages have no keycode.
    if hid_usage_to_keycode(0x00).is_some() || hid_usage_to_keycode(0x01).is_some() {
        return TestResult::Fail("reserved usages must map to None");
    }
    // Modifier bit helper mirrors the 0xE0+bit usages.
    if modifier_bit_to_keycode(0) != Some(29) || modifier_bit_to_keycode(1) != Some(42) {
        return TestResult::Fail("modifier bit→KEY_* wrong");
    }
    TestResult::Pass
}
kernel_test_in!("hid", smoke_hid_keyboard_usage_to_keycode_spot_checks);

fn smoke_hid_keyboard_decode_report() -> TestResult {
    use crate::keyboard::{self, modbit};
    let blob = keyboard::__boot_keyboard_descriptor_blob();
    let d = parse(blob).expect("parse");
    let profile = keyboard::detect(&d).expect("detect");
    // Report: LeftShift held (modifier bit 1), keys 'a'(0x04) + 'b'(0x05).
    // Wire: [modifiers, reserved, k0, k1, k2, k3, k4, k5].
    let report = [modbit::LEFT_SHIFT, 0x00, 0x04, 0x05, 0x00, 0x00, 0x00, 0x00];
    let decoded = keyboard::decode_input(&profile, &report).expect("decode");
    if decoded.modifiers != modbit::LEFT_SHIFT {
        return TestResult::Fail("modifier bitmap decode wrong");
    }
    if decoded.keys != alloc::vec![0x04u16, 0x05] {
        return TestResult::Fail("held keys decode wrong");
    }
    if !decoded.holds(0x04) || decoded.holds(0x06) {
        return TestResult::Fail("holds() query wrong");
    }
    TestResult::Pass
}
kernel_test_in!("hid", smoke_hid_keyboard_decode_report);

fn smoke_hid_keyboard_not_detected_on_touchscreen() -> TestResult {
    // A pure touchscreen descriptor must NOT be claimed as a keyboard.
    use crate::{keyboard, touchscreen};
    let blob = touchscreen::__touchscreen_descriptor_blob();
    let d = parse(blob).expect("parse");
    if keyboard::detect(&d).is_some() {
        return TestResult::Fail("touchscreen wrongly detected as keyboard");
    }
    TestResult::Pass
}
kernel_test_in!("hid", smoke_hid_keyboard_not_detected_on_touchscreen);

fn smoke_hid_consumer_detect_and_decode() -> TestResult {
    use crate::keyboard::{self, consumer_usage_to_keycode};
    use crate::usage::consumer;
    let blob = keyboard::__consumer_descriptor_blob();
    let d = parse(blob).expect("parse");
    let profile = match keyboard::detect_consumer(&d) {
        Some(p) => p,
        None => return TestResult::Fail("consumer collection not detected"),
    };
    if profile.input_report_id != 3 {
        return TestResult::Fail("consumer report id wrong");
    }
    // Report id 3, one active usage = Volume Up (0xE9), second slot 0.
    let report = [3u8, 0xE9, 0x00, 0x00, 0x00];
    let active = keyboard::decode_consumer(&profile, &report).expect("decode");
    if active != alloc::vec![consumer::VOLUME_UP] {
        return TestResult::Fail("active consumer usage decode wrong");
    }
    if consumer_usage_to_keycode(consumer::VOLUME_UP) != Some(115) {
        return TestResult::Fail("VOLUME_UP → KEY_VOLUMEUP(115) wrong");
    }
    if consumer_usage_to_keycode(consumer::BRIGHTNESS_UP) != Some(225) {
        return TestResult::Fail("BRIGHTNESS_UP → KEY_BRIGHTNESSUP(225) wrong");
    }
    TestResult::Pass
}
kernel_test_in!("hid", smoke_hid_consumer_detect_and_decode);

// ── Digitizer / PTP shape ─────────────────────────────────────────
//
// Minimal slice of a Microsoft Precision Touchpad: one TouchPad
// Application Collection containing a single contact (Finger) with
// Tip Switch (1 bit), Contact ID (3 bits), padding (4 bits), X+Y
// (16 bits each), all behind Report ID 1.

fn smoke_hid_descriptor_parses_ptp_finger() -> TestResult {
    let blob: [u8; 49] = [
        0x05, 0x0D, // Usage Page (Digitizer)
        0x09, 0x05, // Usage (Touch Pad)
        0xA1, 0x01, // Collection (Application)
        0x85, 0x01, //   Report ID (1)
        0x09, 0x22, //   Usage (Finger)
        0xA1, 0x02, //   Collection (Logical)
        0x09, 0x42, //     Usage (Tip Switch)
        0x15, 0x00, //     Logical Min 0
        0x25, 0x01, //     Logical Max 1
        0x75, 0x01, //     Size 1
        0x95, 0x01, //     Count 1
        0x81, 0x02, //     Input (Data,Var,Abs)
        0x09, 0x51, //     Usage (Contact ID)
        0x25, 0x07, //     Logical Max 7
        0x75, 0x03, //     Size 3
        0x81, 0x02, //     Input
        0x75, 0x04, //     Size 4 (padding)
        0x81, 0x03, //     Input (Const,Var)
        0x05, 0x01, //     Usage Page (Generic Desktop)
        0x09, 0x30, //     Usage (X)
        0x26, 0xFF, 0x7F, // Logical Max 0x7FFF (16-bit data)
        0x75, 0x10, //     Size 16
        0x81, 0x02, //     Input
        0xC0, //   End Collection
        0xC0, // End Collection
    ];
    let d = parse(&blob).expect("parse");
    if !d.has_report_ids {
        return TestResult::Fail("PTP descriptor must use report IDs");
    }
    if d.top_level_apps.len() != 1 || d.top_level_apps[0] != (digitizer::PAGE, digitizer::TOUCH_PAD)
    {
        return TestResult::Fail("expected Touch Pad top-level application");
    }
    // Locate the Tip Switch field — Page Digitizer, Usage 0x42.
    let tip = d
        .fields
        .iter()
        .find(|f| {
            f.usages
                .iter()
                .any(|u| u.0 == digitizer::PAGE && u.1 == digitizer::TIP_SWITCH)
        })
        .ok_or(())
        .map_err(|_| ());
    let tip = match tip {
        Ok(f) => f,
        Err(()) => return TestResult::Fail("Tip Switch field missing"),
    };
    if tip.report_id != 1 || tip.report_size != 1 || tip.report_count != 1 || tip.bit_offset != 0 {
        return TestResult::Fail("Tip Switch shape wrong");
    }
    // Contact ID: 3 bits at bit_offset 1, on Digitizer page.
    let cid = d.fields.iter().find(|f| {
        f.usages
            .iter()
            .any(|u| u.0 == digitizer::PAGE && u.1 == digitizer::CONTACT_ID)
    });
    match cid {
        Some(f) if f.report_size == 3 && f.bit_offset == 1 => {}
        _ => return TestResult::Fail("Contact ID shape wrong"),
    }
    // X: 16 bits at bit_offset 8.
    let x = d.fields.iter().find(|f| {
        f.usages
            .iter()
            .any(|u| u.0 == generic_desktop::PAGE && u.1 == generic_desktop::X)
    });
    match x {
        Some(f) if f.report_size == 16 && f.bit_offset == 8 => {}
        Some(f) => {
            // The padding before X is 4 bits, so X starts at bit 8
            // (1 + 3 + 4). Tolerate either if the parser hadn't
            // accounted for the padding field — but the strict
            // expectation is 8.
            let _ = f;
            return TestResult::Fail("X bit offset wrong");
        }
        _ => return TestResult::Fail("X field missing"),
    }
    TestResult::Pass
}
kernel_test_in!("hid", smoke_hid_descriptor_parses_ptp_finger);

// ── PTP profile detection + report decode ─────────────────────────

/// Synthetic but spec-shaped PTP descriptor: 2 fingers + Contact
/// Count + Scan Time + Button 1, with a Configuration TLC carrying
/// a Device Mode Feature item.
const PTP_DESCRIPTOR: &[u8] = &[
    // ── Touch Pad Application Collection (Input report ID 1) ────
    0x05, 0x0D, // Usage Page (Digitizer)
    0x09, 0x05, // Usage (Touch Pad)
    0xA1, 0x01, //   Collection (Application)
    0x85, 0x01, //     Report ID (1)
    // Finger 0
    0x09, 0x22, //     Usage (Finger)
    0xA1, 0x02, //     Collection (Logical)
    0x05, 0x0D, //       Usage Page (Digitizer)
    0x09, 0x42, //       Usage (Tip Switch)
    0x15, 0x00, 0x25, 0x01, //       Logical 0..1
    0x75, 0x01, 0x95, 0x01, //       Size 1, Count 1
    0x81, 0x02, //       Input (Data,Var,Abs)
    0x09, 0x51, //       Usage (Contact ID)
    0x25, 0x07, //       Logical Max 7
    0x75, 0x03, 0x95, 0x01, //       Size 3, Count 1
    0x81, 0x02, //       Input
    0x75, 0x04, 0x95, 0x01, //       Size 4, Count 1 (padding)
    0x81, 0x03, //       Input (Const)
    0x05, 0x01, //       Usage Page (Generic Desktop)
    0x09, 0x30, //       Usage (X)
    0x26, 0xFF, 0x7F, //       Logical Max 0x7FFF
    0x75, 0x10, 0x95, 0x01, //       Size 16, Count 1
    0x81, 0x02, //       Input
    0x09, 0x31, //       Usage (Y)
    0x81, 0x02, //       Input
    0xC0, //     End Collection (Finger 0)
    // Finger 1
    0x05, 0x0D, //     Usage Page (Digitizer)
    0x09, 0x22, //     Usage (Finger)
    0xA1, 0x02, //     Collection (Logical)
    0x09, 0x42, //       Usage (Tip Switch)
    0x15, 0x00, 0x25, 0x01, //       Logical 0..1
    0x75, 0x01, 0x95, 0x01, //       Size 1, Count 1
    0x81, 0x02, //       Input
    0x09, 0x51, //       Usage (Contact ID)
    0x25, 0x07, //       Logical Max 7
    0x75, 0x03, 0x95, 0x01, //       Size 3, Count 1
    0x81, 0x02, //       Input
    0x75, 0x04, 0x95, 0x01, //       Size 4 padding
    0x81, 0x03, //       Input (Const)
    0x05, 0x01, //       Usage Page (Generic Desktop)
    0x09, 0x30, //       Usage (X)
    0x26, 0xFF, 0x7F, //       Logical Max 0x7FFF
    0x75, 0x10, 0x95, 0x01, //       Size 16, Count 1
    0x81, 0x02, //       Input
    0x09, 0x31, //       Usage (Y)
    0x81, 0x02, //       Input
    0xC0, //     End Collection (Finger 1)
    // Contact Count + Scan Time + Button 1 + padding
    0x05, 0x0D, //     Usage Page (Digitizer)
    0x09, 0x54, //     Usage (Contact Count)
    0x25, 0x05, //     Logical Max 5
    0x75, 0x08, 0x95, 0x01, //     Size 8, Count 1
    0x81, 0x02, //     Input
    0x09, 0x56, //     Usage (Scan Time)
    0x27, 0xFF, 0xFF, 0x00, 0x00, // Logical Max 0xFFFF (4-byte form)
    0x75, 0x10, 0x95, 0x01, //     Size 16, Count 1
    0x81, 0x02, //     Input
    0x05, 0x09, //     Usage Page (Button)
    0x09, 0x01, //     Usage (Button 1)
    0x15, 0x00, 0x25, 0x01, //     Logical 0..1
    0x75, 0x01, 0x95, 0x01, //     Size 1, Count 1
    0x81, 0x02, //     Input
    0x75, 0x07, 0x95, 0x01, //     Size 7 padding
    0x81, 0x03, //     Input (Const)
    0xC0, //   End Collection (Touch Pad)
    // ── Configuration TLC (Feature report ID 3) ─────────────────
    0x05, 0x0D, // Usage Page (Digitizer)
    0x09, 0x0E, // Usage (Configuration)
    0xA1, 0x01, // Collection (Application)
    0x85, 0x03, //   Report ID (3)
    0x09, 0x22, //   Usage (Finger)
    0xA1, 0x02, //   Collection (Logical)
    0x09, 0x52, //     Usage (Device Mode)
    0x15, 0x00, 0x25, 0x0A, //     Logical 0..10
    0x75, 0x08, 0x95, 0x01, //     Size 8, Count 1
    0xB1, 0x02, //     Feature (Data,Var,Abs)
    0xC0, //   End Collection
    0xC0, // End Collection
];

fn smoke_ptp_detect_basic_shape() -> TestResult {
    let d = parse(PTP_DESCRIPTOR).expect("parse");
    let p = match detect(&d) {
        Some(p) => p,
        None => return TestResult::Fail("PTP detect rejected a valid descriptor"),
    };
    if p.input_report_id != 1 {
        return TestResult::Fail("input report id should be 1");
    }
    if p.contacts.len() != 2 {
        return TestResult::Fail("expected 2 contacts (Finger collections)");
    }
    if p.contact_count.is_none() {
        return TestResult::Fail("Contact Count must be detected");
    }
    if p.scan_time.is_none() {
        return TestResult::Fail("Scan Time must be detected");
    }
    if p.button1.is_none() {
        return TestResult::Fail("Button 1 must be detected");
    }
    if p.config_report_id != Some(3) {
        return TestResult::Fail("Configuration TLC report id should be 3");
    }
    if p.device_mode_feature.is_none() {
        return TestResult::Fail("Device Mode feature must be detected");
    }
    if p.contacts_max != 2 {
        return TestResult::Fail("contacts_max wrong");
    }
    TestResult::Pass
}
kernel_test_in!("hid/ptp", smoke_ptp_detect_basic_shape);

fn smoke_ptp_decode_one_active_contact() -> TestResult {
    let d = parse(PTP_DESCRIPTOR).expect("parse");
    let p = detect(&d).expect("detect");

    // Finger 0: tip=1, cid=3, X=0x1234, Y=0x5678
    // Finger 1: tip=0, cid=0, X=0, Y=0
    // Contact Count=1, Scan Time=0xABCD, Button 1 = pressed.
    let report = [
        0x01,        // Report ID 1
        0b0000_0111, // tip=1, cid=011, pad=0000
        0x34,
        0x12, // X = 0x1234
        0x78,
        0x56, // Y = 0x5678
        0x00, // Finger 1: tip=0, cid=0, pad=0
        0x00,
        0x00, // Finger 1 X
        0x00,
        0x00, // Finger 1 Y
        0x01, // Contact Count = 1
        0xCD,
        0xAB, // Scan Time = 0xABCD
        0x01, // Button 1 = 1, pad 7 bits = 0
    ];
    let r = match decode_input(&p, &report) {
        Ok(r) => r,
        Err(_) => return TestResult::Fail("decode_input failed"),
    };
    if r.contact_count != 1 {
        return TestResult::Fail("contact_count != 1");
    }
    if r.scan_time != 0xABCD {
        return TestResult::Fail("scan_time != 0xABCD");
    }
    if !r.button1 {
        return TestResult::Fail("button1 should be pressed");
    }
    if r.contacts.len() != 2 {
        return TestResult::Fail("contacts vec length wrong");
    }
    let c0 = &r.contacts[0];
    if !(c0.tip_switch && c0.contact_id == 3 && c0.x == 0x1234 && c0.y == 0x5678) {
        return TestResult::Fail("contact 0 wrong");
    }
    let c1 = &r.contacts[1];
    if c1.tip_switch || c1.contact_id != 0 || c1.x != 0 || c1.y != 0 {
        return TestResult::Fail("contact 1 should be all zero");
    }
    TestResult::Pass
}
kernel_test_in!("hid/ptp", smoke_ptp_decode_one_active_contact);

fn smoke_ptp_build_mode_feature_multi_touch() -> TestResult {
    let d = parse(PTP_DESCRIPTOR).expect("parse");
    let p = detect(&d).expect("detect");
    let buf = match build_mode_feature_report(&p, mode::MULTI_TOUCH) {
        Some(b) => b,
        None => return TestResult::Fail("build_mode_feature_report returned None"),
    };
    if buf.len() != 2 {
        return TestResult::Fail("Feature report should be report-id + 1 byte");
    }
    if buf[0] != 3 {
        return TestResult::Fail("Feature report id wrong");
    }
    if buf[1] != mode::MULTI_TOUCH {
        return TestResult::Fail("Mode byte wrong");
    }
    TestResult::Pass
}
kernel_test_in!("hid/ptp", smoke_ptp_build_mode_feature_multi_touch);

fn smoke_ptp_detect_rejects_non_touchpad() -> TestResult {
    // A boot-keyboard descriptor must not be detected as PTP.
    let blob: [u8; 63] = [
        0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0x05, 0x07, 0x19, 0xE0, 0x29, 0xE7, 0x15, 0x00, 0x25,
        0x01, 0x75, 0x01, 0x95, 0x08, 0x81, 0x02, 0x95, 0x01, 0x75, 0x08, 0x81, 0x01, 0x95, 0x05,
        0x75, 0x01, 0x05, 0x08, 0x19, 0x01, 0x29, 0x05, 0x91, 0x02, 0x95, 0x01, 0x75, 0x03, 0x91,
        0x01, 0x95, 0x06, 0x75, 0x08, 0x15, 0x00, 0x25, 0x65, 0x05, 0x07, 0x19, 0x00, 0x29, 0x65,
        0x81, 0x00, 0xC0,
    ];
    let d = parse(&blob).expect("parse");
    if detect(&d).is_some() {
        return TestResult::Fail("boot keyboard must not be detected as PTP");
    }
    TestResult::Pass
}
kernel_test_in!("hid/ptp", smoke_ptp_detect_rejects_non_touchpad);

// ── HID Pen profile ───────────────────────────────────────────────

/// Synthetic Pen descriptor. One Pen Application Collection, Report
/// ID 5: tip / barrel / invert / eraser / in-range (5 bits + 3 pad)
/// + X/Y (16-bit each) + Pressure (16) + X-Tilt/Y-Tilt (8-bit signed)
/// + Twist (16).
const PEN_DESCRIPTOR: &[u8] = &[
    0x05, 0x0D, // Digitizer page
    0x09, 0x02, // Usage (Pen)
    0xA1, 0x01, // Collection (Application)
    0x85, 0x05, //   Report ID (5)
    0x09, 0x20, //   Usage (Stylus)
    0xA1, 0x00, //   Collection (Physical)
    0x09, 0x42, //     Tip Switch
    0x09, 0x44, //     Barrel Switch
    0x09, 0x3C, //     Invert
    0x09, 0x45, //     Eraser
    0x09, 0x32, //     In Range
    0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x05, 0x81, 0x02, //     Input (Data,Var,Abs)
    0x75, 0x03, 0x95, 0x01, 0x81, 0x03, //     Input (Const,Var) — padding
    0x05, 0x01, //     Generic Desktop
    0x09, 0x30, //     Usage (X)
    0x26, 0xFF, 0x7F, // Logical Max 0x7FFF
    0x75, 0x10, 0x95, 0x01, 0x81, 0x02, 0x09, 0x31, //     Usage (Y)
    0x81, 0x02, 0x05, 0x0D, //     Digitizer
    0x09, 0x30, //     Tip Pressure
    0x26, 0xFF, 0x0F, // Logical Max 4095
    0x75, 0x10, 0x95, 0x01, 0x81, 0x02, 0x09, 0x3D, //     X-Tilt
    0x15, 0x80, 0x25, 0x7F, // signed -128..127
    0x75, 0x08, 0x95, 0x01, 0x81, 0x02, 0x09, 0x3E, //     Y-Tilt
    0x81, 0x02, 0x09, 0x41, //     Twist
    0x15, 0x00, 0x26, 0x67, 0x01, // 0..359
    0x75, 0x10, 0x95, 0x01, 0x81, 0x02, 0xC0, //   End Collection
    0xC0, // End Collection
];

fn smoke_pen_detect_finds_minimum_field_set() -> TestResult {
    use crate::pen::detect;

    let d = parse(PEN_DESCRIPTOR).expect("parse");

    let p = match detect(&d) {
        Some(p) => p,

        None => return TestResult::Fail("pen detect rejected valid descriptor"),
    };

    if p.input_report_id != 5 {
        return TestResult::Fail("report id");
    }

    if p.fields.tip_pressure.is_none()
        || p.fields.x_tilt.is_none()
        || p.fields.twist.is_none()
        || p.fields.barrel_switch.is_none()
    {
        return TestResult::Fail("missing optional field");
    }

    TestResult::Pass
}

kernel_test_in!("hid/pen", smoke_pen_detect_finds_minimum_field_set);

fn smoke_pen_decode_input_round_trip() -> TestResult {
    use crate::pen::{decode_input, detect};

    let d = parse(PEN_DESCRIPTOR).expect("parse");

    let p = detect(&d).expect("detect");

    // Construct a report:

    //   tip=1, barrel=0, invert=0, eraser=0, in-range=1, pad=000

    //   X=0x1234, Y=0x5678, Pressure=0x0F00, X-Tilt=-30, Y-Tilt=+45, Twist=180

    let report = [
        5,           // Report ID
        0b0001_0001, // tip + in-range, others clear
        0x34,
        0x12, // X
        0x78,
        0x56, // Y
        0x00,
        0x0F,          // Pressure
        (-30i8) as u8, // X-Tilt
        45,            // Y-Tilt
        180,
        0, // Twist (LE)
    ];

    let pen = match decode_input(&p, &report) {
        Ok(d) => d,

        Err(_) => return TestResult::Fail("decode_input failed"),
    };

    if !(pen.tip && pen.in_range && !pen.eraser && !pen.invert && !pen.barrel_button) {
        return TestResult::Fail("button state wrong");
    }

    if pen.x != 0x1234 || pen.y != 0x5678 {
        return TestResult::Fail("X/Y wrong");
    }

    if pen.pressure != Some(0x0F00) {
        return TestResult::Fail("pressure wrong");
    }

    if pen.x_tilt_deg != Some(-30) || pen.y_tilt_deg != Some(45) {
        return TestResult::Fail("tilt wrong");
    }

    if pen.twist != Some(180) {
        return TestResult::Fail("twist wrong");
    }

    TestResult::Pass
}

kernel_test_in!("hid/pen", smoke_pen_decode_input_round_trip);

fn smoke_pen_detect_rejects_non_pen_descriptor() -> TestResult {
    use crate::pen::detect;

    let d = parse(PTP_DESCRIPTOR).expect("parse");

    if detect(&d).is_some() {
        return TestResult::Fail("PTP must not be detected as Pen");
    }

    TestResult::Pass
}

kernel_test_in!("hid/pen", smoke_pen_detect_rejects_non_pen_descriptor);

// ── HID Sensor Collections ────────────────────────────────────────

/// Synthetic accelerometer descriptor: page 0x20 / usage 0x73, with
/// 16-bit X/Y/Z fields under report ID 1.
const ACCEL_DESCRIPTOR: &[u8] = &[
    0x05, 0x20, // Usage Page (Sensors)
    0x09, 0x73, // Usage (Motion: Accelerometer 3D)
    0xA1, 0x01, // Collection (Application)
    0x85, 0x01, //   Report ID (1)
    0x05, 0x20, //   Usage Page (Sensors) - same
    0x0A, 0x53, 0x04, // Usage (Acceleration X) — 2-byte form
    0x16, 0x00, 0x80, // Logical Min -32768
    0x26, 0xFF, 0x7F, // Logical Max 32767
    0x75, 0x10, 0x95, 0x01, //   Size 16, Count 1
    0x81, 0x02, //   Input (Data,Var,Abs)
    0x0A, 0x54, 0x04, // Usage (Acceleration Y)
    0x81, 0x02, 0x0A, 0x55, 0x04, // Usage (Acceleration Z)
    0x81, 0x02, 0xC0, // End Collection
];

fn smoke_sensor_detects_accelerometer() -> TestResult {
    use crate::sensor::{detect, SensorKind};

    let d = parse(ACCEL_DESCRIPTOR).expect("parse");

    let p = detect(&d).expect("detect");

    if p.kind != SensorKind::Accelerometer3D {
        return TestResult::Fail("sensor kind");
    }

    if p.axes.len() != 3 || p.input_report_id != 1 {
        return TestResult::Fail("axes / report id");
    }

    TestResult::Pass
}

kernel_test_in!("hid/sensor", smoke_sensor_detects_accelerometer);

fn smoke_sensor_decode_xyz_signed() -> TestResult {
    use crate::sensor::{decode_input, detect};

    let d = parse(ACCEL_DESCRIPTOR).expect("parse");

    let p = detect(&d).expect("detect");

    // X = +1000, Y = -500, Z = +9806 (1g).

    let report = [
        1, 0xE8, 0x03, // X = 1000
        0x0C, 0xFE, // Y = -500
        0x4E, 0x26, // Z = 9806
    ];

    let s = decode_input(&p, &report).expect("decode");

    if s.values != [1000, -500, 9806] {
        return TestResult::Fail("axis values wrong");
    }

    TestResult::Pass
}

kernel_test_in!("hid/sensor", smoke_sensor_decode_xyz_signed);

/// Ambient-light descriptor: single 32-bit Illuminance field.
const ALS_DESCRIPTOR: &[u8] = &[
    0x05, 0x20, // Sensors
    0x09, 0x41, // Light: Ambient Light
    0xA1, 0x01, 0x85, 0x02, //   Report ID 2
    0x0A, 0xD1, 0x04, // Illuminance (lux)
    0x17, 0x00, 0x00, 0x00, 0x00, // Logical Min 0 (4-byte form)
    0x27, 0xFF, 0xFF, 0xFF, 0x7F, // Logical Max 0x7FFFFFFF
    0x75, 0x20, 0x95, 0x01, //   Size 32, Count 1
    0x81, 0x02, 0xC0,
];

fn smoke_sensor_detects_ambient_light() -> TestResult {
    use crate::sensor::{decode_input, detect, SensorKind};

    let d = parse(ALS_DESCRIPTOR).expect("parse");

    let p = detect(&d).expect("detect");

    if p.kind != SensorKind::AmbientLight {
        return TestResult::Fail("sensor kind");
    }

    if p.axes.len() != 1 || p.input_report_id != 2 {
        return TestResult::Fail("axes");
    }

    let report = [2u8, 0xE8, 0x03, 0x00, 0x00]; // 1000 lux

    let s = decode_input(&p, &report).expect("decode");

    if s.values != [1000] {
        return TestResult::Fail("value");
    }

    TestResult::Pass
}

kernel_test_in!("hid/sensor", smoke_sensor_detects_ambient_light);

// ── Touchscreen descriptor + report decoder ──────────────────────

fn smoke_touchscreen_detects_two_finger_descriptor() -> TestResult {
    use crate::touchscreen;
    let blob = touchscreen::__touchscreen_descriptor_blob();
    let parsed = match parse(blob) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("parse(touchscreen descriptor) failed"),
    };
    let profile = match touchscreen::detect(&parsed) {
        Some(p) => p,
        None => return TestResult::Fail("touchscreen detect should have matched"),
    };
    if profile.contacts_max != 2 {
        return TestResult::Fail("expected 2 contacts max");
    }
    if profile.input_report_id != 1 {
        return TestResult::Fail("expected report id 1");
    }
    if profile.contact_count.is_none() {
        return TestResult::Fail("Contact Count field should have been captured");
    }
    if profile.x_range != (0, 0x7FFF) {
        return TestResult::Fail("X range should mirror Logical Min/Max");
    }
    if profile.y_range != (0, 0x7FFF) {
        return TestResult::Fail("Y range should mirror Logical Min/Max");
    }
    for c in &profile.contacts {
        if c.contact_id.is_none() || c.x.is_none() || c.y.is_none() {
            return TestResult::Fail("per-contact field set incomplete");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "hid/touchscreen",
    smoke_touchscreen_detects_two_finger_descriptor
);

fn smoke_touchscreen_rejects_touchpad_descriptor() -> TestResult {
    // The PTP blob's top-level usage is Touch Pad (0x05) — the
    // touchscreen probe should refuse it.
    let blob = crate::ptp::__ptp_descriptor_blob();
    let parsed = match parse(blob) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("parse failed"),
    };
    if crate::touchscreen::detect(&parsed).is_some() {
        return TestResult::Fail("touchscreen::detect should not match a Touch Pad descriptor");
    }
    TestResult::Pass
}
kernel_test_in!(
    "hid/touchscreen",
    smoke_touchscreen_rejects_touchpad_descriptor
);

fn smoke_touchscreen_decodes_report_payload() -> TestResult {
    use crate::touchscreen;
    let blob = touchscreen::__touchscreen_descriptor_blob();
    let parsed = parse(blob).expect("parse");
    let profile = touchscreen::detect(&parsed).expect("detect");

    // Hand-built wire report for the descriptor: 1-byte report id +
    // 2 fingers × (1-byte tip+in_range+pad + 1-byte contact_id +
    // 2-byte X + 2-byte Y) + 1-byte contact count = 1 + 12 + 1 = 14
    // bytes.
    let mut report = alloc::vec![0u8; 1 + 2 * (1 + 1 + 2 + 2) + 1];
    report[0] = 1; // report id
                   // Finger 0
    report[1] = 0b0000_0011; // tip + in_range
    report[2] = 0x05;
    report[3..5].copy_from_slice(&0x1234u16.to_le_bytes());
    report[5..7].copy_from_slice(&0x5678u16.to_le_bytes());
    // Finger 1
    report[7] = 0b0000_0001; // tip only
    report[8] = 0x07;
    report[9..11].copy_from_slice(&0x0F0Fu16.to_le_bytes());
    report[11..13].copy_from_slice(&0x00AAu16.to_le_bytes());
    // Contact Count
    report[13] = 2;

    let decoded = match touchscreen::decode_input(&profile, &report) {
        Ok(d) => d,
        Err(_) => return TestResult::Fail("decode_input failed"),
    };
    if decoded.contact_count != 2 {
        return TestResult::Fail("contact count should be 2");
    }
    if decoded.contacts.len() != 2 {
        return TestResult::Fail("two contacts expected");
    }
    let c0 = &decoded.contacts[0];
    if !c0.tip_switch || c0.contact_id != 0x05 || c0.x != 0x1234 || c0.y != 0x5678 {
        return TestResult::Fail("contact 0 decode wrong");
    }
    if !c0.in_range {
        return TestResult::Fail("contact 0 in_range should be true");
    }
    let c1 = &decoded.contacts[1];
    if !c1.tip_switch || c1.contact_id != 0x07 || c1.x != 0x0F0F || c1.y != 0x00AA {
        return TestResult::Fail("contact 1 decode wrong");
    }
    if c1.in_range {
        return TestResult::Fail("contact 1 in_range should be false");
    }
    TestResult::Pass
}
kernel_test_in!("hid/touchscreen", smoke_touchscreen_decodes_report_payload);

fn smoke_touchscreen_rejects_wrong_report_id() -> TestResult {
    use crate::touchscreen;
    let blob = touchscreen::__touchscreen_descriptor_blob();
    let parsed = parse(blob).expect("parse");
    let profile = touchscreen::detect(&parsed).expect("detect");
    let mut report = alloc::vec![0u8; 32];
    report[0] = 2; // wrong report id
    match touchscreen::decode_input(&profile, &report) {
        Err(_) => TestResult::Pass,
        Ok(_) => TestResult::Fail("mismatched report id should have been rejected"),
    }
}
kernel_test_in!("hid/touchscreen", smoke_touchscreen_rejects_wrong_report_id);

// Synthetic protocol layout: two packed Confidence/Tip fields, packed X/Y,
// and a padded Input Mode report. No device firmware bytes are embedded.
fn smoke_hid_ptp_packed_variables_and_input_mode() -> TestResult {
    let mut blob = alloc::vec![0x05, 0x0d, 0x09, 0x05, 0xa1, 0x01, 0x85, 0x03];
    for _ in 0..2 {
        blob.extend_from_slice(&[
            0x05, 0x0d, 0x09, 0x22, 0xa1, 0x02, 0x09, 0x47, 0x09, 0x42, 0x15, 0x00, 0x25, 0x01,
            0x75, 0x01, 0x95, 0x02, 0x81, 0x02, 0x09, 0x51, 0x25, 0x07, 0x75, 0x03, 0x95, 0x01,
            0x81, 0x02, 0x75, 0x03, 0x81, 0x03, 0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x26, 0xff,
            0x7f, 0x75, 0x10, 0x95, 0x02, 0x81, 0x02, 0xc0,
        ]);
    }
    blob.extend_from_slice(&[
        0x05, 0x0d, 0x09, 0x54, 0x75, 0x08, 0x95, 0x01, 0x81, 0x02, 0xc0, 0x05, 0x0d, 0x09, 0x0e,
        0xa1, 0x01, 0x85, 0x04, 0x09, 0x52, 0x15, 0x00, 0x25, 0x0a, 0x75, 0x08, 0x95, 0x01, 0xb1,
        0x02, 0x75, 0x08, 0x95, 0x01, 0xb1, 0x03, 0xc0,
    ]);
    let Ok(parsed) = parse(&blob) else {
        return TestResult::Fail("packed descriptor parse");
    };
    let Some(profile) = detect(&parsed) else {
        return TestResult::Fail("packed PTP not detected");
    };
    if profile.contacts.len() != 2
        || profile.contacts[0].tip_switch.bit_offset != 1
        || profile.contacts[0]
            .confidence
            .as_ref()
            .map(|f| f.bit_offset)
            != Some(0)
        || profile.contacts[0].y.as_ref().map(|f| f.bit_offset) != Some(24)
        || profile.contacts[1].tip_switch.bit_offset != 41
    {
        return TestResult::Fail("packed variable element offsets");
    }
    // Two five-byte contact slots + one contact-count byte, prefixed by ID3.
    let raw = [3, 0x0f, 0xd2, 0x04, 0xa4, 0x01, 0, 0, 0, 0, 0, 1];
    let Ok(report) = decode_input(&profile, &raw) else {
        return TestResult::Fail("packed input decode");
    };
    let contact = &report.contacts[0];
    if !contact.tip_switch
        || !contact.confidence
        || contact.contact_id != 3
        || contact.x != 1234
        || contact.y != 420
        || report.contact_count != 1
    {
        return TestResult::Fail("packed input values");
    }
    if build_mode_feature_report(&profile, mode::MULTI_TOUCH) != Some(alloc::vec![4, 3, 0]) {
        return TestResult::Fail("InputMode0x52 or full padded Feature report");
    }
    TestResult::Pass
}
kernel_test_in!("hid", smoke_hid_ptp_packed_variables_and_input_mode);

/// Padding that names the usage of the data behind it hides nothing.
fn smoke_hid_ptp_constant_contact_id() -> TestResult {
    #[rustfmt::skip]
    let blob = [
        0x05, 0x0d, 0x09, 0x05, 0xa1, 0x01, 0x85, 0x03, // Touch Pad, report 3
        0x09, 0x22, 0xa1, 0x02, 0x15, 0x00, 0x25, 0x01, // Finger
        0x09, 0x42, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02, // Tip Switch
        0x09, 0x51, 0x25, 0x07, 0x75, 0x03, 0x81, 0x03, // Contact ID, constant
        0x09, 0x51, 0x75, 0x04, 0x81, 0x02, // Contact ID, data
        0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x26, 0xff, 0x7f, // X, Y
        0x75, 0x10, 0x95, 0x02, 0x81, 0x02, 0xc0,
        0x05, 0x0d, 0x09, 0x54, 0x75, 0x08, 0x95, 0x01, 0x81, 0x02, // Contact Count
        0xc0,
    ];
    let Ok(parsed) = parse(&blob) else {
        return TestResult::Fail("descriptor parse");
    };
    let Some(profile) = detect(&parsed) else {
        return TestResult::Fail("PTP not detected");
    };
    let id = profile.contacts[0].contact_id.as_ref();
    if profile.contacts.len() != 1 || id.map(|f| f.bit_offset) != Some(4) {
        return TestResult::Fail("the contact id is the data behind the padding");
    }
    TestResult::Pass
}
kernel_test_in!("hid", smoke_hid_ptp_constant_contact_id);

// ── HID device-group scan (issue #2822) ──────────────────────────
// Linux `hid_scan_report` (`drivers/hid/hid-core.c:934-998`,
// v7.4-rc5): the group is derived from the descriptor's usages
// plus the descriptor VID:PID, never from the ACPI `_HID`.

fn smoke_group_scan_generic_keyboard() -> TestResult {
    use crate::group::{scan_group, HidGroup};
    let d = parse(crate::keyboard::__boot_keyboard_descriptor_blob()).expect("parse");
    if scan_group(&d, 0x1234, 0x5678) != HidGroup::Generic {
        return TestResult::Fail("boot keyboard must scan Generic");
    }
    TestResult::Pass
}
kernel_test_in!("hid/group", smoke_group_scan_generic_keyboard);

fn smoke_group_scan_ptp_is_multitouch_not_rmi() -> TestResult {
    use crate::group::{scan_group, HidGroup};
    // A Precision Touchpad descriptor: ContactID input, no Win8
    // Feature signature. A Synaptics VID must NOT flip it to RMI
    // — Linux's RMI branch requires the group to still be
    // Generic, and a PTP device is Multitouch.
    let d = parse(crate::ptp::__ptp_descriptor_blob()).expect("parse");
    let group = scan_group(&d, 0x06CB, 0x0000);
    if group != HidGroup::Multitouch {
        return TestResult::Fail("PTP descriptor must scan Multitouch, even for Synaptics");
    }
    if !group.is_multitouch() {
        return TestResult::Fail("Multitouch must route to hid-multitouch");
    }
    TestResult::Pass
}
kernel_test_in!("hid/group", smoke_group_scan_ptp_is_multitouch_not_rmi);

fn smoke_group_scan_win8_feature_is_multitouch_win8() -> TestResult {
    use crate::group::{scan_group, HidGroup};
    // Touch Pad Application Collection with a ContactID input,
    // plus the Win8 Feature signature: vendor usage 0xFF00:0xC5
    // with Report Count 256 / Size 8.
    let blob = [
        0x05, 0x0D, // Usage Page (Digitizer)
        0x09, 0x05, // Usage (Touch Pad)
        0xA1, 0x01, // Collection (Application)
        0x85, 0x01, //   Report ID (1)
        0x09, 0x51, //   Usage (Contact ID)
        0x75, 0x08, 0x95, 0x01, // Size 8, Count 1
        0x81, 0x02, //   Input (Data,Var,Abs)
        0xC0, // End Collection
        0x06, 0x00, 0xFF, // Usage Page (Vendor 0xFF00)
        0x0B, 0xC5, 0x00, 0x00, 0xFF, // Usage (0xFF0000C5, 4-byte form)
        0x85, 0x02, //   Report ID (2)
        0x75, 0x08, //   Report Size (8)
        0x96, 0x00, 0x01, // Report Count (256)
        0xB1, 0x02, //   Feature (Data,Var,Abs)
    ];
    let d = parse(&blob).expect("parse");
    let group = scan_group(&d, 0x1234, 0x5678);
    if group != HidGroup::MultitouchWin8 {
        return TestResult::Fail("ContactID + Win8 Feature must scan MultitouchWin8");
    }
    if !group.is_multitouch() {
        return TestResult::Fail("MultitouchWin8 must route to hid-multitouch");
    }
    // The same descriptor without the Win8 signature is plain
    // Multitouch: drop the Feature item (last two bytes).
    let d2 = parse(&blob[..blob.len() - 2]).expect("parse");
    if scan_group(&d2, 0x1234, 0x5678) != HidGroup::Multitouch {
        return TestResult::Fail("without the Win8 Feature the group must be Multitouch");
    }
    TestResult::Pass
}
kernel_test_in!(
    "hid/group",
    smoke_group_scan_win8_feature_is_multitouch_win8
);

fn smoke_group_scan_sensor_hub() -> TestResult {
    use crate::group::{scan_group, HidGroup};
    // Accelerometer: Sensor-page Application Collection, no
    // ContactID anywhere.
    let d = parse(ACCEL_DESCRIPTOR).expect("parse");
    let group = scan_group(&d, 0x1234, 0x5678);
    if group != HidGroup::SensorHub {
        return TestResult::Fail("sensor Application Collection must scan SensorHub");
    }
    if group.is_multitouch() {
        return TestResult::Fail("SensorHub must not route to hid-multitouch");
    }
    TestResult::Pass
}
kernel_test_in!("hid/group", smoke_group_scan_sensor_hub);

fn smoke_group_scan_synaptics_vendor_pointer_is_rmi() -> TestResult {
    use crate::group::{scan_group, HidGroup};
    // Synaptics vendor-format shape: a Generic-Desktop Pointer
    // collection plus a vendor-page (0xFF00) collection, no
    // ContactID input. Linux's scan flags (GD_POINTER +
    // VENDOR_SPECIFIC) plus a Synaptics VID put it in the RMI
    // group; any other VID stays Generic.
    let blob = [
        0x05, 0x01, // Usage Page (Generic Desktop)
        0x09, 0x01, // Usage (Pointer)
        0xA1, 0x01, // Collection (Application)
        0x85, 0x01, //   Report ID (1)
        0x09, 0x30, //   Usage (X)
        0x75, 0x10, 0x95, 0x01, // Size 16, Count 1
        0x81, 0x02, //   Input (Data,Var,Abs)
        0xC0, // End Collection
        0x06, 0x00, 0xFF, // Usage Page (Vendor 0xFF00)
        0x09, 0x01, // Usage (0x01)
        0xA1, 0x01, // Collection (Application)
        0x85, 0x02, //   Report ID (2)
        0x75, 0x08, 0x95, 0x01, // Size 8, Count 1
        0x81, 0x02, //   Input (Data,Var,Abs)
        0xC0, // End Collection
    ];
    let d = parse(&blob).expect("parse");
    if scan_group(&d, 0x06CB, 0x0000) != HidGroup::Rmi {
        return TestResult::Fail("Synaptics vendor pointer must scan Rmi");
    }
    if scan_group(&d, 0x1234, 0x5678) != HidGroup::Generic {
        return TestResult::Fail("non-Synaptics vendor pointer must stay Generic");
    }
    TestResult::Pass
}
kernel_test_in!(
    "hid/group",
    smoke_group_scan_synaptics_vendor_pointer_is_rmi
);

fn smoke_group_scan_wacom_vendor_is_wacom() -> TestResult {
    use crate::group::{scan_group, HidGroup};
    // Any Wacom VID overrides the descriptor walk.
    let d = parse(crate::keyboard::__boot_keyboard_descriptor_blob()).expect("parse");
    if scan_group(&d, 0x056A, 0x0000) != HidGroup::Wacom {
        return TestResult::Fail("Wacom VID must scan Wacom");
    }
    TestResult::Pass
}
kernel_test_in!("hid/group", smoke_group_scan_wacom_vendor_is_wacom);

fn smoke_group_scan_google_vendor_is_vivaldi() -> TestResult {
    use crate::group::{scan_group, HidGroup};
    // Google-vendor page 0xFFD1, usage 0x0001, at a collection
    // open.
    let blob = [
        0x06, 0xD1, 0xFF, // Usage Page (Vendor 0xFFD1)
        0x09, 0x01, // Usage (0x0001)
        0xA1, 0x01, // Collection (Application)
        0x85, 0x01, //   Report ID (1)
        0x75, 0x08, 0x95, 0x01, // Size 8, Count 1
        0x81, 0x02, //   Input (Data,Var,Abs)
        0xC0, // End Collection
    ];
    let d = parse(&blob).expect("parse");
    if scan_group(&d, 0x1234, 0x5678) != HidGroup::Vivaldi {
        return TestResult::Fail("Google-vendor usage 0x0001 must scan Vivaldi");
    }
    TestResult::Pass
}
kernel_test_in!("hid/group", smoke_group_scan_google_vendor_is_vivaldi);

fn smoke_group_scan_touchscreen_shape_routes_to_screen() -> TestResult {
    use crate::group::{scan_group, HidGroup};
    // The descriptor shape a HID-mode Goodix touchscreen
    // presents: a Touch Screen Application Collection with
    // ContactID inputs, no Touch Pad collection. Routing keys
    // on the descriptor alone — the ACPI `_HID` string plays no
    // role — so this shape takes the touchscreen path (group
    // Multitouch, touchscreen profile present, PTP profile
    // absent), never the PTP touchpad path. That is the GDIX
    // split at the classification layer (issue #2822).
    let d = parse(crate::touchscreen::__touchscreen_descriptor_blob()).expect("parse");
    if scan_group(&d, 0x27C6, 0x0000) != HidGroup::Multitouch {
        return TestResult::Fail("touchscreen descriptor must scan Multitouch");
    }
    if crate::ptp::detect(&d).is_some() {
        return TestResult::Fail("touchscreen descriptor must not match the PTP profile");
    }
    if crate::touchscreen::detect(&d).is_none() {
        return TestResult::Fail("touchscreen descriptor must match the touchscreen profile");
    }
    TestResult::Pass
}
kernel_test_in!(
    "hid/group",
    smoke_group_scan_touchscreen_shape_routes_to_screen
);
