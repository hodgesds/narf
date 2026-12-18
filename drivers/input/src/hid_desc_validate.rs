// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! HID report-descriptor hardening validator (#4139 remainder).
//!
//! Linux `drivers/hid/hid-core.c` (`hid_parse_report`) refuses
//! descriptors whose collections do not balance, whose Push/Pop
//! stack underflows, or whose report fields would allocate absurd
//! report sizes, before any driver sees them. This module is that
//! gate as a pure function: it walks short and long items, tracks
//! collection depth, the Push/Pop stack, and the largest
//! report-size × report-count product per report type, and refuses
//! the whole descriptor on the first structural defect. It does not
//! build usages or reports; the existing parsers consume only
//! descriptors this gate admitted. Wacom wiring and per-client
//! evdev rings remain the #4139 remainder.

/// Maximum collection nesting accepted (Linux caps the collection
/// stack; real descriptors nest a handful deep).
pub const MAX_COLLECTION_DEPTH: usize = 32;
/// Maximum Push nesting accepted.
pub const MAX_PUSH_DEPTH: usize = 32;
/// Largest single field width, in bits, accepted in a report.
pub const MAX_REPORT_BITS: u32 = 65_536;
/// Largest report count accepted for one field.
pub const MAX_REPORT_COUNT: u32 = 65_536;

/// Why a descriptor was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DescError {
    /// Empty descriptor.
    Empty,
    /// An item's data runs past the end of the descriptor.
    Truncated,
    /// End Collection with no open collection.
    UnbalancedEndCollection,
    /// Descriptor ended with collections still open.
    UnclosedCollection,
    /// Collection nesting past [`MAX_COLLECTION_DEPTH`].
    CollectionTooDeep,
    /// Pop with an empty Push stack.
    PopUnderflow,
    /// Push nesting past [`MAX_PUSH_DEPTH`].
    PushTooDeep,
    /// Report Size above [`MAX_REPORT_BITS`].
    ReportSizeTooLarge,
    /// Report Count above [`MAX_REPORT_COUNT`].
    ReportCountTooLarge,
    /// Report Size × Report Count overflows the report budget.
    ReportTooLarge,
    /// A Main item appears outside any collection.
    MainOutsideCollection,
}

/// What a valid descriptor contains, for the caller's caps.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DescSummary {
    /// Total items walked (short + long).
    pub items: usize,
    /// Collections opened (and closed).
    pub collections: usize,
    /// Deepest collection nesting seen.
    pub max_depth: usize,
    /// Input main items.
    pub inputs: usize,
    /// Output main items.
    pub outputs: usize,
    /// Feature main items.
    pub features: usize,
    /// Largest report-size × report-count product, in bits.
    pub max_field_bits: u32,
}

const TYPE_MAIN: u8 = 0;
const TYPE_GLOBAL: u8 = 1;
const TYPE_LOCAL: u8 = 2;
const TAG_MAIN_INPUT: u8 = 8;
const TAG_MAIN_OUTPUT: u8 = 9;
const TAG_MAIN_COLLECTION: u8 = 10;
const TAG_MAIN_FEATURE: u8 = 11;
const TAG_MAIN_END_COLLECTION: u8 = 12;
const TAG_GLOBAL_REPORT_SIZE: u8 = 7;
const TAG_GLOBAL_REPORT_COUNT: u8 = 9;
const TAG_GLOBAL_PUSH: u8 = 10;
const TAG_GLOBAL_POP: u8 = 11;

/// Item data length for a short-item size code (3 means 4 bytes).
fn short_len(code: u8) -> usize {
    match code {
        0 => 0,
        1 => 1,
        2 => 2,
        _ => 4,
    }
}

/// Little-endian unsigned value of an item's data.
fn item_value(data: &[u8]) -> u32 {
    let mut v = 0u32;
    for (i, b) in data.iter().enumerate() {
        v |= u32::from(*b) << (8 * i);
    }
    v
}

/// Validate `desc` structurally; see the module docs.
pub fn validate(desc: &[u8]) -> Result<DescSummary, DescError> {
    if desc.is_empty() {
        return Err(DescError::Empty);
    }
    let mut s = DescSummary::default();
    let mut depth = 0usize;
    let mut push_depth = 0usize;
    let mut report_size = 0u32;
    let mut report_count = 0u32;
    let mut i = 0usize;
    while i < desc.len() {
        let prefix = desc[i];
        i += 1;
        s.items += 1;
        if prefix == 0xfe {
            // Long item: length byte, tag byte, then data.
            if i + 2 > desc.len() {
                return Err(DescError::Truncated);
            }
            let len = usize::from(desc[i]);
            i += 2;
            if i + len > desc.len() {
                return Err(DescError::Truncated);
            }
            i += len;
            continue;
        }
        let len = short_len(prefix & 0x03);
        let ty = (prefix >> 2) & 0x03;
        let tag = prefix >> 4;
        if i + len > desc.len() {
            return Err(DescError::Truncated);
        }
        let value = item_value(&desc[i..i + len]);
        i += len;
        match (ty, tag) {
            (TYPE_MAIN, TAG_MAIN_COLLECTION) => {
                depth += 1;
                if depth > MAX_COLLECTION_DEPTH {
                    return Err(DescError::CollectionTooDeep);
                }
                s.collections += 1;
                s.max_depth = s.max_depth.max(depth);
            }
            (TYPE_MAIN, TAG_MAIN_END_COLLECTION) => {
                if depth == 0 {
                    return Err(DescError::UnbalancedEndCollection);
                }
                depth -= 1;
            }
            (TYPE_MAIN, TAG_MAIN_INPUT | TAG_MAIN_OUTPUT | TAG_MAIN_FEATURE) => {
                if depth == 0 {
                    return Err(DescError::MainOutsideCollection);
                }
                match tag {
                    TAG_MAIN_INPUT => s.inputs += 1,
                    TAG_MAIN_OUTPUT => s.outputs += 1,
                    _ => s.features += 1,
                }
                let bits = report_size
                    .checked_mul(report_count)
                    .ok_or(DescError::ReportTooLarge)?;
                if bits > MAX_REPORT_BITS {
                    return Err(DescError::ReportTooLarge);
                }
                s.max_field_bits = s.max_field_bits.max(bits);
            }
            (TYPE_GLOBAL, TAG_GLOBAL_REPORT_SIZE) => {
                if value > MAX_REPORT_BITS {
                    return Err(DescError::ReportSizeTooLarge);
                }
                report_size = value;
            }
            (TYPE_GLOBAL, TAG_GLOBAL_REPORT_COUNT) => {
                if value > MAX_REPORT_COUNT {
                    return Err(DescError::ReportCountTooLarge);
                }
                report_count = value;
            }
            (TYPE_GLOBAL, TAG_GLOBAL_PUSH) => {
                push_depth += 1;
                if push_depth > MAX_PUSH_DEPTH {
                    return Err(DescError::PushTooDeep);
                }
            }
            (TYPE_GLOBAL, TAG_GLOBAL_POP) => {
                if push_depth == 0 {
                    return Err(DescError::PopUnderflow);
                }
                push_depth -= 1;
            }
            (TYPE_LOCAL, _) | (TYPE_GLOBAL, _) | (TYPE_MAIN, _) => {}
            _ => {}
        }
    }
    if depth != 0 {
        return Err(DescError::UnclosedCollection);
    }
    if s.collections == 0 {
        return Err(DescError::MainOutsideCollection);
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Mouse-shaped descriptor: collection, 3 buttons + padding,
    // X/Y 8-bit relative, end collection.
    const MOUSE: &[u8] = &[
        0x05, 0x01, 0x09, 0x02, 0xa1, 0x01, 0x09, 0x01, 0xa1, 0x00, 0x05, 0x09, 0x19, 0x01, 0x29,
        0x03, 0x15, 0x00, 0x25, 0x01, 0x95, 0x03, 0x75, 0x01, 0x81, 0x02, 0x95, 0x01, 0x75, 0x05,
        0x81, 0x03, 0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x15, 0x81, 0x25, 0x7f, 0x75, 0x08, 0x95,
        0x02, 0x81, 0x06, 0xc0, 0xc0,
    ];

    #[test]
    fn valid_mouse_descriptor() {
        let s = validate(MOUSE).expect("valid");
        assert_eq!(s.collections, 2);
        assert_eq!(s.max_depth, 2);
        assert_eq!(s.inputs, 3);
        assert_eq!(s.max_field_bits, 16);
    }

    #[test]
    fn structural_defects_refused() {
        assert_eq!(validate(&[]), Err(DescError::Empty));
        assert_eq!(validate(&[0x05]), Err(DescError::Truncated));
        assert_eq!(validate(&[0xc0]), Err(DescError::UnbalancedEndCollection));
        assert_eq!(validate(&[0xa1, 0x01]), Err(DescError::UnclosedCollection));
        assert_eq!(
            validate(&[0x81, 0x02]),
            Err(DescError::MainOutsideCollection)
        );
        // Pop without Push, inside a collection.
        assert_eq!(
            validate(&[0xa1, 0x01, 0xb4, 0xc0]),
            Err(DescError::PopUnderflow)
        );
    }

    #[test]
    fn oversize_fields_refused() {
        // Report size 0x1_0000 (4-byte item) inside a collection.
        let big_size = [0xa1, 0x01, 0x77, 0x00, 0x00, 0x02, 0x00, 0xc0];
        assert_eq!(validate(&big_size), Err(DescError::ReportSizeTooLarge));
        // Size 512 x count 512 = 262144 bits > budget.
        let big_product = [
            0xa1, 0x01, 0x76, 0x00, 0x02, 0x96, 0x00, 0x02, 0x81, 0x02, 0xc0,
        ];
        assert_eq!(validate(&big_product), Err(DescError::ReportTooLarge));
    }

    #[test]
    fn long_items_walked_and_truncation_refused() {
        let ok = [0xa1, 0x01, 0xfe, 0x02, 0x99, 0xaa, 0xbb, 0xc0];
        assert!(validate(&ok).is_ok());
        let bad = [0xa1, 0x01, 0xfe, 0x05, 0x99, 0xaa, 0xc0];
        assert_eq!(validate(&bad), Err(DescError::Truncated));
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
pub mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_hid_desc_validate() -> TestResult {
        let mouse = [
            0x05, 0x01, 0x09, 0x02, 0xa1, 0x01, 0x75, 0x08, 0x95, 0x02, 0x81, 0x06, 0xc0,
        ];
        if validate(&mouse).map(|s| s.max_field_bits) != Ok(16) {
            return TestResult::Fail("valid descriptor refused");
        }
        if validate(&[0xc0]) != Err(DescError::UnbalancedEndCollection) {
            return TestResult::Fail("unbalanced descriptor admitted");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/input", smoke_hid_desc_validate);
}
