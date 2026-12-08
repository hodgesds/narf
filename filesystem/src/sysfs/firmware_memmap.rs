// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux firmware memory map ABI: drivers/firmware/memmap.c
// (firmware_map_add_entry, start_show / end_show / type_show) fed by
// arch/x86/kernel/e820.c (e820__update_table, e820_type_to_string,
// e820__reserve_resources).
// Linux kernel credits: see LICENSES.md.

//! `/sys/firmware/memmap/<N>/{start,end,type}`: the memory map the
//! bootloader handed over, raw E820 types kept, sanitized as
//! `e820__update_table` sanitizes it (sorted, overlaps resolved to the
//! highest type, touching ranges of one type merged), one directory per
//! range with an inclusive `end` (kexec-tools reads this map).

use alloc::format;
use alloc::string::ToString;
use alloc::vec::Vec;

use super::{get_or_create_child, get_root, kobject_add_attr};

/// One sanitized range: `[start, end)` and its E820 type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Range {
    start: u64,
    end: u64,
    ty: u32,
}

/// `e820_type_to_string`.
fn type_name(ty: u32) -> &'static str {
    match ty {
        1 => "System RAM",
        3 => "ACPI Tables",
        4 => "ACPI Non-volatile Storage",
        5 => "Unusable memory",
        12 => "Persistent Memory (legacy)",
        7 => "Persistent Memory",
        2 => "Reserved",
        0xefff_ffff => "Soft Reserved",
        _ => "Unknown E820 type",
    }
}

/// `e820__update_table`: drop empty and wrapping entries, give every
/// stretch covered by several entries the highest of their types, and
/// merge touching stretches of one type, in address order.
fn sanitize(entries: &[(u64, u64, u32)]) -> Vec<Range> {
    let ranges: Vec<Range> = entries
        .iter()
        .filter(|&&(_, len, _)| len != 0)
        .filter_map(|&(start, len, ty)| {
            Some(Range {
                start,
                end: start.checked_add(len)?,
                ty,
            })
        })
        .collect();
    let mut points: Vec<u64> = ranges.iter().flat_map(|r| [r.start, r.end]).collect();
    points.sort_unstable();
    points.dedup();
    let mut out: Vec<Range> = Vec::new();
    for w in points.windows(2) {
        let (a, b) = (w[0], w[1]);
        let Some(ty) = ranges
            .iter()
            .filter(|r| r.start <= a && b <= r.end)
            .map(|r| r.ty)
            .max()
        else {
            continue;
        };
        match out.last_mut() {
            Some(last) if last.end == a && last.ty == ty => last.end = b,
            _ => out.push(Range {
                start: a,
                end: b,
                ty,
            }),
        }
    }
    out
}

fn publish(ranges: &[Range]) {
    let firmware = get_or_create_child(&get_root(), "firmware");
    firmware.remove_child("memmap");
    let memmap = get_or_create_child(&firmware, "memmap");
    for (n, r) in ranges.iter().enumerate() {
        let entry = get_or_create_child(&memmap, &n.to_string());
        // `firmware_map_add_entry` stores the inclusive end.
        let (start, end, ty) = (r.start, r.end - 1, type_name(r.ty));
        kobject_add_attr(&entry, "start", move || format!("0x{start:x}\n"));
        kobject_add_attr(&entry, "end", move || format!("0x{end:x}\n"));
        kobject_add_attr(&entry, "type", move || format!("{ty}\n"));
    }
}

/// Publish the boot memory map (the `firmware` provider).
pub(super) fn populate() {
    let raw: Vec<_> = narf_boot::x86_64::firmware_memory_map()
        .map(|e| (e.start, e.len, e.e820_type))
        .collect();
    if !raw.is_empty() {
        publish(&sanitize(&raw));
    }
}

// ── Smoke tests ───────────────────────────────────────────────────────

fn smoke_sysfs_firmware_memmap() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    // Out of order, a zero-length entry, two touching RAM entries, and a
    // reserved hole punched into RAM (reserved wins the overlap).
    let raw = [
        (0x10_0000, 0x7f0_0000, 1),
        (0, 0x9_fc00, 1),
        (0x9_fc00, 0x400, 2),
        (0x5000, 0, 3),
        (0x800_0000, 0x10_0000, 1),
        (0x200_0000, 0x1000, 2),
        (0xfee0_0000, 0x1000, 99),
    ];
    let ranges = sanitize(&raw);
    let want = [
        (0, 0x9_fc00, 1),
        (0x9_fc00, 0xa_0000, 2),
        (0x10_0000, 0x200_0000, 1),
        (0x200_0000, 0x200_1000, 2),
        (0x200_1000, 0x810_0000, 1),
        (0xfee0_0000, 0xfee0_1000, 99),
    ];
    if ranges.len() != want.len()
        || ranges
            .iter()
            .zip(want)
            .any(|(r, (s, e, t))| (r.start, r.end, r.ty) != (s, e, t))
    {
        return TestResult::Fail("memmap differs from e820__update_table");
    }
    super::__reset_for_test();
    publish(&ranges);
    let entry = |n: &str| {
        get_root()
            .get_child("firmware")
            .and_then(|f| f.get_child("memmap"))
            .and_then(|m| m.get_child(n))
    };
    let show = |n: &str, a: &str| entry(n).and_then(|e| e.attr_show(a)).unwrap_or_default();
    let ok = show("0", "start") == "0x0\n"
        && show("0", "end") == "0x9fbff\n"
        && show("0", "type") == "System RAM\n"
        && show("1", "type") == "Reserved\n"
        && show("4", "end") == "0x80fffff\n"
        && show("5", "type") == "Unknown E820 type\n"
        && entry("6").is_none();
    super::__reset_for_test();
    if !ok {
        return TestResult::Fail("memmap entry attributes differ from memmap.c");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "filesystem/sysfs/firmware-memmap",
    smoke_sysfs_firmware_memmap
);
