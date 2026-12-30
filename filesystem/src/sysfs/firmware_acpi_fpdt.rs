// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux ACPI FPDT ABI: drivers/acpi/acpi_fpdt.c (acpi_init_fpdt,
// fpdt_process_subtable, fpdt_address_valid, FPDT_ATTR).
// Linux kernel credits: see LICENSES.md.

//! `/sys/firmware/acpi/fpdt/`: the Firmware Performance Data Table.
//!
//! The FPDT points at a Firmware Basic Boot Performance Table (FBPT) and
//! an S3 Performance Table (S3PT). Each is published as a root-only binary
//! file, and its records as `boot/`, `suspend/` and `resume/` groups of
//! nanosecond counters. Values are read from the firmware's memory at
//! every read: the firmware rewrites the S3PT records on each resume.
//! A malformed table, subtable or record publishes nothing, as Linux
//! removes the whole `fpdt` directory on any error.

use alloc::format;
use alloc::sync::Arc;
use alloc::vec::Vec;

use super::super::{
    get_or_create_child, kobject_add_fallible_attr, kobject_add_sized_bin_attr, Kobject,
};
use super::{intern, PhysRead, Table};
use crate::FsError;
use narf_lib::tcb_arena::TcbArc;

/// `enum fpdt_subtable_type`.
const SUBTABLE_FBPT: u16 = 0;
const SUBTABLE_S3PT: u16 = 1;
/// `enum fpdt_record_type`.
const RECORD_S3_RESUME: u16 = 0;
const RECORD_S3_SUSPEND: u16 = 1;
const RECORD_BOOT: u16 = 2;
/// `sizeof(struct fpdt_subtable_entry)`, `fpdt_subtable_header`,
/// `fpdt_record_header` and the three records.
const SUBTABLE_ENTRY: u32 = 16;
const SUBTABLE_HEADER: u32 = 8;
const RECORD_HEADER: u32 = 4;
const RESUME_RECORD: u8 = 24;
const SUSPEND_RECORD: u8 = 20;
const BOOT_RECORD: u8 = 48;

/// One `name_ns` file: the record field at `offset`, `width` bytes.
struct Counter {
    name: &'static str,
    offset: u64,
    width: u8,
}

/// The `boot/`, `suspend/` and `resume/` groups.
const BOOT: [Counter; 5] = [
    Counter {
        name: "firmware_start_ns",
        offset: 8,
        width: 8,
    },
    Counter {
        name: "bootloader_load_ns",
        offset: 16,
        width: 8,
    },
    Counter {
        name: "bootloader_launch_ns",
        offset: 24,
        width: 8,
    },
    Counter {
        name: "exitbootservice_start_ns",
        offset: 32,
        width: 8,
    },
    Counter {
        name: "exitbootservice_end_ns",
        offset: 40,
        width: 8,
    },
];
const SUSPEND: [Counter; 2] = [
    Counter {
        name: "suspend_start_ns",
        offset: 4,
        width: 8,
    },
    Counter {
        name: "suspend_end_ns",
        offset: 12,
        width: 8,
    },
];
const RESUME: [Counter; 3] = [
    Counter {
        name: "resume_count",
        offset: 4,
        width: 4,
    },
    Counter {
        name: "resume_prev_ns",
        offset: 8,
        width: 8,
    },
    Counter {
        name: "resume_avg_ns",
        offset: 16,
        width: 8,
    },
];

/// What a successful walk found: the subtables and the records, by
/// physical address.
#[derive(Default)]
struct Found {
    fbpt: Option<(u64, u32)>,
    s3pt: Option<(u64, u32)>,
    boot: Option<u64>,
    suspend: Option<u64>,
    resume: Option<u64>,
}

/// The FPDT error paths (`-EINVAL` / `-ENOMEM`): nothing is published.
struct Invalid;

/// Read `N` bytes at `base + offset`. Firmware lengths never size an
/// allocation: the walk reads each header where it is, as Linux reads
/// through its mapping.
fn read_at<const N: usize>(read: &PhysRead, base: u64, offset: u32) -> Result<[u8; N], Invalid> {
    let phys = base.checked_add(u64::from(offset)).ok_or(Invalid)?;
    let mut buf = [0u8; N];
    if read(phys, &mut buf) {
        Ok(buf)
    } else {
        Err(Invalid)
    }
}

/// The whole of `[base, base + len)` is readable (`acpi_os_map_memory`).
fn mappable(read: &PhysRead, base: u64, len: u32) -> Result<(), Invalid> {
    if len == 0 {
        return Ok(());
    }
    read_at::<1>(read, base, len - 1).map(|_| ())
}

fn u16_at(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn u32_at(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

/// `fpdt_address_valid`: on x86_64 no address bit above the CPU's
/// physical address width (`x86_phys_bits`, CPUID 0x80000008, 36 without
/// the leaf).
///
/// LINUX-GAP: Linux also narrows `x86_phys_bits` by the SME/SEV address
/// reduction when the firmware enabled memory encryption; NARF uses the
/// CPUID width as is.
fn address_valid(address: u64) -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        use narf_arch::x86_64::cpuid::cpuid;
        // SAFETY: leaf 0x8000_0000 is always defined.
        let max = unsafe { cpuid(0x8000_0000, 0).0 };
        let bits = if max >= 0x8000_0008 {
            // SAFETY: the leaf is enumerated.
            let eax = unsafe { cpuid(0x8000_0008, 0).0 };
            eax & 0xff
        } else {
            36
        };
        bits >= 64 || address >> bits == 0
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = address;
        true
    }
}

/// `fpdt_process_subtable`.
fn subtable(
    read: &PhysRead,
    address: u64,
    kind: u16,
    found: &mut Found,
    valid: &dyn Fn(u64) -> bool,
) -> Result<(), Invalid> {
    let signature: &[u8; 4] = if kind == SUBTABLE_FBPT {
        b"FBPT"
    } else {
        b"S3PT"
    };
    if !valid(address) {
        return Err(Invalid);
    }
    let header: [u8; 8] = read_at(read, address, 0)?;
    if &header[..4] != signature {
        return Err(Invalid);
    }
    let length = u32_at(&header, 4);
    if length < SUBTABLE_HEADER {
        return Err(Invalid);
    }
    mappable(read, address, length)?;
    let mut offset = SUBTABLE_HEADER;
    while offset < length {
        let remaining = length - offset;
        if remaining < RECORD_HEADER {
            return Err(Invalid);
        }
        let rh: [u8; 4] = read_at(read, address, offset)?;
        let rtype = u16_at(&rh, 0);
        let rlen = rh[2];
        if u32::from(rlen) < RECORD_HEADER || u32::from(rlen) > remaining {
            return Err(Invalid);
        }
        offset += u32::from(rlen);
        // In range: `read_at` just read the record header there.
        let record = address + u64::from(offset - u32::from(rlen));
        match rtype {
            RECORD_S3_RESUME => {
                if rlen < RESUME_RECORD || kind != SUBTABLE_S3PT {
                    return Err(Invalid);
                }
                // "Duplicate resume performance record found."
                found.resume.get_or_insert(record);
            }
            RECORD_S3_SUSPEND => {
                if rlen < SUSPEND_RECORD {
                    return Err(Invalid);
                }
                // A suspend record outside the S3PT is skipped, not fatal.
                if kind == SUBTABLE_S3PT {
                    found.suspend.get_or_insert(record);
                }
            }
            RECORD_BOOT => {
                if rlen < BOOT_RECORD || kind != SUBTABLE_FBPT {
                    return Err(Invalid);
                }
                found.boot.get_or_insert(record);
            }
            // Other types are reserved (ACPI 6.4).
            _ => {}
        }
    }
    // A second subtable of a kind cannot add its file (EEXIST).
    let slot = if kind == SUBTABLE_FBPT {
        &mut found.fbpt
    } else {
        &mut found.s3pt
    };
    slot.get_or_insert((address, length));
    Ok(())
}

/// `acpi_init_fpdt`'s walk of the FPDT's subtable entries.
fn walk(read: &PhysRead, fpdt: &Table, valid: &dyn Fn(u64) -> bool) -> Result<Found, Invalid> {
    let length = fpdt.length;
    mappable(read, fpdt.phys, length)?;
    let mut found = Found::default();
    let mut offset = 36u32;
    while offset < length {
        if length - offset < SUBTABLE_ENTRY {
            return Err(Invalid);
        }
        let entry: [u8; 16] = read_at(read, fpdt.phys, offset)?;
        let entry_len = u32::from(entry[2]);
        if entry_len < SUBTABLE_ENTRY || entry_len > length - offset {
            return Err(Invalid);
        }
        let kind = u16_at(&entry, 0);
        if kind == SUBTABLE_FBPT || kind == SUBTABLE_S3PT {
            let mut address = [0u8; 8];
            address.copy_from_slice(&entry[8..]);
            subtable(read, u64::from_le_bytes(address), kind, &mut found, valid)?;
        }
        offset += entry_len;
    }
    Ok(found)
}

/// A `name_ns` (or `resume_count`) file reading the record live:
/// `"%llu\n"`, `"%u\n"` for the 32-bit count.
fn add_group(
    fpdt: &TcbArc<Kobject>,
    group: &str,
    record: u64,
    counters: &'static [Counter],
    read: &PhysRead,
) {
    let dir = get_or_create_child(fpdt, group);
    for c in counters {
        let read = read.clone();
        let at = record + c.offset;
        let width = usize::from(c.width);
        kobject_add_fallible_attr(&dir, c.name, move || {
            let mut b = [0u8; 8];
            if !read(at, &mut b[..width]) {
                return Err(FsError::Io(narf_block::BlockError::IOError));
            }
            Ok(format!("{}\n", u64::from_le_bytes(b)))
        });
    }
}

/// A root-only binary file over a subtable (`sysfs_bin_attr_simple_read`).
fn add_subtable(fpdt: &Kobject, name: &'static str, phys: u64, length: u32, read: &PhysRead) {
    let read = read.clone();
    let size = u64::from(length);
    kobject_add_sized_bin_attr(
        fpdt,
        intern(name),
        0o400,
        size,
        Arc::new(move |offset: usize, buf: &mut [u8]| {
            let offset = offset as u64;
            if offset >= size {
                return 0;
            }
            let n = (size - offset).min(buf.len() as u64) as usize;
            if read(phys + offset, &mut buf[..n]) {
                n
            } else {
                0
            }
        }),
    );
}

/// Publish `fpdt/` under `acpi` for the first FPDT in the root table list.
pub(super) fn populate(acpi: &TcbArc<Kobject>, read: &PhysRead, list: &[Table]) {
    populate_with(acpi, read, list, &address_valid);
}

fn populate_with(
    acpi: &TcbArc<Kobject>,
    read: &PhysRead,
    list: &[Table],
    valid: &dyn Fn(u64) -> bool,
) {
    acpi.remove_child("fpdt");
    let Some(fpdt) = list.iter().find(|t| &t.signature == b"FPDT") else {
        return;
    };
    let Ok(found) = walk(read, fpdt, valid) else {
        return;
    };
    let dir = get_or_create_child(acpi, "fpdt");
    if let Some(record) = found.boot {
        add_group(&dir, "boot", record, &BOOT, read);
    }
    if let Some(record) = found.suspend {
        add_group(&dir, "suspend", record, &SUSPEND, read);
    }
    if let Some(record) = found.resume {
        add_group(&dir, "resume", record, &RESUME, read);
    }
    if let Some((phys, length)) = found.fbpt {
        add_subtable(&dir, "FBPT", phys, length, read);
    }
    if let Some((phys, length)) = found.s3pt {
        add_subtable(&dir, "S3PT", phys, length, read);
    }
}

// ── Smoke tests ───────────────────────────────────────────────────────

fn record(rtype: u16, len: u8, fields: &[(usize, u64)]) -> Vec<u8> {
    let mut r = alloc::vec![0u8; usize::from(len)];
    r[..2].copy_from_slice(&rtype.to_le_bytes());
    r[2] = len;
    r[3] = 1;
    for &(off, v) in fields {
        let bytes = v.to_le_bytes();
        let n = (usize::from(len) - off).min(8);
        r[off..off + n].copy_from_slice(&bytes[..n]);
    }
    r
}

fn sub(sig: &[u8; 4], records: &[Vec<u8>]) -> Vec<u8> {
    let mut t = sig.to_vec();
    let len = 8 + records.iter().map(Vec::len).sum::<usize>();
    t.extend_from_slice(&(len as u32).to_le_bytes());
    for r in records {
        t.extend_from_slice(r);
    }
    t
}

fn fpdt(entries: &[(u16, u64)]) -> Vec<u8> {
    let mut t = alloc::vec![0u8; 36];
    t[..4].copy_from_slice(b"FPDT");
    for &(kind, address) in entries {
        let mut e = [0u8; 16];
        e[..2].copy_from_slice(&kind.to_le_bytes());
        e[2] = 16;
        e[8..].copy_from_slice(&address.to_le_bytes());
        t.extend_from_slice(&e);
    }
    let len = t.len() as u32;
    t[4..8].copy_from_slice(&len.to_le_bytes());
    t
}

fn smoke_sysfs_acpi_fpdt() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let boot = record(
        RECORD_BOOT,
        BOOT_RECORD,
        &[(8, 11), (16, 22), (24, 33), (32, 44), (40, 55)],
    );
    let resume = record(
        RECORD_S3_RESUME,
        RESUME_RECORD,
        &[(4, 3), (8, 900), (16, 800)],
    );
    let suspend = record(RECORD_S3_SUSPEND, SUSPEND_RECORD, &[(4, 7), (12, 9)]);
    let fbpt = sub(b"FBPT", &[boot.clone(), boot]);
    let s3pt = sub(b"S3PT", &[resume, suspend, record(9, 8, &[])]);
    let good = fpdt(&[(SUBTABLE_FBPT, 0x2000), (SUBTABLE_S3PT, 0x3000), (7, 0)]);
    // A boot record inside the S3PT is a firmware bug that removes it all.
    let bad_s3pt = sub(b"S3PT", &[record(RECORD_BOOT, BOOT_RECORD, &[])]);
    let read = super::fake_memory(alloc::vec![
        (0x1000, good.clone()),
        (0x2000, fbpt.clone()),
        (0x3000, s3pt.clone()),
        (
            0x4000,
            fpdt(&[(SUBTABLE_FBPT, 0x2000), (SUBTABLE_S3PT, 0x5000)])
        ),
        (0x5000, bad_s3pt),
        (0x6000, fpdt(&[(SUBTABLE_FBPT, 0x7000)])),
    ]);
    let table = |phys: u64, len: usize| Table {
        signature: *b"FPDT",
        phys,
        length: len as u32,
    };
    super::super::__reset_for_test();
    let acpi = get_or_create_child(&get_or_create_child(&super::get_root(), "firmware"), "acpi");
    let all = |_: u64| true;
    let result = (|| -> Result<(), &'static str> {
        populate_with(&acpi, &read, &[table(0x1000, good.len())], &all);
        let dir = acpi.get_child("fpdt").ok_or("no fpdt/")?;
        let show = |group: &str, name: &str| dir.get_child(group).and_then(|g| g.attr_show(name));
        if show("boot", "firmware_start_ns").as_deref() != Some("11\n")
            || show("boot", "exitbootservice_end_ns").as_deref() != Some("55\n")
            || show("resume", "resume_count").as_deref() != Some("3\n")
            || show("resume", "resume_avg_ns").as_deref() != Some("800\n")
            || show("suspend", "suspend_end_ns").as_deref() != Some("9\n")
        {
            return Err("fpdt counters differ from acpi_fpdt.c");
        }
        let mut buf = [0u8; 128];
        if dir.bin_attr_size("FBPT") != Some(fbpt.len() as u64)
            || dir.attr_mode("S3PT") != Some(0o400)
            || dir.bin_attr_read("S3PT", 0, &mut buf) != Some(s3pt.len())
            || buf[..s3pt.len()] != s3pt[..]
        {
            return Err("FBPT/S3PT must be the root-only subtables");
        }
        // The x86 address check, a bad record and an unreadable subtable
        // each drop the whole directory.
        populate_with(&acpi, &read, &[table(0x1000, good.len())], &|a| a < 0x3000);
        if acpi.get_child("fpdt").is_some() {
            return Err("an invalid subtable address must drop fpdt/");
        }
        populate_with(&acpi, &read, &[table(0x4000, 68)], &all);
        if acpi.get_child("fpdt").is_some() {
            return Err("a boot record in the S3PT must drop fpdt/");
        }
        populate_with(&acpi, &read, &[table(0x6000, 52)], &all);
        if acpi.get_child("fpdt").is_some() {
            return Err("an unmapped subtable must drop fpdt/");
        }
        Ok(())
    })();
    super::super::__reset_for_test();
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
narf_kernel_test::kernel_test_in!("filesystem/sysfs/firmware-acpi", smoke_sysfs_acpi_fpdt);
