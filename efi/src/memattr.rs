// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Adapted from Linux (v7.4-rc5) drivers/firmware/efi/memattr.c (efi_memattr_init,
// entry_is_valid, efi_memattr_apply_permissions) and
// arch/x86/platform/efi/efi_64.c (__map_region, efi_update_mem_attr).

//! Runtime-region page permissions and the EFI Memory Attributes
//! Table (UEFI 2.10 §4.6.4).
//!
//! `EfiRuntimeServicesCode` regions hold whole PE/COFF images, whose
//! writable `.data` sits next to their `.text`. Mapping such a region
//! read-only makes the first runtime call that updates a firmware
//! global fault. Linux therefore maps runtime code RW+X and data
//! RW+NX (`__map_region`), uncached unless the descriptor says
//! `EFI_MEMORY_WB`, then tightens both with the Memory Attributes
//! Table when firmware publishes one: each entry describes a
//! sub-range of one runtime region with `EFI_MEMORY_RO` (no write)
//! and/or `EFI_MEMORY_XP` (no execute).
//!
//! Everything here is pure computation over byte slices; the frame
//! reads the table out of firmware memory and turns [`PagePerms`]
//! into page-table flags.

use crate::runtime::{
    EfiMemoryDescriptor, MEMORY_TYPE_RUNTIME_SERVICES_CODE, MEMORY_TYPE_RUNTIME_SERVICES_DATA,
};

/// `EFI_MEMORY_ATTRIBUTES_TABLE_GUID`
/// `{dcfa911d-26eb-469f-a220-38b7dc461220}` in EFI wire byte order
/// (data1..data3 little-endian), as configuration-table lookups
/// compare it.
pub const EFI_MEMORY_ATTRIBUTES_TABLE_GUID: [u8; 16] = [
    0x1d, 0x91, 0xfa, 0xdc, 0xeb, 0x26, 0x9f, 0x46, 0xa2, 0x20, 0x38, 0xb7, 0xdc, 0x46, 0x12, 0x20,
];

/// `EFI_MEMORY_WB`: the region supports write-back caching.
pub const EFI_MEMORY_WB: u64 = 1 << 3;
/// `EFI_MEMORY_XP`: execute-protected.
pub const EFI_MEMORY_XP: u64 = 1 << 14;
/// `EFI_MEMORY_RO`: read-only.
pub const EFI_MEMORY_RO: u64 = 1 << 17;

/// Size of the table header: version, number of entries,
/// descriptor size, flags (all `u32`).
pub const HEADER_SIZE: usize = 16;

/// Highest table version Linux (and this parser) understands.
pub const MAX_VERSION: u32 = 2;

/// Entry-count bound (Linux `efi_memattr_init`: 64k). The table
/// may list several entries per runtime region, so the memory-map
/// size is no bound.
pub const MAX_ENTRIES: u32 = 64 * 1024;

const DESCRIPTOR_SIZE: usize = core::mem::size_of::<EfiMemoryDescriptor>();

/// Final permissions for one page of a runtime region.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PagePerms {
    pub writable: bool,
    pub executable: bool,
    pub cacheable: bool,
}

/// Why a Memory Attributes Table is ignored (Linux warns and maps
/// with the base permissions only).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TableError {
    /// Fewer bytes than the 16-byte header.
    Short,
    /// Version above [`MAX_VERSION`].
    Version(u32),
    /// Descriptor size below 40 or above the memory map's stride.
    DescriptorSize(u32),
    /// More than [`MAX_ENTRIES`] entries.
    TooManyEntries(u32),
}

/// A Memory Attributes Table header plus its entry bytes.
#[derive(Copy, Clone, Debug)]
pub struct MemAttrTable<'a> {
    pub version: u32,
    pub entry_count: u32,
    pub descriptor_size: u32,
    pub flags: u32,
    entries: &'a [u8],
}

/// Read the header from the first [`HEADER_SIZE`] bytes of a
/// table: `(version, entry_count, descriptor_size, flags)`.
pub fn header(bytes: &[u8]) -> Result<(u32, u32, u32, u32), TableError> {
    let field = |i: usize| -> Option<u32> {
        let b = bytes.get(i * 4..i * 4 + 4)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    match (field(0), field(1), field(2), field(3)) {
        (Some(v), Some(n), Some(s), Some(f)) => Ok((v, n, s, f)),
        _ => Err(TableError::Short),
    }
}

/// Validate a header like Linux `efi_memattr_init` and return the
/// table's total byte length (header + entries).
/// `memmap_descriptor_size` is the firmware's memory-map stride.
pub fn table_len(bytes: &[u8], memmap_descriptor_size: usize) -> Result<usize, TableError> {
    let (version, count, desc_size, _) = header(bytes)?;
    if version > MAX_VERSION {
        return Err(TableError::Version(version));
    }
    if (desc_size as usize) < DESCRIPTOR_SIZE || desc_size as usize > memmap_descriptor_size {
        return Err(TableError::DescriptorSize(desc_size));
    }
    if count > MAX_ENTRIES {
        return Err(TableError::TooManyEntries(count));
    }
    Ok(HEADER_SIZE + count as usize * desc_size as usize)
}

impl<'a> MemAttrTable<'a> {
    /// Parse a complete table (`bytes` covers at least [`table_len`]).
    pub fn parse(bytes: &'a [u8], memmap_descriptor_size: usize) -> Result<Self, TableError> {
        let len = table_len(bytes, memmap_descriptor_size)?;
        let (version, entry_count, descriptor_size, flags) = header(bytes)?;
        let entries = bytes.get(HEADER_SIZE..len).ok_or(TableError::Short)?;
        Ok(Self {
            version,
            entry_count,
            descriptor_size,
            flags,
            entries,
        })
    }

    /// Entry `i` (its 40-byte descriptor prefix).
    pub fn entry(&self, i: u32) -> Option<EfiMemoryDescriptor> {
        let start = i as usize * self.descriptor_size as usize;
        let b = self.entries.get(start..start + DESCRIPTOR_SIZE)?;
        let u64_at = |o: usize| {
            let mut w = [0u8; 8];
            w.copy_from_slice(&b[o..o + 8]);
            u64::from_le_bytes(w)
        };
        Some(EfiMemoryDescriptor {
            memory_type: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            physical_start: u64_at(8),
            virtual_start: u64_at(16),
            number_of_pages: u64_at(24),
            attribute: u64_at(32),
        })
    }

    /// Entries passing Linux `entry_is_valid` against `map`.
    pub fn valid_entries<'m>(
        &'m self,
        map: &'m [EfiMemoryDescriptor],
    ) -> impl Iterator<Item = EfiMemoryDescriptor> + 'm {
        (0..self.entry_count)
            .filter_map(|i| self.entry(i))
            .filter(move |e| entry_is_valid(e, map))
    }
}

/// Linux `entry_is_valid`: a runtime code/data entry that lies
/// inside exactly one runtime region of the memory map, of the same
/// type. (Linux also rejects entries not aligned to its page size;
/// with 4 KiB pages that is the EFI page size, always satisfied.)
pub fn entry_is_valid(e: &EfiMemoryDescriptor, map: &[EfiMemoryDescriptor]) -> bool {
    if e.memory_type != MEMORY_TYPE_RUNTIME_SERVICES_CODE
        && e.memory_type != MEMORY_TYPE_RUNTIME_SERVICES_DATA
    {
        return false;
    }
    let Some(e_end) = e.physical_start.checked_add(e.byte_len()) else {
        return false;
    };
    for md in map.iter().filter(|md| md.is_runtime()) {
        let md_start = md.physical_start;
        let md_len = md.byte_len();
        if md_start > e.physical_start || e.physical_start - md_start >= md_len {
            continue;
        }
        // This region covers the entry's start: it must cover the
        // end too, and agree on the type.
        return md_start.saturating_add(md_len) >= e_end && md.memory_type == e.memory_type;
    }
    false
}

/// Base permissions for a runtime region (Linux `__map_region`):
/// always writable; executable only for runtime code (PE images
/// mix `.text` and `.data`); cacheable only with `EFI_MEMORY_WB`,
/// so MMIO regions are mapped uncached.
pub fn base_perms(md: &EfiMemoryDescriptor) -> PagePerms {
    PagePerms {
        writable: true,
        executable: md.memory_type == MEMORY_TYPE_RUNTIME_SERVICES_CODE,
        cacheable: md.attribute & EFI_MEMORY_WB != 0,
    }
}

/// Linux `entry_is_valid` for an entry that covers a page of runtime
/// region `md`. Memory-map regions never overlap (UEFI 2.10 §7.2),
/// so the first runtime region covering the entry's start, the one
/// Linux checks, is `md` exactly when the entry starts inside `md`.
/// O(1), so the frame can resolve every page without rescanning
/// the map.
pub fn entry_valid_in(e: &EfiMemoryDescriptor, md: &EfiMemoryDescriptor) -> bool {
    if e.memory_type != md.memory_type
        || (e.memory_type != MEMORY_TYPE_RUNTIME_SERVICES_CODE
            && e.memory_type != MEMORY_TYPE_RUNTIME_SERVICES_DATA)
        || !md.is_runtime()
    {
        return false;
    }
    let (Some(e_end), Some(md_end)) = (
        e.physical_start.checked_add(e.byte_len()),
        md.physical_start.checked_add(md.byte_len()),
    ) else {
        return false;
    };
    md.physical_start <= e.physical_start && e.physical_start < md_end && e_end <= md_end
}

/// Permissions for the page at `phys` inside runtime region `md`:
/// the base permissions, overridden by the first valid Memory
/// Attributes Table entry covering the page (Linux
/// `efi_update_mem_attr`: no-execute iff `XP`, writable iff not `RO`).
pub fn page_perms(
    md: &EfiMemoryDescriptor,
    phys: u64,
    table: Option<&MemAttrTable<'_>>,
) -> PagePerms {
    let mut perms = base_perms(md);
    let Some(table) = table else {
        return perms;
    };
    let covering = (0..table.entry_count)
        .filter_map(|i| table.entry(i))
        .find(|e| {
            phys >= e.physical_start
                && phys - e.physical_start < e.byte_len()
                && entry_valid_in(e, md)
        });
    if let Some(e) = covering {
        perms.writable = e.attribute & EFI_MEMORY_RO == 0;
        perms.executable = e.attribute & EFI_MEMORY_XP == 0;
    }
    perms
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    extern crate alloc;
    use alloc::vec::Vec;

    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::*;

    fn md(ty: u32, start: u64, pages: u64, attr: u64) -> EfiMemoryDescriptor {
        EfiMemoryDescriptor {
            memory_type: ty,
            physical_start: start,
            virtual_start: 0,
            number_of_pages: pages,
            attribute: attr,
        }
    }

    const RT: u64 = EfiMemoryDescriptor::ATTRIBUTE_RUNTIME;
    const CODE: u32 = MEMORY_TYPE_RUNTIME_SERVICES_CODE;
    const DATA: u32 = MEMORY_TYPE_RUNTIME_SERVICES_DATA;
    const MMIO: u32 = 11;

    /// A version-1 table at a 48-byte stride, as EDK2 builds it.
    fn table_bytes(entries: &[EfiMemoryDescriptor]) -> Vec<u8> {
        let mut b = Vec::new();
        for v in [1u32, entries.len() as u32, 48, 0] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        for e in entries {
            b.extend_from_slice(&e.memory_type.to_le_bytes());
            b.extend_from_slice(&[0; 4]);
            b.extend_from_slice(&e.physical_start.to_le_bytes());
            b.extend_from_slice(&e.virtual_start.to_le_bytes());
            b.extend_from_slice(&e.number_of_pages.to_le_bytes());
            b.extend_from_slice(&e.attribute.to_le_bytes());
            b.extend_from_slice(&[0; 8]);
        }
        b
    }

    /// Without a table, runtime code is RW+X (PE images carry
    /// `.data`), data is RW+NX, and non-WB regions are uncached.
    fn smoke_memattr_base_perms_match_linux_map_region() -> TestResult {
        let code = md(CODE, 0x8000_0000, 4, RT | EFI_MEMORY_WB);
        let data = md(DATA, 0x8001_0000, 4, RT | EFI_MEMORY_WB);
        let mmio = md(MMIO, 0xFEC1_0000, 1, RT | 1);
        let p = page_perms(&code, 0x8000_1000, None);
        if !(p.writable && p.executable && p.cacheable) {
            return TestResult::Fail("runtime code must map RW+X cacheable");
        }
        let p = page_perms(&data, 0x8001_0000, None);
        if !(p.writable && !p.executable && p.cacheable) {
            return TestResult::Fail("runtime data must map RW+NX cacheable");
        }
        let p = page_perms(&mmio, 0xFEC1_0000, None);
        if !(p.writable && !p.executable && !p.cacheable) {
            return TestResult::Fail("runtime MMIO must map uncached, NX");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "efi/memattr",
        smoke_memattr_base_perms_match_linux_map_region
    );

    /// Table entries split one runtime code image into R-X text and
    /// RW- data.
    fn smoke_memattr_table_splits_code_region() -> TestResult {
        let code = md(CODE, 0x8000_0000, 4, RT | EFI_MEMORY_WB);
        let bytes = table_bytes(&[
            md(CODE, 0x8000_0000, 2, RT | EFI_MEMORY_RO),
            md(CODE, 0x8000_2000, 2, RT | EFI_MEMORY_XP),
        ]);
        let Ok(t) = MemAttrTable::parse(&bytes, 48) else {
            return TestResult::Fail("well-formed table rejected");
        };
        let text = page_perms(&code, 0x8000_1000, Some(&t));
        if text.writable || !text.executable {
            return TestResult::Fail("RO entry must map read-only executable");
        }
        let data = page_perms(&code, 0x8000_3000, Some(&t));
        if !data.writable || data.executable {
            return TestResult::Fail("XP entry must map writable non-executable");
        }
        TestResult::Pass
    }
    kernel_test_in!("efi/memattr", smoke_memattr_table_splits_code_region);

    /// Linux `entry_is_valid`: entries straddling regions, disagreeing
    /// on type, outside every runtime region or of a non-runtime type
    /// are ignored (the base permissions stay).
    fn smoke_memattr_rejects_invalid_entries() -> TestResult {
        let code = md(CODE, 0x8000_0000, 2, RT | EFI_MEMORY_WB);
        let data = md(DATA, 0x8000_2000, 2, RT | EFI_MEMORY_WB);
        let map = [code, data];
        let straddle = md(CODE, 0x8000_1000, 2, RT | EFI_MEMORY_RO);
        let wrong_type = md(DATA, 0x8000_0000, 1, RT | EFI_MEMORY_XP);
        let outside = md(CODE, 0x9000_0000, 1, RT | EFI_MEMORY_RO);
        let not_runtime_type = md(7, 0x8000_0000, 1, RT | EFI_MEMORY_RO);
        for e in [straddle, wrong_type, outside, not_runtime_type] {
            if entry_is_valid(&e, &map) || map.iter().any(|md| entry_valid_in(&e, md)) {
                return TestResult::Fail("invalid table entry accepted");
            }
        }
        let bytes = table_bytes(&[straddle, wrong_type]);
        let Ok(t) = MemAttrTable::parse(&bytes, 48) else {
            return TestResult::Fail("well-formed table rejected");
        };
        if page_perms(&code, 0x8000_1000, Some(&t)) != base_perms(&code) {
            return TestResult::Fail("an invalid entry changed the permissions");
        }
        let contained = md(DATA, 0x8000_3000, 1, RT | EFI_MEMORY_XP);
        if !entry_is_valid(&contained, &map) || !entry_valid_in(&contained, &data) {
            return TestResult::Fail("a contained same-type entry was rejected");
        }
        TestResult::Pass
    }
    kernel_test_in!("efi/memattr", smoke_memattr_rejects_invalid_entries);

    /// Linux `efi_memattr_init` header checks.
    fn smoke_memattr_header_checks() -> TestResult {
        let mut bytes = table_bytes(&[md(CODE, 0x8000_0000, 1, RT)]);
        if table_len(&bytes, 48) != Ok(HEADER_SIZE + 48) {
            return TestResult::Fail("table length");
        }
        if table_len(&bytes, 40) != Err(TableError::DescriptorSize(48)) {
            return TestResult::Fail("stride above the memory map's must be refused");
        }
        bytes[0..4].copy_from_slice(&3u32.to_le_bytes());
        if table_len(&bytes, 48) != Err(TableError::Version(3)) {
            return TestResult::Fail("version 3 must be refused");
        }
        bytes[0..4].copy_from_slice(&2u32.to_le_bytes());
        bytes[4..8].copy_from_slice(&(MAX_ENTRIES + 1).to_le_bytes());
        if table_len(&bytes, 48) != Err(TableError::TooManyEntries(MAX_ENTRIES + 1)) {
            return TestResult::Fail("entry count bound");
        }
        if table_len(&bytes[..8], 48) != Err(TableError::Short) {
            return TestResult::Fail("short header");
        }
        TestResult::Pass
    }
    kernel_test_in!("efi/memattr", smoke_memattr_header_checks);
}
