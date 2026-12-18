// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux reference (v7.4-rc5): drivers/firmware/efi/efi.c
// (efi_config_parse_tables and its MEMATTR common_tables row) and
// drivers/firmware/efi/memattr.c (efi_memattr_init).
// Linux kernel credits: see LICENSES.md.

//! Find the EFI Memory Attributes Table at boot handoff and keep it.
//!
//! Linux records the table's address in `efi_config_parse_tables` and
//! reserves it in `efi_memattr_init`, both from `efi_init`, before
//! `SetVirtualAddressMap` and before the page allocator takes RAM. NARF
//! needs the same order, for two reasons:
//!
//! - `SetVirtualAddressMap` converts the system table's `ConfigurationTable`
//!   pointer to its runtime virtual address (EDK2
//!   `RuntimeDriverSetVirtualAddressMap`). A configuration-table walk after
//!   the transition follows that address, which the kernel does not map as
//!   physical memory, so it finds nothing.
//! - Firmware allocates the table from pool memory (`EfiBootServicesData`),
//!   and multiboot2 loaders report that memory as ordinary RAM once boot
//!   services exit. The page allocator could hand it out before the firmware
//!   window is mapped.
//!
//! The per-arch `parse_raw` calls [`find`], keeps the table's page-rounded
//! range out of usable RAM (as [`crate::esrt`] keeps the ESRT) and records
//! the outcome. `frame/`'s `efi_runtime` reads the recorded table when it
//! maps the firmware window (`efi_memattr_apply_permissions`).

use narf_efi::memattr::{self, TableError};
use narf_lib::sync::IrqSafeSpinLock;

const EFI_PAGE_SIZE: u64 = 4096;

/// A Memory Attributes Table that passed `efi_memattr_init`'s checks.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MemAttr {
    /// Physical address of the table (`efi_mem_attr_table`).
    pub phys: u64,
    /// Header plus entries (`tbl_size`).
    pub size: u64,
}

impl MemAttr {
    /// The page-rounded range `efi_memattr_init` reserves.
    pub fn reservation(&self) -> Option<(u64, u64)> {
        let lo = self.phys & !(EFI_PAGE_SIZE - 1);
        let hi = self
            .phys
            .checked_add(self.size)?
            .checked_add(EFI_PAGE_SIZE - 1)?
            & !(EFI_PAGE_SIZE - 1);
        (hi > lo).then_some((lo, hi))
    }
}

/// Why a published Memory Attributes Table is not used.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Refused {
    /// The header could not be read ("Failed to map EFI Memory
    /// Attributes table").
    Unreadable { phys: u64 },
    /// The header failed `efi_memattr_init`'s checks.
    Rejected {
        phys: u64,
        version: u32,
        descriptor_size: u32,
        entry_count: u32,
        error: TableError,
    },
    /// The table passed, but the memory map had no room to keep it out of
    /// the page allocator, so its contents cannot be trusted later.
    NotKept(MemAttr),
}

/// `efi_config_parse_tables` (the MEMATTR row) plus `efi_memattr_init`'s
/// header checks, through `read` (`false` = the range cannot be read).
/// `stride` is the EFI memory map's descriptor size
/// (`efi.memmap.desc_size`). `None` when firmware publishes no table.
///
/// Must run before `SetVirtualAddressMap`: see the module docs.
pub fn find(
    efi_system_table: u64,
    stride: usize,
    read: &dyn Fn(u64, &mut [u8]) -> bool,
) -> Option<Result<MemAttr, Refused>> {
    let phys = crate::firmware::find_efi_config_table(
        efi_system_table,
        &memattr::EFI_MEMORY_ATTRIBUTES_TABLE_GUID,
        read,
    )?;
    Some(find_at(phys, stride, read))
}

/// [`find`] from an already-resolved Memory Attributes Table
/// physical address: the kexec path, where the address comes
/// from the recorded configuration tables and the systab
/// field was converted to the previous kernel's runtime VA
/// (#4269). Same `efi_memattr_init` header checks; reserving
/// the table does not adopt runtime services.
pub fn find_at(
    phys: u64,
    stride: usize,
    read: &dyn Fn(u64, &mut [u8]) -> bool,
) -> Result<MemAttr, Refused> {
    let mut head = [0u8; memattr::HEADER_SIZE];
    if !read(phys, &mut head) {
        return Err(Refused::Unreadable { phys });
    }
    match memattr::table_len(&head, stride) {
        Ok(len) => Ok(MemAttr {
            phys,
            size: len as u64,
        }),
        Err(error) => {
            let (version, entry_count, descriptor_size, _) =
                memattr::header(&head).unwrap_or((0, 0, 0, 0));
            Err(Refused::Rejected {
                phys,
                version,
                descriptor_size,
                entry_count,
                error,
            })
        }
    }
}

static HANDOFF: IrqSafeSpinLock<Option<Result<MemAttr, Refused>>> = IrqSafeSpinLock::new(None);

/// Record what the handoff did with the table: `Ok` only once its range
/// is out of the page allocator.
pub(crate) fn record(outcome: Result<MemAttr, Refused>) {
    *HANDOFF.lock() = Some(outcome);
}

/// The Memory Attributes Table the boot handoff found: `Ok` when it was
/// kept out of the page allocator, `Err` when firmware publishes one that
/// is not used, `None` when there is none (or no EFI handoff).
pub fn handoff() -> Option<Result<MemAttr, Refused>> {
    *HANDOFF.lock()
}

// ── Smoke tests ───────────────────────────────────────────────────────

/// The firmware this was found on (AMI UEFI 2.11, Gigabyte B650I AORUS
/// ULTRA, BIOS F41), as Linux 7.3 logs its configuration table:
/// `ACPI=0x98023000 ACPI 2.0=0x98023014 TPMFinalLog=0x97fef000
/// SMBIOS=0x8dbf6000 SMBIOS 3.0=0x8dbf5000 MEMATTR=0x822bb018
/// ESRT=0x86472b98`. The MAT is a pool allocation (the 0x18 offset is the
/// pool header) inside an e820 "System RAM" range, i.e. boot-services
/// data. `SetVirtualAddressMap` then rewrites the system table's
/// `ConfigurationTable` pointer to its runtime virtual address.
fn smoke_boot_memattr_found_before_svam_and_kept() -> narf_kernel_test::TestResult {
    use crate::info::{MemRegion, MemRegionKind};
    use narf_kernel_test::TestResult;

    const SYSTAB: u64 = 0x9003_c018;
    const CONFIG: u64 = 0x9003_cc98;
    const MAT: u64 = 0x822b_b018;
    const STRIDE: usize = 48;
    let smbios3: [u8; 16] = [
        0x44, 0x15, 0xfd, 0xf2, 0x94, 0x97, 0x2c, 0x4a, 0x99, 0x2e, 0xe5, 0xbb, 0xcf, 0x20, 0xe3,
        0x94,
    ];
    let entries: [([u8; 16], u64); 6] = [
        (crate::firmware::ACPI_TABLE_GUID, 0x9802_3000),
        (crate::firmware::ACPI_20_TABLE_GUID, 0x9802_3014),
        (
            narf_efi::tcg2::EFI_TCG2_FINAL_EVENTS_TABLE_GUID.0,
            0x97fe_f000,
        ),
        (smbios3, 0x8dbf_5000),
        (memattr::EFI_MEMORY_ATTRIBUTES_TABLE_GUID, MAT),
        (crate::esrt::EFI_SYSTEM_RESOURCE_TABLE_GUID, 0x8647_2b98),
    ];
    let systab_with = |tables: u64| {
        let mut st = [0u8; 120];
        st[0..8].copy_from_slice(&crate::firmware::EFI_SYSTEM_TABLE_SIGNATURE.to_le_bytes());
        st[104..112].copy_from_slice(&(entries.len() as u64).to_le_bytes());
        st[112..120].copy_from_slice(&tables.to_le_bytes());
        st
    };
    let mut config = [0u8; 6 * 24];
    for (i, (guid, table)) in entries.iter().enumerate() {
        config[i * 24..i * 24 + 16].copy_from_slice(guid);
        config[i * 24 + 16..i * 24 + 24].copy_from_slice(&table.to_le_bytes());
    }
    // Version 2, the EDK2 48-byte stride, three entries.
    let mat_with = |version: u32, count: u32, desc_size: u32| {
        let mut t = [0u8; 16 + 3 * 48];
        for (i, v) in [version, count, desc_size, 0].into_iter().enumerate() {
            t[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
        }
        t
    };
    /// Reads that fall inside one `(base, bytes)` blob; nothing else is
    /// mapped.
    fn read_blobs(blobs: &[(u64, &[u8])], at: u64, buf: &mut [u8]) -> bool {
        blobs.iter().any(|(base, bytes)| {
            let Some(off) = at.checked_sub(*base) else {
                return false;
            };
            let Some(src) = bytes.get(off as usize..off as usize + buf.len()) else {
                return false;
            };
            buf.copy_from_slice(src);
            true
        })
    }
    let find_with = |systab: &[u8], mat: &[u8]| {
        let blobs: [(u64, &[u8]); 3] = [(SYSTAB, systab), (CONFIG, &config[..]), (MAT, mat)];
        find(SYSTAB, STRIDE, &|at: u64, buf: &mut [u8]| {
            read_blobs(&blobs, at, buf)
        })
    };

    // At handoff, before SetVirtualAddressMap: found, sized, reservable.
    let pre_svam = systab_with(CONFIG);
    let pre_svam = &pre_svam[..];
    let want = MemAttr {
        phys: MAT,
        size: 16 + 3 * 48,
    };
    if find_with(pre_svam, &mat_with(2, 3, 48)[..]) != Some(Ok(want)) {
        return TestResult::Fail("the handoff must find the MAT through the configuration table");
    }
    if want.reservation() != Some((0x822b_b000, 0x822b_c000)) {
        return TestResult::Fail("the reservation must cover the table's pages");
    }
    // A multiboot2 loader reports the boot-services data holding it as RAM;
    // the carve keeps its page out of what the allocator is given.
    let region = |start: u64, len, kind| MemRegion {
        start: narf_memory::PhysAddr::new(start),
        len,
        kind,
    };
    let map = [region(0x0b02_1000, 0x7ce9_c000, MemRegionKind::Usable)];
    let mut out = [region(0, 0, MemRegionKind::Reserved); 3];
    let n = crate::esrt::carve(&map, 0x822b_b000, 0x822b_c000, &mut out).unwrap_or(0);
    if out[..n]
        != [
            region(0x0b02_1000, 0x7729_a000, MemRegionKind::Usable),
            region(0x822b_b000, 0x1000, MemRegionKind::Kernel),
            region(0x822b_c000, 0x5c0_1000, MemRegionKind::Usable),
        ]
    {
        return TestResult::Fail("the MAT's page must be kept out of usable RAM");
    }

    // After SetVirtualAddressMap the system table names the configuration
    // table by its runtime virtual address: a walk then finds nothing,
    // which is why the lookup belongs to the handoff.
    let post_svam = systab_with(narf_memory::EFI_RUNTIME_WINDOW_BASE + CONFIG);
    if find_with(&post_svam[..], &mat_with(2, 3, 48)[..]).is_some() {
        return TestResult::Fail("the fixture must model the converted ConfigurationTable");
    }

    // efi_memattr_init's checks: version 1 is accepted; above 2, a
    // descriptor wider than the memory map's or more than 64k entries are
    // refused (and so never reserved).
    if find_with(pre_svam, &mat_with(1, 3, 48)[..]) != Some(Ok(want)) {
        return TestResult::Fail("a version 1 table must be accepted");
    }
    let rejected = |version, count, desc_size, error| {
        Some(Err(Refused::Rejected {
            phys: MAT,
            version,
            descriptor_size: desc_size,
            entry_count: count,
            error,
        }))
    };
    if find_with(pre_svam, &mat_with(3, 3, 48)[..]) != rejected(3, 3, 48, TableError::Version(3))
        || find_with(pre_svam, &mat_with(2, 3, 56)[..])
            != rejected(2, 3, 56, TableError::DescriptorSize(56))
        || find_with(pre_svam, &mat_with(2, 0x1_0001, 48)[..])
            != rejected(2, 0x1_0001, 48, TableError::TooManyEntries(0x1_0001))
    {
        return TestResult::Fail("header checks differ from efi_memattr_init");
    }
    if find_with(pre_svam, &[0u8; 8][..]) != Some(Err(Refused::Unreadable { phys: MAT })) {
        return TestResult::Fail("an unreadable header must be reported");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "boot/memattr",
    smoke_boot_memattr_found_before_svam_and_kept
);
