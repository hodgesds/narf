// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux reference: drivers/firmware/efi/esrt.c::efi_esrt_init,
// drivers/firmware/efi/efi.c::efi_mem_reserve and
// arch/x86/platform/efi/quirks.c::efi_arch_mem_reserve.
// Linux kernel credits: see LICENSES.md.

//! Keep the EFI System Resource Table out of the page allocator.
//!
//! Firmware usually leaves the ESRT in `EfiBootServicesData`, which the
//! boot loader's memory map reports as ordinary RAM once boot services
//! exit. Linux's `efi_esrt_init` checks the table where the EFI memory map
//! says it lives and, for boot-services data, `efi_mem_reserve`s its
//! page-rounded range before the allocator takes RAM. The handoff does the
//! same here: [`find`] applies `efi_esrt_init`'s checks, and the per-arch
//! `parse_raw` carves the range out of the usable map it hands to
//! `frame/` ([`carve`]), so `/sys/firmware/efi/esrt/` can be published.

use core::sync::atomic::{AtomicU64, Ordering};

use narf_efi::runtime::EfiMemoryDescriptor;

use crate::info::{BootError, MemRegion, MemRegionKind};

/// `EFI_SYSTEM_RESOURCE_TABLE_GUID` in wire byte order.
pub const EFI_SYSTEM_RESOURCE_TABLE_GUID: [u8; 16] = [
    0x63, 0xa2, 0x22, 0xb1, 0x61, 0x36, 0x68, 0x4f, 0x99, 0x29, 0x78, 0xf8, 0xb0, 0xd6, 0x21, 0x80,
];

const EFI_PAGE_SIZE: u64 = 4096;
const EFI_BOOT_SERVICES_DATA: u32 = 4;
const EFI_RUNTIME_SERVICES_DATA: u32 = 6;
const EFI_ACPI_RECLAIM_MEMORY: u32 = 9;
const EFI_ACPI_MEMORY_NVS: u32 = 10;
/// `sizeof(struct efi_system_resource_table)` and of a v1 entry.
const ESRT_HEADER: u64 = 16;
const ESRE_V1: u64 = 40;
/// `efi_esrt_init`'s cap on individually updatable resources.
const ESRT_MAX_ENTRIES: u32 = 128;

/// An ESRT that passed `efi_esrt_init`'s checks.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Esrt {
    /// Physical address of the table (`esrt_data`).
    pub phys: u64,
    /// Header plus entries (`esrt_data_size`).
    pub size: u64,
    /// The EFI memory type of the descriptor holding it.
    pub memory_type: u32,
}

impl Esrt {
    /// The page-rounded range `efi_arch_mem_reserve` reserves, when the
    /// table sits in boot-services data (the only type `efi_esrt_init`
    /// reserves: the others are not RAM the allocator is given).
    pub fn reservation(&self) -> Option<(u64, u64)> {
        if self.memory_type != EFI_BOOT_SERVICES_DATA {
            return None;
        }
        let lo = self.phys & !(EFI_PAGE_SIZE - 1);
        let hi = self
            .phys
            .checked_add(self.size)?
            .checked_add(EFI_PAGE_SIZE - 1)?
            & !(EFI_PAGE_SIZE - 1);
        (hi > lo).then_some((lo, hi))
    }
}

/// `efi_esrt_init`: find the ESRT through the system table's configuration
/// table and check it against the EFI memory map — one descriptor of a type
/// that survives boot holds the header, version 1, at most 128 entries, and
/// header plus entries inside that descriptor.
pub fn find(
    efi_system_table: u64,
    map: &[EfiMemoryDescriptor],
    read: &dyn Fn(u64, &mut [u8]) -> bool,
) -> Option<Esrt> {
    let phys = crate::firmware::find_efi_config_table(
        efi_system_table,
        &EFI_SYSTEM_RESOURCE_TABLE_GUID,
        read,
    )?;
    find_at(phys, map, read)
}

/// [`find`] from an already-resolved ESRT physical address: the
/// kexec path, where the address comes from the recorded
/// configuration tables (physical array from `SETUP_EFI`) and
/// walking the systab would follow a runtime VA (#4269).
pub fn find_at(
    phys: u64,
    map: &[EfiMemoryDescriptor],
    read: &dyn Fn(u64, &mut [u8]) -> bool,
) -> Option<Esrt> {
    // efi_mem_desc_lookup: the descriptor containing the address.
    let md = map
        .iter()
        .find(|d| phys >= d.physical_start && phys - d.physical_start < d.byte_len())?;
    if !md.is_runtime()
        && !matches!(
            md.memory_type,
            EFI_BOOT_SERVICES_DATA
                | EFI_RUNTIME_SERVICES_DATA
                | EFI_ACPI_RECLAIM_MEMORY
                | EFI_ACPI_MEMORY_NVS
        )
    {
        return None;
    }
    // Bytes from the table to the end of its descriptor (`phys` is inside).
    let max = md.byte_len() - (phys - md.physical_start);
    if max < ESRT_HEADER {
        return None;
    }
    let mut header = [0u8; ESRT_HEADER as usize];
    if !read(phys, &mut header) {
        return None;
    }
    let count = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
    let version = u64::from_le_bytes([
        header[8], header[9], header[10], header[11], header[12], header[13], header[14],
        header[15],
    ]);
    if version != 1 || (count > 0 && max - ESRT_HEADER < ESRE_V1) || count > ESRT_MAX_ENTRIES {
        return None;
    }
    let size = ESRT_HEADER + u64::from(count) * ESRE_V1;
    (max >= size).then_some(Esrt {
        phys,
        size,
        memory_type: md.memory_type,
    })
}

/// Split `[lo, hi)` out of every `Usable` region of `map` into `out`: the
/// overlap becomes `Kernel` (RAM the kernel keeps, never donated — Linux's
/// `e820__range_update(.., E820_TYPE_RAM, E820_TYPE_RESERVED)`), the rest
/// keeps its kind. Returns the number of regions written.
pub fn carve(
    map: &[MemRegion],
    lo: u64,
    hi: u64,
    out: &mut [MemRegion],
) -> Result<usize, BootError> {
    let mut n = 0;
    let mut push = |r: MemRegion| -> Result<(), BootError> {
        if r.len == 0 {
            return Ok(());
        }
        *out.get_mut(n).ok_or(BootError::MemoryMapTooLarge)? = r;
        n += 1;
        Ok(())
    };
    for r in map {
        let start = r.start.raw();
        let end = start.saturating_add(r.len);
        if r.kind != MemRegionKind::Usable || end <= lo || hi <= start {
            push(*r)?;
            continue;
        }
        let (a, b) = (lo.max(start), hi.min(end));
        let piece = |from: u64, to: u64, kind| MemRegion {
            start: narf_memory::PhysAddr::new(from),
            len: to - from,
            kind,
        };
        push(piece(start, a, MemRegionKind::Usable))?;
        push(piece(a, b, MemRegionKind::Kernel))?;
        push(piece(b, end, MemRegionKind::Usable))?;
    }
    Ok(n)
}

static RESERVED_LO: AtomicU64 = AtomicU64::new(0);
static RESERVED_HI: AtomicU64 = AtomicU64::new(0);

/// Record the range the handoff kept from the allocator.
pub(crate) fn record_reserved(lo: u64, hi: u64) {
    RESERVED_HI.store(0, Ordering::Release);
    RESERVED_LO.store(lo, Ordering::Relaxed);
    RESERVED_HI.store(hi, Ordering::Release);
}

/// The page-rounded ESRT range the boot handoff kept out of the page
/// allocator (`efi_mem_reserve`), if it reserved one.
pub fn reserved() -> Option<(u64, u64)> {
    let hi = RESERVED_HI.load(Ordering::Acquire);
    (hi != 0).then(|| (RESERVED_LO.load(Ordering::Relaxed), hi))
}

/// An early-boot physical reader over `[0, window_end)`: firmware pointers
/// are untrusted, so a range outside the mapped window is refused.
pub(crate) fn early_reader(window_end: u64) -> impl Fn(u64, &mut [u8]) -> bool {
    move |phys: u64, buf: &mut [u8]| {
        let Some(end) = phys.checked_add(buf.len() as u64) else {
            return false;
        };
        if phys == 0 || end > window_end {
            return false;
        }
        let src = narf_memory::PhysAddr::new(phys).kernel_ptr::<u8>();
        // SAFETY: `[phys, end)` lies inside the window the boot page tables
        // map, and `buf` is a distinct buffer.
        unsafe { core::ptr::copy_nonoverlapping(src, buf.as_mut_ptr(), buf.len()) };
        true
    }
}

// ── Smoke tests ───────────────────────────────────────────────────────

fn smoke_boot_esrt_reserve() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    // System table at 0x1000 with one configuration-table entry at 0x2000
    // naming an ESRT at 0x5_0010.
    let find_with = |count: u32, version: u64, md: EfiMemoryDescriptor| {
        let mut systab = [0u8; 120];
        systab[0..8].copy_from_slice(&crate::firmware::EFI_SYSTEM_TABLE_SIGNATURE.to_le_bytes());
        systab[104..112].copy_from_slice(&1u64.to_le_bytes());
        systab[112..120].copy_from_slice(&0x2000u64.to_le_bytes());
        let mut config = [0u8; 24];
        config[..16].copy_from_slice(&EFI_SYSTEM_RESOURCE_TABLE_GUID);
        config[16..].copy_from_slice(&0x5_0010u64.to_le_bytes());
        let mut esrt = [0u8; 16];
        esrt[0..4].copy_from_slice(&count.to_le_bytes());
        esrt[8..16].copy_from_slice(&version.to_le_bytes());
        let blobs: [(u64, &[u8]); 3] = [(0x1000, &systab), (0x2000, &config), (0x5_0010, &esrt)];
        let read = |at: u64, buf: &mut [u8]| {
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
        };
        find(0x1000, &[md], &read)
    };
    let md = |ty, start: u64, pages| EfiMemoryDescriptor {
        memory_type: ty,
        physical_start: start,
        virtual_start: 0,
        number_of_pages: pages,
        attribute: 0,
    };
    let want = Esrt {
        phys: 0x5_0010,
        size: 16 + 2 * 40,
        memory_type: EFI_BOOT_SERVICES_DATA,
    };
    if find_with(2, 1, md(EFI_BOOT_SERVICES_DATA, 0x5_0000, 1)) != Some(want)
        || want.reservation() != Some((0x5_0000, 0x5_1000))
    {
        return TestResult::Fail("ESRT checks or reservation differ from efi_esrt_init");
    }
    // Conventional memory is not a type efi_esrt_init accepts; version 2,
    // more than 128 entries, or a descriptor holding only the header are
    // refused; only boot-services data is reserved.
    if find_with(2, 1, md(7, 0x5_0000, 1)).is_some()
        || find_with(2, 2, md(EFI_BOOT_SERVICES_DATA, 0x5_0000, 1)).is_some()
        || find_with(129, 1, md(EFI_BOOT_SERVICES_DATA, 0x5_0000, 2)).is_some()
        || find_with(2, 1, md(EFI_BOOT_SERVICES_DATA, 0x4_f020, 1)).is_some()
        || (Esrt {
            memory_type: EFI_ACPI_RECLAIM_MEMORY,
            ..want
        })
        .reservation()
        .is_some()
    {
        return TestResult::Fail("ESRT validity rules differ from efi_esrt_init");
    }
    let region = |start: u64, len, kind| MemRegion {
        start: narf_memory::PhysAddr::new(start),
        len,
        kind,
    };
    let map = [
        region(0, 0x9_f000, MemRegionKind::Usable),
        region(0xf_0000, 0x1_0000, MemRegionKind::Reserved),
    ];
    let mut out = [region(0, 0, MemRegionKind::Reserved); 4];
    let n = carve(&map, 0x5_0000, 0x5_1000, &mut out).unwrap_or(0);
    if out[..n]
        != [
            region(0, 0x5_0000, MemRegionKind::Usable),
            region(0x5_0000, 0x1000, MemRegionKind::Kernel),
            region(0x5_1000, 0x4_e000, MemRegionKind::Usable),
            region(0xf_0000, 0x1_0000, MemRegionKind::Reserved),
        ]
    {
        return TestResult::Fail("the ESRT must be carved out of usable RAM only");
    }
    if carve(&map, 0x5_0000, 0x5_1000, &mut out[..3]) != Err(BootError::MemoryMapTooLarge) {
        return TestResult::Fail("a carve past the map capacity must fail");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("boot/esrt", smoke_boot_esrt_reserve);
