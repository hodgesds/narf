// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux reference: drivers/firmware/efi/efi-bgrt.c::efi_bgrt_init,
// drivers/acpi/bgrt.c::bgrt_init, drivers/firmware/efi/efi.c::efi_mem_reserve
// and arch/x86/platform/efi/quirks.c::efi_arch_mem_reserve.
// Linux kernel credits: see LICENSES.md.

//! Keep the ACPI Boot Graphics Resource Table's image out of the page
//! allocator.
//!
//! The BGRT points at the firmware's boot logo, a BMP the firmware usually
//! leaves in `EfiBootServicesData`. Linux's `efi_bgrt_init` checks the
//! table and the image header at boot and `efi_mem_reserve`s the image so
//! `/sys/firmware/acpi/bgrt/image` still holds it later. [`find`] applies
//! the same checks, and the per-arch `parse_raw` keeps the page-rounded
//! image range out of usable RAM; [`accepted`] is what `bgrt_init` then
//! publishes.

use crate::firmware::{ACPI_20_TABLE_GUID, ACPI_TABLE_GUID};
use narf_efi::runtime::EfiMemoryDescriptor;
use narf_lib::sync::IrqSafeSpinLock;

const EFI_PAGE_SIZE: u64 = 4096;
const EFI_BOOT_SERVICES_DATA: u32 = 4;
const EFI_ACPI_RECLAIM_MEMORY: u32 = 9;
/// `sizeof(struct acpi_table_bgrt)`.
const BGRT_LEN: u32 = 56;
/// `struct bmp_header { u16 id; u32 size; }`, packed; `id` is "BM".
const BMP_MAGIC: u16 = 0x4d42;
/// Policy bound on root-table entries walked (a corrupt length must not
/// drive a firmware-sized loop).
const MAX_ROOT_ENTRIES: u64 = 512;

/// `bgrt_tab` and `bgrt_image_size` after a successful `efi_bgrt_init`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Bgrt {
    pub version: u16,
    pub status: u8,
    pub image_type: u8,
    pub image_address: u64,
    pub image_offset_x: u32,
    pub image_offset_y: u32,
    /// The BMP header's file size.
    pub image_size: u32,
}

impl Bgrt {
    /// The page-rounded image range `efi_mem_reserve` keeps; `None` for an
    /// empty image.
    pub fn reservation(&self) -> Option<(u64, u64)> {
        let lo = self.image_address & !(EFI_PAGE_SIZE - 1);
        let hi = self
            .image_address
            .checked_add(u64::from(self.image_size))?
            .checked_add(EFI_PAGE_SIZE - 1)?
            & !(EFI_PAGE_SIZE - 1);
        (hi > lo).then_some((lo, hi))
    }
}

/// The first table with `signature` in the RSDT/XSDT the RSDP names
/// (`acpi_table_parse` takes the first instance). The XSDT is used for a
/// revision 2+ RSDP with one, as `acpi_tb_parse_root_table` does.
fn find_table(
    rsdp: u64,
    signature: &[u8; 4],
    read: &dyn Fn(u64, &mut [u8]) -> bool,
) -> Option<u64> {
    let mut r = [0u8; 36];
    if !read(rsdp, &mut r[..20]) || &r[..8] != b"RSD PTR " {
        return None;
    }
    let xsdt = if r[15] >= 2 && read(rsdp, &mut r) {
        u64::from_le_bytes(r[24..32].try_into().ok()?)
    } else {
        0
    };
    let (root, width) = if xsdt != 0 {
        (xsdt, 8u64)
    } else {
        (u64::from(u32::from_le_bytes(r[16..20].try_into().ok()?)), 4)
    };
    let mut h = [0u8; 8];
    if root == 0 || !read(root, &mut h) {
        return None;
    }
    let length = u64::from(u32::from_le_bytes(h[4..8].try_into().ok()?));
    let count = length.saturating_sub(36) / width;
    for i in 0..count.min(MAX_ROOT_ENTRIES) {
        let mut e = [0u8; 8];
        if !read(root + 36 + i * width, &mut e[..width as usize]) {
            return None;
        }
        let table = u64::from_le_bytes(e);
        let mut sig = [0u8; 4];
        if table != 0 && read(table, &mut sig) && &sig == signature {
            return Some(table);
        }
    }
    None
}

/// `efi_bgrt_init`: the BGRT through the EFI configuration table's RSDP,
/// at least 56 bytes, version 0 or 1, image type 0, a non-null image in
/// boot-services data or ACPI reclaim memory, starting with "BM".
///
/// An image in boot-services data must also lie inside its descriptor,
/// as `efi_arch_mem_reserve` requires before it protects the range. (Linux
/// x86 still publishes such an image, unprotected, after logging "Region
/// spans EFI memory descriptors"; NARF does not publish memory it could
/// not keep.)
pub fn find(
    efi_system_table: u64,
    map: &[EfiMemoryDescriptor],
    read: &dyn Fn(u64, &mut [u8]) -> bool,
) -> Option<Bgrt> {
    let rsdp = crate::firmware::find_efi_config_table(efi_system_table, &ACPI_20_TABLE_GUID, read)
        .or_else(|| {
            crate::firmware::find_efi_config_table(efi_system_table, &ACPI_TABLE_GUID, read)
        })?;
    find_from_rsdp(rsdp, map, read)
}

/// [`find`] from an already-resolved RSDP: the kexec path, where
/// the RSDP comes from the recorded configuration tables and
/// walking the systab would follow a runtime VA (#4269).
pub fn find_from_rsdp(
    rsdp: u64,
    map: &[EfiMemoryDescriptor],
    read: &dyn Fn(u64, &mut [u8]) -> bool,
) -> Option<Bgrt> {
    let table = find_table(rsdp, b"BGRT", read)?;
    let mut t = [0u8; BGRT_LEN as usize];
    if !read(table, &mut t) || u32::from_le_bytes(t[4..8].try_into().ok()?) < BGRT_LEN {
        return None;
    }
    let mut bgrt = Bgrt {
        version: u16::from_le_bytes([t[36], t[37]]),
        status: t[38],
        image_type: t[39],
        image_address: u64::from_le_bytes(t[40..48].try_into().ok()?),
        image_offset_x: u32::from_le_bytes(t[48..52].try_into().ok()?),
        image_offset_y: u32::from_le_bytes(t[52..56].try_into().ok()?),
        image_size: 0,
    };
    // Version 0 is accepted for old Lenovo tables that mean version 1.
    if bgrt.version > 1 || bgrt.image_type != 0 || bgrt.image_address == 0 {
        return None;
    }
    let addr = bgrt.image_address;
    let md = map
        .iter()
        .find(|d| addr >= d.physical_start && addr - d.physical_start < d.byte_len())?;
    if !matches!(
        md.memory_type,
        EFI_BOOT_SERVICES_DATA | EFI_ACPI_RECLAIM_MEMORY
    ) {
        return None;
    }
    let mut bmp = [0u8; 6];
    if !read(addr, &mut bmp) || u16::from_le_bytes([bmp[0], bmp[1]]) != BMP_MAGIC {
        return None;
    }
    bgrt.image_size = u32::from_le_bytes([bmp[2], bmp[3], bmp[4], bmp[5]]);
    // A range that wraps cannot be kept; [`Bgrt::reservation`] is then
    // `None` only for an empty image.
    addr.checked_add(u64::from(bgrt.image_size) + EFI_PAGE_SIZE)?;
    if md.memory_type == EFI_BOOT_SERVICES_DATA
        && u64::from(bgrt.image_size) > md.byte_len() - (addr - md.physical_start)
    {
        return None;
    }
    Some(bgrt)
}

static ACCEPTED: IrqSafeSpinLock<Option<Bgrt>> = IrqSafeSpinLock::new(None);

/// Record the BGRT whose image the handoff kept.
pub(crate) fn record_accepted(bgrt: Bgrt) {
    *ACCEPTED.lock() = Some(bgrt);
}

/// The BGRT `efi_bgrt_init` accepted, its image kept out of the allocator.
pub fn accepted() -> Option<Bgrt> {
    *ACCEPTED.lock()
}

/// The BGRT the EFI handoff describes, if `efi_bgrt_init` would take it:
/// read through `read`, as the per-arch `parse_raw` reads the ESRT.
pub(crate) fn from_handoff(read: &dyn Fn(u64, &mut [u8]) -> bool) -> Option<Bgrt> {
    let systab = crate::firmware::firmware_handoff().efi_system_table?;
    let map = crate::firmware::efi_memory_map().unwrap_or(&[]);
    find(systab, map, read)
}

// ── Smoke tests ───────────────────────────────────────────────────────

/// A reader over `(base, bytes)` blobs; a read must fall inside one.
fn blob_reader<'a>(blobs: &'a [(u64, &'a [u8])]) -> impl Fn(u64, &mut [u8]) -> bool + 'a {
    move |phys: u64, buf: &mut [u8]| {
        blobs.iter().any(|(base, bytes)| {
            let Some(off) = phys.checked_sub(*base) else {
                return false;
            };
            let off = off as usize;
            match off
                .checked_add(buf.len())
                .and_then(|end| bytes.get(off..end))
            {
                Some(src) => {
                    buf.copy_from_slice(src);
                    true
                }
                None => false,
            }
        })
    }
}

fn smoke_boot_bgrt_find() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;

    const SYSTAB: u64 = 0x1000;
    const CONFIG: u64 = 0x2000;
    const RSDP: u64 = 0x3000;
    const XSDT: u64 = 0x4000;
    const APIC: u64 = 0x5000;
    const BGRT: u64 = 0x6000;
    const IMAGE: u64 = 0x10_0010;

    let mut systab = [0u8; 120];
    systab[..8].copy_from_slice(&crate::firmware::EFI_SYSTEM_TABLE_SIGNATURE.to_le_bytes());
    systab[104..112].copy_from_slice(&1u64.to_le_bytes());
    systab[112..120].copy_from_slice(&CONFIG.to_le_bytes());
    let mut config = [0u8; 24];
    config[..16].copy_from_slice(&ACPI_20_TABLE_GUID);
    config[16..].copy_from_slice(&RSDP.to_le_bytes());
    let mut rsdp = [0u8; 36];
    rsdp[..8].copy_from_slice(b"RSD PTR ");
    rsdp[15] = 2;
    rsdp[24..32].copy_from_slice(&XSDT.to_le_bytes());
    let mut xsdt = [0u8; 52];
    xsdt[..4].copy_from_slice(b"XSDT");
    xsdt[4..8].copy_from_slice(&52u32.to_le_bytes());
    xsdt[36..44].copy_from_slice(&APIC.to_le_bytes());
    xsdt[44..52].copy_from_slice(&BGRT.to_le_bytes());
    let bgrt = |version: u16, image_type: u8| {
        let mut t = [0u8; 56];
        t[..4].copy_from_slice(b"BGRT");
        t[4..8].copy_from_slice(&56u32.to_le_bytes());
        t[36..38].copy_from_slice(&version.to_le_bytes());
        t[38] = 1;
        t[39] = image_type;
        t[40..48].copy_from_slice(&IMAGE.to_le_bytes());
        t[48..52].copy_from_slice(&40u32.to_le_bytes());
        t[52..56].copy_from_slice(&50u32.to_le_bytes());
        t
    };
    let mut image = [0u8; 6];
    image[..2].copy_from_slice(b"BM");
    image[2..6].copy_from_slice(&0x2000u32.to_le_bytes());
    let desc = |memory_type: u32, pages: u64| EfiMemoryDescriptor {
        memory_type,
        physical_start: 0x10_0000,
        virtual_start: 0,
        number_of_pages: pages,
        attribute: 0,
    };
    let try_find = |table: &[u8], img: &[u8], map: &[EfiMemoryDescriptor]| {
        let blobs: [(u64, &[u8]); 7] = [
            (SYSTAB, &systab),
            (CONFIG, &config),
            (RSDP, &rsdp),
            (XSDT, &xsdt),
            (APIC, b"APIC"),
            (BGRT, table),
            (IMAGE, img),
        ];
        let read = blob_reader(&blobs);
        find(SYSTAB, map, &read)
    };
    let good = bgrt(1, 0);
    let want = Bgrt {
        version: 1,
        status: 1,
        image_type: 0,
        image_address: IMAGE,
        image_offset_x: 40,
        image_offset_y: 50,
        image_size: 0x2000,
    };
    if try_find(&good, &image, &[desc(EFI_BOOT_SERVICES_DATA, 4)]) != Some(want)
        || want.reservation() != Some((0x10_0000, 0x10_3000))
    {
        return TestResult::Fail("BGRT and image size differ from efi_bgrt_init");
    }
    if try_find(&good, &image, &[desc(EFI_ACPI_RECLAIM_MEMORY, 1)]).is_none()
        || try_find(&good, &image, &[desc(EFI_BOOT_SERVICES_DATA, 1)]).is_some()
        || try_find(&good, &image, &[desc(7, 4)]).is_some()
        || try_find(&good, &image, &[]).is_some()
    {
        return TestResult::Fail("image memory type / descriptor checks");
    }
    let mut not_bmp = image;
    not_bmp[0] = b'X';
    let map = [desc(EFI_BOOT_SERVICES_DATA, 4)];
    if try_find(&bgrt(2, 0), &image, &map).is_some()
        || try_find(&bgrt(0, 1), &image, &map).is_some()
        || try_find(&good[..40], &image, &map).is_some()
        || try_find(&good, &not_bmp, &map).is_some()
    {
        return TestResult::Fail("version, image type, length and BMP magic checks");
    }
    if try_find(&bgrt(0, 0), &image, &map).is_none() {
        return TestResult::Fail("version 0 BGRTs are accepted");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("boot/bgrt", smoke_boot_bgrt_find);
