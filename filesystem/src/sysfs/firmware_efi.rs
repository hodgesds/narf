// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux EFI sysfs ABI: drivers/firmware/efi/efi.c (systab_show,
// fw_platform_size_show, efi_config_parse_tables), arch/x86/platform/efi/
// efi.c (efi_systab_init, EFI_ATTR_SHOW fw_vendor/runtime/config_table) and
// drivers/firmware/efi/esrt.c (efi_esrt_init, esrt_attr_decl,
// esre_attr_decl, fw_class_show).
// Linux kernel credits: see LICENSES.md.

//! `/sys/firmware/efi/{fw_platform_size,systab}`, on x86_64
//! `{fw_vendor,runtime,config_table}`, and the EFI System Resource Table
//! under `esrt/`.
//!
//! Linux reads the system table before `SetVirtualAddressMap`; NARF reads
//! it afterwards, when the firmware has turned its `FirmwareVendor`,
//! `RuntimeServices` and `ConfigurationTable` pointers into runtime
//! virtual addresses. Those are mapped back through the final EFI memory
//! map (the one handed to `SetVirtualAddressMap`), so every value shown is
//! the physical address Linux shows.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_efi::runtime::EfiMemoryDescriptor;

use super::firmware_acpi::PhysRead;
use super::{get_or_create_child, get_root, kobject_add_attr, kobject_add_attr_mode};

/// EFI GUID in wire byte order (`EFI_GUID` data1..3 little-endian).
const fn guid(d1: u32, d2: u16, d3: u16, d4: [u8; 8]) -> [u8; 16] {
    let a = d1.to_le_bytes();
    let b = d2.to_le_bytes();
    let c = d3.to_le_bytes();
    [
        a[0], a[1], a[2], a[3], b[0], b[1], c[0], c[1], d4[0], d4[1], d4[2], d4[3], d4[4], d4[5],
        d4[6], d4[7],
    ]
}

const ACPI_20_TABLE_GUID: [u8; 16] = guid(
    0x8868_e871,
    0xe4f1,
    0x11d3,
    [0xbc, 0x22, 0x00, 0x80, 0xc7, 0x3c, 0x88, 0x81],
);
const ACPI_TABLE_GUID: [u8; 16] = guid(
    0xeb9d_2d30,
    0x2d88,
    0x11d3,
    [0x9a, 0x16, 0x00, 0x90, 0x27, 0x3f, 0xc1, 0x4d],
);
const SMBIOS_TABLE_GUID: [u8; 16] = guid(
    0xeb9d_2d31,
    0x2d88,
    0x11d3,
    [0x9a, 0x16, 0x00, 0x90, 0x27, 0x3f, 0xc1, 0x4d],
);
const SMBIOS3_TABLE_GUID: [u8; 16] = guid(
    0xf2fd_1544,
    0x9794,
    0x4a2c,
    [0x99, 0x2e, 0xe5, 0xbb, 0xcf, 0x20, 0xe3, 0x94],
);
const EFI_SYSTEM_RESOURCE_TABLE_GUID: [u8; 16] = guid(
    0xb122_a263,
    0x3661,
    0x4f68,
    [0x99, 0x29, 0x78, 0xf8, 0xb0, 0xd6, 0x21, 0x80],
);

/// `EFI_SYSTEM_TABLE_SIGNATURE`, "IBI SYST".
const EFI_SYSTEM_TABLE_SIGNATURE: u64 = 0x5453_5953_2049_4249;
/// Linux trusts `nr_tables`; NARF bounds the walk as `narf_boot` does.
const MAX_CONFIG_TABLES: u64 = 1024;

/// EFI memory types an ESRT may live in (`efi_esrt_init`).
const EFI_BOOT_SERVICES_DATA: u32 = 4;
const EFI_RUNTIME_SERVICES_DATA: u32 = 6;
const EFI_ACPI_RECLAIM_MEMORY: u32 = 9;
const EFI_ACPI_MEMORY_NVS: u32 = 10;

/// `sizeof(struct efi_system_resource_table)` and of a v1 entry.
const ESRT_HEADER: u64 = 16;
const ESRE_V1: u64 = 40;
/// `efi_esrt_init`'s cap on individually updatable resources.
const ESRT_MAX_ENTRIES: u32 = 128;

/// The EFI facts sysfs shows, as physical addresses.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct EfiInfo {
    fw_vendor: u64,
    runtime: u64,
    config_table: u64,
    acpi20: Option<u64>,
    acpi: Option<u64>,
    smbios3: Option<u64>,
    smbios: Option<u64>,
    /// The ESRT and its entry count, when it passed `efi_esrt_init`.
    esrt: Option<(u64, u32)>,
}

/// An address the firmware may have converted to a runtime virtual one,
/// mapped back to physical through the final memory map.
fn to_phys(addr: u64, map: &[EfiMemoryDescriptor]) -> u64 {
    map.iter()
        .filter(|d| d.is_runtime() && d.virtual_start != d.physical_start)
        .find(|d| addr >= d.virtual_start && addr - d.virtual_start < d.byte_len())
        .map_or(addr, |d| d.physical_start + (addr - d.virtual_start))
}

fn rd_u64(read: &PhysRead, at: u64) -> Option<u64> {
    let mut b = [0u8; 8];
    read(at, &mut b).then(|| u64::from_le_bytes(b))
}

fn rd_u32(read: &PhysRead, at: u64) -> Option<u32> {
    let mut b = [0u8; 4];
    read(at, &mut b).then(|| u32::from_le_bytes(b))
}

/// `efi_esrt_init`'s checks: the table sits in one EFI memory-map region
/// of a type that survives boot, it is version 1, it holds no more than
/// 128 entries, and header plus entries fit that region. `usable` says
/// whether NARF gave a range to its page allocator: an ESRT there may
/// already be overwritten. The boot handoff reserves a boot-services-data
/// ESRT before the allocator takes RAM, as Linux does, so this refuses
/// only one it could not reserve.
fn esrt_check(
    read: &PhysRead,
    esrt: u64,
    map: &[EfiMemoryDescriptor],
    usable: &dyn Fn(u64, u64) -> bool,
) -> Option<u32> {
    let md = map
        .iter()
        .find(|d| esrt >= d.physical_start && esrt - d.physical_start < d.byte_len())?;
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
    let max = md.physical_start + md.byte_len() - esrt;
    if max < ESRT_HEADER {
        return None;
    }
    let count = rd_u32(read, esrt)?;
    if rd_u64(read, esrt + 8)? != 1 {
        return None;
    }
    if count > 0 && max - ESRT_HEADER < ESRE_V1 {
        return None;
    }
    if count > ESRT_MAX_ENTRIES {
        return None;
    }
    let size = ESRT_HEADER + u64::from(count) * ESRE_V1;
    if max < size || usable(esrt, size) {
        return None;
    }
    Some(count)
}

/// Read the system table at `systab` (`efi_systab_init` +
/// `efi_config_parse_tables`).
fn parse(
    systab: u64,
    read: &PhysRead,
    map: &[EfiMemoryDescriptor],
    usable: &dyn Fn(u64, u64) -> bool,
) -> Option<EfiInfo> {
    if rd_u64(read, systab)? != EFI_SYSTEM_TABLE_SIGNATURE {
        return None;
    }
    let mut info = EfiInfo {
        fw_vendor: to_phys(rd_u64(read, systab + 24)?, map),
        runtime: to_phys(rd_u64(read, systab + 88)?, map),
        config_table: to_phys(rd_u64(read, systab + 112)?, map),
        ..EfiInfo::default()
    };
    let nr = rd_u64(read, systab + 104)?;
    let mut esrt = None;
    for i in 0..nr.min(MAX_CONFIG_TABLES) {
        // efi_config_table_64_t { efi_guid_t guid; u64 table; }; a later
        // entry for the same GUID replaces an earlier one.
        let mut e = [0u8; 24];
        if !read(info.config_table + i * 24, &mut e) {
            break;
        }
        let table = u64::from_le_bytes([e[16], e[17], e[18], e[19], e[20], e[21], e[22], e[23]]);
        let slot = match <[u8; 16]>::try_from(&e[..16]).ok()? {
            ACPI_20_TABLE_GUID => &mut info.acpi20,
            ACPI_TABLE_GUID => &mut info.acpi,
            SMBIOS3_TABLE_GUID => &mut info.smbios3,
            SMBIOS_TABLE_GUID => &mut info.smbios,
            EFI_SYSTEM_RESOURCE_TABLE_GUID => &mut esrt,
            _ => continue,
        };
        *slot = Some(table);
    }
    info.esrt = esrt.and_then(|at| Some((at, esrt_check(read, at, map, usable)?)));
    Some(info)
}

/// `%pUl`: an EFI GUID from its wire bytes, lower case.
fn guid_str(g: &[u8; 16]) -> String {
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        u32::from_le_bytes([g[0], g[1], g[2], g[3]]),
        u16::from_le_bytes([g[4], g[5]]),
        u16::from_le_bytes([g[6], g[7]]),
        g[8],
        g[9],
        g[10],
        g[11],
        g[12],
        g[13],
        g[14],
        g[15]
    )
}

/// A root-only attribute reading a little-endian field of the live ESRT.
fn esrt_attr(
    dir: &super::Kobject,
    name: &'static str,
    read: &PhysRead,
    at: u64,
    show: fn(u64) -> String,
    wide: bool,
) {
    let read = read.clone();
    kobject_add_attr_mode(dir, name, 0o400, move || {
        let v = if wide {
            rd_u64(&read, at)
        } else {
            rd_u32(&read, at).map(u64::from)
        };
        v.map(show).unwrap_or_default()
    });
}

fn publish(info: &EfiInfo, read: &PhysRead) {
    let firmware = get_or_create_child(&get_root(), "firmware");
    let efi = get_or_create_child(&firmware, "efi");
    // NARF boots 64-bit EFI firmware only (multiboot2 tag 12, the EFI64
    // system table): `efi_enabled(EFI_64BIT)`.
    kobject_add_attr(&efi, "fw_platform_size", || String::from("64\n"));
    let mut systab = String::new();
    for (key, value) in [
        ("ACPI20", info.acpi20),
        ("ACPI", info.acpi),
        ("SMBIOS3", info.smbios3),
        ("SMBIOS", info.smbios),
    ] {
        if let Some(v) = value {
            systab.push_str(&format!("{key}=0x{v:x}\n"));
        }
    }
    kobject_add_attr_mode(&efi, "systab", 0o400, move || systab.clone());
    #[cfg(target_arch = "x86_64")]
    for (name, v) in [
        ("fw_vendor", info.fw_vendor),
        ("runtime", info.runtime),
        ("config_table", info.config_table),
    ] {
        kobject_add_attr(&efi, name, move || format!("0x{v:x}\n"));
    }
    efi.remove_child("esrt");
    let Some((at, count)) = info.esrt else {
        return;
    };
    let esrt = get_or_create_child(&efi, "esrt");
    esrt_attr(
        &esrt,
        "fw_resource_count",
        read,
        at,
        |v| format!("{v}\n"),
        false,
    );
    esrt_attr(
        &esrt,
        "fw_resource_count_max",
        read,
        at + 4,
        |v| format!("{v}\n"),
        false,
    );
    esrt_attr(
        &esrt,
        "fw_resource_version",
        read,
        at + 8,
        |v| format!("{v}\n"),
        true,
    );
    let entries = get_or_create_child(&esrt, "entries");
    for i in 0..count {
        let base = at + ESRT_HEADER + u64::from(i) * ESRE_V1;
        let entry = get_or_create_child(&entries, &format!("entry{i}"));
        let class_read = read.clone();
        kobject_add_attr_mode(&entry, "fw_class", 0o400, move || {
            let mut g = [0u8; 16];
            if class_read(base, &mut g) {
                format!("{}\n", guid_str(&g))
            } else {
                String::new()
            }
        });
        let dec = |v: u64| format!("{v}\n");
        esrt_attr(&entry, "fw_type", read, base + 16, dec, false);
        esrt_attr(&entry, "fw_version", read, base + 20, dec, false);
        esrt_attr(
            &entry,
            "lowest_supported_fw_version",
            read,
            base + 24,
            dec,
            false,
        );
        esrt_attr(
            &entry,
            "capsule_flags",
            read,
            base + 28,
            |v| format!("0x{v:x}\n"),
            false,
        );
        esrt_attr(&entry, "last_attempt_version", read, base + 32, dec, false);
        esrt_attr(&entry, "last_attempt_status", read, base + 36, dec, false);
    }
}

/// Whether any of `[at, at + len)` is RAM NARF's allocator owns. The range
/// the boot handoff reserved for the ESRT (`efi_mem_reserve`,
/// [`narf_boot::esrt::reserved`]) is not.
fn allocator_owns(at: u64, len: u64) -> bool {
    if narf_boot::esrt::reserved().is_some_and(|(lo, hi)| lo <= at && at.saturating_add(len) <= hi)
    {
        return false;
    }
    #[cfg(target_arch = "x86_64")]
    {
        narf_boot::x86_64::firmware_memory_map().any(|e| {
            e.e820_type == 1
                && e.start < at.saturating_add(len)
                && at < e.start.saturating_add(e.len)
        })
    }
    #[cfg(target_arch = "aarch64")]
    {
        narf_boot::aarch64::usable_memory_map().any(|r| {
            r.start.raw() < at.saturating_add(len) && at < r.start.raw().saturating_add(r.len)
        })
    }
}

/// Publish the EFI view of the boot handoff, if NARF booted from EFI.
pub(super) fn populate() {
    // Firmware boot names the system table in the handoff; a
    // kexec boot names it in the carried `efi_info` (#4269).
    // Either way the table is read at its physical address and
    // its converted pointers translated through the recorded
    // runtime map by `parse`.
    let Some(systab) = narf_boot::firmware_handoff()
        .efi_system_table
        .or_else(|| narf_boot::kexec_firmware().map(|fw| fw.systab))
    else {
        return;
    };
    let map: Vec<EfiMemoryDescriptor> = narf_boot::firmware::efi_memory_map()
        .unwrap_or(&[])
        .to_vec();
    let lookup = map.clone();
    let read: PhysRead = Arc::new(move |at: u64, buf: &mut [u8]| {
        super::firmware_acpi::direct_map_read(to_phys(at, &lookup), buf)
    });
    if let Some(info) = parse(systab, &read, &map, &allocator_owns) {
        publish(&info, &read);
    }
}

// ── Smoke tests ───────────────────────────────────────────────────────

fn smoke_sysfs_firmware_efi() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    const VIRT: u64 = 0xffff_ff80_0000_0000;
    // Runtime data at phys 0x10000 (system table + config table), mapped
    // at VIRT; the ESRT in boot-services data at 0x20000.
    let map = alloc::vec![
        EfiMemoryDescriptor {
            memory_type: EFI_RUNTIME_SERVICES_DATA,
            physical_start: 0x10000,
            virtual_start: VIRT,
            number_of_pages: 1,
            attribute: EfiMemoryDescriptor::ATTRIBUTE_RUNTIME,
        },
        EfiMemoryDescriptor {
            memory_type: EFI_BOOT_SERVICES_DATA,
            physical_start: 0x20000,
            virtual_start: 0,
            number_of_pages: 1,
            attribute: 0,
        },
    ];
    let mut st = alloc::vec![0u8; 0x400];
    st[..8].copy_from_slice(&EFI_SYSTEM_TABLE_SIGNATURE.to_le_bytes());
    st[24..32].copy_from_slice(&(VIRT + 0x300).to_le_bytes()); // fw_vendor
    st[88..96].copy_from_slice(&(VIRT + 0x380).to_le_bytes()); // runtime
    st[104..112].copy_from_slice(&4u64.to_le_bytes());
    st[112..120].copy_from_slice(&(VIRT + 0x100).to_le_bytes()); // tables
    for (i, (g, table)) in [
        (SMBIOS3_TABLE_GUID, 0x111u64),
        (ACPI_20_TABLE_GUID, 0xe0000),
        (EFI_SYSTEM_RESOURCE_TABLE_GUID, 0x20000),
        (SMBIOS3_TABLE_GUID, 0xf0000), // a later entry replaces the first
    ]
    .into_iter()
    .enumerate()
    {
        let o = 0x100 + i * 24;
        st[o..o + 16].copy_from_slice(&g);
        st[o + 16..o + 24].copy_from_slice(&table.to_le_bytes());
    }
    let mut esrt = alloc::vec![0u8; 16 + 40];
    esrt[0..4].copy_from_slice(&1u32.to_le_bytes());
    esrt[4..8].copy_from_slice(&4u32.to_le_bytes());
    esrt[8..16].copy_from_slice(&1u64.to_le_bytes());
    esrt[16..32].copy_from_slice(&ACPI_TABLE_GUID);
    esrt[32..36].copy_from_slice(&1u32.to_le_bytes()); // system firmware
    esrt[36..40].copy_from_slice(&0x0102_0304u32.to_le_bytes());
    esrt[44..48].copy_from_slice(&0x8000u32.to_le_bytes());
    let phys = super::firmware_acpi::fake_memory(alloc::vec![(0x10000, st), (0x20000, esrt)]);
    let lookup = map.clone();
    let read: PhysRead = Arc::new(move |at: u64, buf: &mut [u8]| phys(to_phys(at, &lookup), buf));
    let Some(info) = parse(0x10000, &read, &map, &|_, _| false) else {
        return TestResult::Fail("system table not parsed");
    };
    if info.fw_vendor != 0x10300
        || info.runtime != 0x10380
        || info.config_table != 0x10100
        || info.smbios3 != Some(0xf0000)
        || info.acpi20 != Some(0xe0000)
        || info.esrt != Some((0x20000, 1))
    {
        return TestResult::Fail("runtime pointers must map back to physical addresses");
    }
    // An ESRT in RAM the allocator owns is not trusted.
    if parse(0x10000, &read, &map, &|_, _| true)
        .and_then(|i| i.esrt)
        .is_some()
    {
        return TestResult::Fail("an ESRT in reclaimed RAM must not be published");
    }
    super::__reset_for_test();
    publish(&info, &read);
    let efi = get_root()
        .get_child("firmware")
        .and_then(|f| f.get_child("efi"));
    let show = |path: &[&str], a: &str| {
        efi.clone()
            .and_then(|root| path.iter().try_fold(root, |k, p| k.get_child(p)))
            .and_then(|k| k.attr_show(a))
            .unwrap_or_default()
    };
    let ok = show(&[], "systab") == "ACPI20=0xe0000\nSMBIOS3=0xf0000\n"
        && show(&[], "fw_platform_size") == "64\n"
        && (cfg!(not(target_arch = "x86_64")) || show(&[], "runtime") == "0x10380\n")
        // efi.c keeps fw_vendor/runtime/config_table under CONFIG_X86.
        && (cfg!(target_arch = "x86_64")
            || efi.as_ref().is_some_and(|k| {
                !k.has_attr("fw_vendor") && !k.has_attr("runtime") && !k.has_attr("config_table")
            }))
        && show(&["esrt"], "fw_resource_count_max") == "4\n"
        && show(&["esrt"], "fw_resource_version") == "1\n"
        && show(&["esrt", "entries", "entry0"], "fw_class")
            == "eb9d2d30-2d88-11d3-9a16-0090273fc14d\n"
        && show(&["esrt", "entries", "entry0"], "fw_version") == "16909060\n"
        && show(&["esrt", "entries", "entry0"], "capsule_flags") == "0x8000\n";
    super::__reset_for_test();
    if !ok {
        return TestResult::Fail("EFI attributes differ from efi.c / esrt.c");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("filesystem/sysfs/firmware-efi", smoke_sysfs_firmware_efi);

/// The allocator-ownership check behind the ESRT trust decision sees the
/// boot memory map on every architecture: usable RAM is owned, an address
/// past every RAM region is not.
fn smoke_sysfs_firmware_efi_allocator_owns() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    #[cfg(target_arch = "x86_64")]
    let ram = narf_boot::x86_64::firmware_memory_map()
        .find(|e| e.e820_type == 1 && e.len >= 8)
        .map(|e| e.start);
    #[cfg(target_arch = "aarch64")]
    let ram = narf_boot::aarch64::usable_memory_map()
        .find(|r| r.len >= 8)
        .map(|r| r.start.raw());
    let Some(ram) = ram else {
        return TestResult::Skip("boot handoff recorded no usable RAM");
    };
    let in_esrt = narf_boot::esrt::reserved().is_some_and(|(lo, hi)| lo <= ram && ram + 8 <= hi);
    if !in_esrt && !allocator_owns(ram, 8) {
        return TestResult::Fail("usable boot RAM reported as firmware memory");
    }
    if allocator_owns(u64::MAX - 0x1000, 0x1000) {
        return TestResult::Fail("an address past RAM reported as allocator-owned");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "filesystem/sysfs/firmware-efi",
    smoke_sysfs_firmware_efi_allocator_owns
);
