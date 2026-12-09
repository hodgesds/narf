// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Firmware-table pointers the bootloader handed over, kept for
//! consumers that run long after `parse_raw` (the SMBIOS / DMI scan in
//! `firmware/smbios/`).
//!
//! Linux's `dmi_scan_machine` finds the SMBIOS entry point through the
//! EFI configuration table (`efi.smbios3` / `efi.smbios`) on EFI
//! systems and the 0xF0000 anchor scan otherwise. NARF does not run as
//! an EFI stub; on x86_64 it is entered over multiboot2 (Limine, GRUB)
//! or PVH (QEMU `-kernel`). Multiboot2 carries the two pieces Linux's
//! EFI path needs:
//!
//! - tag 12 (`EFI 64-bit system table pointer`): the system table
//!   whose configuration table lists `SMBIOS3_TABLE_GUID` /
//!   `SMBIOS_TABLE_GUID`;
//! - tag 13 (`SMBIOS tables`): the loader's copy of the entry-point
//!   structure itself (Limine emits one tag per entry point it found,
//!   `_SM_` and/or `_SM3_`).
//!
//! The multiboot2 information structure is transient, so the
//! entry-point bytes are copied here during `parse_raw`. The system
//! table's configuration table is walked there too
//! ([`efi_config_parse_tables`]), before `SetVirtualAddressMap` turns
//! its pointer into a runtime virtual address, and the entries are
//! kept for later consumers ([`efi_config_tables`]).

/// One entry-point structure copied out of a multiboot2 SMBIOS tag.
/// `bytes[..len]` is the structure as the loader copied it; the rest
/// is zero (Linux reads entry points into a zeroed 32-byte buffer).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SmbiosEntryCopy {
    pub bytes: [u8; 32],
    pub len: u8,
}

impl SmbiosEntryCopy {
    /// Copy at most 32 bytes of `src`.
    pub fn new(src: &[u8]) -> Self {
        let n = src.len().min(32);
        let mut bytes = [0u8; 32];
        bytes[..n].copy_from_slice(&src[..n]);
        Self {
            bytes,
            len: n as u8,
        }
    }
}

/// What the loader told us about firmware tables. All `None` on a
/// protocol that carries none of it (PVH, aarch64 DTB entry).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct FirmwareHandoff {
    /// Physical address of the EFI system table (multiboot2 tag 12).
    pub efi_system_table: Option<u64>,
    /// First multiboot2 SMBIOS tag whose payload starts `_SM3_`.
    pub smbios3_entry: Option<SmbiosEntryCopy>,
    /// First multiboot2 SMBIOS tag whose payload starts `_SM_`.
    pub smbios_entry: Option<SmbiosEntryCopy>,
}

impl FirmwareHandoff {
    pub const EMPTY: Self = Self {
        efi_system_table: None,
        smbios3_entry: None,
        smbios_entry: None,
    };
}

static mut HANDOFF: FirmwareHandoff = FirmwareHandoff::EMPTY;

/// Record the handoff. Called once from the per-arch `parse_raw`.
///
/// # Safety
/// Single-threaded boot path: no reader may run concurrently.
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
pub(crate) unsafe fn store(h: FirmwareHandoff) {
    // SAFETY: caller contract — single writer before any reader.
    unsafe { core::ptr::addr_of_mut!(HANDOFF).write(h) };
}

/// The firmware tables the bootloader passed. [`FirmwareHandoff::EMPTY`]
/// before `parse_raw` runs and on protocols that carry none.
pub fn firmware_handoff() -> FirmwareHandoff {
    // SAFETY: written once in `parse_raw` before any other CPU or task
    // runs; every later access is a read of a `Copy` value.
    unsafe { core::ptr::addr_of!(HANDOFF).read() }
}

// ── Final EFI memory map (SetVirtualAddressMap input) ─────────────

/// Maximum EFI memory descriptors preserved across the boot
/// handoff. The UEFI loader caps the map at 1024 entries, so this
/// bound never truncates a real map.
pub const MAX_EFI_MEMORY_DESCRIPTORS: usize = 1024;

/// Maximum descriptor stride accepted from the handoff. The
/// canonical `EFI_MEMORY_DESCRIPTOR` is 40 bytes; firmware may
/// report a wider stride, but never beyond 64 in practice.
pub const MAX_EFI_DESCRIPTOR_SIZE: usize = 64;

static mut EFI_MEMORY_MAP: [narf_efi::runtime::EfiMemoryDescriptor; MAX_EFI_MEMORY_DESCRIPTORS] =
    [narf_efi::runtime::EfiMemoryDescriptor {
        memory_type: 0,
        physical_start: 0,
        virtual_start: 0,
        number_of_pages: 0,
        attribute: 0,
    }; MAX_EFI_MEMORY_DESCRIPTORS];
static mut EFI_MEMORY_MAP_LEN: usize = 0;
static mut EFI_MEMORY_MAP_DESC_SIZE: usize = 0;
static mut EFI_MEMORY_MAP_DESC_VERSION: u32 = 0;

/// The final EFI memory map copied out of the boot handoff
/// (Multiboot2 tag 17 on x86_64, the `linux,uefi-*` `/chosen`
/// properties on aarch64). `None` before `parse_raw` runs and on
/// protocols that carry no map — in that case the runtime stays
/// unavailable, exactly as on a device-tree-only boot.
pub fn efi_memory_map() -> Option<&'static [narf_efi::runtime::EfiMemoryDescriptor]> {
    // SAFETY: written once in `parse_raw` before any other CPU or
    // task runs; every later access is a read.
    let len = unsafe { *core::ptr::addr_of!(EFI_MEMORY_MAP_LEN) };
    if len == 0 {
        return None;
    }
    // SAFETY: `len` is only ever written by `record_efi_memory_map`
    // after the store was filled; the range is within the static.
    let map = unsafe { &*core::ptr::addr_of!(EFI_MEMORY_MAP) };
    Some(&map[..len])
}

/// Mutable view of the preserved final EFI memory map, for the
/// one-shot `SetVirtualAddressMap` transition to fill in
/// `VirtualStart` for the runtime descriptors. `None` before
/// `parse_raw` runs and on protocols that carry no map.
///
/// # Safety
/// Single-threaded boot path: called once from `enter_virtual_mode`
/// before any reader runs, while no other reference to the store
/// exists. The caller must not retain the slice past the SVAM call.
pub unsafe fn efi_memory_map_mut() -> Option<&'static mut [narf_efi::runtime::EfiMemoryDescriptor]>
{
    // SAFETY: caller contract — single writer before any reader.
    let len = unsafe { *core::ptr::addr_of!(EFI_MEMORY_MAP_LEN) };
    if len == 0 {
        return None;
    }
    // SAFETY: `len` is only ever written by `record_efi_memory_map`
    // after the store was filled; the range is within the static.
    let map = unsafe { &mut *core::ptr::addr_of_mut!(EFI_MEMORY_MAP) };
    Some(&mut map[..len])
}

/// Mutable view of the descriptor store itself, for the per-arch
/// `parse_raw` to fill directly (avoids a 40 KiB stack copy of the
/// map). The caller records the result with
/// [`record_efi_memory_map`]; until then the length stays 0 and
/// [`efi_memory_map`] reports absent.
///
/// # Safety
/// Single-threaded boot path: called once from `parse_raw` before
/// any reader runs.
pub(crate) unsafe fn efi_memory_map_storage_mut(
) -> &'static mut [narf_efi::runtime::EfiMemoryDescriptor] {
    // SAFETY: caller contract — single writer before any reader.
    unsafe { &mut *core::ptr::addr_of_mut!(EFI_MEMORY_MAP) }
}

/// Record that the descriptor store now holds `len` entries copied
/// from a handoff with the given descriptor size/version. Rejects
/// a length that would overflow the store or a descriptor stride
/// outside `[40, MAX_EFI_DESCRIPTOR_SIZE]`; on rejection nothing
/// is recorded and the runtime stays unavailable.
///
/// # Safety
/// Single-threaded boot path: called once from `parse_raw` after
/// the store was filled, before any reader runs.
pub(crate) unsafe fn record_efi_memory_map(
    len: usize,
    descriptor_size: usize,
    descriptor_version: u32,
) -> Result<(), crate::info::BootError> {
    if len > MAX_EFI_MEMORY_DESCRIPTORS {
        return Err(crate::info::BootError::MemoryMapTooLarge);
    }
    if descriptor_size < core::mem::size_of::<narf_efi::runtime::EfiMemoryDescriptor>()
        || descriptor_size > MAX_EFI_DESCRIPTOR_SIZE
    {
        return Err(crate::info::BootError::MalformedBootInfo);
    }
    // SAFETY: caller contract — single writer before any reader.
    unsafe {
        core::ptr::addr_of_mut!(EFI_MEMORY_MAP_LEN).write(len);
        core::ptr::addr_of_mut!(EFI_MEMORY_MAP_DESC_SIZE).write(descriptor_size);
        core::ptr::addr_of_mut!(EFI_MEMORY_MAP_DESC_VERSION).write(descriptor_version);
    }
    Ok(())
}

/// Descriptor size the handoff's map was copied with (0 when no
/// map is stored).
pub fn efi_memory_map_descriptor_size() -> usize {
    // SAFETY: written once in `parse_raw`; every later access is a read.
    unsafe { *core::ptr::addr_of!(EFI_MEMORY_MAP_DESC_SIZE) }
}

/// Descriptor version the handoff's map was copied with (0 when no
/// map is stored).
pub fn efi_memory_map_descriptor_version() -> u32 {
    // SAFETY: written once in `parse_raw`; every later access is a read.
    unsafe { *core::ptr::addr_of!(EFI_MEMORY_MAP_DESC_VERSION) }
}

/// Offset of `RuntimeServices` in `EFI_SYSTEM_TABLE` (UEFI 2.10
/// §4): signature @0, `RuntimeServices` is the 12th pointer-sized
/// field after the 24-byte header + 5 pointers (FirmwareVendor,
/// FirmwareRevision, ConsoleInHandle, ConIn, ConsoleOutHandle,
/// ConOut, StandardErrorHandle, StdErr, RuntimeServices... —
/// 24 + 8×8 = 88).
pub const EFI_SYSTEM_TABLE_RUNTIME_SERVICES_OFFSET: usize = 88;

/// Read the `RuntimeServices` pointer out of the EFI system table
/// at `efi_system_table` through `read` (`false` = the range
/// cannot be read). Same `read` closure contract as
/// [`find_efi_config_table`].
pub fn runtime_services_table(
    efi_system_table: u64,
    read: &dyn Fn(u64, &mut [u8]) -> bool,
) -> Option<u64> {
    let mut ptr = [0u8; 8];
    if !read(
        efi_system_table.wrapping_add(EFI_SYSTEM_TABLE_RUNTIME_SERVICES_OFFSET as u64),
        &mut ptr,
    ) {
        return None;
    }
    let rt = u64::from_le_bytes(ptr);
    if rt == 0 {
        None
    } else {
        Some(rt)
    }
}

// ── EFI configuration-table lookup ────────────────────────────────

/// `EFI_SYSTEM_TABLE_SIGNATURE` ("IBI SYST", UEFI 2.10 §4).
pub const EFI_SYSTEM_TABLE_SIGNATURE: u64 = 0x5453_5953_2049_4249;

/// NARF bound on EFI configuration-table entries walked (Linux
/// trusts `nr_tables`; a corrupt count must not make the walk read
/// unbounded memory).
pub const MAX_EFI_CONFIG_TABLES: u64 = 1024;

/// Locate one EFI configuration-table entry by GUID.
///
/// Reads the EFI system table at `efi_system_table` through `read`
/// (`false` = the range cannot be read) and walks its configuration
/// table array, returning the entry's table address. Same walk as
/// [`efi_config_parse_tables`] (signature check, `nr_tables` u64
/// @104, `tables` u64 @112, 24-byte `{GUID, u64}` entries, entry
/// count capped at [`MAX_EFI_CONFIG_TABLES`]), but the first match
/// is returned. Only meaningful before `SetVirtualAddressMap`, which
/// turns `tables` into a runtime virtual address (boot/ §4).
///
/// `guid` is compared in EFI wire byte order (data1/data2/data3
/// little-endian, tail verbatim) — pass a
/// `narf_efi::variable::Guid`'s `.0` bytes.
pub fn find_efi_config_table(
    efi_system_table: u64,
    guid: &[u8; 16],
    read: &dyn Fn(u64, &mut [u8]) -> bool,
) -> Option<u64> {
    let mut st = [0u8; 120];
    if !read(efi_system_table, &mut st) {
        return None;
    }
    if u64::from_le_bytes(st[0..8].try_into().unwrap()) != EFI_SYSTEM_TABLE_SIGNATURE {
        return None;
    }
    let nr = u64::from_le_bytes(st[104..112].try_into().unwrap());
    let tables = u64::from_le_bytes(st[112..120].try_into().unwrap());
    for i in 0..nr.min(MAX_EFI_CONFIG_TABLES) {
        // efi_config_table_64_t { efi_guid_t guid; u64 table; }
        let mut e = [0u8; 24];
        if !read(tables.wrapping_add(i * 24), &mut e) {
            break;
        }
        if e[0..16] == *guid {
            return Some(u64::from_le_bytes(e[16..24].try_into().unwrap()));
        }
    }
    None
}

// ── efi_config_parse_tables: entries recorded at handoff ──────────

/// `SMBIOS3_TABLE_GUID` f2fd1544-9794-4a2c-992e-e5bbcf20e394 in EFI
/// byte order (`EFI_GUID` = u32, u16, u16 little-endian, then 8 bytes).
pub const SMBIOS3_TABLE_GUID: [u8; 16] = [
    0x44, 0x15, 0xfd, 0xf2, 0x94, 0x97, 0x2c, 0x4a, 0x99, 0x2e, 0xe5, 0xbb, 0xcf, 0x20, 0xe3, 0x94,
];
/// `SMBIOS_TABLE_GUID` eb9d2d31-2d88-11d3-9a16-0090273fc14d.
pub const SMBIOS_TABLE_GUID: [u8; 16] = [
    0x31, 0x2d, 0x9d, 0xeb, 0x88, 0x2d, 0xd3, 0x11, 0x9a, 0x16, 0x00, 0x90, 0x27, 0x3f, 0xc1, 0x4d,
];

/// The configuration-table entries Linux's `efi_config_parse_tables`
/// keeps in `struct efi` for consumers that run after
/// `SetVirtualAddressMap`. Firmware converts the system table's
/// `ConfigurationTable` pointer to a runtime virtual address in that
/// call (EDK2 `RuntimeDriverSetVirtualAddressMap`); the entries'
/// table addresses stay physical. So the walk runs once, in
/// `parse_raw`, and later consumers read what it recorded
/// ([`efi_config_tables`]) instead of walking again.
///
/// `None` = no entry for that GUID (`EFI_INVALID_TABLE_ADDR`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct EfiConfigTables {
    /// `efi.smbios3`: the `SMBIOS3_TABLE_GUID` entry point.
    pub smbios3: Option<u64>,
    /// `efi.smbios`: the `SMBIOS_TABLE_GUID` entry point.
    pub smbios: Option<u64>,
}

/// `efi_systab_init`'s signature check + `efi_config_parse_tables` for
/// a 64-bit system table at `efi_system_table`, read through `read`
/// (`false` = the range cannot be read). `None` when the system table
/// cannot be read or its signature does not match (EFI is then not
/// enabled); otherwise the recognised entries, a later duplicate GUID
/// replacing an earlier one as in Linux's table loop. An unreadable
/// entry ends the walk.
pub fn efi_config_parse_tables(
    efi_system_table: u64,
    read: &dyn Fn(u64, &mut [u8]) -> bool,
) -> Option<EfiConfigTables> {
    // EFI_SYSTEM_TABLE (x86_64): hdr(24) fw_vendor(8) fw_revision(4+4)
    // con_in_handle con_in con_out_handle con_out stderr_handle stderr
    // runtime boottime (8 each) nr_tables(8 @104) tables(8 @112).
    let mut st = [0u8; 120];
    if !read(efi_system_table, &mut st) {
        return None;
    }
    if u64::from_le_bytes(st[0..8].try_into().unwrap()) != EFI_SYSTEM_TABLE_SIGNATURE {
        return None;
    }
    let nr = u64::from_le_bytes(st[104..112].try_into().unwrap());
    let tables = u64::from_le_bytes(st[112..120].try_into().unwrap());
    let mut out = EfiConfigTables::default();
    for i in 0..nr.min(MAX_EFI_CONFIG_TABLES) {
        // efi_config_table_64_t { efi_guid_t guid; u64 table; }
        let mut e = [0u8; 24];
        if !read(tables.wrapping_add(i * 24), &mut e) {
            break;
        }
        let table = u64::from_le_bytes(e[16..24].try_into().unwrap());
        let slot = match <[u8; 16]>::try_from(&e[..16]).unwrap() {
            SMBIOS3_TABLE_GUID => &mut out.smbios3,
            SMBIOS_TABLE_GUID => &mut out.smbios,
            _ => continue,
        };
        *slot = Some(table);
    }
    Some(out)
}

static mut EFI_CONFIG_TABLES: Option<EfiConfigTables> = None;

/// Walk the handed-over system table's configuration table
/// ([`efi_config_parse_tables`]) and record the result for
/// [`efi_config_tables`]. Called from the per-arch `parse_raw`, after
/// the handoff is stored and before `frame/`'s `SetVirtualAddressMap`.
///
/// # Safety
/// Single-threaded boot path: no reader may run concurrently.
pub(crate) unsafe fn record_efi_config_tables(read: &dyn Fn(u64, &mut [u8]) -> bool) {
    let tables = firmware_handoff()
        .efi_system_table
        .and_then(|systab| efi_config_parse_tables(systab, read));
    // SAFETY: caller contract — single writer before any reader.
    unsafe { core::ptr::addr_of_mut!(EFI_CONFIG_TABLES).write(tables) };
}

/// `efi_enabled(EFI_CONFIG_TABLES)` and the entries
/// `efi_config_parse_tables` recorded at handoff. `None` before
/// `parse_raw` runs, on a non-EFI boot, and when the system table
/// could not be read.
pub fn efi_config_tables() -> Option<EfiConfigTables> {
    // SAFETY: written once in `parse_raw` before any other CPU or task
    // runs; every later access is a read of a `Copy` value.
    unsafe { core::ptr::addr_of!(EFI_CONFIG_TABLES).read() }
}

/// The firmware TPM event-log tables visible through the EFI
/// configuration table, if any.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Tcg2LogTables {
    /// `LINUX_EFI_TPM_EVENT_LOG_GUID` table: the main TCG2 event
    /// log wrapped in a `linux_efi_tpm_eventlog` header (installed
    /// by an EFI stub or a bootloader following that convention).
    pub main_log: Option<u64>,
    /// `EFI_TCG2_FINAL_EVENTS_TABLE_GUID` table: the final-events
    /// table (events logged after the last `GetEventLog` call).
    pub final_events: Option<u64>,
}

/// Surface the firmware TCG2 event-log tables to `frame::measure`
/// (#1071): walk the EFI configuration table from the system-table
/// pointer the bootloader handed over
/// ([`FirmwareHandoff::efi_system_table`], multiboot2 tag 12) and
/// locate both log tables. `None` fields mean the table is absent
/// (non-EFI boot, or firmware/a bootloader that does not publish
/// that log) — never an error: the caller reports the absence and
/// the measured-boot cross-check surfaces the resulting gap
/// instead of assuming a log exists.
pub fn tcg2_log_tables(
    efi_system_table: u64,
    read: &dyn Fn(u64, &mut [u8]) -> bool,
) -> Tcg2LogTables {
    Tcg2LogTables {
        main_log: find_efi_config_table(
            efi_system_table,
            &narf_efi::tcg2::LINUX_EFI_TPM_EVENT_LOG_GUID.0,
            read,
        ),
        final_events: find_efi_config_table(
            efi_system_table,
            &narf_efi::tcg2::EFI_TCG2_FINAL_EVENTS_TABLE_GUID.0,
            read,
        ),
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_firmware_tcg2_log_tables_found() -> TestResult {
        // Fake physical memory: system table at 0x1000, config
        // table at 0x2000 with three entries.
        let mut mem = [0u8; 0x3000];
        mem[0x1000..0x1008].copy_from_slice(&EFI_SYSTEM_TABLE_SIGNATURE.to_le_bytes());
        mem[0x1000 + 104..0x1000 + 112].copy_from_slice(&3u64.to_le_bytes());
        mem[0x1000 + 112..0x1000 + 120].copy_from_slice(&0x2000u64.to_le_bytes());
        // Entry 0: an unrelated GUID (SMBIOS3) — must be skipped.
        let smbios3: [u8; 16] = [
            0x44, 0x15, 0xfd, 0xf2, 0x94, 0x97, 0x2c, 0x4a, 0x99, 0x2e, 0xe5, 0xbb, 0xcf, 0x20,
            0xe3, 0x94,
        ];
        mem[0x2000..0x2010].copy_from_slice(&smbios3);
        mem[0x2010..0x2018].copy_from_slice(&0x5000u64.to_le_bytes());
        // Entry 1: the final-events table.
        mem[0x2018..0x2028].copy_from_slice(&narf_efi::tcg2::EFI_TCG2_FINAL_EVENTS_TABLE_GUID.0);
        mem[0x2028..0x2030].copy_from_slice(&0x3000u64.to_le_bytes());
        // Entry 2: the Linux main-log table.
        mem[0x2030..0x2040].copy_from_slice(&narf_efi::tcg2::LINUX_EFI_TPM_EVENT_LOG_GUID.0);
        mem[0x2040..0x2048].copy_from_slice(&0x4000u64.to_le_bytes());
        let read = |phys: u64, out: &mut [u8]| -> bool {
            let start = phys as usize;
            let Some(end) = start.checked_add(out.len()) else {
                return false;
            };
            if end > mem.len() {
                return false;
            }
            out.copy_from_slice(&mem[start..end]);
            true
        };
        let tables = tcg2_log_tables(0x1000, &read);
        if tables.main_log != Some(0x4000) {
            return TestResult::Fail("main log table not found");
        }
        if tables.final_events != Some(0x3000) {
            return TestResult::Fail("final-events table not found");
        }
        // An unknown GUID matches nothing.
        if find_efi_config_table(0x1000, &[0xAAu8; 16], &read).is_some() {
            return TestResult::Fail("unknown GUID matched");
        }
        TestResult::Pass
    }
    kernel_test_in!("boot/firmware", smoke_firmware_tcg2_log_tables_found);

    fn smoke_firmware_tcg2_log_tables_absent() -> TestResult {
        let mem = [0u8; 0x3000];
        let read = |phys: u64, out: &mut [u8]| -> bool {
            let start = phys as usize;
            let Some(end) = start.checked_add(out.len()) else {
                return false;
            };
            if end > mem.len() {
                return false;
            }
            out.copy_from_slice(&mem[start..end]);
            true
        };
        // All-zero memory: no "IBI SYST" signature.
        if tcg2_log_tables(0x1000, &read) != Tcg2LogTables::default() {
            return TestResult::Fail("zeroed memory yielded tables");
        }
        // Unreadable system table.
        if tcg2_log_tables(0x9000, &read) != Tcg2LogTables::default() {
            return TestResult::Fail("unreadable systab yielded tables");
        }
        TestResult::Pass
    }
    kernel_test_in!("boot/firmware", smoke_firmware_tcg2_log_tables_absent);

    /// `parse_raw` records the configuration table of the system table
    /// it was handed (before `SetVirtualAddressMap`), so consumers that
    /// run later never walk it themselves.
    fn smoke_firmware_efi_config_tables_recorded() -> TestResult {
        if firmware_handoff().efi_system_table.is_none() {
            return TestResult::Skip("not an EFI boot");
        }
        if efi_config_tables().is_none() {
            return TestResult::Fail("parse_raw must record the EFI configuration table");
        }
        TestResult::Pass
    }
    kernel_test_in!("boot/firmware", smoke_firmware_efi_config_tables_recorded);

    fn smoke_firmware_efi_memory_map_store_and_read() -> TestResult {
        // On a real boot parse_raw already stored the firmware map;
        // never clobber it — verify the accessors are consistent
        // and stop.
        if let Some(map) = efi_memory_map() {
            if map.is_empty() {
                return TestResult::Fail("stored EFI map is empty");
            }
            let size = efi_memory_map_descriptor_size();
            if !(40..=MAX_EFI_DESCRIPTOR_SIZE).contains(&size) {
                return TestResult::Fail("stored descriptor size out of range");
            }
            return TestResult::Pass;
        }
        // No map stored (host test): exercise the store path.
        // SAFETY: test context; the store is single-writer by contract.
        let storage = unsafe { efi_memory_map_storage_mut() };
        storage[0] = narf_efi::runtime::EfiMemoryDescriptor {
            memory_type: narf_efi::runtime::MEMORY_TYPE_RUNTIME_SERVICES_CODE,
            physical_start: 0x1000,
            virtual_start: 0,
            number_of_pages: 1,
            attribute: narf_efi::runtime::EfiMemoryDescriptor::ATTRIBUTE_RUNTIME,
        };
        storage[1] = narf_efi::runtime::EfiMemoryDescriptor {
            memory_type: 7,
            physical_start: 0x2000,
            virtual_start: 0,
            number_of_pages: 4,
            attribute: 0,
        };
        // SAFETY: test context.
        let recorded = unsafe { record_efi_memory_map(2, 40, 1) };
        if recorded.is_err() {
            return TestResult::Fail("record_efi_memory_map rejected a valid map");
        }
        let Some(map) = efi_memory_map() else {
            return TestResult::Fail("efi_memory_map returned None after record");
        };
        if map.len() != 2 || map[0].physical_start != 0x1000 || map[1].memory_type != 7 {
            return TestResult::Fail("efi_memory_map content mismatch");
        }
        if efi_memory_map_descriptor_size() != 40 || efi_memory_map_descriptor_version() != 1 {
            return TestResult::Fail("descriptor size/version mismatch");
        }
        // Bad stride: rejected without recording.
        // SAFETY: test context.
        if unsafe { record_efi_memory_map(2, 39, 1) }.is_ok() {
            return TestResult::Fail("descriptor size 39 should be rejected");
        }
        // Oversized length: rejected without recording.
        // SAFETY: test context.
        if unsafe { record_efi_memory_map(MAX_EFI_MEMORY_DESCRIPTORS + 1, 40, 1) }.is_ok() {
            return TestResult::Fail("oversized length should be rejected");
        }
        // The RuntimeServices pointer is the u64 at systab offset 88.
        let mut mem = [0u8; 0x3000];
        mem[0x1000 + 88..0x1000 + 96].copy_from_slice(&0x5000u64.to_le_bytes());
        let read = |phys: u64, out: &mut [u8]| -> bool {
            let start = phys as usize;
            let Some(end) = start.checked_add(out.len()) else {
                return false;
            };
            if end > mem.len() {
                return false;
            }
            out.copy_from_slice(&mem[start..end]);
            true
        };
        if runtime_services_table(0x1000, &read) != Some(0x5000) {
            return TestResult::Fail("RuntimeServices pointer not read from offset 88");
        }
        if runtime_services_table(0x9000, &read).is_some() {
            return TestResult::Fail("unreadable systab yielded a pointer");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "boot/firmware",
        smoke_firmware_efi_memory_map_store_and_read
    );
}
