// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! x86_64 boot-protocol handoffs (PVH + multiboot2 + bzImage/kexec).

pub mod bzimage;
pub mod multiboot2;
pub mod pvh;

use narf_memory::{PhysAddr, VirtAddr};

use crate::info::{
    validate_memory_map, BootError, BootInfo, MemRegion, MemRegionKind, RawBootInfo,
};

/// Default 16550A COM1 port on PC-compatible platforms.
pub const UART_DEFAULT_PORT: u16 = 0x3F8;

/// Number of memory-map entries we keep in a static buffer. Sizing: 64 is
/// more than any sane QEMU memory map; overflow is rejected.
pub const MAX_MEM_REGIONS: usize = 64;

/// Storage for the parsed memory map. Lives in `.bss`; populated once by
/// `parse_raw`.
static mut MEMORY_MAP: [MemRegion; MAX_MEM_REGIONS] = [MemRegion {
    start: PhysAddr::new(0),
    len: 0,
    kind: MemRegionKind::Reserved,
}; MAX_MEM_REGIONS];
static mut MEMORY_MAP_LEN: usize = 0;
/// The raw E820 type of each `MEMORY_MAP` entry, as the bootloader gave it
/// (the multiboot2 mmap / PVH memmap `type`), for `/sys/firmware/memmap`.
static mut MEMORY_MAP_TYPES: [u32; MAX_MEM_REGIONS] = [0; MAX_MEM_REGIONS];
/// The map handed to `frame/` when the handoff kept firmware data out of
/// usable RAM ([`crate::esrt`], [`crate::bgrt`], [`crate::memattr`],
/// [`crate::tpm_eventlog`]);
/// `MEMORY_MAP` keeps the bootloader's view. Each kept range adds at most
/// two regions.
static mut KERNEL_MAP: [MemRegion; MAX_MEM_REGIONS + 2] = [MemRegion {
    start: PhysAddr::new(0),
    len: 0,
    kind: MemRegionKind::Reserved,
}; MAX_MEM_REGIONS + 2];
/// The map after the BGRT image is carved out of [`KERNEL_MAP`]'s.
static mut KERNEL_MAP_BGRT: [MemRegion; MAX_MEM_REGIONS + 4] = [MemRegion {
    start: PhysAddr::new(0),
    len: 0,
    kind: MemRegionKind::Reserved,
}; MAX_MEM_REGIONS + 4];
/// The map after the Memory Attributes Table is carved out of
/// [`KERNEL_MAP_BGRT`]'s.
static mut KERNEL_MAP_MEMATTR: [MemRegion; MAX_MEM_REGIONS + 6] = [MemRegion {
    start: PhysAddr::new(0),
    len: 0,
    kind: MemRegionKind::Reserved,
}; MAX_MEM_REGIONS + 6];
/// The map after the firmware TPM event log is carved out of
/// [`KERNEL_MAP_MEMATTR`]'s.
static mut KERNEL_MAP_TPM_LOG: [MemRegion; MAX_MEM_REGIONS + 8] = [MemRegion {
    start: PhysAddr::new(0),
    len: 0,
    kind: MemRegionKind::Reserved,
}; MAX_MEM_REGIONS + 8];
/// The map after the TPM final-events table is carved out of
/// [`KERNEL_MAP_TPM_LOG`]'s.
static mut KERNEL_MAP_TPM_FINAL: [MemRegion; MAX_MEM_REGIONS + 10] = [MemRegion {
    start: PhysAddr::new(0),
    len: 0,
    kind: MemRegionKind::Reserved,
}; MAX_MEM_REGIONS + 10];

/// The bzImage map after the loaded kernel image is carved out of
/// usable RAM (see `parse_raw_bzimage`). Each of the three bzImage
/// carves (kernel, initrd, zero page) adds at most two regions, the
/// same accounting as the firmware carves above.
static mut BZIMAGE_MAP_KERNEL: [MemRegion; MAX_MEM_REGIONS + 2] = [MemRegion {
    start: PhysAddr::new(0),
    len: 0,
    kind: MemRegionKind::Reserved,
}; MAX_MEM_REGIONS + 2];
/// The bzImage map after the initrd is carved out of
/// [`BZIMAGE_MAP_KERNEL`]'s.
static mut BZIMAGE_MAP_INITRD: [MemRegion; MAX_MEM_REGIONS + 4] = [MemRegion {
    start: PhysAddr::new(0),
    len: 0,
    kind: MemRegionKind::Reserved,
}; MAX_MEM_REGIONS + 4];
/// The bzImage map after the zero page itself is carved out of
/// [`BZIMAGE_MAP_INITRD`]'s. This is the map handed to `frame/` on
/// the kexec path.
static mut BZIMAGE_MAP_ZEROPAGE: [MemRegion; MAX_MEM_REGIONS + 6] = [MemRegion {
    start: PhysAddr::new(0),
    len: 0,
    kind: MemRegionKind::Reserved,
}; MAX_MEM_REGIONS + 6];

/// One entry of the bootloader's memory map with its raw E820 type
/// (1 RAM, 2 reserved, 3 ACPI, 4 NVS, 5 unusable, 7 pmem, 12 legacy pram,
/// …), in the bootloader's order.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FirmwareMapEntry {
    pub start: u64,
    pub len: u64,
    pub e820_type: u32,
}

/// The bootloader's memory map as parsed at boot, raw types kept (Linux
/// `boot_params.e820_table` before `e820__update_table`). Empty before
/// `parse_raw` or when it failed.
pub fn firmware_memory_map() -> impl Iterator<Item = FirmwareMapEntry> {
    // SAFETY: written once by `parse_raw` on the single-threaded boot
    // path before any reader runs; only read afterwards.
    let len = unsafe { core::ptr::addr_of!(MEMORY_MAP_LEN).read() }.min(MAX_MEM_REGIONS);
    (0..len).map(|i| {
        // SAFETY: as above; `i < len <= MAX_MEM_REGIONS`.
        let (region, ty) = unsafe {
            (
                core::ptr::addr_of!(MEMORY_MAP)
                    .cast::<MemRegion>()
                    .add(i)
                    .read(),
                core::ptr::addr_of!(MEMORY_MAP_TYPES)
                    .cast::<u32>()
                    .add(i)
                    .read(),
            )
        };
        FirmwareMapEntry {
            start: region.start.raw(),
            len: region.len,
            e820_type: ty,
        }
    })
}

/// Backing buffer for the bootloader-supplied command-line. Copied
/// out of the transient bootinfo region during `parse_raw`, then
/// borrowed as a `&'static str` for the rest of boot.
///
/// Sized to match Linux's `COMMAND_LINE_SIZE` (2048 on x86) so the full
/// cmdline survives into `/proc/cmdline` — userspace (systemd's
/// `systemd.*` params, etc.) reads its own tokens from there, so any
/// truncation here silently drops them.
const CMDLINE_CAP: usize = 2048;
static mut CMDLINE_BUF: [u8; CMDLINE_CAP] = [0; CMDLINE_CAP];
static mut CMDLINE_LEN: usize = 0;

/// Borrow the populated command-line as a `&'static str`. Empty
/// before `parse_raw` runs, or when the bootloader passed no
/// cmdline. Invalid UTF-8 bytes are dropped (best-effort lossy
/// decode is reserved for diagnostics; the kernel only cares about
/// ASCII flags).
pub fn cmdline() -> &'static str {
    // SAFETY: written exactly once at boot before any reader runs.
    unsafe {
        let len = core::ptr::addr_of!(CMDLINE_LEN).read();
        let bytes = core::slice::from_raw_parts(core::ptr::addr_of!(CMDLINE_BUF).cast::<u8>(), len);
        core::str::from_utf8(bytes).unwrap_or("")
    }
}

/// Copy a bootloader-supplied cmdline byte slice into the static
/// backing buffer. Truncates at `CMDLINE_CAP - 1` bytes.
///
/// # Safety
/// Single-threaded boot path: caller must invoke before any other
/// thread observes `cmdline()`.
unsafe fn store_cmdline(src: &[u8]) {
    let n = src.len().min(CMDLINE_CAP - 1);
    // SAFETY: single-writer in the boot path.
    unsafe {
        let dst = core::ptr::addr_of_mut!(CMDLINE_BUF).cast::<u8>();
        core::ptr::copy_nonoverlapping(src.as_ptr(), dst, n);
        core::ptr::addr_of_mut!(CMDLINE_LEN).write(n);
    }
}

/// Consume the raw bootloader payload and produce a validated `BootInfo`.
///
/// # Safety
/// Caller must supply the exact `RawBootInfo` the bootloader left in the
/// entry registers; reading from a random pointer is undefined.
pub unsafe fn parse_raw(raw: &RawBootInfo) -> Result<BootInfo, BootError> {
    // Three protocols share `_start` (see frame/src/x86_64/boot.S):
    //   - Multiboot2: EAX = 0x36d76289, EBX = phys(mbi).
    //   - PVH:        EAX = undefined,  EBX = phys(hvm_start_info).
    //   - bzImage:    EAX = bzimage::BOOT_MAGIC, EBX = phys(boot_params),
    //     set by the 64-bit entry shim on the kexec path.
    // Discriminate first on the magic; fall back to the payload-magic
    // probe so PVH (which doesn't set a documented EAX) still works.
    if raw.magic == bzimage::BOOT_MAGIC {
        // SAFETY: same contract as parse_raw itself.
        return unsafe { parse_raw_bzimage(raw) };
    }
    let info_ptr = raw.payload.raw() as usize;
    let proto = if raw.magic == multiboot2::BOOT_MAGIC {
        Protocol::Multiboot2
    } else {
        // SAFETY: bootloader contract guarantees ≥ 4 bytes of readable
        // memory at the payload pointer.
        // SAFETY: Valid memory or trusted environment
        if unsafe { pvh::is_hvm_start_info(raw.payload) } {
            Protocol::Pvh
        } else if looks_like_boot_params(raw.payload) {
            // The bzImage shim's register magic did not survive, but
            // the payload is a loader-built zero page: route on the
            // page, the same payload-probe discrimination PVH uses.
            // SAFETY: same contract as parse_raw itself.
            return unsafe { parse_raw_bzimage(raw) };
        } else {
            return Err(BootError::BadMagic);
        }
    };

    // SAFETY: payload pointer + protocol determined above.
    let count = unsafe {
        match proto {
            Protocol::Pvh => pvh::parse_memory_map(
                info_ptr,
                core::ptr::addr_of_mut!(MEMORY_MAP).cast::<MemRegion>(),
                core::ptr::addr_of_mut!(MEMORY_MAP_TYPES).cast::<u32>(),
                MAX_MEM_REGIONS,
            ),
            Protocol::Multiboot2 => multiboot2::parse_memory_map(
                info_ptr,
                core::ptr::addr_of_mut!(MEMORY_MAP).cast::<MemRegion>(),
                core::ptr::addr_of_mut!(MEMORY_MAP_TYPES).cast::<u32>(),
                MAX_MEM_REGIONS,
            ),
        }
    }?;

    // SAFETY: `count` is the return value from the parser; we write to the
    // accompanying `MEMORY_MAP_LEN` under single-threaded boot conditions.
    // SAFETY: Valid memory or trusted environment
    unsafe {
        core::ptr::addr_of_mut!(MEMORY_MAP_LEN).write(count);
    }

    // SAFETY: MEMORY_MAP[..count] was initialised by the parser above.
    let regions = unsafe {
        core::slice::from_raw_parts(core::ptr::addr_of!(MEMORY_MAP).cast::<MemRegion>(), count)
    };
    validate_memory_map(regions)?;

    // SAFETY: payload validated above by the protocol probe.
    let rsdp = unsafe {
        match proto {
            Protocol::Pvh => pvh::rsdp_phys(info_ptr),
            Protocol::Multiboot2 => multiboot2::rsdp_phys(info_ptr),
        }
    }
    .map(PhysAddr::new);

    let initramfs = scan_initramfs_module(raw, proto);
    let framebuffer = match proto {
        // SAFETY: payload validated above.
        Protocol::Multiboot2 => unsafe { multiboot2::framebuffer(info_ptr) },
        // PVH doesn't carry framebuffer info today.
        Protocol::Pvh => None,
    };

    // SAFETY: payload validated; single-threaded boot.
    let cmdline_bytes = unsafe {
        match proto {
            Protocol::Multiboot2 => multiboot2::cmdline(info_ptr),
            Protocol::Pvh => pvh::cmdline(info_ptr),
        }
    };
    if let Some(bytes) = cmdline_bytes {
        // SAFETY: single-threaded boot, before any other thread runs.
        unsafe { store_cmdline(bytes) };
    }

    // Firmware-table pointers for the later SMBIOS scan. PVH's
    // `hvm_start_info` carries none (the scan falls back to the
    // 0xF0000 anchor search there, as Linux does on non-EFI boots).
    let handoff = match proto {
        // SAFETY: payload validated above.
        Protocol::Multiboot2 => unsafe { multiboot2::firmware_handoff(info_ptr) },
        Protocol::Pvh => crate::firmware::FirmwareHandoff::EMPTY,
    };
    // SAFETY: single-threaded boot, before any reader runs.
    unsafe { crate::firmware::store(handoff) };

    // Preserve the final EFI memory map (tag 17) for the
    // SetVirtualAddressMap step. Absent on non-EFI boots (PVH);
    // a malformed or oversized tag fails the boot rather than
    // silently dropping runtime descriptors.
    if proto == Protocol::Multiboot2 {
        // SAFETY: single-threaded boot, before any reader runs.
        let storage = unsafe { crate::firmware::efi_memory_map_storage_mut() };
        // SAFETY: payload validated above.
        let parsed = unsafe { multiboot2::parse_efi_memory_map(info_ptr, storage) }?;
        if let Some((n, desc_size, version)) = parsed {
            // SAFETY: single-threaded boot, before any reader runs.
            unsafe { crate::firmware::record_efi_memory_map(n, desc_size, version) }?;
        }
    }

    // efi_config_parse_tables: record the configuration-table entries
    // later consumers read, while the system table's ConfigurationTable
    // pointer is still physical.
    let read = crate::esrt::early_reader(narf_memory::mapped_window_end());
    // SAFETY: single-threaded boot, before any reader runs.
    unsafe { crate::firmware::record_efi_config_tables(&read) };

    // efi_esrt_init → efi_mem_reserve: an ESRT in boot-services data
    // stays out of the allocator.
    let regions = reserve_esrt(regions);
    // efi_bgrt_init → efi_mem_reserve: the boot logo too.
    let regions = reserve_bgrt(regions);
    // efi_config_parse_tables + efi_memattr_init: find the Memory
    // Attributes Table before SetVirtualAddressMap and keep it.
    let regions = reserve_memattr(regions);
    // efi_tpm_eventlog_init: the TPM event logs too.
    let regions = reserve_tpm_eventlog(regions);

    Ok(BootInfo {
        memory_map: regions,
        cmdline: cmdline(),
        uart_phys: PhysAddr::new(UART_DEFAULT_PORT as u64),
        uart_virt: VirtAddr::new(UART_DEFAULT_PORT as u64), // pre-MMU identity
        uart_clock_hz: None,
        dtb_phys: None,
        acpi_rsdp_phys: rsdp,
        initramfs,
        framebuffer,
    })
}

/// `regions` with the ESRT's page-rounded range carved out of usable RAM,
/// or `regions` itself when there is nothing to reserve (no EFI handoff, no
/// valid ESRT, not boot-services data) or the carved map does not fit. The
/// ESRT is optional: it never fails the boot.
fn reserve_esrt(regions: &'static [MemRegion]) -> &'static [MemRegion] {
    let Some(systab) = crate::firmware::firmware_handoff().efi_system_table else {
        return regions;
    };
    let map = crate::firmware::efi_memory_map().unwrap_or(&[]);
    // Before `init_mmu` the boot.S identity map covers [0, 4 GiB).
    let read = crate::esrt::early_reader(narf_memory::mapped_window_end());
    let Some((lo, hi)) = crate::esrt::find(systab, map, &read).and_then(|e| e.reservation()) else {
        return regions;
    };
    // SAFETY: single-threaded boot; KERNEL_MAP is written only here, before
    // the returned slice is handed out.
    let out = unsafe { &mut *core::ptr::addr_of_mut!(KERNEL_MAP) };
    let Ok(n) = crate::esrt::carve(regions, lo, hi, out) else {
        return regions;
    };
    let out: &'static [MemRegion] = out;
    let carved = &out[..n];
    if validate_memory_map(carved).is_err() {
        return regions;
    }
    crate::esrt::record_reserved(lo, hi);
    carved
}

/// `regions` with the BGRT image's page-rounded range carved out of usable
/// RAM, as [`reserve_esrt`] does for the ESRT. The BGRT is published only
/// when its image was kept (or needs no keeping: an empty image, or ACPI
/// reclaim memory, which is never usable RAM).
fn reserve_bgrt(regions: &'static [MemRegion]) -> &'static [MemRegion] {
    let read = crate::esrt::early_reader(narf_memory::mapped_window_end());
    let Some(bgrt) = crate::bgrt::from_handoff(&read) else {
        return regions;
    };
    let Some((lo, hi)) = bgrt.reservation() else {
        crate::bgrt::record_accepted(bgrt);
        return regions;
    };
    // SAFETY: single-threaded boot; KERNEL_MAP_BGRT is written only here,
    // before the returned slice is handed out.
    let out = unsafe { &mut *core::ptr::addr_of_mut!(KERNEL_MAP_BGRT) };
    let Ok(n) = crate::esrt::carve(regions, lo, hi, out) else {
        return regions;
    };
    let out: &'static [MemRegion] = out;
    let carved = &out[..n];
    if validate_memory_map(carved).is_err() {
        return regions;
    }
    crate::bgrt::record_accepted(bgrt);
    carved
}

/// `regions` with the Memory Attributes Table's page-rounded range carved
/// out of usable RAM, as [`reserve_esrt`] does for the ESRT, and the
/// outcome recorded for `frame/` ([`crate::memattr::handoff`]). Runs before
/// `frame/`'s `SetVirtualAddressMap`, after which the system table no
/// longer names its configuration table by physical address. The table is
/// optional: it never fails the boot.
fn reserve_memattr(regions: &'static [MemRegion]) -> &'static [MemRegion] {
    let Some(systab) = crate::firmware::firmware_handoff().efi_system_table else {
        return regions;
    };
    // efi_memattr_init runs only with an EFI memory map, whose stride
    // bounds the table's descriptor size.
    if crate::firmware::efi_memory_map().is_none() {
        return regions;
    }
    let stride = crate::firmware::efi_memory_map_descriptor_size();
    // Before `init_mmu` the boot.S identity map covers [0, 4 GiB).
    let read = crate::esrt::early_reader(narf_memory::mapped_window_end());
    let table = match crate::memattr::find(systab, stride, &read) {
        None => return regions,
        Some(Err(refused)) => {
            crate::memattr::record(Err(refused));
            return regions;
        }
        Some(Ok(table)) => table,
    };
    let not_kept = |regions| {
        crate::memattr::record(Err(crate::memattr::Refused::NotKept(table)));
        regions
    };
    let Some((lo, hi)) = table.reservation() else {
        return not_kept(regions);
    };
    // SAFETY: single-threaded boot; KERNEL_MAP_MEMATTR is written only
    // here, before the returned slice is handed out.
    let out = unsafe { &mut *core::ptr::addr_of_mut!(KERNEL_MAP_MEMATTR) };
    let Ok(n) = crate::esrt::carve(regions, lo, hi, out) else {
        return not_kept(regions);
    };
    let out: &'static [MemRegion] = out;
    let carved = &out[..n];
    if validate_memory_map(carved).is_err() {
        return not_kept(regions);
    }
    crate::memattr::record(Ok(table));
    carved
}

/// Keep the firmware TPM event logs `efi_tpm_eventlog_init` sizes
/// ([`crate::tpm_eventlog`]) out of usable RAM: the main log, then the
/// final-events table. A main log that cannot be kept is not used; a
/// final-events table that cannot be kept is not appended.
fn reserve_tpm_eventlog(regions: &'static [MemRegion]) -> &'static [MemRegion] {
    let Some(tables) = crate::firmware::efi_config_tables() else {
        return regions;
    };
    // Before `init_mmu` the boot.S identity map covers [0, 4 GiB).
    let read = crate::esrt::early_reader(narf_memory::mapped_window_end());
    let (log, note) = crate::tpm_eventlog::init(&tables, &read);
    let Some(mut log) = log else {
        crate::tpm_eventlog::record(None, note);
        return regions;
    };
    // SAFETY: single-threaded boot; the KERNEL_MAP_TPM_* buffers are
    // written only here, before the returned slice is handed out.
    let (out_log, out_final) = unsafe {
        (
            &mut *core::ptr::addr_of_mut!(KERNEL_MAP_TPM_LOG),
            &mut *core::ptr::addr_of_mut!(KERNEL_MAP_TPM_FINAL),
        )
    };
    let carve =
        |regions: &[MemRegion], range: Option<(u64, u64)>, out: &'static mut [MemRegion]| {
            let (lo, hi) = range?;
            let n = crate::esrt::carve(regions, lo, hi, out).ok()?;
            let out: &'static [MemRegion] = out;
            let carved = &out[..n];
            validate_memory_map(carved).is_ok().then_some(carved)
        };
    let Some(regions) = carve(regions, log.log_reservation(), out_log) else {
        let not_kept = crate::tpm_eventlog::Note::LogNotKept {
            phys: log.log,
            size: log.log_size,
        };
        crate::tpm_eventlog::record(None, Some(not_kept));
        return regions;
    };
    let Some(f) = log.final_log else {
        crate::tpm_eventlog::record(Some(log), note);
        return regions;
    };
    match carve(regions, log.final_reservation(), out_final) {
        Some(carved) => {
            crate::tpm_eventlog::record(Some(log), note);
            carved
        }
        None => {
            log.final_log = None;
            let not_kept = crate::tpm_eventlog::Note::FinalNotKept {
                phys: f.phys,
                size: crate::tpm_eventlog::EFI_TCG2_FINAL_EVENTS_TABLE_SIZE + f.size,
            };
            crate::tpm_eventlog::record(Some(log), Some(not_kept));
            regions
        }
    }
}

/// Payload probe for the bzImage handoff when the shim's register
/// magic is absent: the page at `payload` parses as a setup header
/// (zeroed file marks accepted, as in `parse_zero_page`) and carries
/// a plausible e820 count. Bounded to the identity window exactly
/// as `parse_raw_bzimage` bounds its read; anything outside it is
/// not probed.
fn looks_like_boot_params(payload: PhysAddr) -> bool {
    let page_phys = payload.raw();
    let window_end = narf_memory::mapped_window_end();
    let Some(page_end) = page_phys.checked_add(bzimage::ZERO_PAGE_SIZE as u64) else {
        return false;
    };
    if page_phys == 0 || page_end > window_end {
        return false;
    }
    // SAFETY: payload is inside the identity window checked above;
    // the bootloader contract guarantees a readable handoff page.
    let page =
        unsafe { core::slice::from_raw_parts(payload.kernel_ptr::<u8>(), bzimage::ZERO_PAGE_SIZE) };
    if bzimage::read_boot_params_header(page).is_err() {
        return false;
    }
    // e820_entries at 0x1e8 (see bzimage::off::E820_ENTRIES).
    matches!(page.get(0x1e8), Some(&entries) if entries != 0 && usize::from(entries) <= bzimage::E820_MAX_ENTRIES)
}

/// The bzImage (kexec) handoff: `raw.payload` is the physical
/// address of the zero page (`struct boot_params`) purgatory handed
/// the entry shim in `%rsi`.
///
/// Unlike the firmware paths there is no EFI runtime handoff
/// here: the firmware record stays `EMPTY`, so EFI runtime
/// services and the memattr reservation are absent on this path
/// and efivars refuse honestly rather than reaching for runtime
/// services nobody preserved. ESRT/BGRT reservations do run,
/// resolved through the recorded tables (#4269 slice 2). What does carry over
/// (#4269) is the configuration-table set: `efi_info` + the
/// `SETUP_EFI` setup-data node name the systab and the physical
/// config-table array, which are recorded so DMI and the TPM
/// event log survive the handoff (see
/// [`kexec_firmware_carryover`]). ACPI comes from
/// `acpi_rsdp_addr`, with the EBDA scan as fallback, as on PVH.
///
/// # Safety
/// Same contract as [`parse_raw`]: `raw` is the exact handoff the
/// entry shim stashed, and the zero page, cmdline and initrd it
/// names are readable physical memory.
unsafe fn parse_raw_bzimage(raw: &RawBootInfo) -> Result<BootInfo, BootError> {
    let page_phys = raw.payload.raw();
    // The stub's identity map covers [0, mapped_window_end); the zero
    // page and the cmdline are read through it before `init_mmu`, so
    // both must live inside it. kexec places them low; anything else
    // is a handoff we cannot read, not one to guess at.
    let window_end = narf_memory::mapped_window_end();
    let page_end = page_phys
        .checked_add(bzimage::ZERO_PAGE_SIZE as u64)
        .ok_or(BootError::AddressOverflow)?;
    if page_phys == 0 || page_end > window_end {
        return Err(BootError::MalformedBootInfo);
    }
    // SAFETY: the shim contract guarantees a readable zero page at
    // `page_phys`, inside the identity window checked above.
    let page = unsafe {
        core::slice::from_raw_parts(raw.payload.kernel_ptr::<u8>(), bzimage::ZERO_PAGE_SIZE)
    };

    // SAFETY: single-threaded boot; MEMORY_MAP is written only here,
    // before the returned slice is handed out.
    let (out, out_types) = unsafe {
        (
            &mut *core::ptr::addr_of_mut!(MEMORY_MAP),
            &mut *core::ptr::addr_of_mut!(MEMORY_MAP_TYPES),
        )
    };
    let (count, parsed) = bzimage::parse_zero_page(page, out, out_types)?;
    // SAFETY: as above.
    unsafe {
        core::ptr::addr_of_mut!(MEMORY_MAP_LEN).write(count);
    }
    let regions: &'static [MemRegion] = &out[..count];
    validate_memory_map(regions)?;

    // Carve the ranges the allocator must never donate: the loaded
    // kernel image, the initrd, and the zero page itself. Each carve
    // splits usable RAM only; a range the e820 already reserves is a
    // no-op. Failing closed on capacity: donating the initrd to the
    // allocator would corrupt the rootfs, so a map that cannot hold
    // the carves fails the boot instead.
    // SAFETY: single-threaded boot; the BZIMAGE_MAP_* buffers are
    // written only here, before the returned slice is handed out.
    let (buf_kernel, buf_initrd, buf_zeropage) = unsafe {
        (
            &mut *core::ptr::addr_of_mut!(BZIMAGE_MAP_KERNEL),
            &mut *core::ptr::addr_of_mut!(BZIMAGE_MAP_INITRD),
            &mut *core::ptr::addr_of_mut!(BZIMAGE_MAP_ZEROPAGE),
        )
    };
    let regions = carve_range(regions, parsed.kernel_range, buf_kernel)?;
    let regions = carve_range(
        regions,
        parsed.initramfs.map(|(start, size)| (start, start + size)),
        buf_initrd,
    )?;
    let regions = carve_range(regions, Some((page_phys, page_end)), buf_zeropage)?;
    validate_memory_map(regions)?;

    if parsed.cmdline_ptr != 0 {
        if parsed.cmdline_ptr >= window_end {
            return Err(BootError::MalformedBootInfo);
        }
        // SAFETY: loader contract: a NUL-terminated cmdline at
        // `cmdline_ptr`, inside the identity window; the scan is
        // bounded at the kernel's buffer either way.
        let bytes = unsafe { read_cstr_bounded(parsed.cmdline_ptr as usize, CMDLINE_CAP) };
        // SAFETY: single-threaded boot, before any other thread runs.
        unsafe { store_cmdline(bytes) };
    }
    // `append=` is transport only: record how many Linux parameters
    // the namespace classification ignored, so the drop is countable
    // rather than silent. The raw string is stored verbatim above,
    // so `/proc/cmdline` still echoes it for userspace.
    bzimage::record_cmdline_classification(cmdline());

    // No EFI runtime handoff on this path (see the fn docs): the
    // handoff record stays EMPTY so nothing reaches for runtime
    // services, while the config-table carryover runs separately.
    // SAFETY: single-threaded boot, before any reader runs.
    unsafe { crate::firmware::store(crate::firmware::FirmwareHandoff::EMPTY) };
    let regions = kexec_firmware_carryover(regions, &parsed);
    if parsed.after_kexec {
        crate::record_after_kexec();
    }

    Ok(BootInfo {
        memory_map: regions,
        cmdline: cmdline(),
        uart_phys: PhysAddr::new(UART_DEFAULT_PORT as u64),
        uart_virt: VirtAddr::new(UART_DEFAULT_PORT as u64), // pre-MMU identity
        uart_clock_hz: None,
        dtb_phys: None,
        acpi_rsdp_phys: parsed.rsdp.map(PhysAddr::new),
        initramfs: parsed.initramfs.map(|(start, size)| MemRegion {
            start: PhysAddr::new(start),
            len: size,
            kind: MemRegionKind::Reserved,
        }),
        framebuffer: parsed.framebuffer,
    })
}

/// Firmware carryover on the kexec path (#4269): walk the
/// `setup_data` chain, and when both `efi_info` and a `SETUP_EFI`
/// node are present, record the configuration tables from the
/// physical array the node names (never the systab field Linux's
/// `SetVirtualAddressMap` converted) plus the
/// [`crate::firmware::KexecFirmware`] summary, then keep the TPM
/// event logs out of usable RAM exactly as the firmware path
/// does. DMI reads the recorded tables, so SMBIOS survives even
/// where the legacy 0xF0000 anchor does not exist. Anything
/// missing or malformed leaves `regions` and the recorded state
/// untouched — carryover is never a boot requirement, and runtime
/// services stay absent either way.
fn kexec_firmware_carryover(
    regions: &'static [MemRegion],
    parsed: &bzimage::ParsedBootParams,
) -> &'static [MemRegion] {
    let read = crate::esrt::early_reader(narf_memory::mapped_window_end());
    let summary = bzimage::walk_setup_data(parsed.setup_data, &read);
    let (Some(efi), Some(esd)) = (parsed.efi, summary.efi) else {
        return regions;
    };
    // SAFETY: single-threaded boot, before any reader runs.
    let recorded =
        unsafe { crate::firmware::record_efi_config_tables_kexec(efi.systab, esd.tables, &read) };
    if !recorded {
        return regions;
    }
    // The loader's EFI memmap copy: evidence for the ESRT/BGRT
    // reservations below (which descriptor holds each table),
    // never runtime adoption.
    // SAFETY: single-threaded boot, before any reader runs.
    unsafe {
        crate::firmware::record_kexec_efi_memory_map(
            efi.memmap,
            efi.memmap_size,
            efi.memdesc_size,
            efi.memdesc_version,
            &read,
        )
    };
    // SAFETY: single-threaded boot, before any reader runs.
    unsafe {
        crate::firmware::record_kexec_firmware(crate::firmware::KexecFirmware {
            systab: efi.systab,
            memmap: efi.memmap,
            memmap_size: efi.memmap_size,
            memdesc_size: efi.memdesc_size,
            secure_boot: parsed.secure_boot,
            setup_data_nodes: summary.nodes,
            setup_data_malformed: summary.malformed,
        })
    };
    // ESRT/BGRT/memattr from the recorded tables + parsed
    // memmap, the same reservations the firmware path makes;
    // all optional and never boot-failing. Reserving the
    // memattr table does not adopt runtime services: the
    // recorded outcome is evidence for the adoption slice,
    // and efivars keep refusing until it lands (#4269).
    let regions = reserve_esrt_kexec(regions);
    let regions = reserve_bgrt_kexec(regions);
    let regions = reserve_memattr_kexec(regions);
    reserve_tpm_eventlog(regions)
}

/// `regions` with the ESRT carved out, resolved through the
/// recorded configuration tables (kexec path, #4269).
fn reserve_esrt_kexec(regions: &'static [MemRegion]) -> &'static [MemRegion] {
    let read = crate::esrt::early_reader(narf_memory::mapped_window_end());
    let Some(phys) = crate::firmware::efi_config_tables().and_then(|t| t.esrt) else {
        return regions;
    };
    let map = crate::firmware::efi_memory_map().unwrap_or(&[]);
    let Some((lo, hi)) = crate::esrt::find_at(phys, map, &read).and_then(|e| e.reservation())
    else {
        return regions;
    };
    // SAFETY: single-threaded boot; KERNEL_MAP written only here.
    let out = unsafe { &mut *core::ptr::addr_of_mut!(KERNEL_MAP) };
    let Ok(n) = crate::esrt::carve(regions, lo, hi, out) else {
        return regions;
    };
    let out: &'static [MemRegion] = out;
    let carved = &out[..n];
    if validate_memory_map(carved).is_err() {
        return regions;
    }
    crate::esrt::record_reserved(lo, hi);
    carved
}

/// `regions` with the BGRT image carved out, resolved through
/// the recorded RSDP (kexec path, #4269).
fn reserve_bgrt_kexec(regions: &'static [MemRegion]) -> &'static [MemRegion] {
    let read = crate::esrt::early_reader(narf_memory::mapped_window_end());
    let Some(rsdp) = crate::firmware::efi_config_tables().and_then(|t| t.acpi_rsdp()) else {
        return regions;
    };
    let map = crate::firmware::efi_memory_map().unwrap_or(&[]);
    let Some(bgrt) = crate::bgrt::find_from_rsdp(rsdp, map, &read) else {
        return regions;
    };
    let Some((lo, hi)) = bgrt.reservation() else {
        crate::bgrt::record_accepted(bgrt);
        return regions;
    };
    // SAFETY: single-threaded boot; KERNEL_MAP_BGRT written only here.
    let out = unsafe { &mut *core::ptr::addr_of_mut!(KERNEL_MAP_BGRT) };
    let Ok(n) = crate::esrt::carve(regions, lo, hi, out) else {
        return regions;
    };
    let out: &'static [MemRegion] = out;
    let carved = &out[..n];
    if validate_memory_map(carved).is_err() {
        return regions;
    }
    crate::bgrt::record_accepted(bgrt);
    carved
}

/// `regions` with the Memory Attributes Table carved out,
/// resolved through the recorded configuration tables (kexec
/// path, #4269). The descriptor stride comes from the
/// loader's EFI memmap copy recorded above; without it the
/// header checks have no bound and the table is not used.
fn reserve_memattr_kexec(regions: &'static [MemRegion]) -> &'static [MemRegion] {
    let Some(phys) = crate::firmware::efi_config_tables().and_then(|t| t.memattr) else {
        return regions;
    };
    if crate::firmware::efi_memory_map().is_none() {
        return regions;
    }
    let stride = crate::firmware::efi_memory_map_descriptor_size();
    let read = crate::esrt::early_reader(narf_memory::mapped_window_end());
    let table = match crate::memattr::find_at(phys, stride, &read) {
        Ok(table) => table,
        Err(refused) => {
            crate::memattr::record(Err(refused));
            return regions;
        }
    };
    let not_kept = |regions| {
        crate::memattr::record(Err(crate::memattr::Refused::NotKept(table)));
        regions
    };
    let Some((lo, hi)) = table.reservation() else {
        return not_kept(regions);
    };
    // SAFETY: single-threaded boot; KERNEL_MAP_MEMATTR is
    // written only here on this path (the firmware path's
    // reserve_memattr never runs on a bzImage handoff),
    // before the returned slice is handed out.
    let out = unsafe { &mut *core::ptr::addr_of_mut!(KERNEL_MAP_MEMATTR) };
    let Ok(n) = crate::esrt::carve(regions, lo, hi, out) else {
        return not_kept(regions);
    };
    let out: &'static [MemRegion] = out;
    let carved = &out[..n];
    if validate_memory_map(carved).is_err() {
        return not_kept(regions);
    }
    crate::memattr::record(Ok(table));
    carved
}

/// `regions` with `[lo, hi)` page-rounded and carved out of usable
/// RAM into `out`, or `regions` itself when there is no range. The
/// bzImage carves fail closed (see `parse_raw_bzimage`), unlike the
/// optional firmware reservations.
fn carve_range(
    regions: &'static [MemRegion],
    range: Option<(u64, u64)>,
    out: &'static mut [MemRegion],
) -> Result<&'static [MemRegion], BootError> {
    let Some((lo, hi)) = range else {
        return Ok(regions);
    };
    let lo = lo & !0xfff;
    let hi = hi.checked_add(0xfff).ok_or(BootError::AddressOverflow)? & !0xfff;
    if hi <= lo {
        return Ok(regions);
    }
    let n = crate::esrt::carve(regions, lo, hi, out)?;
    let out: &'static [MemRegion] = out;
    Ok(&out[..n])
}

/// Read a NUL-terminated string from physical memory, bounded at
/// `max` bytes. The bzImage twin of the PVH reader.
///
/// # Safety
/// `phys + max` must be readable through the identity map.
unsafe fn read_cstr_bounded<'a>(phys: usize, max: usize) -> &'a [u8] {
    let mut len = 0;
    while len < max {
        // SAFETY: caller-asserted readability.
        let b = unsafe { ((phys + len) as *const u8).read_volatile() };
        if b == 0 {
            break;
        }
        len += 1;
    }
    // SAFETY: same readability contract; len <= max.
    unsafe { core::slice::from_raw_parts(phys as *const u8, len) }
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum Protocol {
    Pvh,
    Multiboot2,
}

/// Scan the bootloader-provided module list for the first entry
/// whose cmdline is `"initramfs"` (case-insensitive). Both PVH
/// (`hvm_modlist_entry`) and multiboot2 (tag type 3) are supported;
/// the per-protocol parsers in `pvh::initramfs_module` /
/// `multiboot2::initramfs_module` differ in tag layout but return
/// the same `(start, size)` shape.
fn scan_initramfs_module(raw: &crate::RawBootInfo, proto: Protocol) -> Option<MemRegion> {
    if raw.payload.raw() == 0 {
        return None;
    }
    let info_ptr = raw.payload.raw() as usize;
    // SAFETY: bootloader contract — `raw.payload` points at a valid
    // info struct of the matching protocol; magic mismatch returns
    // `None` from the parser without dereferencing modlist memory.
    // SAFETY: Valid memory or trusted environment
    let (start, size) = unsafe {
        match proto {
            Protocol::Pvh => pvh::initramfs_module(info_ptr)?,
            Protocol::Multiboot2 => multiboot2::initramfs_module(info_ptr)?,
        }
    };
    if size == 0 {
        return None;
    }
    Some(MemRegion {
        start: PhysAddr::new(start),
        len: size,
        kind: MemRegionKind::Reserved,
    })
}
