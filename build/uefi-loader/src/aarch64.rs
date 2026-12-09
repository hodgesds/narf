// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use blake2::{Blake2b512, Digest};
#[cfg(not(test))]
use core::panic::PanicInfo;
use core::{ptr, slice};
use uefi::{
    boot::{self, AllocateType, MemoryType},
    cstr16, entry, guid,
    mem::memory_map::MemoryMap,
    prelude::Status,
    proto::media::file::{File, FileAttribute, FileMode, RegularFile},
    system,
};

const PAGE_SIZE: u64 = 4096;
const ELF_HEADER_SIZE: usize = 64;
const PROGRAM_HEADER_SIZE: usize = 56;
const MAX_PROGRAM_HEADERS: usize = 64;
const PT_LOAD: u32 = 1;
const PF_X: u32 = 1;
const EM_AARCH64: u16 = 183;
const ET_EXEC: u16 = 2;
const EV_CURRENT: u32 = 1;
const FDT_MAGIC: u32 = 0xd00d_feed;
const FDT_HEADER_SIZE: usize = 40;
/// Slack reserved past the DTB's `totalsize` in the relocated copy
/// for the `/chosen` EFI handoff properties written after
/// `ExitBootServices` (`linux,uefi-system-table`,
/// `linux,uefi-mmap-start`, `linux,uefi-mmap-size`,
/// `linux,uefi-mmap-desc-size`, `linux,uefi-mmap-desc-ver` — five
/// properties, ~205 bytes total including new strings-block
/// entries). 1 KiB is ample headroom.
const DTB_SLACK: usize = 1024;
// ArmVirt EDK2 may expand QEMU's supplied tree with firmware nodes and slack;
// current Ubuntu firmware publishes a little over 2 MiB. Keep a strict bound
// while allowing that real configuration-table payload.
const MAX_DTB_SIZE: usize = 4 * 1024 * 1024;
const MAX_KERNEL_LOAD_SPAN: u64 = 1024 * 1024 * 1024;
/// Top of the physical range the aarch64 kernel can read through its
/// TTBR1 linear map: the kernel treats a final EFI memory map ending
/// above it as absent (`store_efi_handoff` in boot/src/aarch64/mod.rs),
/// so runtime services stay unavailable. Must match
/// `narf_memory::KERNEL_DIRECT_MAP_PHYS_END` (memory/src/addr.rs).
/// A mismatch fails safe — the kernel rejects the map — but a loader
/// value above the kernel's would defeat the low copy below.
const EFI_MMAP_WINDOW_END: u64 = 0x8000_0000;
/// Headroom in the low memory-map reservation for entries the map gains
/// between the pre-`ExitBootServices` snapshot and the final map: each
/// `AllocatePages` in between splits one CONVENTIONAL entry into at most
/// three, and the `ExitBootServices` backing buffer adds one more — a
/// few dozen allocations at ~48 bytes a descriptor is under 4 KiB, so
/// 16 KiB is headroom, not a bound the map can plausibly reach.
const MMAP_LOW_SLACK: usize = 16 * 1024;
/// Most firmware-occupied holes the kernel's file-backed span can straddle.
/// AAVMF parks one 128 KiB BOOT_SERVICES_DATA block inside it; eight is
/// headroom for denser firmware layouts, and anything more fails loudly
/// instead of silently dropping a hole.
const MAX_SPAN_HOLES: usize = 8;
/// Most memory-map entries that can overlap the file-backed span. The span
/// is under 1 GiB by the check above; three cover the observed AAVMF map.
const MAX_SPAN_ENTRIES: usize = 32;
/// Most staged file ranges (one per hole × segment overlap) deferred past
/// ExitBootServices. A hole normally sits inside a single segment.
const MAX_HOLE_FILLS: usize = 16;
const EFI_DTB_TABLE_GUID: uefi::Guid = guid!("b1b621d5-f19c-41a5-830b-d9152c69aae0");
const KERNEL_HASH_MARKER: [u8; 20] = *b"NARF_KERNEL_BLAKE2B=";
const KERNEL_HASH_PLACEHOLDER: [u8; 64] = [0xa5; 64];
const KERNEL_HASH_BUFFER_SIZE: usize = 4096;

/// One memory-map entry overlapping the kernel's file-backed span.
#[derive(Clone, Copy, Debug)]
struct MapEntry {
    start: u64,
    end: u64,
    ty: MemoryType,
}

/// The file-backed span split at firmware-occupied holes: free runs are
/// claimed with `AllocateAddress`, holes are deferred past ExitBootServices.
struct SpanPartition {
    free_runs: [(u64, u64); MAX_SPAN_HOLES + 1],
    free_count: usize,
    holes: [(u64, u64); MAX_SPAN_HOLES],
    hole_count: usize,
}

impl SpanPartition {
    fn free_runs(&self) -> &[(u64, u64)] {
        &self.free_runs[..self.free_count]
    }

    fn holes(&self) -> &[(u64, u64)] {
        &self.holes[..self.hole_count]
    }
}

/// File bytes staged before ExitBootServices for one hole: after the
/// firmware releases the pages, they are copied to `dest`.
#[derive(Clone, Copy)]
struct HoleFill {
    dest: u64,
    staging: u64,
    len: usize,
}

const EMPTY_HOLE_FILL: HoleFill = HoleFill {
    dest: 0,
    staging: 0,
    len: 0,
};

#[repr(C)]
struct KernelHashBinding {
    marker: [u8; 20],
    digest: [u8; 64],
}

// `packaging/bind-aarch64-uefi.py` replaces only `digest`, then the resulting
// PE/COFF image is signed. The volatile read below is intentional: without it
// the compiler may constant-fold the placeholder into code, making the binary
// patch ineffective even though this retained section changed.
#[used]
#[link_section = ".narfhash"]
static KERNEL_HASH_BINDING: KernelHashBinding = KernelHashBinding {
    marker: KERNEL_HASH_MARKER,
    digest: KERNEL_HASH_PLACEHOLDER,
};

#[derive(Clone, Copy)]
struct LoadSegment {
    file_offset: u64,
    physical: u64,
    file_size: u64,
    memory_size: u64,
    flags: u32,
}

const EMPTY_LOAD_SEGMENT: LoadSegment = LoadSegment {
    file_offset: 0,
    physical: 0,
    file_size: 0,
    memory_size: 0,
    flags: 0,
};

#[derive(Clone, Copy)]
struct ElfHeader {
    entry: u64,
    program_headers_offset: u64,
    program_headers_count: usize,
}

struct ParsedElf {
    entry: u64,
    segments: [LoadSegment; MAX_PROGRAM_HEADERS],
    segment_count: usize,
    load_start: u64,
    load_end: u64,
    /// Highest address holding FILE-backed bytes. `[file_backed_end,
    /// load_end)` is .bss: it must be zero when the kernel starts, but it
    /// need not be allocated while boot services are live.
    file_backed_end: u64,
}

impl ParsedElf {
    fn segments(&self) -> &[LoadSegment] {
        &self.segments[..self.segment_count]
    }
}

#[derive(Debug)]
enum LoadError {
    FileSystem,
    MissingDtb,
    MissingKernelTrust,
    KernelIntegrity,
    InvalidElf,
    UnsupportedElf,
    InvalidDtb,
    Arithmetic,
    Allocation,
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

#[entry]
fn main() -> Status {
    if uefi::helpers::init().is_err() {
        return Status::ABORTED;
    }

    match load_and_start() {
        Ok(()) => Status::ABORTED,
        Err(error) => {
            uefi::println!("NARF UEFI loader: {error:?}");
            Status::LOAD_ERROR
        }
    }
}

fn load_and_start() -> Result<(), LoadError> {
    // One line on the success path, so a silent hang can tell the loader
    // apart from the firmware: if this line is missing, the loader never
    // ran (or its console output never reached serial).
    uefi::println!("NARF UEFI loader: starting");
    let dtb = system::with_config_table(|tables| {
        tables
            .iter()
            .find(|entry| entry.guid == EFI_DTB_TABLE_GUID)
            .map(|entry| entry.address as usize)
    })
    .filter(|address| *address != 0)
    .ok_or(LoadError::MissingDtb)?;
    // SAFETY: the standard EFI DTB configuration-table entry is a
    // firmware-owned pointer valid through ExitBootServices.
    let dtb_header = unsafe { slice::from_raw_parts(dtb as *const u8, FDT_HEADER_SIZE) };
    if validate_dtb_header(dtb_header).is_err() {
        uefi::println!(
            "NARF UEFI loader: invalid DTB table at {:#x}, header {:02x?}",
            dtb,
            &dtb_header[..8]
        );
    }
    let dtb_size = validate_dtb_header(dtb_header)?;

    // Stream the kernel instead of reading the whole ELF into a pool-backed
    // Vec. A large pool allocation may occupy pages inside the kernel's fixed
    // physical load range, making AllocateAddress fail even when enough RAM is
    // otherwise free.
    let mut protocol =
        boot::get_image_file_system(boot::image_handle()).map_err(|_| LoadError::FileSystem)?;
    let mut root = protocol.open_volume().map_err(|_| LoadError::FileSystem)?;
    let opened_kernel = root
        .open(
            cstr16!(r"\EFI\NARF\narf-frame"),
            FileMode::Read,
            FileAttribute::empty(),
        )
        .or_else(|_| {
            root.open(
                cstr16!(r"\boot\narf-frame"),
                FileMode::Read,
                FileAttribute::empty(),
            )
        })
        .map_err(|_| LoadError::FileSystem)?;
    let mut kernel = opened_kernel
        .into_regular_file()
        .ok_or(LoadError::FileSystem)?;
    kernel
        .set_position(RegularFile::END_OF_FILE)
        .map_err(|_| LoadError::FileSystem)?;
    let kernel_size = kernel.get_position().map_err(|_| LoadError::FileSystem)?;
    verify_kernel_hash(&mut kernel, kernel_size)?;

    let mut elf_header = [0u8; ELF_HEADER_SIZE];
    read_exact_at(&mut kernel, 0, &mut elf_header)?;
    let header = parse_elf_header(&elf_header, kernel_size)?;
    let table_size = PROGRAM_HEADER_SIZE
        .checked_mul(header.program_headers_count)
        .ok_or(LoadError::Arithmetic)?;
    let mut program_headers = [0u8; PROGRAM_HEADER_SIZE * MAX_PROGRAM_HEADERS];
    read_exact_at(
        &mut kernel,
        header.program_headers_offset,
        &mut program_headers[..table_size],
    )?;
    let elf = parse_program_headers(&header, &program_headers[..table_size], kernel_size)?;

    let page_start = align_down(elf.load_start, PAGE_SIZE);
    let page_end = align_up(elf.load_end, PAGE_SIZE).ok_or(LoadError::Arithmetic)?;
    // One snapshot for the DTB relocation below, the tail validation, the
    // hole-tolerant allocation, and the allocation-failure diagnostics. The
    // snapshot may list its own backing buffer as a LOADER_DATA hole inside
    // the span; the partition below treats that like any other reclaimable
    // hole.
    let map = boot::memory_map(MemoryType::LOADER_DATA).map_err(|_| LoadError::Allocation)?;
    // Each sub-check names itself. #2127 printed the operands but not which
    // disjunct fired, so every InvalidElf sighting since showed the span
    // line and then a bare `InvalidElf` (issue #2125): the span overrun and
    // the DTB overlap are now separate refusals. The file-backed end in the
    // overlap line tells the DTB-relocation follow-up whether the DTB sits
    // in file-backed bytes or in the .bss tail.
    if page_end - page_start > MAX_KERNEL_LOAD_SPAN {
        #[cfg(not(test))]
        uefi::println!(
            "NARF UEFI loader: load span {:#x}-{:#x} ({} bytes) exceeds max {}",
            page_start,
            page_end,
            page_end - page_start,
            MAX_KERNEL_LOAD_SPAN
        );
        return Err(LoadError::InvalidElf);
    }
    // The DTB is always relocated to a writable LOADER_DATA copy
    // with `DTB_SLACK` bytes of slack: the firmware DTB has no room
    // to grow and is not ours to write, and the `/chosen` EFI
    // properties are written into that slack after ExitBootServices.
    // (Previously the copy happened only when the DTB overlapped the
    // load span; the EFI handoff needs the copy unconditionally.)
    // The kernel parses the DTB from x0 first and reserves its range
    // before its allocator runs (boot/src/aarch64/mod.rs `parse_raw`),
    // so the relocation preserves the handoff contract. No home for
    // it is a loud refusal, not a silent boot.
    let dtb = relocate_dtb(&map, dtb, dtb_size, DTB_SLACK, page_start, page_end)?;

    // Reserve a low home for the final EFI memory map before
    // ExitBootServices: the map buffer `ExitBootServices` returns is
    // allocated wherever the firmware likes, and on machines with more
    // than 2 GiB of RAM it may land at or above
    // `EFI_MMAP_WINDOW_END`, where the kernel cannot read it — the
    // runtime would stay silently unavailable. The reservation is sized
    // from this snapshot's map plus slack; the copy itself happens
    // after ExitBootServices, once the final map exists. No home (or
    // no allocation) is not fatal: the handoff falls back to the map
    // buffer's own address, exactly as before — the runtime is
    // unavailable on those machines, as today, rather than the boot
    // failing. The kernel-side alternative — relocating the map after
    // the handoff — cannot work: the kernel would have to read the map
    // through the same window it sits outside of.
    let low_mmap = reserve_low_mmap_buffer(&map, page_start, page_end, dtb, dtb_size + DTB_SLACK);
    if low_mmap.is_none() {
        #[cfg(not(test))]
        uefi::println!(
            "NARF UEFI loader: no low home for the EFI memory map; if the final map lands above {:#x} the kernel treats it as absent and runtime services stay unavailable",
            EFI_MMAP_WINDOW_END
        );
    }

    // Allocate only the FILE-backed prefix, not the whole memsz span.
    //
    // The kernel's last segment is mostly .bss — ~35 MB of it on aarch64,
    // dominated by `perf_event::PENDING_SAMPLES` — and the span therefore
    // runs to 0x44034ac0. Firmware parks BOOT_SERVICES_DATA at
    // 0x44000000-0x44020000, inside that span, so an AllocateAddress for the
    // full range fails and the loader dies with `Allocation` even though RAM
    // is plentiful. The overshoot is only ~215 KB; the kernel does not
    // otherwise care.
    //
    // .bss does not need to exist while boot services are live — it only has
    // to be zero when the kernel starts. BOOT_SERVICES_* memory becomes free
    // for the OS at ExitBootServices, so the tail is claimed implicitly then
    // and zeroed just before the jump. That is the ordinary bootloader
    // contract, and it removes the size ceiling entirely rather than buying
    // headroom that the next 215 KB of growth would eat.
    let alloc_end = align_up(elf.file_backed_end, PAGE_SIZE).ok_or(LoadError::Arithmetic)?;
    // The deferred tail must be memory the OS actually owns after
    // ExitBootServices. Anything else (MMIO, runtime-services, reserved) would
    // make the post-EBS zeroing corrupt something, so refuse to boot instead.
    if alloc_end < page_end {
        let mut covered = alloc_end;
        while covered < page_end {
            let Some(descriptor) = map.entries().find(|d| {
                let end = d
                    .phys_start
                    .saturating_add(d.page_count.saturating_mul(PAGE_SIZE));
                d.phys_start <= covered && covered < end
            }) else {
                uefi::println!(
                    "NARF UEFI loader: .bss tail {:#x}-{:#x} has no memory-map entry at {:#x}",
                    alloc_end,
                    page_end,
                    covered
                );
                return Err(LoadError::Allocation);
            };
            if !is_reclaimable_after_ebs(descriptor.ty) {
                uefi::println!(
                    "NARF UEFI loader: .bss tail crosses non-reclaimable {:?} at {:#x}",
                    descriptor.ty,
                    covered
                );
                return Err(LoadError::Allocation);
            }
            covered = descriptor
                .phys_start
                .saturating_add(descriptor.page_count.saturating_mul(PAGE_SIZE));
        }
    }

    // Claim the file-backed prefix around firmware-occupied holes instead
    // of one AllocateAddress for the whole span. A single call needs the
    // entire range free, so one firmware block inside it fails the whole
    // allocation: AAVMF parks 128 KiB of BOOT_SERVICES_DATA at
    // 0x44000000, which the file-backed prefix grew past once the kernel
    // passed ~63 MiB of file-backed bytes, and the loader died with
    // `Allocation` even though RAM is plentiful. Each free run is claimed
    // on its own; each hole's file bytes are staged now and written after
    // ExitBootServices, once the firmware has released the pages.
    let mut overlapping: [MapEntry; MAX_SPAN_ENTRIES] = [MapEntry {
        start: 0,
        end: 0,
        ty: MemoryType::CONVENTIONAL,
    }; MAX_SPAN_ENTRIES];
    let mut overlapping_count = 0usize;
    for descriptor in map.entries() {
        let start = descriptor.phys_start;
        let end = start.saturating_add(descriptor.page_count.saturating_mul(PAGE_SIZE));
        if end <= page_start || start >= alloc_end {
            continue;
        }
        if overlapping_count == MAX_SPAN_ENTRIES {
            uefi::println!("NARF UEFI loader: too many memory-map entries in load span");
            return Err(LoadError::Allocation);
        }
        overlapping[overlapping_count] = MapEntry {
            start,
            end,
            ty: descriptor.ty,
        };
        overlapping_count += 1;
    }
    let partition =
        partition_load_span(page_start, alloc_end, &mut overlapping[..overlapping_count])
            .inspect_err(|_| {
                print_overlapping_map(&map, page_start, page_end);
            })?;
    for &(run_start, run_end) in partition.free_runs() {
        let pages = usize::try_from((run_end - run_start) / PAGE_SIZE)
            .map_err(|_| LoadError::Arithmetic)?;
        let allocation = boot::allocate_pages(
            AllocateType::Address(run_start),
            MemoryType::LOADER_DATA,
            pages,
        )
        .map_err(|_| {
            print_overlapping_map(&map, page_start, page_end);
            LoadError::Allocation
        })?;
        if allocation.as_ptr() as u64 != run_start {
            return Err(LoadError::Allocation);
        }
    }
    // Stage each hole's file-backed bytes before ExitBootServices: the
    // pages are firmware-owned until then, so they cannot be written yet,
    // and the filesystem is gone afterwards.
    let mut fills: [HoleFill; MAX_HOLE_FILLS] = [EMPTY_HOLE_FILL; MAX_HOLE_FILLS];
    let mut fill_count = 0usize;
    for &(hole_start, hole_end) in partition.holes() {
        uefi::println!(
            "NARF UEFI loader: deferring hole {:#x}-{:#x} past ExitBootServices",
            hole_start,
            hole_end
        );
        for segment in elf.segments() {
            let file_start = segment.physical.max(hole_start);
            let file_end = (segment.physical + segment.file_size).min(hole_end);
            if file_start >= file_end {
                continue;
            }
            if fill_count == MAX_HOLE_FILLS {
                uefi::println!("NARF UEFI loader: too many deferred hole fills");
                return Err(LoadError::Allocation);
            }
            let len = usize::try_from(file_end - file_start).map_err(|_| LoadError::Arithmetic)?;
            let pages = len
                .checked_add(PAGE_SIZE as usize - 1)
                .ok_or(LoadError::Arithmetic)?
                / PAGE_SIZE as usize;
            let staging =
                boot::allocate_pages(AllocateType::AnyPages, MemoryType::LOADER_DATA, pages)
                    .map_err(|_| LoadError::Allocation)?;
            // SAFETY: the staging pages were just allocated for this fill
            // and are exclusively owned by this loader.
            let buffer = unsafe { slice::from_raw_parts_mut(staging.as_ptr(), len) };
            read_exact_at(
                &mut kernel,
                segment.file_offset + (file_start - segment.physical),
                buffer,
            )?;
            fills[fill_count] = HoleFill {
                dest: file_start,
                staging: staging.as_ptr() as u64,
                len,
            };
            fill_count += 1;
        }
    }

    for segment in elf.segments() {
        let zero_len = usize::try_from(segment.memory_size - segment.file_size)
            .map_err(|_| LoadError::Arithmetic)?;
        // Copy the file-backed bytes, skipping firmware-occupied holes:
        // those bytes were staged above and are written after
        // ExitBootServices, once the firmware has released the pages.
        let seg_start = segment.physical;
        let seg_end = seg_start + segment.file_size;
        let mut cursor = seg_start;
        for &(hole_start, hole_end) in partition.holes() {
            if hole_end <= seg_start || hole_start >= seg_end {
                continue;
            }
            let skip_start = hole_start.max(seg_start);
            let skip_end = hole_end.min(seg_end);
            if skip_start > cursor {
                copy_segment_piece(&mut kernel, segment, cursor, skip_start)?;
            }
            cursor = skip_end.max(cursor);
        }
        if cursor < seg_end {
            copy_segment_piece(&mut kernel, segment, cursor, seg_end)?;
        }
        // The p_memsz - p_filesz tail is zeroed AFTER ExitBootServices — see
        // the allocation comment above. Part of it may still belong to
        // firmware right now.
        let _ = zero_len;
    }

    // Linux's arm64 stub publishes the TPM event log once the kernel image
    // is placed, before ExitBootServices (efi_stub_common, efi-stub.c).
    // The deferred holes and .bss tail are written after ExitBootServices,
    // so the table must not land in the load span.
    #[cfg(target_os = "uefi")]
    crate::tpm::retrieve_eventlog("NARF UEFI loader", Some((page_start, page_end)));

    drop(kernel);
    drop(root);
    drop(protocol);
    // SAFETY: filesystem protocols and all pool-backed objects were dropped;
    // loaded pages and the firmware-owned DTB intentionally remain live.
    let memory_map = unsafe { boot::exit_boot_services(None) };
    // The final memory map is the SetVirtualAddressMap input: hand its
    // address/size plus the system-table address to the kernel through
    // Linux's `/chosen` EFI properties, written into the relocated
    // DTB's slack. Best-effort — a failure here leaves the runtime
    // unavailable, exactly as on a device-tree-only boot; the kernel
    // boots either way.
    let meta = memory_map.meta();
    let mmap_start =
        choose_mmap_start(memory_map.buffer().as_ptr() as u64, meta.map_size, low_mmap);
    if mmap_start != memory_map.buffer().as_ptr() as u64 {
        // SAFETY: `low_mmap` is a LOADER_DATA allocation of `capacity`
        // bytes made before ExitBootServices and exclusively owned by
        // this loader; the map buffer holds exactly `meta.map_size`
        // bytes, and `choose_mmap_start` only returns the low address
        // when the final map fits the reservation.
        unsafe {
            ptr::copy_nonoverlapping(
                memory_map.buffer().as_ptr(),
                mmap_start as *mut u8,
                meta.map_size,
            );
        }
    }
    // The copy runs before the hole fills and the .bss zeroing below,
    // and the low home sits outside the load span, so neither can
    // overwrite it. The original buffer stays forgotten-alive (as
    // before) so nothing frees pool memory after boot services are
    // gone; the kernel reads only the handed-over copy.
    let systab = uefi::table::system_table_raw().map(|p| p.as_ptr() as u64);
    core::mem::forget(memory_map);
    if let Some(systab) = systab {
        // Unreachable in practice (the map is tens of KiB); a
        // failure here just means no EFI handoff.
        if let (Ok(mmap_size), Ok(desc_size)) =
            (u32::try_from(meta.map_size), u32::try_from(meta.desc_size))
        {
            write_efi_handoff(
                dtb,
                dtb_size,
                systab,
                mmap_start,
                mmap_size,
                desc_size,
                meta.desc_version,
            );
        }
    }

    // The staged hole bytes go in first: the staging buffers may sit inside
    // the .bss tail, so they are copied before the tail zeroing below wipes
    // them.
    for fill in &fills[..fill_count] {
        // SAFETY: the staging buffer holds exactly `len` file bytes read
        // before ExitBootServices, and `dest` is inside the validated load
        // span, in pages the firmware has now released.
        unsafe {
            ptr::copy_nonoverlapping(fill.staging as *const u8, fill.dest as *mut u8, fill.len);
        }
    }

    // Boot services are gone, so every BOOT_SERVICES_* range is now ordinary
    // free memory owned by us — including the .bss tail deliberately left
    // outside the allocation above. Zero it now, before the kernel runs.
    // Validated as reclaimable before EBS; no diagnostics are possible here,
    // which is exactly why that check happens while console output still
    // works.
    for segment in elf.segments() {
        let zero_len = segment.memory_size - segment.file_size;
        if zero_len == 0 {
            continue;
        }
        // SAFETY: p_filesz <= p_memsz; the range lies inside the validated
        // load span, and after ExitBootServices the loader owns all of it.
        unsafe {
            ptr::write_bytes(
                (segment.physical + segment.file_size) as *mut u8,
                0,
                zero_len as usize,
            )
        };
    }

    // The NARF aarch64 entry follows the Linux boot protocol: x0 is the
    // physical DTB address and execution begins at the ELF entry at EL1.
    // SAFETY: parse_program_headers required entry to be inside an executable PT_LOAD
    // segment copied to its declared physical address.
    let kernel_entry: extern "C" fn(usize) -> ! =
        unsafe { core::mem::transmute(elf.entry as usize) };
    kernel_entry(dtb)
}

fn parse_elf_header(bytes: &[u8], file_size: u64) -> Result<ElfHeader, LoadError> {
    if bytes.len() < ELF_HEADER_SIZE
        || bytes.get(0..4) != Some(b"\x7fELF")
        || bytes[4] != 2
        || bytes[5] != 1
        || bytes[6] != 1
        || read_u16(bytes, 16)? != ET_EXEC
        || read_u16(bytes, 18)? != EM_AARCH64
        || read_u32(bytes, 20)? != EV_CURRENT
        || read_u16(bytes, 52)? as usize != ELF_HEADER_SIZE
    {
        return Err(LoadError::UnsupportedElf);
    }
    let entry = read_u64(bytes, 24)?;
    let phoff = read_u64(bytes, 32)?;
    let phentsize = read_u16(bytes, 54)? as usize;
    let phnum = read_u16(bytes, 56)? as usize;
    if phentsize != PROGRAM_HEADER_SIZE || phnum == 0 || phnum > MAX_PROGRAM_HEADERS {
        #[cfg(not(test))]
        uefi::println!(
            "NARF UEFI loader: bad program header table: entry size {} (want {}), count {} (max {})",
            phentsize,
            PROGRAM_HEADER_SIZE,
            phnum,
            MAX_PROGRAM_HEADERS
        );
        return Err(LoadError::InvalidElf);
    }
    let table_size = u64::try_from(phentsize.checked_mul(phnum).ok_or(LoadError::Arithmetic)?)
        .map_err(|_| LoadError::Arithmetic)?;
    let table_end = phoff.checked_add(table_size).ok_or(LoadError::Arithmetic)?;
    if table_end > file_size {
        #[cfg(not(test))]
        uefi::println!(
            "NARF UEFI loader: program header table ends at {:#x} but the file is {:#x} bytes",
            table_end,
            file_size
        );
        return Err(LoadError::InvalidElf);
    }
    Ok(ElfHeader {
        entry,
        program_headers_offset: phoff,
        program_headers_count: phnum,
    })
}

fn parse_program_headers(
    header: &ElfHeader,
    bytes: &[u8],
    file_size: u64,
) -> Result<ParsedElf, LoadError> {
    let expected_size = PROGRAM_HEADER_SIZE
        .checked_mul(header.program_headers_count)
        .ok_or(LoadError::Arithmetic)?;
    if bytes.len() != expected_size {
        #[cfg(not(test))]
        uefi::println!(
            "NARF UEFI loader: program header table is {} bytes, expected {}",
            bytes.len(),
            expected_size
        );
        return Err(LoadError::InvalidElf);
    }

    let mut segments = [EMPTY_LOAD_SEGMENT; MAX_PROGRAM_HEADERS];
    let mut segment_count = 0usize;
    let mut load_start = u64::MAX;
    let mut load_end = 0u64;
    // Highest address that must hold FILE bytes. The tail beyond this is
    // .bss, which only has to be zero by the time the kernel runs — see
    // `load_and_start` for why that distinction matters.
    let mut file_backed_end = 0u64;
    let mut entry_is_executable = false;
    for index in 0..header.program_headers_count {
        let offset = index * PROGRAM_HEADER_SIZE;
        if read_u32(bytes, offset)? != PT_LOAD {
            continue;
        }
        let segment = LoadSegment {
            flags: read_u32(bytes, offset + 4)?,
            file_offset: read_u64(bytes, offset + 8)?,
            physical: read_u64(bytes, offset + 24)?,
            file_size: read_u64(bytes, offset + 32)?,
            memory_size: read_u64(bytes, offset + 40)?,
        };
        let alignment = read_u64(bytes, offset + 48)?;
        if segment.file_size > segment.memory_size || segment.memory_size == 0 {
            #[cfg(not(test))]
            uefi::println!(
                "NARF UEFI loader: PT_LOAD {} has filesz {:#x} and memsz {:#x}",
                index,
                segment.file_size,
                segment.memory_size
            );
            return Err(LoadError::InvalidElf);
        }
        if alignment > 1
            && (!alignment.is_power_of_two()
                || segment.physical % alignment != segment.file_offset % alignment)
        {
            #[cfg(not(test))]
            uefi::println!(
                "NARF UEFI loader: PT_LOAD {} alignment {:#x} mismatches paddr {:#x} and offset {:#x}",
                index,
                alignment,
                segment.physical,
                segment.file_offset
            );
            return Err(LoadError::InvalidElf);
        }
        let file_end = segment
            .file_offset
            .checked_add(segment.file_size)
            .ok_or(LoadError::Arithmetic)?;
        if file_end > file_size {
            #[cfg(not(test))]
            uefi::println!(
                "NARF UEFI loader: PT_LOAD {} file range ends at {:#x} but the file is {:#x} bytes",
                index,
                file_end,
                file_size
            );
            return Err(LoadError::InvalidElf);
        }
        let memory_end = segment
            .physical
            .checked_add(segment.memory_size)
            .ok_or(LoadError::Arithmetic)?;
        if segment.flags & PF_X != 0
            && header.entry >= segment.physical
            && header.entry < memory_end
        {
            entry_is_executable = true;
        }
        load_start = load_start.min(segment.physical);
        load_end = load_end.max(memory_end);
        file_backed_end = file_backed_end.max(
            segment
                .physical
                .checked_add(segment.file_size)
                .ok_or(LoadError::Arithmetic)?,
        );
        segments[segment_count] = segment;
        segment_count += 1;
    }
    if segment_count == 0 || !entry_is_executable {
        #[cfg(not(test))]
        uefi::println!(
            "NARF UEFI loader: entry {:#x} is not inside an executable PT_LOAD ({} segments)",
            header.entry,
            segment_count
        );
        return Err(LoadError::InvalidElf);
    }
    for (index, left) in segments[..segment_count].iter().enumerate() {
        let left_end = left.physical + left.memory_size;
        // The index is used by the #[cfg(not(test))] overlap diagnostic
        // below, so it is load-bearing in the production build; clippy
        // only sees the test build, where the diagnostic is compiled out.
        #[allow(clippy::needless_range_loop)]
        for right_index in index + 1..segment_count {
            let right = &segments[right_index];
            let right_end = right.physical + right.memory_size;
            if left.physical < right_end && right.physical < left_end {
                #[cfg(not(test))]
                uefi::println!(
                    "NARF UEFI loader: PT_LOAD {} ({:#x}-{:#x}) overlaps PT_LOAD {} ({:#x}-{:#x})",
                    index,
                    left.physical,
                    left_end,
                    right_index,
                    right.physical,
                    right_end
                );
                return Err(LoadError::InvalidElf);
            }
        }
    }
    Ok(ParsedElf {
        entry: header.entry,
        segments,
        segment_count,
        load_start,
        load_end,
        file_backed_end,
    })
}

#[cfg(test)]
fn parse_elf(bytes: &[u8]) -> Result<ParsedElf, LoadError> {
    let file_size = u64::try_from(bytes.len()).map_err(|_| LoadError::Arithmetic)?;
    let header = parse_elf_header(bytes, file_size)?;
    let table_start =
        usize::try_from(header.program_headers_offset).map_err(|_| LoadError::Arithmetic)?;
    let table_size = PROGRAM_HEADER_SIZE
        .checked_mul(header.program_headers_count)
        .ok_or(LoadError::Arithmetic)?;
    let table_end = table_start
        .checked_add(table_size)
        .ok_or(LoadError::Arithmetic)?;
    let table = bytes
        .get(table_start..table_end)
        .ok_or(LoadError::InvalidElf)?;
    parse_program_headers(&header, table, file_size)
}

fn read_exact_at(
    file: &mut RegularFile,
    offset: u64,
    mut destination: &mut [u8],
) -> Result<(), LoadError> {
    file.set_position(offset)
        .map_err(|_| LoadError::FileSystem)?;
    while !destination.is_empty() {
        let read = file.read(destination).map_err(|_| LoadError::FileSystem)?;
        if read == 0 {
            return Err(LoadError::FileSystem);
        }
        destination = &mut destination[read..];
    }
    Ok(())
}

fn expected_kernel_hash() -> Result<[u8; 64], LoadError> {
    // SAFETY: the binding is an aligned immutable static. A volatile read is
    // required because its bytes are deliberately patched after linking.
    let binding = unsafe { ptr::read_volatile(&raw const KERNEL_HASH_BINDING) };
    if binding.marker != KERNEL_HASH_MARKER || binding.digest == KERNEL_HASH_PLACEHOLDER {
        return Err(LoadError::MissingKernelTrust);
    }
    Ok(binding.digest)
}

fn verify_kernel_hash(file: &mut RegularFile, size: u64) -> Result<(), LoadError> {
    let expected = expected_kernel_hash()?;
    file.set_position(0).map_err(|_| LoadError::FileSystem)?;
    let mut remaining = size;
    let mut buffer = [0u8; KERNEL_HASH_BUFFER_SIZE];
    let mut hasher = Blake2b512::new();
    while remaining != 0 {
        let wanted = usize::try_from(remaining.min(buffer.len() as u64))
            .map_err(|_| LoadError::Arithmetic)?;
        let read = file
            .read(&mut buffer[..wanted])
            .map_err(|_| LoadError::FileSystem)?;
        if read == 0 {
            return Err(LoadError::FileSystem);
        }
        hasher.update(&buffer[..read]);
        remaining -= read as u64;
    }
    let actual = hasher.finalize();
    let mut different = 0u8;
    for (actual, expected) in actual.iter().zip(expected) {
        different |= actual ^ expected;
    }
    if different != 0 {
        return Err(LoadError::KernelIntegrity);
    }
    Ok(())
}

fn read_u16(bytes: &[u8], offset: usize) -> Result<u16, LoadError> {
    read_array(bytes, offset).map(u16::from_le_bytes)
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32, LoadError> {
    read_array(bytes, offset).map(u32::from_le_bytes)
}

fn read_u64(bytes: &[u8], offset: usize) -> Result<u64, LoadError> {
    read_array(bytes, offset).map(u64::from_le_bytes)
}

fn read_array<const N: usize>(bytes: &[u8], offset: usize) -> Result<[u8; N], LoadError> {
    let end = offset.checked_add(N).ok_or(LoadError::Arithmetic)?;
    bytes
        .get(offset..end)
        .ok_or(LoadError::InvalidElf)?
        .try_into()
        .map_err(|_| LoadError::InvalidElf)
}

fn validate_dtb_header(bytes: &[u8]) -> Result<usize, LoadError> {
    let magic = u32::from_be_bytes(read_array(bytes, 0)?);
    let size = u32::from_be_bytes(read_array(bytes, 4)?) as usize;
    if magic != FDT_MAGIC || !(FDT_HEADER_SIZE..=MAX_DTB_SIZE).contains(&size) {
        return Err(LoadError::InvalidDtb);
    }
    Ok(size)
}

/// Find a home for the DTB outside the kernel load span.
///
/// Returns the start of the lowest CONVENTIONAL run that fits the
/// page-aligned DTB size entirely outside `[page_start, page_end)`. A
/// CONVENTIONAL run straddling the span contributes only its outside
/// part. `None` means no such home exists and the boot must refuse
/// loudly. The choice is deterministic for a given map: the lowest
/// fitting address wins. Only CONVENTIONAL runs are candidates, so the
/// destination can never be the memory-map snapshot's own backing buffer
/// (LOADER_DATA), the firmware DTB source (inside the span), or any
/// range the span allocation below will claim.
fn find_dtb_relocation(
    entries: impl Iterator<Item = MapEntry>,
    dtb_size: usize,
    page_start: u64,
    page_end: u64,
) -> Option<u64> {
    let needed = align_up(dtb_size as u64, PAGE_SIZE)?;
    let mut best: Option<u64> = None;
    for entry in entries {
        if !matches!(entry.ty, MemoryType::CONVENTIONAL) {
            continue;
        }
        for (candidate_start, candidate_end) in [
            (entry.start, entry.end.min(page_start)),
            (entry.start.max(page_end), entry.end),
        ] {
            if candidate_end <= candidate_start || candidate_end - candidate_start < needed {
                continue;
            }
            if best.is_none_or(|best| candidate_start < best) {
                best = Some(candidate_start);
            }
        }
    }
    best
}

/// Copy the firmware DTB to LOADER_DATA pages outside the kernel load span
/// and return the new address. Runs before ExitBootServices, while the
/// firmware-owned source is still valid and allocation is still possible.
/// The destination is claimed with `AllocateAddress` before the span
/// allocation and hole-fill staging below, so neither can reuse it; after
/// ExitBootServices it is ordinary OS-owned memory, and the kernel
/// reserves the DTB range before its allocator runs
/// (boot/src/aarch64/mod.rs `parse_raw`). `slack` extra bytes are
/// reserved past the DTB's `totalsize` for the `/chosen` EFI properties
/// written after ExitBootServices.
fn relocate_dtb(
    map: &impl MemoryMap,
    dtb: usize,
    dtb_size: usize,
    slack: usize,
    page_start: u64,
    page_end: u64,
) -> Result<usize, LoadError> {
    let Some(dest) = find_dtb_relocation(
        map.entries().map(|d| MapEntry {
            start: d.phys_start,
            end: d
                .phys_start
                .saturating_add(d.page_count.saturating_mul(PAGE_SIZE)),
            ty: d.ty,
        }),
        dtb_size + slack,
        page_start,
        page_end,
    ) else {
        #[cfg(not(test))]
        uefi::println!(
            "NARF UEFI loader: no CONVENTIONAL home outside load span {:#x}-{:#x} for the {:#x}-byte DTB",
            page_start,
            page_end,
            dtb_size + slack
        );
        return Err(LoadError::InvalidElf);
    };
    let pages = usize::try_from(
        align_up(dtb_size as u64 + slack as u64, PAGE_SIZE).ok_or(LoadError::Arithmetic)?
            / PAGE_SIZE,
    )
    .map_err(|_| LoadError::Arithmetic)?;
    let allocation =
        boot::allocate_pages(AllocateType::Address(dest), MemoryType::LOADER_DATA, pages)
            .map_err(|_| LoadError::Allocation)?;
    if allocation.as_ptr() as u64 != dest {
        return Err(LoadError::Allocation);
    }
    // SAFETY: the source is the firmware DTB, valid through
    // ExitBootServices; the destination is freshly allocated LOADER_DATA
    // exclusively owned by this loader.
    unsafe {
        ptr::copy_nonoverlapping(dtb as *const u8, dest as *mut u8, dtb_size);
    }
    // Re-validate the copy: a corrupt destination would make the kernel
    // read a garbage DTB at entry, so fail loudly here instead.
    // SAFETY: the destination holds exactly `dtb_size` copied bytes, and
    // `dtb_size` is at least `FDT_HEADER_SIZE` by validation above.
    let copied = unsafe { slice::from_raw_parts(dest as *const u8, FDT_HEADER_SIZE) };
    validate_dtb_header(copied)?;
    #[cfg(not(test))]
    uefi::println!(
        "NARF UEFI loader: relocated DTB {:#x}-{:#x} to {:#x}-{:#x}",
        dtb,
        dtb.checked_add(dtb_size).ok_or(LoadError::Arithmetic)?,
        dest,
        dest.checked_add(dtb_size as u64)
            .ok_or(LoadError::Arithmetic)?
    );
    Ok(dest as usize)
}

/// Which address to hand the kernel for the final EFI memory map: the
/// low copy when one was reserved and the final map fits in it, else
/// the map buffer's own address (today's behaviour). A final map that
/// outgrew the reservation keeps its own address — not a boot failure,
/// and the kernel's graceful-degradation path (map absent → runtime
/// unavailable) still applies if that address is above the window.
fn choose_mmap_start(mmap_start: u64, map_size: usize, low: Option<(u64, usize)>) -> u64 {
    match low {
        Some((low_start, capacity)) if map_size <= capacity => low_start,
        _ => mmap_start,
    }
}

/// Lowest CONVENTIONAL home below `window_end` for a `needed`-byte
/// buffer, outside the kernel load span `[page_start, page_end)` and
/// outside the relocated DTB `[dtb_start, dtb_end)`.
///
/// Pure over the map snapshot: the caller claims the returned address
/// with `AllocateType::Address`, so the snapshot going stale in
/// between cannot hand the same pages to anything else — the span
/// allocation below only claims runs inside the span, and the DTB home
/// is excluded here. A run straddling `window_end` contributes only
/// its below-window part, and only when that part fits `needed`.
fn find_low_mmap_home(
    entries: impl Iterator<Item = MapEntry>,
    needed: u64,
    page_start: u64,
    page_end: u64,
    dtb_start: u64,
    dtb_end: u64,
    window_end: u64,
) -> Option<u64> {
    let needed = align_up(needed, PAGE_SIZE)?;
    let mut best: Option<u64> = None;
    for entry in entries {
        if !matches!(entry.ty, MemoryType::CONVENTIONAL) {
            continue;
        }
        // Clip the run to the window, then cut out the load span and
        // the DTB: each cut can split a run in two, so walk the
        // surviving segments. One interval can add at most one extra
        // piece per cut, so four slots cover two cuts of one run.
        let mut segments = [(entry.start, entry.end.min(window_end)); 4];
        let mut segment_count = 1usize;
        for &(cut_start, cut_end) in &[(page_start, page_end), (dtb_start, dtb_end)] {
            let mut next = [(0u64, 0u64); 4];
            let mut next_count = 0usize;
            for &(seg_start, seg_end) in segments.iter().take(segment_count) {
                if seg_end <= seg_start || cut_end <= seg_start || cut_start >= seg_end {
                    if next_count < next.len() {
                        next[next_count] = (seg_start, seg_end);
                        next_count += 1;
                    }
                    continue;
                }
                if cut_start > seg_start && next_count < next.len() {
                    next[next_count] = (seg_start, cut_start);
                    next_count += 1;
                }
                if cut_end < seg_end && next_count < next.len() {
                    next[next_count] = (cut_end, seg_end);
                    next_count += 1;
                }
            }
            segments = next;
            segment_count = next_count;
        }
        for &(seg_start, seg_end) in segments.iter().take(segment_count) {
            if seg_end > seg_start
                && seg_end - seg_start >= needed
                && best.is_none_or(|best| seg_start < best)
            {
                best = Some(seg_start);
            }
        }
    }
    best
}

/// Reserve LOADER_DATA pages below `EFI_MMAP_WINDOW_END` for the copy
/// of the final EFI memory map, and return `(address, capacity)`.
///
/// Runs before `ExitBootServices`, while allocation is still possible;
/// sized from the snapshot map plus `MMAP_LOW_SLACK`. Returns `None`
/// when no low home fits or the allocation fails — the caller then
/// hands the kernel the map buffer's own address instead. Never
/// refuses the boot: a missing low copy costs runtime services on
/// machines with more than 2 GiB of RAM, exactly as today, while a
/// failed boot costs the machine.
fn reserve_low_mmap_buffer(
    map: &impl MemoryMap,
    page_start: u64,
    page_end: u64,
    dtb: usize,
    dtb_size: usize,
) -> Option<(u64, usize)> {
    let needed = map.meta().map_size.checked_add(MMAP_LOW_SLACK)?;
    let home = find_low_mmap_home(
        map.entries().map(|d| MapEntry {
            start: d.phys_start,
            end: d
                .phys_start
                .saturating_add(d.page_count.saturating_mul(PAGE_SIZE)),
            ty: d.ty,
        }),
        needed as u64,
        page_start,
        page_end,
        dtb as u64,
        (dtb as u64).saturating_add(dtb_size as u64),
        EFI_MMAP_WINDOW_END,
    )?;
    let pages = usize::try_from(align_up(needed as u64, PAGE_SIZE)? / PAGE_SIZE).ok()?;
    let allocation =
        boot::allocate_pages(AllocateType::Address(home), MemoryType::LOADER_DATA, pages).ok()?;
    if allocation.as_ptr() as u64 != home {
        return None;
    }
    Some((home, pages.checked_mul(PAGE_SIZE as usize)?))
}

/// Write Linux's `/chosen` EFI handoff properties into the relocated
/// DTB: the system-table address and the final EFI memory map
/// (start, size, descriptor size, descriptor version) returned by
/// `ExitBootServices`. The DTB buffer was relocated with `DTB_SLACK`
/// bytes of slack for exactly this. Best-effort: any failure is
/// ignored — the kernel boots without the runtime, as on a
/// device-tree-only boot.
fn write_efi_handoff(
    dtb: usize,
    dtb_size: usize,
    systab: u64,
    mmap_start: u64,
    mmap_size: u32,
    desc_size: u32,
    desc_version: u32,
) {
    use narf_firmware_fdt::writer::{insert_chosen_u32_prop, insert_chosen_u64_prop};
    // SAFETY: the relocated DTB is LOADER_DATA owned by this loader,
    // `dtb_size + DTB_SLACK` bytes long; the buffer outlives this call.
    let buf = unsafe { slice::from_raw_parts_mut(dtb as *mut u8, dtb_size + DTB_SLACK) };
    let _ = insert_chosen_u64_prop(buf, "linux,uefi-system-table", systab);
    let _ = insert_chosen_u64_prop(buf, "linux,uefi-mmap-start", mmap_start);
    let _ = insert_chosen_u32_prop(buf, "linux,uefi-mmap-size", mmap_size);
    let _ = insert_chosen_u32_prop(buf, "linux,uefi-mmap-desc-size", desc_size);
    let _ = insert_chosen_u32_prop(buf, "linux,uefi-mmap-desc-ver", desc_version);
}

/// Memory the OS owns after ExitBootServices, so the loader may write it
/// once boot services are gone — the same rule the .bss-tail validation
/// already applies. Anything else (runtime services, reserved, MMIO) must
/// refuse to boot instead of corrupting it.
fn is_reclaimable_after_ebs(ty: MemoryType) -> bool {
    matches!(
        ty,
        MemoryType::CONVENTIONAL
            | MemoryType::BOOT_SERVICES_CODE
            | MemoryType::BOOT_SERVICES_DATA
            | MemoryType::LOADER_CODE
            | MemoryType::LOADER_DATA
    )
}

/// Print the memory-map entries overlapping the load span, so an allocation
/// failure names the firmware reservation that caused it.
fn print_overlapping_map(map: &impl MemoryMap, page_start: u64, page_end: u64) {
    for descriptor in map.entries() {
        let end = descriptor
            .phys_start
            .saturating_add(descriptor.page_count.saturating_mul(PAGE_SIZE));
        if descriptor.phys_start < page_end && page_start < end {
            uefi::println!(
                "NARF UEFI loader: map {:?} {:#x}-{:#x}",
                descriptor.ty,
                descriptor.phys_start,
                end
            );
        }
    }
}

/// Split `[page_start, alloc_end)` at firmware-occupied holes.
///
/// `AllocateAddress` needs the whole range free, so a single firmware block
/// inside the span — AAVMF parks 128 KiB of BOOT_SERVICES_DATA at
/// 0x44000000, which the file-backed prefix grew past once the kernel
/// passed ~63 MiB of file-backed bytes — fails the entire allocation even
/// though RAM is plentiful. Free runs are claimed one by one; each hole
/// must be reclaimable after ExitBootServices (checked here) so its bytes
/// can be staged and written once the firmware releases the pages.
///
/// `entries` is sorted in place; entries outside the span are ignored.
fn partition_load_span(
    page_start: u64,
    alloc_end: u64,
    entries: &mut [MapEntry],
) -> Result<SpanPartition, LoadError> {
    let mut partition = SpanPartition {
        free_runs: [(0, 0); MAX_SPAN_HOLES + 1],
        free_count: 0,
        holes: [(0, 0); MAX_SPAN_HOLES],
        hole_count: 0,
    };
    if alloc_end <= page_start {
        return Ok(partition);
    }
    entries.sort_unstable_by_key(|entry| entry.start);
    let mut cursor = page_start;
    for entry in entries.iter() {
        if entry.end <= cursor || entry.start >= alloc_end {
            continue;
        }
        let start = entry.start.max(cursor);
        let end = entry.end.min(alloc_end);
        if start > cursor {
            // A stretch of the span no entry covers: not free, not a known
            // reservation — refuse rather than guess.
            return Err(LoadError::Allocation);
        }
        if matches!(entry.ty, MemoryType::CONVENTIONAL) {
            if partition.free_count > 0 && partition.free_runs[partition.free_count - 1].1 == start
            {
                partition.free_runs[partition.free_count - 1].1 = end;
            } else {
                if partition.free_count == partition.free_runs.len() {
                    return Err(LoadError::Allocation);
                }
                partition.free_runs[partition.free_count] = (start, end);
                partition.free_count += 1;
            }
        } else {
            if !is_reclaimable_after_ebs(entry.ty) {
                return Err(LoadError::Allocation);
            }
            if partition.hole_count == partition.holes.len() {
                return Err(LoadError::Allocation);
            }
            partition.holes[partition.hole_count] = (start, end);
            partition.hole_count += 1;
        }
        cursor = end;
    }
    if cursor < alloc_end {
        return Err(LoadError::Allocation);
    }
    Ok(partition)
}

/// Copy one hole-free piece of a segment's file-backed bytes to its
/// physical address.
fn copy_segment_piece(
    kernel: &mut RegularFile,
    segment: &LoadSegment,
    from: u64,
    to: u64,
) -> Result<(), LoadError> {
    let len = usize::try_from(to - from).map_err(|_| LoadError::Arithmetic)?;
    // SAFETY: the caller only passes pieces inside the segment's
    // file-backed range, which parse_program_headers proved lies in the
    // allocated range exclusively owned by this loader.
    let destination = unsafe { slice::from_raw_parts_mut(from as *mut u8, len) };
    read_exact_at(
        kernel,
        segment.file_offset + (from - segment.physical),
        destination,
    )
}

const fn align_down(value: u64, alignment: u64) -> u64 {
    value & !(alignment - 1)
}

fn align_up(value: u64, alignment: u64) -> Option<u64> {
    value
        .checked_add(alignment - 1)
        .map(|v| align_down(v, alignment))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec;
    use std::vec::Vec;

    fn valid_elf() -> Vec<u8> {
        let mut bytes = vec![0u8; ELF_HEADER_SIZE + PROGRAM_HEADER_SIZE + 4];
        bytes[0..4].copy_from_slice(b"\x7fELF");
        bytes[4] = 2;
        bytes[5] = 1;
        bytes[6] = 1;
        bytes[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
        bytes[18..20].copy_from_slice(&EM_AARCH64.to_le_bytes());
        bytes[20..24].copy_from_slice(&EV_CURRENT.to_le_bytes());
        bytes[24..32].copy_from_slice(&0x4008_0000u64.to_le_bytes());
        bytes[32..40].copy_from_slice(&(ELF_HEADER_SIZE as u64).to_le_bytes());
        bytes[54..56].copy_from_slice(&(PROGRAM_HEADER_SIZE as u16).to_le_bytes());
        bytes[56..58].copy_from_slice(&1u16.to_le_bytes());
        bytes[52..54].copy_from_slice(&(ELF_HEADER_SIZE as u16).to_le_bytes());
        let ph = ELF_HEADER_SIZE;
        bytes[ph..ph + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        bytes[ph + 4..ph + 8].copy_from_slice(&PF_X.to_le_bytes());
        bytes[ph + 8..ph + 16]
            .copy_from_slice(&((ELF_HEADER_SIZE + PROGRAM_HEADER_SIZE) as u64).to_le_bytes());
        bytes[ph + 24..ph + 32].copy_from_slice(&0x4008_0000u64.to_le_bytes());
        bytes[ph + 32..ph + 40].copy_from_slice(&4u64.to_le_bytes());
        bytes[ph + 40..ph + 48].copy_from_slice(&8u64.to_le_bytes());
        bytes[ph + 48..ph + 56].copy_from_slice(&1u64.to_le_bytes());
        bytes
    }

    #[test]
    fn file_backed_end_excludes_the_bss_tail() {
        // The loader allocates only up to `file_backed_end` and zeroes the
        // rest after ExitBootServices. If those two ever collapse to the same
        // value the allocation grows back to the full memsz span and aarch64
        // UEFI boot fails with `Allocation` again — firmware parks
        // BOOT_SERVICES_DATA inside that tail.
        let elf = parse_elf(&valid_elf()).unwrap();
        // The fixture is p_filesz = 4, p_memsz = 8.
        assert_eq!(elf.file_backed_end, 0x4008_0000 + 4);
        assert_eq!(elf.load_end, 0x4008_0000 + 8);
        assert!(
            elf.file_backed_end < elf.load_end,
            "the .bss tail must stay outside the allocated range"
        );
    }

    #[test]
    fn accepts_aarch64_load_segment_and_bss() {
        let elf = parse_elf(&valid_elf()).unwrap();
        assert_eq!(elf.entry, 0x4008_0000);
        assert_eq!(elf.segments().len(), 1);
        assert_eq!(elf.load_start, 0x4008_0000);
        assert_eq!(elf.load_end, 0x4008_0008);
    }

    #[test]
    fn rejects_non_aarch64_elf() {
        let mut bytes = valid_elf();
        bytes[18..20].copy_from_slice(&62u16.to_le_bytes());
        assert!(matches!(parse_elf(&bytes), Err(LoadError::UnsupportedElf)));
    }

    #[test]
    fn rejects_segment_with_filesz_larger_than_memsz() {
        let mut bytes = valid_elf();
        let ph = ELF_HEADER_SIZE;
        bytes[ph + 32..ph + 40].copy_from_slice(&9u64.to_le_bytes());
        assert!(matches!(parse_elf(&bytes), Err(LoadError::InvalidElf)));
    }

    #[test]
    fn rejects_entry_outside_executable_segment() {
        let mut bytes = valid_elf();
        bytes[24..32].copy_from_slice(&0x5000_0000u64.to_le_bytes());
        assert!(matches!(parse_elf(&bytes), Err(LoadError::InvalidElf)));
    }

    #[test]
    fn rejects_unbounded_program_header_table() {
        let mut bytes = valid_elf();
        bytes[56..58].copy_from_slice(&((MAX_PROGRAM_HEADERS + 1) as u16).to_le_bytes());
        assert!(matches!(parse_elf(&bytes), Err(LoadError::InvalidElf)));
    }

    #[test]
    fn validates_bounded_dtb_header() {
        let mut header = [0u8; FDT_HEADER_SIZE];
        header[0..4].copy_from_slice(&FDT_MAGIC.to_be_bytes());
        header[4..8].copy_from_slice(&(FDT_HEADER_SIZE as u32).to_be_bytes());
        assert_eq!(validate_dtb_header(&header).unwrap(), FDT_HEADER_SIZE);
        header[4..8].copy_from_slice(&((MAX_DTB_SIZE + 1) as u32).to_be_bytes());
        assert!(matches!(
            validate_dtb_header(&header),
            Err(LoadError::InvalidDtb)
        ));
    }

    #[test]
    fn unbound_loader_fails_closed() {
        assert!(matches!(
            expected_kernel_hash(),
            Err(LoadError::MissingKernelTrust)
        ));
    }

    fn conventional(start: u64, end: u64) -> MapEntry {
        MapEntry {
            start,
            end,
            ty: MemoryType::CONVENTIONAL,
        }
    }

    fn firmware_hole(start: u64, end: u64) -> MapEntry {
        MapEntry {
            start,
            end,
            ty: MemoryType::BOOT_SERVICES_DATA,
        }
    }

    #[test]
    fn partition_keeps_one_run_without_holes() {
        let mut entries = [conventional(0x4008_0000, 0x4800_0000)];
        let partition = partition_load_span(0x4008_0000, 0x4400_0000, &mut entries).unwrap();
        assert_eq!(
            partition.free_runs(),
            [(0x4008_0000u64, 0x4400_0000u64)].as_slice()
        );
        assert!(partition.holes().is_empty());
    }

    #[test]
    fn partition_splits_one_firmware_hole() {
        // The observed AAVMF map: 128 KiB of BOOT_SERVICES_DATA at
        // 0x44000000 inside the file-backed span.
        let mut entries = [
            conventional(0x4000_0000, 0x4400_0000),
            firmware_hole(0x4400_0000, 0x4402_0000),
            conventional(0x4402_0000, 0x476f_2000),
        ];
        let partition = partition_load_span(0x4008_0000, 0x4700_0000, &mut entries).unwrap();
        assert_eq!(
            partition.free_runs(),
            [
                (0x4008_0000u64, 0x4400_0000u64),
                (0x4402_0000u64, 0x4700_0000u64),
            ]
            .as_slice()
        );
        assert_eq!(
            partition.holes(),
            [(0x4400_0000u64, 0x4402_0000u64)].as_slice()
        );
    }

    #[test]
    fn partition_accepts_unsorted_entries() {
        let mut entries = [
            conventional(0x4402_0000, 0x476f_2000),
            firmware_hole(0x4400_0000, 0x4402_0000),
            conventional(0x4000_0000, 0x4400_0000),
        ];
        let partition = partition_load_span(0x4008_0000, 0x4700_0000, &mut entries).unwrap();
        assert_eq!(
            partition.holes(),
            [(0x4400_0000u64, 0x4402_0000u64)].as_slice()
        );
        assert_eq!(partition.free_runs().len(), 2);
    }

    #[test]
    fn partition_rejects_non_reclaimable_hole() {
        let mut entries = [
            conventional(0x4000_0000, 0x4400_0000),
            MapEntry {
                start: 0x4400_0000,
                end: 0x4402_0000,
                ty: MemoryType::RUNTIME_SERVICES_DATA,
            },
            conventional(0x4402_0000, 0x476f_2000),
        ];
        assert!(matches!(
            partition_load_span(0x4008_0000, 0x4700_0000, &mut entries),
            Err(LoadError::Allocation)
        ));
    }

    #[test]
    fn partition_rejects_gap_in_span() {
        let mut entries = [
            conventional(0x4000_0000, 0x4200_0000),
            conventional(0x4300_0000, 0x476f_2000),
        ];
        assert!(matches!(
            partition_load_span(0x4008_0000, 0x4700_0000, &mut entries),
            Err(LoadError::Allocation)
        ));
    }

    #[test]
    fn partition_rejects_too_many_holes() {
        // 19 alternating entries need 9 holes, over the cap of 8.
        let mut entries = [conventional(0, 0); MAX_SPAN_HOLES * 2 + 3];
        let mut start = 0x4008_0000u64;
        for (i, entry) in entries.iter_mut().enumerate() {
            let end = start + 0x1000;
            *entry = if i % 2 == 0 {
                conventional(start, end)
            } else {
                firmware_hole(start, end)
            };
            start = end;
        }
        assert!(matches!(
            partition_load_span(0x4008_0000, start, &mut entries),
            Err(LoadError::Allocation)
        ));
    }

    #[test]
    fn partition_empty_span_allocates_nothing() {
        let mut entries = [conventional(0x4000_0000, 0x4800_0000)];
        let partition = partition_load_span(0x4008_0000, 0x4008_0000, &mut entries).unwrap();
        assert!(partition.free_runs().is_empty());
        assert!(partition.holes().is_empty());
    }

    #[test]
    fn reclaimable_after_ebs_matches_tail_rule() {
        for ty in [
            MemoryType::CONVENTIONAL,
            MemoryType::BOOT_SERVICES_CODE,
            MemoryType::BOOT_SERVICES_DATA,
            MemoryType::LOADER_CODE,
            MemoryType::LOADER_DATA,
        ] {
            assert!(is_reclaimable_after_ebs(ty), "{ty:?} must be reclaimable");
        }
        for ty in [
            MemoryType::RUNTIME_SERVICES_CODE,
            MemoryType::RUNTIME_SERVICES_DATA,
            MemoryType::ACPI_RECLAIM,
            MemoryType::MMIO,
            MemoryType::RESERVED,
        ] {
            assert!(
                !is_reclaimable_after_ebs(ty),
                "{ty:?} must not be reclaimable"
            );
        }
    }

    #[test]
    fn relocation_finds_home_above_span() {
        // The live smoke-path layout: the firmware DTB sits at
        // 0x47df5000-0x47ffa000 inside the load span
        // 0x40080000-0x49c45000, with CONVENTIONAL RAM above the span.
        let entries = [
            conventional(0x4000_0000, 0x4008_0000),
            firmware_hole(0x47df_5000, 0x47ff_a000),
            conventional(0x49c4_5000, 0x8000_0000),
        ];
        assert_eq!(
            find_dtb_relocation(entries.iter().copied(), 0x205_000, 0x4008_0000, 0x49c4_5000),
            Some(0x49c4_5000)
        );
    }

    #[test]
    fn relocation_skips_runs_inside_the_span() {
        let entries = [conventional(0x4008_0000, 0x4400_0000)];
        assert_eq!(
            find_dtb_relocation(entries.iter().copied(), 0x1000, 0x4008_0000, 0x49c4_5000),
            None
        );
    }

    #[test]
    fn relocation_skips_firmware_memory() {
        let entries = [firmware_hole(0x49c4_5000, 0x5000_0000)];
        assert_eq!(
            find_dtb_relocation(entries.iter().copied(), 0x1000, 0x4008_0000, 0x49c4_5000),
            None
        );
    }

    #[test]
    fn relocation_uses_below_span_part_of_straddling_run() {
        let entries = [conventional(0x4000_0000, 0x4010_0000)];
        assert_eq!(
            find_dtb_relocation(entries.iter().copied(), 0x80000, 0x4008_0000, 0x49c4_5000),
            Some(0x4000_0000)
        );
    }

    #[test]
    fn relocation_uses_above_span_part_when_below_is_too_small() {
        let entries = [
            conventional(0x4000_0000, 0x4009_0000),
            conventional(0x49c4_5000, 0x4a00_0000),
        ];
        assert_eq!(
            find_dtb_relocation(entries.iter().copied(), 0x100_000, 0x4008_0000, 0x49c4_5000),
            Some(0x49c4_5000)
        );
    }

    #[test]
    fn relocation_returns_none_when_outside_run_is_too_small() {
        let entries = [conventional(0x49c4_5000, 0x49c4_6000)];
        assert_eq!(
            find_dtb_relocation(entries.iter().copied(), 0x2000, 0x4008_0000, 0x49c4_5000),
            None
        );
    }

    #[test]
    fn relocation_picks_lowest_fitting_address() {
        let entries = [
            conventional(0x5000_0000, 0x6000_0000),
            conventional(0x49c4_5000, 0x4a00_0000),
        ];
        assert_eq!(
            find_dtb_relocation(entries.iter().copied(), 0x1000, 0x4008_0000, 0x49c4_5000),
            Some(0x49c4_5000)
        );
    }

    // #3099: the final EFI memory map must be copied below the TTBR1
    // window end (PA 0x8000_0000) or the kernel treats it as absent.
    // The fixture models a >2 GiB machine: RAM runs above the window
    // as well as below it, and the map buffer itself sits above the
    // window (0x1_0000_0000) — the home the loader picks, and the
    // address handed to the kernel, must be below it.

    #[test]
    fn low_mmap_home_prefers_low_run_when_map_buffer_is_high() {
        // QEMU `virt` layout: 512 KiB of CONVENTIONAL RAM below the
        // load span, the span itself, then RAM up to the window end,
        // plus 4 GiB of RAM above the window.
        let entries = [
            conventional(0x4000_0000, 0x4008_0000),
            conventional(0x4008_0000, 0x49c4_5000),
            conventional(0x49c4_5000, 0x8000_0000),
            conventional(0x1_0000_0000, 0x2_0000_0000),
        ];
        let home = find_low_mmap_home(
            entries.iter().copied(),
            0x8000,
            0x4008_0000,
            0x49c4_5000,
            0x49c4_5000,
            0x49c4_5000 + 0x205_000 + DTB_SLACK as u64,
            EFI_MMAP_WINDOW_END,
        );
        assert_eq!(home, Some(0x4000_0000));
        // The address handed to the kernel is the low copy, not the
        // map buffer above the window.
        let handed = choose_mmap_start(0x1_0000_0000, 0x8000, home.map(|h| (h, 0x9000)));
        assert_eq!(handed, 0x4000_0000);
        assert!(handed + 0x8000 <= EFI_MMAP_WINDOW_END);
    }

    #[test]
    fn low_mmap_home_returns_none_when_only_high_runs_exist() {
        let entries = [
            conventional(0x1_0000_0000, 0x2_0000_0000),
            conventional(0x8000_0000, 0x9000_0000),
        ];
        assert_eq!(
            find_low_mmap_home(
                entries.iter().copied(),
                0x1000,
                0x4008_0000,
                0x49c4_5000,
                0x49c4_5000,
                0x49c4_6000,
                EFI_MMAP_WINDOW_END,
            ),
            None
        );
        // With no low copy the handoff keeps the map buffer's own
        // address — today's behaviour, and the kernel degrades
        // gracefully (runtime unavailable) rather than failing boot.
        assert_eq!(
            choose_mmap_start(0x1_0000_0000, 0x1000, None),
            0x1_0000_0000
        );
    }

    #[test]
    fn low_mmap_home_uses_only_the_below_window_part_of_a_straddling_run() {
        let entries = [conventional(0x7fff_0000, 0x8001_0000)];
        // Only 64 KiB fits below the window: a 128 KiB map has no home.
        assert_eq!(
            find_low_mmap_home(
                entries.iter().copied(),
                0x20000,
                0x4008_0000,
                0x49c4_5000,
                0x49c4_5000,
                0x49c4_6000,
                EFI_MMAP_WINDOW_END,
            ),
            None
        );
        // A 64 KiB map fits exactly in the below-window part.
        assert_eq!(
            find_low_mmap_home(
                entries.iter().copied(),
                0x10000,
                0x4008_0000,
                0x49c4_5000,
                0x49c4_5000,
                0x49c4_6000,
                EFI_MMAP_WINDOW_END,
            ),
            Some(0x7fff_0000)
        );
    }

    #[test]
    fn low_mmap_home_excludes_load_span_and_relocated_dtb() {
        // One CONVENTIONAL run covers the span and the DTB home above
        // it, with RAM past the DTB; the low copy must land in the
        // below-span part, never inside the span or on top of the DTB.
        let entries = [conventional(0x4000_0000, 0x4c00_0000)];
        assert_eq!(
            find_low_mmap_home(
                entries.iter().copied(),
                0x8000,
                0x4008_0000,
                0x49c4_5000,
                0x49c4_5000,
                0x49c4_5000 + 0x205_000 + DTB_SLACK as u64,
                EFI_MMAP_WINDOW_END,
            ),
            Some(0x4000_0000)
        );
        // When the below-span part is too small, the home goes above
        // the DTB — never inside it.
        assert_eq!(
            find_low_mmap_home(
                entries.iter().copied(),
                0x100_000,
                0x4008_0000,
                0x49c4_5000,
                0x49c4_5000,
                0x49c4_5000 + 0x205_000 + DTB_SLACK as u64,
                EFI_MMAP_WINDOW_END,
            ),
            Some(0x49c4_5000 + 0x205_000 + DTB_SLACK as u64)
        );
    }

    #[test]
    fn choose_mmap_start_keeps_original_when_map_outgrows_reservation() {
        // The final map grew past the low reservation: hand over the
        // map buffer's own address rather than copying a truncated map.
        assert_eq!(
            choose_mmap_start(0x1_0000_0000, 0x9000, Some((0x4000_0000, 0x8000))),
            0x1_0000_0000
        );
        // A map that fits exactly is copied.
        assert_eq!(
            choose_mmap_start(0x1_0000_0000, 0x8000, Some((0x4000_0000, 0x8000))),
            0x4000_0000
        );
    }
}
