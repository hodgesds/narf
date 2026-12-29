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
/// Most allocations [`Claimed`] accounts for: the free runs, the staged
/// ranges, the DTB, the memory map, and what [`allocate_outside_span`] tries
/// for the page tables and for the post-EBS block.
const MAX_CLAIMS: usize = MAX_SPAN_HOLES + 1 + MAX_HOLE_FILLS + 2 + 2 * OUTSIDE_SPAN_TRIES;
/// Allocations [`allocate_outside_span`] tries before it gives up.
const OUTSIDE_SPAN_TRIES: usize = 8;
const EFI_DTB_TABLE_GUID: uefi::Guid = guid!("b1b621d5-f19c-41a5-830b-d9152c69aae0");
/// ACPI 2.0+ (XSDT) and ACPI 1.0 (RSDT) configuration-table GUIDs
/// (UEFI specification, `EFI_ACPI_20_TABLE_GUID` /
/// `EFI_ACPI_TABLE_GUID`). Firmware publishes one or the other when
/// it describes the machine with ACPI instead of a device tree.
const EFI_ACPI_20_TABLE_GUID: uefi::Guid = guid!("8868e871-e4f1-11d3-bc22-0080c73c8881");
const EFI_ACPI_TABLE_GUID: uefi::Guid = guid!("eb9d2d30-2d88-11d3-9a16-0090273fc14d");
/// Most `/memory` ranges in a synthesized DTB (see
/// [`synthesize_dtb`]). The kernel takes its RAM from the EFI memory
/// map and reads `/memory` only when that map did not reach it. It
/// reads at most 16 ranges there and reservations cut them further,
/// so eight merged ranges leave headroom; a more fragmented map keeps
/// its eight largest ranges rather than failing the boot.
const MAX_SYNTH_MEMORY_RANGES: usize = 8;
/// Most memory-map entries considered when merging the usable
/// ranges for a synthesized DTB. AAVMF's map is a few dozen
/// entries; anything past this is truncated before merging, and
/// the largest-ranges selection keeps the truncation from dropping
/// the machine's main RAM.
const MAX_SYNTH_MAP_ENTRIES: usize = 128;
/// Upper bound on a synthesized DTB: header, reserve-map
/// terminator, a root with `/memory` (at most
/// [`MAX_SYNTH_MEMORY_RANGES`] `reg` pairs) and an empty `/chosen`,
/// and the strings block. Well under 1 KiB; the bound is checked
/// while building, never assumed.
const SYNTH_DTB_MAX_SIZE: usize = 1024;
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

/// The pages this loader took from the firmware. Dropping it returns them, so
/// a boot that is refused on any path leaves the memory, the kernel's fixed
/// load range above all, to the firmware's next boot option. A started kernel
/// keeps them: `load_and_start` forgets this before ExitBootServices.
struct Claimed {
    /// Address and page count of each allocation.
    runs: [(u64, usize); MAX_CLAIMS],
    count: usize,
}

impl Claimed {
    const fn new() -> Self {
        Self {
            runs: [(0, 0); MAX_CLAIMS],
            count: 0,
        }
    }

    /// Allocate `pages` LOADER_DATA pages and return their address.
    fn allocate(&mut self, at: AllocateType, pages: usize) -> Result<u64, LoadError> {
        let run = self.runs.get_mut(self.count).ok_or(LoadError::Allocation)?;
        let start = boot::allocate_pages(at, MemoryType::LOADER_DATA, pages)
            .map_err(|_| LoadError::Allocation)?
            .as_ptr() as u64;
        *run = (start, pages);
        self.count += 1;
        Ok(start)
    }
}

impl Drop for Claimed {
    fn drop(&mut self) {
        for &(start, pages) in &self.runs[..self.count] {
            if let Some(pointer) = ptr::NonNull::new(start as *mut u8) {
                // SAFETY: `allocate` got exactly these pages in one
                // allocation, boot services are still there, and nothing
                // uses the pages once `load_and_start` returns.
                let _ = unsafe { boot::free_pages(pointer, pages) };
            }
        }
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

/// Everything the post-ExitBootServices phase needs, copied out of
/// `load_and_start`'s stack frame before the hole fills run.
///
/// The firmware stack the loader runs on can sit inside a load-span
/// hole — on AAVMF it is in the BOOT_SERVICES_DATA hole at
/// 0x476f2000-0x47713000, the same hole that holds firmware's L3
/// page table — so the fills overwrite the live frame (locals,
/// saved registers, return addresses) as they write kernel bytes
/// over it. The post-EBS phase therefore runs on a loader-owned
/// stack outside the span, reading this state from loader-owned
/// pages outside the span; nothing it touches lives in a hole.
struct PostEbsState {
    entry: u64,
    dtb: usize,
    dtb_size: usize,
    page_start: u64,
    page_end: u64,
    fills: [HoleFill; MAX_HOLE_FILLS],
    fill_count: usize,
    segments: [LoadSegment; MAX_PROGRAM_HEADERS],
    segment_count: usize,
    low_mmap: Option<(u64, usize)>,
    systab: Option<u64>,
    // Filled in after ExitBootServices, before the stack switch.
    mmap_buffer: u64,
    mmap_map_size: usize,
    mmap_desc_size: usize,
    mmap_desc_version: u32,
}

/// Stack for the post-EBS phase. Its frames are small (the fills and
/// segment arrays live in `PostEbsState`, not on the stack); 64 KiB
/// is generous headroom over the deepest call chain there
/// (handoff writer included).
const POST_EBS_STACK_SIZE: usize = 64 * 1024;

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LoadError {
    FileSystem,
    MissingDtb,
    MissingKernelTrust,
    KernelIntegrity,
    InvalidElf,
    UnsupportedElf,
    InvalidDtb,
    UnsupportedFirmware,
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
    // ACPI and DT are mutually exclusive on ArmVirtQemu-class
    // firmware: with ACPI enabled, EDK2's FdtClientDxe does not
    // forward the device tree as a configuration table at all, so
    // an ACPI machine publishes an RSDP and no DTB. The kernel's
    // entry ABI still takes a DTB in x0 — `/memory` is its RAM
    // map and `/chosen` carries the EFI handoff the ACPI
    // discovery itself reads the RSDP through — so on ACPI
    // firmware the loader synthesizes the minimal DTB below
    // (the same shape Linux's EFI stub creates when no DTB is
    // supplied), once the memory map is known. Neither table
    // means no hardware description at all: fail closed.
    let (firmware_dtb, firmware_acpi) = system::with_config_table(|tables| {
        let mut dtb = None;
        let mut acpi = false;
        for entry in tables {
            if entry.guid == EFI_DTB_TABLE_GUID && entry.address as usize != 0 {
                dtb = Some(entry.address as usize);
            }
            if (entry.guid == EFI_ACPI_20_TABLE_GUID || entry.guid == EFI_ACPI_TABLE_GUID)
                && entry.address as usize != 0
            {
                acpi = true;
            }
        }
        (dtb, acpi)
    });
    let dtb_source = dtb_source(firmware_dtb, firmware_acpi)?;
    // A firmware DTB is validated now, while its header can still
    // be printed; a synthesized one is built and validated after
    // the memory-map snapshot, where its `/memory` ranges come
    // from.
    let firmware_dtb_size = match dtb_source {
        DtbSource::Firmware(dtb) => {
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
            Some(validate_dtb_header(dtb_header)?)
        }
        DtbSource::SynthesizeForAcpi => {
            uefi::println!(
                "NARF UEFI loader: no DTB configuration table; ACPI firmware, synthesizing a minimal DTB"
            );
            None
        }
    };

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
    let expected_hash = expected_kernel_hash()?;

    // Nothing vouches for these two reads yet: they are bounds-checked and
    // say where the kernel goes. `load_hashed` reads the file once more, all
    // of it, and refuses unless the digest and these bytes match.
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
    // it is a loud refusal, not a silent boot. A synthesized DTB
    // lands in the same kind of home, built from this snapshot:
    // its `/memory` ranges are the snapshot's usable-after-EBS
    // ranges merged, so runtime-services, ACPI-reclaim, reserved
    // and MMIO ranges are excluded by construction rather than
    // handed to the allocator and cut back out by reservations.
    let mut claimed = Claimed::new();
    let (dtb, dtb_size) = match (dtb_source, firmware_dtb_size) {
        (DtbSource::Firmware(source), Some(size)) => (
            relocate_dtb(
                &mut claimed,
                &map,
                source,
                size,
                DTB_SLACK,
                page_start,
                page_end,
            )?,
            size,
        ),
        (DtbSource::SynthesizeForAcpi, None) => {
            let mut ranges = [(0u64, 0u64); MAX_SYNTH_MEMORY_RANGES];
            let range_count = merge_usable_ranges(
                map.entries().map(|d| MapEntry {
                    start: d.phys_start,
                    end: d
                        .phys_start
                        .saturating_add(d.page_count.saturating_mul(PAGE_SIZE)),
                    ty: d.ty,
                }),
                &mut ranges,
            );
            if range_count == 0 {
                uefi::println!(
                    "NARF UEFI loader: ACPI firmware but no usable RAM in the memory map"
                );
                return Err(LoadError::MissingDtb);
            }
            let mut blob = [0u8; SYNTH_DTB_MAX_SIZE];
            let size = synthesize_dtb(&ranges[..range_count], &mut blob)?;
            let dest =
                allocate_dtb_home(&mut claimed, &map, size + DTB_SLACK, page_start, page_end)?;
            // SAFETY: the destination is freshly allocated LOADER_DATA
            // exclusively owned by this loader, sized for the blob
            // plus slack; the source is the stack buffer just built.
            unsafe {
                ptr::copy_nonoverlapping(blob.as_ptr(), dest as *mut u8, size);
            }
            // Re-validate the copy, as the firmware-DTB relocation
            // does: a corrupt destination would make the kernel
            // read a garbage DTB at entry.
            // SAFETY: the destination holds exactly `size` copied
            // bytes, at least `FDT_HEADER_SIZE` by construction.
            let copied = unsafe { slice::from_raw_parts(dest as *const u8, FDT_HEADER_SIZE) };
            validate_dtb_header(copied)?;
            uefi::println!(
                "NARF UEFI loader: synthesized DTB at {:#x}-{:#x} with {} memory range(s)",
                dest,
                dest.checked_add(size).ok_or(LoadError::Arithmetic)?,
                range_count
            );
            (dest, size)
        }
        // `firmware_dtb_size` is `Some` exactly for a firmware DTB.
        _ => return Err(LoadError::MissingDtb),
    };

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
    let low_mmap = reserve_low_mmap_buffer(
        &mut claimed,
        &map,
        page_start,
        page_end,
        dtb,
        dtb_size + DTB_SLACK,
    );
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
        let allocation = claimed
            .allocate(AllocateType::Address(run_start), pages)
            .inspect_err(|_| print_overlapping_map(&map, page_start, page_end))?;
        if allocation != run_start {
            return Err(LoadError::Allocation);
        }
    }
    // Make room to stage each hole's file-backed bytes before
    // ExitBootServices: the pages are firmware-owned until then, so they
    // cannot be written yet, and the filesystem is gone afterwards.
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
            let staging = claimed.allocate(AllocateType::AnyPages, pages)?;
            fills[fill_count] = HoleFill {
                dest: file_start,
                staging,
                len,
            };
            fill_count += 1;
        }
    }

    // Load the segments, skipping firmware-occupied holes: those bytes are
    // staged and written after ExitBootServices, once the firmware has
    // released the pages. The p_memsz - p_filesz tails are zeroed after
    // ExitBootServices too (see the allocation comment above): part of them
    // may still belong to firmware right now.
    kernel.set_position(0).map_err(|_| LoadError::FileSystem)?;
    let plan = LoadPlan {
        segments: elf.segments(),
        holes: partition.holes(),
        fills: &fills[..fill_count],
    };
    load_hashed(
        kernel_size,
        &expected_hash,
        &[
            (0, &elf_header[..]),
            (
                header.program_headers_offset,
                &program_headers[..table_size],
            ),
        ],
        |buffer| kernel.read(buffer).map_err(|_| LoadError::FileSystem),
        |position, chunk| {
            plan.place(position, chunk, |address, bytes| {
                // SAFETY: `place` names only the segments' file-backed
                // bytes: outside the holes they are in the free runs
                // claimed above, which parse_program_headers and
                // partition_load_span proved cover them, and inside one in
                // the staging pages allocated for it. This loader owns both
                // and `bytes` is on its stack.
                unsafe {
                    ptr::copy_nonoverlapping(bytes.as_ptr(), address as *mut u8, bytes.len())
                };
            });
        },
    )?;

    // Linux's arm64 stub publishes the TPM event log once the kernel image
    // is placed, before ExitBootServices (efi_stub_common, efi-stub.c).
    // The deferred holes and .bss tail are written after ExitBootServices,
    // so the table must not land in the load span.
    #[cfg(target_os = "uefi")]
    crate::tpm::retrieve_eventlog("NARF UEFI loader", Some((page_start, page_end)));

    // Build the loader's own identity page tables now, while boot
    // services can allocate their pages. They are installed right
    // after ExitBootServices, before the hole fills: firmware page
    // tables live inside the load span's holes (the L3 table for the
    // 0x476f2000 hole is that hole's first page on AAVMF), so filling
    // a hole under firmware tables overwrites the tables still in
    // use and the next fill page takes a translation fault in loader
    // code before the kernel runs (#2099). Firmware also maps some
    // hole pages read-only, which own tables sidestep entirely.
    // EFI_MEMORY_ATTRIBUTE_PROTOCOL would be the firmware-mediated
    // alternative, but AAVMF does not provide it.
    let identity_tables = build_identity_tables(&mut claimed, &map, page_start, page_end)
        .inspect_err(|_| {
            uefi::println!(
                "NARF UEFI loader: cannot build identity page tables for load span {:#x}-{:#x}",
                page_start,
                page_end
            );
        })?;

    // Package the post-EBS phase's state and stack outside the load
    // span (see PostEbsState): the hole fills overwrite the firmware
    // stack this frame lives on, so nothing after ExitBootServices
    // may read this frame.
    let post_ebs_pages = (core::mem::size_of::<PostEbsState>() + POST_EBS_STACK_SIZE)
        .div_ceil(PAGE_SIZE as usize);
    let post_ebs_base = allocate_outside_span(&mut claimed, post_ebs_pages, page_start, page_end)?;
    let post_ebs_state = post_ebs_base as *mut PostEbsState;
    let post_ebs_stack_top = post_ebs_base + (post_ebs_pages as u64 * PAGE_SIZE);
    // SAFETY: fresh LOADER_DATA allocation outside the span, sized
    // for the state plus its stack, exclusively owned.
    unsafe {
        post_ebs_state.write(PostEbsState {
            entry: elf.entry,
            dtb,
            dtb_size,
            page_start,
            page_end,
            fills,
            fill_count,
            segments: elf.segments,
            segment_count: elf.segment_count,
            low_mmap,
            systab: uefi::table::system_table_raw().map(|p| p.as_ptr() as u64),
            mmap_buffer: 0,
            mmap_map_size: 0,
            mmap_desc_size: 0,
            mmap_desc_version: 0,
        });
    }

    drop(kernel);
    drop(root);
    drop(protocol);
    // Nothing can refuse the boot any more: the pages are the kernel's.
    core::mem::forget(claimed);
    // SAFETY: filesystem protocols and all pool-backed objects were dropped;
    // loaded pages and the firmware-owned DTB intentionally remain live.
    let memory_map = unsafe { boot::exit_boot_services(None) };
    // Switch off the firmware tables before touching the span: see
    // the identity-table build above. From here the loader and the
    // kernel entry run under identity mappings the loader owns,
    // until the kernel installs its own tables.
    // SAFETY: tables were built and validated before EBS, identity-
    // map all RAM in the snapshot map plus the load span, and no
    // other CPU runs loader or kernel code yet.
    unsafe { install_identity_tables(identity_tables) };
    // Record the final map in the post-EBS state, then abandon this
    // stack: the fills below overwrite the hole it lives in.
    let meta = memory_map.meta();
    // SAFETY: post_ebs_state is the loader-owned allocation above;
    // the identity map covers it.
    unsafe {
        (*post_ebs_state).mmap_buffer = memory_map.buffer().as_ptr() as u64;
        (*post_ebs_state).mmap_map_size = meta.map_size;
        (*post_ebs_state).mmap_desc_size = meta.desc_size;
        (*post_ebs_state).mmap_desc_version = meta.desc_version;
    }
    // The map buffer stays forgotten-alive so nothing frees pool
    // memory after boot services are gone; the kernel reads the
    // handed-over copy.
    core::mem::forget(memory_map);
    // SAFETY: post_ebs_stack_top is the top of the loader-owned
    // stack in the same allocation, 16-byte aligned (page aligned),
    // identity-mapped; post_ebs_phase never returns and reads only
    // the state block, so abandoning this frame is sound.
    unsafe { enter_post_ebs_phase(post_ebs_state, post_ebs_stack_top) }
}

/// Switch to the loader-owned stack and run [`post_ebs_phase`].
///
/// # Safety
/// `state` and `stack_top` must be the state block and stack top
/// from the allocation `load_and_start` made outside the load span,
/// with the identity tables installed. Never returns.
unsafe fn enter_post_ebs_phase(state: *mut PostEbsState, stack_top: u64) -> ! {
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: see the function contract; the asm abandons the
        // firmware stack (which the hole fills overwrite) and calls
        // the phase entry with the state pointer in x0.
        unsafe {
            core::arch::asm!(
                "mov sp, {stack_top}",
                "blr {phase}",
                "udf #0",
                stack_top = in(reg) stack_top,
                phase = in(reg) post_ebs_phase as usize,
                in("x0") state,
                options(noreturn)
            )
        }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let _ = stack_top;
        // SAFETY: host test build; no stack switch exists to make.
        unsafe { post_ebs_phase(state) }
    }
}

/// The post-ExitBootServices phase, running on the loader-owned
/// stack under the loader's identity tables: final-map handoff,
/// hole fills, .bss zeroing, cache sync, kernel entry. Reads only
/// `state` — the firmware stack frame it came from is overwritten
/// by the fills.
///
/// # Safety
/// `state` must point at the `PostEbsState` `load_and_start`
/// populated, with boot services exited and identity tables live.
unsafe fn post_ebs_phase(state: *mut PostEbsState) -> ! {
    // SAFETY: per the function contract; the state block is
    // exclusively owned and outlives the phase.
    let state = unsafe { &*state };
    // The final memory map is the SetVirtualAddressMap input: hand its
    // address/size plus the system-table address to the kernel through
    // Linux's `/chosen` EFI properties, written into the relocated
    // DTB's slack. Best-effort — a failure here leaves the runtime
    // unavailable, exactly as on a device-tree-only boot; the kernel
    // boots either way.
    let mmap_start = choose_mmap_start(state.mmap_buffer, state.mmap_map_size, state.low_mmap);
    if mmap_start != state.mmap_buffer {
        // SAFETY: the low home is a LOADER_DATA allocation outside
        // the load span, sized for the map by `choose_mmap_start`'s
        // capacity check; the map buffer holds `mmap_map_size`
        // bytes. The copy runs before the hole fills and .bss
        // zeroing, neither of which can overwrite the low home.
        unsafe {
            ptr::copy_nonoverlapping(
                state.mmap_buffer as *const u8,
                mmap_start as *mut u8,
                state.mmap_map_size,
            );
        }
    }
    if let Some(systab) = state.systab {
        // Unreachable in practice (the map is tens of KiB); a
        // failure here just means no EFI handoff.
        if let (Ok(mmap_size), Ok(desc_size)) = (
            u32::try_from(state.mmap_map_size),
            u32::try_from(state.mmap_desc_size),
        ) {
            write_efi_handoff(
                state.dtb,
                state.dtb_size,
                systab,
                mmap_start,
                mmap_size,
                desc_size,
                state.mmap_desc_version,
            );
        }
    }

    // The staged hole bytes go in first: the staging buffers may sit inside
    // the .bss tail, so they are copied before the tail zeroing below wipes
    // them.
    for fill in &state.fills[..state.fill_count] {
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
    for segment in &state.segments[..state.segment_count] {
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

    // The segment copies, hole fills, and .bss zeroing wrote kernel
    // bytes through the data cache; clean them to the point of
    // unification and invalidate the instruction cache so the entry
    // fetch sees the loaded image, not stale firmware lines from the
    // pages the holes used to hold.
    // SAFETY: span is the validated load span, exclusively owned.
    unsafe { sync_span_caches(state.page_start, state.page_end) };

    // The NARF aarch64 entry follows the Linux boot protocol: x0 is the
    // physical DTB address and execution begins at the ELF entry at EL1.
    // SAFETY: parse_program_headers required entry to be inside an executable PT_LOAD
    // segment copied to its declared physical address.
    let kernel_entry: extern "C" fn(usize) -> ! =
        unsafe { core::mem::transmute(state.entry as usize) };
    kernel_entry(state.dtb)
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

/// Read the kernel file once, from its first byte to `size`, hash every byte
/// and give the same bytes to `place` with their file position, so that what
/// was loaded is what was hashed whatever the medium answers to another
/// read. `used` are the parts read earlier to plan the load, with their
/// position: they must be the file's too. On an error the loaded bytes are
/// nothing to run.
fn load_hashed(
    size: u64,
    expected: &[u8; 64],
    used: &[(u64, &[u8])],
    mut read: impl FnMut(&mut [u8]) -> Result<usize, LoadError>,
    mut place: impl FnMut(u64, &[u8]),
) -> Result<(), LoadError> {
    let mut position = 0u64;
    let mut buffer = [0u8; KERNEL_HASH_BUFFER_SIZE];
    let mut hasher = Blake2b512::new();
    while position < size {
        let wanted = usize::try_from((size - position).min(buffer.len() as u64))
            .map_err(|_| LoadError::Arithmetic)?;
        let count = read(&mut buffer[..wanted])?;
        if count == 0 || count > wanted {
            return Err(LoadError::FileSystem);
        }
        let chunk = &buffer[..count];
        hasher.update(chunk);
        for &(offset, bytes) in used {
            let from = position.max(offset);
            let to = (position + count as u64).min(offset + bytes.len() as u64);
            if from < to
                && chunk[(from - position) as usize..(to - position) as usize]
                    != bytes[(from - offset) as usize..(to - offset) as usize]
            {
                return Err(LoadError::KernelIntegrity);
            }
        }
        place(position, chunk);
        position += count as u64;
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

/// Where the kernel's file-backed bytes go: to their segment's physical
/// address, or into the staging pages of a fill inside a firmware-owned hole.
struct LoadPlan<'a> {
    segments: &'a [LoadSegment],
    /// In ascending order, as [`partition_load_span`] makes them.
    holes: &'a [(u64, u64)],
    fills: &'a [HoleFill],
}

impl LoadPlan<'_> {
    /// Call `put` with an address and bytes for every place `chunk`, found
    /// at `position` in the file, belongs at. Bytes no segment loads have
    /// none.
    fn place(&self, position: u64, chunk: &[u8], mut put: impl FnMut(u64, &[u8])) {
        for segment in self.segments {
            let from = position.max(segment.file_offset);
            let to = (position + chunk.len() as u64).min(segment.file_offset + segment.file_size);
            if from >= to {
                continue;
            }
            let bytes = &chunk[(from - position) as usize..(to - position) as usize];
            let start = segment.physical + (from - segment.file_offset);
            let end = start + (to - from);
            let part = |from: u64, to: u64| &bytes[(from - start) as usize..(to - start) as usize];
            let mut cursor = start;
            for &(hole_start, hole_end) in self.holes {
                if hole_end <= cursor || hole_start >= end {
                    continue;
                }
                if hole_start > cursor {
                    put(cursor, part(cursor, hole_start));
                }
                cursor = hole_end.min(end);
            }
            if cursor < end {
                put(cursor, part(cursor, end));
            }
            for fill in self.fills {
                let from = start.max(fill.dest);
                let to = end.min(fill.dest + fill.len as u64);
                if from < to {
                    put(fill.staging + (from - fill.dest), part(from, to));
                }
            }
        }
    }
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
    claimed: &mut Claimed,
    map: &impl MemoryMap,
    dtb: usize,
    dtb_size: usize,
    slack: usize,
    page_start: u64,
    page_end: u64,
) -> Result<usize, LoadError> {
    let dest = allocate_dtb_home(claimed, map, dtb_size + slack, page_start, page_end)?;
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
        dest.checked_add(dtb_size).ok_or(LoadError::Arithmetic)?
    );
    Ok(dest as usize)
}

/// Claim LOADER_DATA pages outside the kernel load span for a DTB
/// of `needed` bytes (blob plus slack) and return their address.
/// The home is the lowest fitting CONVENTIONAL run
/// ([`find_dtb_relocation`]); claiming it before the span
/// allocation and hole-fill staging means neither can reuse it.
/// No home is a loud refusal, not a silent boot.
fn allocate_dtb_home(
    claimed: &mut Claimed,
    map: &impl MemoryMap,
    needed: usize,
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
        needed,
        page_start,
        page_end,
    ) else {
        #[cfg(not(test))]
        uefi::println!(
            "NARF UEFI loader: no CONVENTIONAL home outside load span {:#x}-{:#x} for the {:#x}-byte DTB",
            page_start,
            page_end,
            needed
        );
        return Err(LoadError::InvalidElf);
    };
    let pages = usize::try_from(
        align_up(needed as u64, PAGE_SIZE).ok_or(LoadError::Arithmetic)? / PAGE_SIZE,
    )
    .map_err(|_| LoadError::Arithmetic)?;
    if claimed.allocate(AllocateType::Address(dest), pages)? != dest {
        return Err(LoadError::Allocation);
    }
    usize::try_from(dest).map_err(|_| LoadError::Arithmetic)
}

/// Where the DTB handed to the kernel comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DtbSource {
    /// The firmware's DTB configuration table, at this address.
    Firmware(usize),
    /// No DTB table, but ACPI tables: synthesize the minimal DTB
    /// the kernel entry ABI requires (see [`synthesize_dtb`]).
    SynthesizeForAcpi,
}

/// Decide the DTB source from the configuration tables present.
/// A firmware DTB always wins — it describes the machine in full,
/// and ACPI consumption on top of it is the kernel's
/// ACPI-preferred path. ACPI without a DTB synthesizes. Neither
/// is [`LoadError::MissingDtb`]: there is no hardware description
/// to boot from, and guessing one would be worse than refusing.
fn dtb_source(firmware_dtb: Option<usize>, firmware_acpi: bool) -> Result<DtbSource, LoadError> {
    match (firmware_dtb, firmware_acpi) {
        (Some(dtb), _) => Ok(DtbSource::Firmware(dtb)),
        (None, true) => Ok(DtbSource::SynthesizeForAcpi),
        (None, false) => Err(LoadError::MissingDtb),
    }
}

/// Merge the memory map's usable-after-ExitBootServices ranges
/// ([`is_reclaimable_after_ebs`]: conventional, boot-services and
/// loader memory) into `out`, sorted by address, adjacent and
/// overlapping ranges coalesced across types. Runtime-services,
/// ACPI-reclaim, reserved and MMIO ranges are excluded, so the
/// merged ranges are exactly the RAM a synthesized `/memory` may
/// donate — the same donation the firmware-DTB path makes with
/// its whole-RAM `/memory` minus reservations, with the firmware
/// carveouts already split out. More merged ranges than `out`
/// holds keeps the largest ones (re-sorted by address): a
/// fragmented map loses its smallest fragments, never its main
/// RAM, and never fails the boot over fragmentation alone.
/// Returns how many ranges were written.
fn merge_usable_ranges(
    entries: impl Iterator<Item = MapEntry>,
    out: &mut [(u64, u64); MAX_SYNTH_MEMORY_RANGES],
) -> usize {
    let mut usable = [(0u64, 0u64); MAX_SYNTH_MAP_ENTRIES];
    let mut usable_count = 0usize;
    for entry in entries {
        if entry.end <= entry.start || !is_reclaimable_after_ebs(entry.ty) {
            continue;
        }
        if usable_count == usable.len() {
            break;
        }
        usable[usable_count] = (entry.start, entry.end);
        usable_count += 1;
    }
    let usable = &mut usable[..usable_count];
    usable.sort_unstable();
    // Coalesce in place: `merged` is the write cursor, always at
    // or behind the read cursor.
    let mut merged = 0usize;
    for read in 0..usable.len() {
        let (start, end) = usable[read];
        if merged > 0 && start <= usable[merged - 1].1 {
            usable[merged - 1].1 = usable[merged - 1].1.max(end);
        } else {
            usable[merged] = (start, end);
            merged += 1;
        }
    }
    let usable = &mut usable[..merged];
    if usable.len() > out.len() {
        // Keep the largest ranges: sort by size descending, cut,
        // then restore address order for a deterministic blob.
        usable.sort_unstable_by_key(|&(start, end)| core::cmp::Reverse(end - start));
        usable[..out.len()].sort_unstable();
    }
    let count = usable.len().min(out.len());
    out[..count].copy_from_slice(&usable[..count]);
    count
}

/// Build the minimal DTB an ACPI-only firmware boot hands the
/// kernel: a root with 2/2 cells, one `/memory` node whose `reg`
/// is `ranges`, and an empty `/chosen` for the post-EBS EFI
/// handoff properties. Everything else about the machine —
/// CPUs, interrupt controller, timer, console, PCI — is ACPI's
/// to describe on this path, exactly as Linux's EFI stub hands
/// an empty tree plus the EFI memory map to an ACPI boot; the
/// one thing the stub does not need and NARF does is `/memory`,
/// because the kernel takes its RAM map from the tree rather
/// than from the EFI map. No reserve-map entries: the ranges
/// already exclude every firmware carveout, and the kernel
/// reserves the DTB's own range itself. Returns the blob's
/// `totalsize`; `buf` past it is untouched slack.
fn synthesize_dtb(ranges: &[(u64, u64)], buf: &mut [u8]) -> Result<usize, LoadError> {
    // Property names, in strings-block order. Offsets are
    // computed from the names themselves, never hand-counted.
    const NAMES: [&str; 5] = [
        "#address-cells",
        "#size-cells",
        "compatible",
        "device_type",
        "reg",
    ];
    let mut name_offsets = [0u32; NAMES.len()];
    let mut strings_size = 0usize;
    for (offset, name) in name_offsets.iter_mut().zip(NAMES) {
        *offset = u32::try_from(strings_size).map_err(|_| LoadError::Arithmetic)?;
        strings_size += name.len() + 1;
    }
    let [address_cells, size_cells, compatible, device_type, reg] = name_offsets;

    // Layout: header, reserve-map terminator, struct block,
    // strings block. The struct block is built first at its final
    // offset; its size is known once written, and the strings
    // block follows it.
    const RESERVE_MAP_OFFSET: usize = FDT_HEADER_SIZE;
    const STRUCT_OFFSET: usize = RESERVE_MAP_OFFSET + 16;
    let mut cursor = DtbCursor {
        buf,
        pos: STRUCT_OFFSET,
    };
    cursor.begin_node("")?;
    cursor.prop_u32(address_cells, 2)?;
    cursor.prop_u32(size_cells, 2)?;
    cursor.prop(compatible, b"narf,acpi-uefi\0")?;
    cursor.begin_node("memory")?;
    cursor.prop(device_type, b"memory\0")?;
    // `reg`: one (address, size) pair of 2-cell values per range.
    let reg_len = ranges.len() * 16;
    cursor.prop_header(reg, reg_len)?;
    for &(start, end) in ranges {
        let size = end.checked_sub(start).ok_or(LoadError::Arithmetic)?;
        cursor.put_u64(start)?;
        cursor.put_u64(size)?;
    }
    cursor.end_node()?;
    cursor.begin_node("chosen")?;
    cursor.end_node()?;
    cursor.end_node()?;
    cursor.put_u32(FDT_END)?;
    // The strings block must start 4-byte aligned (the kernel
    // parser refuses a misaligned block); pad after `FDT_END`,
    // inside the struct block's stated size.
    while !cursor.pos.is_multiple_of(4) {
        cursor.put_bytes(&[0])?;
    }
    let struct_size = cursor.pos - STRUCT_OFFSET;
    let strings_offset = cursor.pos;
    for name in NAMES {
        cursor.put_bytes(name.as_bytes())?;
        cursor.put_bytes(&[0])?;
    }
    let totalsize = cursor.pos;
    if totalsize > MAX_DTB_SIZE {
        return Err(LoadError::InvalidDtb);
    }
    // Header and reserve-map terminator last, once every offset
    // is known. Version 17, last compatible version 16, boot CPU
    // 0 — the shape `narf_firmware_fdt::parse_header` accepts.
    let header: [(usize, u32); 10] = [
        (0, FDT_MAGIC),
        (4, totalsize as u32),
        (8, STRUCT_OFFSET as u32),
        (12, strings_offset as u32),
        (16, RESERVE_MAP_OFFSET as u32),
        (20, 17),
        (24, 16),
        (28, 0),
        (32, strings_size as u32),
        (36, struct_size as u32),
    ];
    for (offset, value) in header {
        cursor.buf[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
    }
    cursor.buf[RESERVE_MAP_OFFSET..STRUCT_OFFSET].fill(0);
    Ok(totalsize)
}

const FDT_BEGIN_NODE: u32 = 0x0000_0001;
const FDT_END_NODE: u32 = 0x0000_0002;
const FDT_PROP: u32 = 0x0000_0003;
const FDT_END: u32 = 0x0000_0009;

/// Big-endian append cursor over the synthesized-DTB buffer.
/// Every write is bounds-checked; overflow is
/// [`LoadError::InvalidDtb`], never a truncated blob.
struct DtbCursor<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl DtbCursor<'_> {
    fn put_bytes(&mut self, bytes: &[u8]) -> Result<(), LoadError> {
        let end = self
            .pos
            .checked_add(bytes.len())
            .ok_or(LoadError::Arithmetic)?;
        self.buf
            .get_mut(self.pos..end)
            .ok_or(LoadError::InvalidDtb)?
            .copy_from_slice(bytes);
        self.pos = end;
        Ok(())
    }

    fn put_u32(&mut self, value: u32) -> Result<(), LoadError> {
        self.put_bytes(&value.to_be_bytes())
    }

    fn put_u64(&mut self, value: u64) -> Result<(), LoadError> {
        self.put_bytes(&value.to_be_bytes())
    }

    /// A NUL-terminated name padded to the struct block's 4-byte
    /// alignment.
    fn put_name(&mut self, name: &str) -> Result<(), LoadError> {
        self.put_bytes(name.as_bytes())?;
        self.put_bytes(&[0])?;
        while !self.pos.is_multiple_of(4) {
            self.put_bytes(&[0])?;
        }
        Ok(())
    }

    fn begin_node(&mut self, name: &str) -> Result<(), LoadError> {
        self.put_u32(FDT_BEGIN_NODE)?;
        self.put_name(name)
    }

    fn end_node(&mut self) -> Result<(), LoadError> {
        self.put_u32(FDT_END_NODE)
    }

    fn prop_header(&mut self, name_offset: u32, value_len: usize) -> Result<(), LoadError> {
        self.put_u32(FDT_PROP)?;
        self.put_u32(u32::try_from(value_len).map_err(|_| LoadError::Arithmetic)?)?;
        self.put_u32(name_offset)
    }

    fn prop(&mut self, name_offset: u32, value: &[u8]) -> Result<(), LoadError> {
        self.prop_header(name_offset, value.len())?;
        self.put_bytes(value)?;
        while !self.pos.is_multiple_of(4) {
            self.put_bytes(&[0])?;
        }
        Ok(())
    }

    fn prop_u32(&mut self, name_offset: u32, value: u32) -> Result<(), LoadError> {
        self.prop(name_offset, &value.to_be_bytes())
    }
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
    claimed: &mut Claimed,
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
    if claimed.allocate(AllocateType::Address(home), pages).ok()? != home {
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

/// `TCR_EL1.TG0` value for the 4 KiB granule.
const TCR_TG0_4K: u64 = 0b00;
/// Identity-map coverage cap: 256 GiB of 2 MiB blocks needs 256 L2
/// table pages (1 MiB). The load span, loader, DTB, and final map
/// all sit far below this on any machine the kernel's direct-map
/// window supports; a span above it is refused, not truncated.
const IDENTITY_MAP_MAX_GIB: u64 = 256;
const BLOCK_SIZE: u64 = 2 * 1024 * 1024;
const GIB_SIZE: u64 = 1024 * 1024 * 1024;

/// First translation level for a `64 - T0SZ` bit virtual address at
/// 4 KiB granule.
const fn start_level(t0sz: u64) -> u32 {
    let va_bits = 64 - t0sz;
    if va_bits > 39 {
        0
    } else if va_bits > 30 {
        1
    } else if va_bits > 21 {
        2
    } else {
        3
    }
}

/// Table pages needed to identity-map `gib` GiB with 2 MiB blocks
/// under a root at `level0`: one root page, one L1 page when the
/// root is L0, and one L2 page per GiB.
const fn identity_table_pages(level0: u32, gib: u64) -> u64 {
    match level0 {
        0 => 2 + gib,
        1 => 1 + gib,
        _ => 1,
    }
}

/// A 2 MiB block descriptor: identity-mapped, access flag set,
/// inner-shareable. RAM blocks are normal write-back (MAIR index 0),
/// writable and executable at EL1 — the span contains kernel code
/// the entry fetch must reach and hole pages the fills must write,
/// whatever attributes firmware chose. Non-RAM blocks are device
/// nGnRnE (MAIR index 1), writable, execute-never, so early kernel
/// MMIO access under these tables cannot be cached or speculated.
const fn block_descriptor(phys: u64, ram: bool) -> u64 {
    let base = phys | (1 << 10) | (0b11 << 8) | 0b01;
    if ram {
        base
    } else {
        base | (1 << 2) | (1 << 53) | (1 << 54)
    }
}

/// Whether a snapshot-map entry is RAM the identity map should cover
/// as normal memory. Everything else (MMIO, reserved, unusable,
/// OEM/OS-loader ranges) maps as device.
fn is_ram_type(ty: MemoryType) -> bool {
    matches!(
        ty,
        MemoryType::CONVENTIONAL
            | MemoryType::LOADER_CODE
            | MemoryType::LOADER_DATA
            | MemoryType::BOOT_SERVICES_CODE
            | MemoryType::BOOT_SERVICES_DATA
            | MemoryType::RUNTIME_SERVICES_CODE
            | MemoryType::RUNTIME_SERVICES_DATA
            | MemoryType::ACPI_RECLAIM
            | MemoryType::ACPI_NON_VOLATILE
            | MemoryType::PERSISTENT_MEMORY
    )
}

/// Allocate `pages` LOADER_DATA pages outside `[page_start,
/// page_end)`. AnyPages normally lands high in RAM; if it lands in
/// the span's unclaimed .bss tail, keep that allocation and try
/// again rather than freeing it for the next attempt to return.
fn allocate_outside_span(
    claimed: &mut Claimed,
    pages: usize,
    page_start: u64,
    page_end: u64,
) -> Result<u64, LoadError> {
    for _ in 0..OUTSIDE_SPAN_TRIES {
        let base = claimed.allocate(AllocateType::AnyPages, pages)?;
        let end = base + pages as u64 * PAGE_SIZE;
        if end <= page_start || base >= page_end {
            return Ok(base);
        }
    }
    Err(LoadError::Allocation)
}

/// Build identity page tables covering the snapshot map plus the
/// load span, in freshly allocated pages outside the span, and
/// return the root table's physical address.
///
/// The firmware granule must be 4 KiB: the tables are built for the
/// firmware's `T0SZ` so installing them changes no translation
/// regime parameter except the table base, and a granule change
/// mid-switch would interpret the old tables at the wrong granule.
/// EDK2 AArch64 builds use 4 KiB; anything else is refused loudly
/// here rather than faulting silently after ExitBootServices.
fn build_identity_tables(
    claimed: &mut Claimed,
    map: &impl MemoryMap,
    page_start: u64,
    page_end: u64,
) -> Result<u64, LoadError> {
    let tcr = read_tcr_el1();
    if (tcr >> 14) & 0b11 != TCR_TG0_4K {
        return Err(LoadError::UnsupportedFirmware);
    }
    let level0 = start_level(tcr & 0x3f);
    if level0 > 2 {
        return Err(LoadError::UnsupportedFirmware);
    }
    let mut max_end = page_end;
    for descriptor in map.entries() {
        let end = descriptor
            .phys_start
            .saturating_add(descriptor.page_count.saturating_mul(PAGE_SIZE));
        max_end = max_end.max(end);
    }
    let gib = max_end.div_ceil(GIB_SIZE).max(1);
    if gib > IDENTITY_MAP_MAX_GIB || (level0 == 2 && gib > 1) {
        return Err(LoadError::UnsupportedFirmware);
    }
    let pages = usize::try_from(identity_table_pages(level0, gib))
        .map_err(|_| LoadError::Arithmetic)?;
    // The tables must survive the hole fills and .bss zeroing, so
    // they cannot sit inside the load span.
    let tables = allocate_outside_span(claimed, pages, page_start, page_end)?;
    // SAFETY: `tables` is a fresh LOADER_DATA allocation of `pages`
    // pages, exclusively owned, outside the load span.
    let entries = unsafe { slice::from_raw_parts_mut(tables as *mut u64, pages * 512) };
    entries.fill(0);
    // L2 tables sit after the root (and L1) pages; fill every block.
    let l2_offset = match level0 {
        0 => 2,
        1 => 1,
        _ => 0,
    };
    for gib_index in 0..gib {
        let l2 = &mut entries[(l2_offset + gib_index as usize) * 512..][..512];
        for (block_index, entry) in l2.iter_mut().enumerate() {
            let phys = gib_index * GIB_SIZE + block_index as u64 * BLOCK_SIZE;
            let ram = map.entries().any(|descriptor| {
                let end = descriptor
                    .phys_start
                    .saturating_add(descriptor.page_count.saturating_mul(PAGE_SIZE));
                is_ram_type(descriptor.ty)
                    && descriptor.phys_start < phys + BLOCK_SIZE
                    && phys < end
            }) || (phys < page_end && page_start < phys + BLOCK_SIZE);
            *entry = block_descriptor(phys, ram);
        }
    }
    if level0 == 2 {
        return Ok(tables);
    }
    // L1 entries point at the L2 tables.
    let l1_offset = if level0 == 0 { 1 } else { 0 };
    for gib_index in 0..gib {
        let l2_phys = tables + (l2_offset + gib_index as usize) as u64 * PAGE_SIZE;
        entries[l1_offset * 512 + gib_index as usize] = l2_phys | 0b11;
    }
    if level0 == 0 {
        entries[0] = (tables + PAGE_SIZE) | 0b11;
    }
    Ok(tables)
}

/// Install identity tables built by [`build_identity_tables`].
///
/// # Safety
/// Boot services must be exited and `root` must be the table base
/// `build_identity_tables` returned for this boot: identity-mapped
/// RAM covering the loader, its stack, the DTB, the final map, and
/// the load span, at the firmware's `T0SZ` and 4 KiB granule.
unsafe fn install_identity_tables(root: u64) {
    #[cfg(target_arch = "aarch64")]
    {
        // MAIR: index 0 normal write-back, index 1 device nGnRnE.
        // TCR: keep firmware T0SZ/TG0/IPS, set inner-shareable
        // write-back table walks, disable TTBR1 walks (the kernel
        // installs its own high-half tables; nothing post-EBS may
        // walk firmware's). SCTLR: clear WXN so the span's writable
        // blocks stay executable for the kernel entry.
        let tcr = (read_tcr_el1() & !(0b11 << 12 | 0b11 << 10 | 0b11 << 8))
            | (0b11 << 12)
            | (0b01 << 10)
            | (0b01 << 8)
            | (1 << 23);
        // SAFETY: system-register writes installing the validated
        // identity tables; barriers order the switch and the TLB
        // invalidate drops every firmware-table translation.
        // Secondary CPUs are parked by firmware and enter the
        // kernel via PSCI with the MMU off.
        unsafe {
            core::arch::asm!(
                "msr mair_el1, {mair}",
                "msr tcr_el1, {tcr}",
                "dsb ishst",
                "msr ttbr0_el1, {root}",
                "isb",
                "tlbi vmalle1is",
                "dsb ish",
                "isb",
                "msr sctlr_el1, {sctlr}",
                "isb",
                mair = in(reg) 0xffu64,
                tcr = in(reg) tcr,
                root = in(reg) root,
                // Read before the asm block: an `out(reg)` scratch
                // here may be allocated to x30 and clobber the
                // return address.
                sctlr = in(reg) read_sctlr_el1() & !(1u64 << 19),
                options(nostack)
            )
        };
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let _ = root;
    }
}

/// Clean `[start, end)` from the data cache to the point of
/// unification and invalidate the instruction cache.
///
/// # Safety
/// `[start, end)` must be readable memory the caller owns.
unsafe fn sync_span_caches(start: u64, end: u64) {
    #[cfg(target_arch = "aarch64")]
    {
        let ctr = read_ctr_el0();
        // DminLine: log2 of the D-cache line size in 4-byte words.
        let line = 4u64 << ((ctr >> 16) & 0xf);
        let mut va = start & !(line - 1);
        while va < end {
            // SAFETY: cache maintenance on owned RAM; `dc cvau`
            // cannot fault on a mapped address in the span.
            unsafe {
                core::arch::asm!("dc cvau, {va}", va = in(reg) va, options(nostack))
            };
            va += line;
        }
        // SAFETY: barriers and whole-I-cache invalidate; no memory
        // operands.
        unsafe {
            core::arch::asm!(
                "dsb ish",
                "ic iallu",
                "dsb ish",
                "isb",
                options(nostack)
            )
        };
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let _ = (start, end);
    }
}

#[cfg(target_arch = "aarch64")]
fn read_tcr_el1() -> u64 {
    let value: u64;
    // SAFETY: reading a system register; no memory operands.
    unsafe {
        core::arch::asm!("mrs {value}, tcr_el1", value = out(reg) value, options(nomem, nostack))
    };
    value
}

#[cfg(not(target_arch = "aarch64"))]
fn read_tcr_el1() -> u64 {
    // Host test build: report the supported 4 KiB granule, 39-bit VA.
    25
}

#[cfg(target_arch = "aarch64")]
fn read_sctlr_el1() -> u64 {
    let value: u64;
    // SAFETY: reading a system register; no memory operands.
    unsafe {
        core::arch::asm!("mrs {value}, sctlr_el1", value = out(reg) value, options(nomem, nostack))
    };
    value
}

#[cfg(target_arch = "aarch64")]
fn read_ctr_el0() -> u64 {
    let value: u64;
    // SAFETY: reading a system register; no memory operands.
    unsafe {
        core::arch::asm!("mrs {value}, ctr_el0", value = out(reg) value, options(nomem, nostack))
    };
    value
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

    fn segment(file_offset: u64, physical: u64, file_size: u64) -> LoadSegment {
        LoadSegment {
            file_offset,
            physical,
            file_size,
            memory_size: file_size,
            flags: 0,
        }
    }

    /// Load `file`, handed out `step` bytes a read, over a plan with a
    /// firmware hole, and return the bytes by address.
    fn load(
        file: &[u8],
        expected: &[u8; 64],
        used: &[(u64, &[u8])],
        step: usize,
    ) -> Result<std::collections::BTreeMap<u64, u8>, LoadError> {
        let segments = [segment(100, 0x1000, 9000), segment(9500, 0x8000, 300)];
        // The hole takes 0x1800..0x2000 of the first segment.
        let holes = [(0x1800, 0x2000)];
        let fills = [HoleFill {
            dest: 0x1800,
            staging: 0x10_0000,
            len: 0x800,
        }];
        let plan = LoadPlan {
            segments: &segments,
            holes: &holes,
            fills: &fills,
        };
        let mut memory = std::collections::BTreeMap::new();
        let mut at = 0usize;
        load_hashed(
            file.len() as u64,
            expected,
            used,
            |buffer| {
                let count = buffer.len().min(step).min(file.len() - at);
                buffer[..count].copy_from_slice(&file[at..at + count]);
                at += count;
                Ok(count)
            },
            |position, chunk| {
                plan.place(position, chunk, |address, bytes| {
                    for (i, &byte) in bytes.iter().enumerate() {
                        let old = memory.insert(address + i as u64, byte);
                        assert_eq!(old, None, "written twice");
                    }
                });
            },
        )?;
        Ok(memory)
    }

    fn digest_of(file: &[u8]) -> [u8; 64] {
        let mut digest = [0u8; 64];
        digest.copy_from_slice(&Blake2b512::digest(file));
        digest
    }

    #[test]
    fn loads_the_bytes_it_hashed_around_a_hole() {
        let file: Vec<u8> = (0..10_000u32).map(|i| (i * 7 % 251) as u8).collect();
        for step in [KERNEL_HASH_BUFFER_SIZE, 777] {
            let memory = load(&file, &digest_of(&file), &[(0, &file[..64])], step).unwrap();
            assert_eq!(memory.len(), 9300);
            for (&address, &byte) in &memory {
                let offset = match address {
                    0x10_0000.. => 100 + (address - 0x10_0000) + 0x800,
                    0x8000.. => 9500 + (address - 0x8000),
                    0x1800..0x2000 => panic!("a byte landed in the firmware's hole"),
                    _ => 100 + (address - 0x1000),
                };
                assert_eq!(byte, file[offset as usize]);
            }
        }
    }

    #[test]
    fn refuses_bytes_other_than_the_bound_kernels() {
        let file: Vec<u8> = (0..10_000u32).map(|i| (i * 7 % 251) as u8).collect();
        let digest = digest_of(&file);
        // In a header, in a segment, in its hole, in the second one, and in
        // the part no segment loads.
        for at in [3, 150, 100 + 0x900, 9600, 9999] {
            let mut other = file.clone();
            other[at] ^= 1;
            assert_eq!(
                load(&other, &digest, &[(0, &file[..64])], 4096).unwrap_err(),
                LoadError::KernelIntegrity
            );
        }
        // The headers the load was planned with were not this file's.
        let mut planned = file[64..176].to_vec();
        planned[111] ^= 1;
        assert_eq!(
            load(&file, &digest, &[(0, &file[..64]), (64, &planned[..])], 100).unwrap_err(),
            LoadError::KernelIntegrity
        );
        // The file ends early.
        assert_eq!(
            load_hashed(10, &digest, &[], |_| Ok(0), |_, _| {}).unwrap_err(),
            LoadError::FileSystem
        );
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

    #[test]
    fn dtb_source_prefers_firmware_dtb_and_synthesizes_for_acpi() {
        // DT firmware: the firmware tree wins, ACPI or not.
        assert_eq!(
            dtb_source(Some(0x47df_5000), false),
            Ok(DtbSource::Firmware(0x47df_5000))
        );
        assert_eq!(
            dtb_source(Some(0x47df_5000), true),
            Ok(DtbSource::Firmware(0x47df_5000))
        );
        // ACPI-only firmware (ArmVirtQemu with acpi=on forwards
        // no DTB): synthesize instead of dying with MissingDtb.
        assert_eq!(dtb_source(None, true), Ok(DtbSource::SynthesizeForAcpi));
        // Neither description: fail closed, as before.
        assert!(matches!(
            dtb_source(None, false),
            Err(LoadError::MissingDtb)
        ));
    }

    #[test]
    fn merge_usable_ranges_coalesces_across_types_and_splits_on_carveouts() {
        // Unsorted snapshot: conventional, boot-services and
        // loader ranges coalesce into one RAM range; the ACPI
        // reclaim and runtime ranges split it and are excluded.
        let entries = [
            conventional(0x4402_0000, 0x476f_2000),
            MapEntry {
                start: 0x476f_2000,
                end: 0x4771_3000,
                ty: MemoryType::BOOT_SERVICES_DATA,
            },
            conventional(0x4000_0000, 0x4400_0000),
            firmware_hole(0x4400_0000, 0x4402_0000),
            MapEntry {
                start: 0x4771_3000,
                end: 0x4780_0000,
                ty: MemoryType::ACPI_RECLAIM,
            },
            conventional(0x4780_0000, 0x5000_0000),
            MapEntry {
                start: 0x5000_0000,
                end: 0x5010_0000,
                ty: MemoryType::RUNTIME_SERVICES_DATA,
            },
            conventional(0x5010_0000, 0x6000_0000),
        ];
        let mut out = [(0u64, 0u64); MAX_SYNTH_MEMORY_RANGES];
        let count = merge_usable_ranges(entries.iter().copied(), &mut out);
        assert_eq!(
            &out[..count],
            [
                (0x4000_0000, 0x4771_3000),
                (0x4780_0000, 0x5000_0000),
                (0x5010_0000, 0x6000_0000),
            ]
            .as_slice()
        );
    }

    #[test]
    fn merge_usable_ranges_keeps_largest_when_fragmented() {
        // Twelve fragments separated by reserved holes: the
        // eight largest survive, in address order.
        let mut entries = [conventional(0, 0); 24];
        let mut addr = 0x4000_0000u64;
        for (i, pair) in entries.chunks_exact_mut(2).enumerate() {
            let size = (i as u64 + 1) * 0x10_0000;
            pair[0] = conventional(addr, addr + size);
            pair[1] = MapEntry {
                start: addr + size,
                end: addr + size + 0x1000,
                ty: MemoryType::RESERVED,
            };
            addr += size + 0x1000;
        }
        let mut out = [(0u64, 0u64); MAX_SYNTH_MEMORY_RANGES];
        let count = merge_usable_ranges(entries.iter().copied(), &mut out);
        assert_eq!(count, MAX_SYNTH_MEMORY_RANGES);
        // The four smallest (1-4 MiB) are dropped; sizes ascend
        // with address in this fixture.
        assert_eq!(out[0].1 - out[0].0, 5 * 0x10_0000);
        assert_eq!(out[7].1 - out[7].0, 12 * 0x10_0000);
        assert!(out.windows(2).all(|w| w[0].0 < w[1].0));
    }

    #[test]
    fn synthesized_dtb_parses_as_memory_and_chosen() {
        let ranges = [(0x4000_0000u64, 0x4771_3000u64), (0x4780_0000, 0x6000_0000)];
        let mut buf = [0u8; SYNTH_DTB_MAX_SIZE + DTB_SLACK];
        let size = synthesize_dtb(&ranges, &mut buf[..SYNTH_DTB_MAX_SIZE]).unwrap();
        assert_eq!(validate_dtb_header(&buf[..FDT_HEADER_SIZE]).unwrap(), size);
        // The kernel's own parser reads the ranges back out of
        // `/memory`, sees an empty reserve map, and — after the
        // loader's post-EBS writer runs — the EFI handoff in
        // `/chosen`.
        let mut memory = [narf_firmware_fdt::Reservation::default(); 4];
        let count = narf_firmware_fdt::copy_memory_ranges(&buf[..size], &mut memory);
        assert_eq!(count, 2);
        assert_eq!(memory[0].addr, 0x4000_0000);
        assert_eq!(memory[0].size, 0x4771_3000 - 0x4000_0000);
        assert_eq!(memory[1].addr, 0x4780_0000);
        assert_eq!(memory[1].size, 0x6000_0000 - 0x4780_0000);
        let mut reservations = [narf_firmware_fdt::Reservation::default(); 4];
        assert_eq!(
            narf_firmware_fdt::copy_reservations(&buf[..size], &mut reservations),
            Some(0)
        );
        use narf_firmware_fdt::writer::{insert_chosen_u32_prop, insert_chosen_u64_prop};
        insert_chosen_u64_prop(&mut buf, "linux,uefi-system-table", 0x47a0_0000).unwrap();
        insert_chosen_u64_prop(&mut buf, "linux,uefi-mmap-start", 0x4000_1000).unwrap();
        insert_chosen_u32_prop(&mut buf, "linux,uefi-mmap-size", 0x1000).unwrap();
        insert_chosen_u32_prop(&mut buf, "linux,uefi-mmap-desc-size", 48).unwrap();
        let new_size =
            insert_chosen_u32_prop(&mut buf, "linux,uefi-mmap-desc-ver", 1).unwrap() as usize;
        let params = narf_firmware_fdt::chosen_efi_params(&buf[..new_size]).unwrap();
        assert_eq!(params.system_table, 0x47a0_0000);
        assert_eq!(params.mmap_start, 0x4000_1000);
        assert_eq!(params.mmap_size, 0x1000);
        assert_eq!(params.desc_size, 48);
        assert_eq!(params.desc_ver, 1);
    }

    #[test]
    fn identity_table_shape_matches_t0sz() {
        // AAVMF: T0SZ=16 (48-bit VA) roots at L0; 39-bit roots at L1.
        assert_eq!(start_level(16), 0);
        assert_eq!(start_level(25), 1);
        assert_eq!(start_level(34), 2);
        assert_eq!(identity_table_pages(0, 1), 3);
        assert_eq!(identity_table_pages(1, 4), 5);
        assert_eq!(identity_table_pages(2, 1), 1);
    }

    #[test]
    fn block_descriptors_are_identity_rw() {
        // RAM block: AF, inner-shareable, AP=0 (RW EL1), AttrIndx 0,
        // no execute-never bits — hole fills write it and the kernel
        // entry fetches from it.
        let ram = block_descriptor(0x4760_0000, true);
        assert_eq!(ram & !0xfff, 0x4760_0000);
        assert_eq!(ram & 0b11, 0b01);
        assert_eq!(ram & (0b11 << 6), 0);
        assert_eq!(ram & ((1 << 53) | (1 << 54)), 0);
        // Device block: AttrIndx 1, PXN+UXN.
        let dev = block_descriptor(0x0900_0000, false);
        assert_eq!(dev & (0b111 << 2), 1 << 2);
        assert_eq!(dev & ((1 << 53) | (1 << 54)), (1 << 53) | (1 << 54));
    }
}
