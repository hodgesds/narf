// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux bzImage / `boot_params` (zero page) handoff — the kexec path
//! (issue #4008, slices 1+2).
//!
//! A Linux host loads NARF with `kexec -l` (or `kexec_file_load`);
//! purgatory enters the 64-bit entry at `code32_start + 0x200` in long
//! mode, identity-mapped, with `%rsi` = physical address of the zero
//! page. The entry shim in `frame/src/x86_64/boot.S`
//! (`bzimage_entry64`) drops back to the 32-bit `_start` with
//! `eax = BOOT_MAGIC`, `ebx = boot_params`, so the slide / relocation /
//! paging bring-up is the one the PVH and multiboot2 paths already
//! exercise, and `parse_raw` discriminates on the magic. This module is
//! the parser behind that magic, plus the setup-header builder the
//! image post-processor (slice 1b) will stamp into the bzImage file.
//!
//! The parser core ([`parse_zero_page`]) is a pure function over the
//! 4096-byte zero page: every read is a bounded, checked offset into
//! the slice, malformed input is a [`BootError`], and no field is
//! trusted before it is validated. `parse_raw` owns the unsafe part
//! (forming the slice from the physical pointer) and the carving of
//! the kernel / initrd / zero-page ranges out of usable RAM.
//!
//! # Cmdline namespace
//!
//! `kexec --append=` is transport only. The string that arrives in
//! `cmd_line_ptr` is stored verbatim (so `/proc/cmdline` echoes it for
//! userspace, exactly as on the other handoffs), but the kernel only
//! ever honors its own recognized parameter set
//! ([`RECOGNIZED_PARAMS`], the `args.rs` consumers). A Linux parameter
//! NARF does not implement (`console=`, `rootwait`, `iommu=`, …) is
//! classified [`ParamClass::Unknown`], counted in
//! [`unknown_cmdline_param_count`], and otherwise ignored — never
//! silently honored, and never an error: a cmdline written for Linux
//! must still boot. `systemd.*` and friends are
//! [`ParamClass::Userspace`]: not the kernel's to consume, read by
//! PID 1 from `/proc/cmdline`. Tokens after `--` are init argv.
//!
//! Mapping / divergence, the short version (full table in the PR and
//! on #4008):
//!
//! | append= token        | NARF behavior                                  |
//! |----------------------|------------------------------------------------|
//! | `init=/usr/lib/systemd/systemd` | honored, same meaning as Linux      |
//! | `root=…`             | honored by the root-mount plan                 |
//! | `quiet`/`debug`/`loglevel=` | honored (console threshold)             |
//! | `console=ttyS0`      | unknown: ignored; console is the UART default  |
//! | `rootwait`, `rw`/`ro`| unknown: ignored (root mount waits by design)  |
//! | `systemd.*`          | userspace: echoed in `/proc/cmdline` only      |
//! | anything else        | unknown: ignored + counted                     |

use core::sync::atomic::{AtomicU32, Ordering};

use narf_memory::PhysAddr;

use crate::info::{BootError, FramebufferInfo, MemRegion, MemRegionKind};

/// Magic the bzImage entry shim places in `eax` for `_start`, so
/// `RawBootInfo.magic` discriminates this handoff from multiboot2
/// (`0x36d76289`) and PVH (no register magic, payload probe). "NBZI".
/// The shim in `frame/src/x86_64/boot.S` hard-codes the same value;
/// the two must move together. It must fit in 32 bits: `_start`
/// stashes `eax`, zero-extended.
pub const BOOT_MAGIC: u64 = 0x4e42_5a49;

/// Size of `struct boot_params`. The zero page is one page by ABI.
pub const ZERO_PAGE_SIZE: usize = 4096;

/// Offset of `struct setup_header` inside the zero page (and inside
/// the bzImage file).
pub const SETUP_HEADER_OFFSET: usize = 0x1f1;

/// End of the setup header at protocol 2.12+ (`kernel_info_offset`
/// included). The builder writes exactly `[0x1f1, 0x26c)`.
pub const SETUP_HEADER_END: usize = 0x26c;

/// Oldest boot protocol whose fields this parser relies on
/// (`xloadflags` arrived in 2.12).
pub const PROTOCOL_MIN: u16 = 0x020c;

/// Protocol version the builder stamps. 2.12 is the floor above; we
/// claim no field newer than that.
pub const PROTOCOL_VERSION: u16 = 0x020c;

/// `xloadflags`: a 64-bit entry exists at `code32_start + 0x200`.
pub const XLF_KERNEL_64: u16 = 1 << 0;

/// `loadflags`: the protected-mode kernel is loaded high (above
/// 1 MiB), which `pref_address` = 256 MiB always is.
pub const LOADED_HIGH: u8 = 1 << 0;

/// `e820_table` capacity in the zero page (protocol ABI).
pub const E820_MAX_ENTRIES: usize = 128;

const HDRS_MAGIC: &[u8; 4] = b"HdrS";
const BOOT_FLAG: u16 = 0xaa55;

// Zero-page field offsets (Linux `struct boot_params`, boot protocol
// documentation). Named once here so the parser, the builder and the
// fixtures cannot drift apart.
mod off {
    pub const SCREEN_LFB_WIDTH: usize = 0x12;
    pub const SCREEN_LFB_HEIGHT: usize = 0x14;
    pub const SCREEN_LFB_DEPTH: usize = 0x16;
    pub const SCREEN_LFB_BASE: usize = 0x18;
    pub const SCREEN_LFB_LINELENGTH: usize = 0x24;
    pub const SCREEN_CAPABILITIES: usize = 0x36;
    pub const SCREEN_EXT_LFB_BASE: usize = 0x3a;
    pub const ACPI_RSDP_ADDR: usize = 0x70;
    pub const EXT_RAMDISK_IMAGE: usize = 0xc0;
    pub const EXT_RAMDISK_SIZE: usize = 0xc4;
    pub const EXT_CMD_LINE_PTR: usize = 0xc8;
    pub const E820_ENTRIES: usize = 0x1e8;
    pub const HDR_SETUP_SECTS: usize = 0x1f1;
    pub const HDR_SYSSIZE: usize = 0x1f4;
    pub const HDR_VID_MODE: usize = 0x1fa;
    pub const HDR_BOOT_FLAG: usize = 0x1fe;
    pub const HDR_JUMP: usize = 0x200;
    pub const HDR_MAGIC: usize = 0x202;
    pub const HDR_VERSION: usize = 0x206;
    pub const HDR_TYPE_OF_LOADER: usize = 0x210;
    pub const HDR_LOADFLAGS: usize = 0x211;
    pub const HDR_CODE32_START: usize = 0x214;
    pub const HDR_RAMDISK_IMAGE: usize = 0x218;
    pub const HDR_RAMDISK_SIZE: usize = 0x21c;
    pub const HDR_CMD_LINE_PTR: usize = 0x228;
    pub const HDR_INITRD_ADDR_MAX: usize = 0x22c;
    pub const HDR_KERNEL_ALIGNMENT: usize = 0x230;
    pub const HDR_RELOCATABLE: usize = 0x234;
    pub const HDR_MIN_ALIGNMENT: usize = 0x235;
    pub const HDR_XLOADFLAGS: usize = 0x236;
    pub const HDR_CMDLINE_SIZE: usize = 0x238;
    pub const HDR_PREF_ADDRESS: usize = 0x258;
    pub const HDR_INIT_SIZE: usize = 0x260;
    pub const E820_TABLE: usize = 0x2d0;
    pub const E820_ENTRY_SIZE: usize = 20;
}

/// `screen_info.capabilities`: `lfb_base` is the low half of a 64-bit
/// base whose high half is `ext_lfb_base`.
const VIDEO_CAPABILITY_64BIT_BASE: u32 = 1 << 1;

fn rd_u8(page: &[u8], at: usize) -> Result<u8, BootError> {
    page.get(at).copied().ok_or(BootError::MalformedBootInfo)
}

fn rd_u16(page: &[u8], at: usize) -> Result<u16, BootError> {
    let bytes = page.get(at..at + 2).ok_or(BootError::MalformedBootInfo)?;
    Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn rd_u32(page: &[u8], at: usize) -> Result<u32, BootError> {
    let bytes = page.get(at..at + 4).ok_or(BootError::MalformedBootInfo)?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn rd_u64(page: &[u8], at: usize) -> Result<u64, BootError> {
    let bytes = page.get(at..at + 8).ok_or(BootError::MalformedBootInfo)?;
    let mut buf = [0u8; 8];
    buf.copy_from_slice(bytes);
    Ok(u64::from_le_bytes(buf))
}

/// The setup-header fields the parser and the builder both care about.
/// In the zero page this is the loader's copy of the file header, with
/// `code32_start` / `ramdisk_*` / `cmd_line_ptr` filled in by the
/// loader; in the file it is what [`write_setup_header`] stamps.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SetupHeader {
    pub setup_sects: u8,
    pub syssize: u32,
    pub version: u16,
    pub loadflags: u8,
    pub code32_start: u32,
    pub ramdisk_image: u32,
    pub ramdisk_size: u32,
    pub cmd_line_ptr: u32,
    pub initrd_addr_max: u32,
    pub kernel_alignment: u32,
    pub relocatable: bool,
    pub min_alignment: u8,
    pub xloadflags: u16,
    pub cmdline_size: u32,
    pub pref_address: u64,
    pub init_size: u32,
}

/// Read and validate the setup header at [`SETUP_HEADER_OFFSET`] in
/// `page` (a zero page or the head of a bzImage file — the header
/// sits at the same offset in both).
///
/// Validation is the honesty contract of the handoff: `HdrS` magic,
/// the `0xAA55` boot flag, protocol ≥ 2.12 within major version 2,
/// and `XLF_KERNEL_64` set (we were entered through the 64-bit entry;
/// a header that does not claim one is not describing this image).
pub fn read_setup_header(page: &[u8]) -> Result<SetupHeader, BootError> {
    let magic = page
        .get(off::HDR_MAGIC..off::HDR_MAGIC + 4)
        .ok_or(BootError::MalformedBootInfo)?;
    if magic != HDRS_MAGIC {
        return Err(BootError::BadMagic);
    }
    if rd_u16(page, off::HDR_BOOT_FLAG)? != BOOT_FLAG {
        return Err(BootError::BadMagic);
    }
    let version = rd_u16(page, off::HDR_VERSION)?;
    if !(PROTOCOL_MIN..0x0300).contains(&version) {
        return Err(BootError::MalformedBootInfo);
    }
    let xloadflags = rd_u16(page, off::HDR_XLOADFLAGS)?;
    if xloadflags & XLF_KERNEL_64 == 0 {
        return Err(BootError::MalformedBootInfo);
    }
    Ok(SetupHeader {
        setup_sects: rd_u8(page, off::HDR_SETUP_SECTS)?,
        syssize: rd_u32(page, off::HDR_SYSSIZE)?,
        version,
        loadflags: rd_u8(page, off::HDR_LOADFLAGS)?,
        code32_start: rd_u32(page, off::HDR_CODE32_START)?,
        ramdisk_image: rd_u32(page, off::HDR_RAMDISK_IMAGE)?,
        ramdisk_size: rd_u32(page, off::HDR_RAMDISK_SIZE)?,
        cmd_line_ptr: rd_u32(page, off::HDR_CMD_LINE_PTR)?,
        initrd_addr_max: rd_u32(page, off::HDR_INITRD_ADDR_MAX)?,
        kernel_alignment: rd_u32(page, off::HDR_KERNEL_ALIGNMENT)?,
        relocatable: rd_u8(page, off::HDR_RELOCATABLE)? != 0,
        min_alignment: rd_u8(page, off::HDR_MIN_ALIGNMENT)?,
        xloadflags,
        cmdline_size: rd_u32(page, off::HDR_CMDLINE_SIZE)?,
        pref_address: rd_u64(page, off::HDR_PREF_ADDRESS)?,
        init_size: rd_u32(page, off::HDR_INIT_SIZE)?,
    })
}

/// Inputs the image post-processor (slice 1b) measures from the linked
/// kernel ELF and hands to [`write_setup_header`]. Everything the
/// header claims is derived from these; nothing is invented here.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SetupParams {
    /// Setup area size in 512-byte sectors, minus the boot sector:
    /// the protected-mode payload starts at `(setup_sects + 1) * 512`
    /// in the file. Must be nonzero — 0 means "4" to legacy loaders,
    /// which is exactly the ambiguity an honest header avoids.
    pub setup_sects: u8,
    /// Protected-mode payload size in 16-byte paragraphs (`syssize`).
    pub syssize_paragraphs: u32,
    /// Where the payload is loaded: the kernel link load base. With
    /// `relocatable_kernel = 0` (see below) this is also
    /// `pref_address`.
    pub code32_start: u32,
    /// Alignment the image placement must satisfy. NARF's stub
    /// requires the 2 MiB grid, so this is 2 MiB in practice.
    pub kernel_alignment: u32,
    /// Linear memory the kernel needs from `code32_start` while
    /// initializing: image span including `.bss`, from the ELF.
    pub init_size: u32,
    /// Longest cmdline the kernel buffer accepts (2048 today).
    pub cmdline_size: u32,
    /// Highest address the initrd may occupy. The initramfs staging
    /// copy reads it through the direct map, so the 32-bit field's
    /// ceiling is the honest bound to advertise.
    pub initrd_addr_max: u32,
}

/// Stamp a setup header into `image[0x1f1..0x26c]`, where `image` is
/// the head of the bzImage file (at least [`SETUP_HEADER_END`] bytes;
/// bytes outside the header are left alone).
///
/// Honesty notes, because kexec-tools and `kexec_file_load` act on
/// these fields:
///
/// - `relocatable_kernel = 0`. The 32-bit stub runs the image at its
///   link address or a 2 MiB multiple above it, never below, so "load
///   anywhere aligned" would be a lie a loader could act on fatally.
///   Runtime start is therefore `pref_address` by the protocol's own
///   algorithm. Teaching the stub negative deltas is a later slice;
///   only then does this byte become 1.
/// - `xloadflags = XLF_KERNEL_64` only. No EFI handover, no
///   above-4 GiB load, no 5-level paging claim: none is implemented
///   on this path, so none is advertised.
/// - `loadflags = LOADED_HIGH` only. No `KASLR_FLAG` (loader-side
///   placement randomization is not accepted; the stub's own slide
///   still applies), no `CAN_USE_HEAP` (there is no real-mode setup
///   code to use a heap — BIOS boot of the bzImage is not supported,
///   the header exists for kexec loaders to parse).
/// - `min_alignment = 21` (2 MiB, as a power of two): the grid the
///   stub's delta arithmetic requires.
pub fn write_setup_header(image: &mut [u8], params: &SetupParams) -> Result<(), BootError> {
    if image.len() < SETUP_HEADER_END || params.setup_sects == 0 {
        return Err(BootError::MalformedBootInfo);
    }
    if params.kernel_alignment == 0 || !params.kernel_alignment.is_power_of_two() {
        return Err(BootError::MalformedBootInfo);
    }
    if params.init_size == 0 || params.syssize_paragraphs == 0 {
        return Err(BootError::MalformedBootInfo);
    }
    let mut put = |at: usize, bytes: &[u8]| {
        image[at..at + bytes.len()].copy_from_slice(bytes);
    };
    put(off::HDR_SETUP_SECTS, &[params.setup_sects]);
    put(off::HDR_SYSSIZE, &params.syssize_paragraphs.to_le_bytes());
    // vid_mode 0xFFFF = normal VGA; the kexec path never runs setup
    // code that would act on it, but 0 would claim a mode we did not
    // pick.
    put(off::HDR_VID_MODE, &0xffffu16.to_le_bytes());
    put(off::HDR_BOOT_FLAG, &BOOT_FLAG.to_le_bytes());
    // jump: EB rel8 over the rest of the header, as Linux's header.S
    // emits. There is no setup code behind it (see above); the field
    // exists so header parsers that sanity-check it see a sane value.
    let jump = u8::try_from(SETUP_HEADER_END - (off::HDR_JUMP + 2))
        .map_err(|_| BootError::MalformedBootInfo)?;
    put(off::HDR_JUMP, &[0xeb, jump]);
    put(off::HDR_MAGIC, HDRS_MAGIC);
    put(off::HDR_VERSION, &PROTOCOL_VERSION.to_le_bytes());
    // type_of_loader is the loader's to fill in the zero page; in the
    // file it stays 0.
    put(off::HDR_TYPE_OF_LOADER, &[0]);
    put(off::HDR_LOADFLAGS, &[LOADED_HIGH]);
    put(off::HDR_CODE32_START, &params.code32_start.to_le_bytes());
    // ramdisk_image/size and cmd_line_ptr are loader-filled in the
    // zero page; zero in the file.
    put(off::HDR_RAMDISK_IMAGE, &0u32.to_le_bytes());
    put(off::HDR_RAMDISK_SIZE, &0u32.to_le_bytes());
    put(off::HDR_CMD_LINE_PTR, &0u32.to_le_bytes());
    put(
        off::HDR_INITRD_ADDR_MAX,
        &params.initrd_addr_max.to_le_bytes(),
    );
    put(
        off::HDR_KERNEL_ALIGNMENT,
        &params.kernel_alignment.to_le_bytes(),
    );
    put(off::HDR_RELOCATABLE, &[0]);
    put(off::HDR_MIN_ALIGNMENT, &[21]);
    put(off::HDR_XLOADFLAGS, &XLF_KERNEL_64.to_le_bytes());
    put(off::HDR_CMDLINE_SIZE, &params.cmdline_size.to_le_bytes());
    put(
        off::HDR_PREF_ADDRESS,
        &u64::from(params.code32_start).to_le_bytes(),
    );
    put(off::HDR_INIT_SIZE, &params.init_size.to_le_bytes());
    Ok(())
}

/// Everything `parse_raw` needs from the zero page besides the memory
/// map itself.
#[derive(Copy, Clone, Debug)]
pub struct ParsedBootParams {
    pub setup: SetupHeader,
    /// `acpi_rsdp_addr`, when nonzero and 16-byte aligned. `None`
    /// leaves the ACPI layer's EBDA scan as the fallback, as on PVH.
    pub rsdp: Option<u64>,
    /// Physical address of the NUL-terminated cmdline, 0 when the
    /// loader passed none. The caller bounds the scan.
    pub cmdline_ptr: u64,
    /// Initrd `(start, size)` from `ramdisk_image`/`ramdisk_size`
    /// (with the `ext_*` high halves), when a size was given.
    pub initramfs: Option<(u64, u64)>,
    /// `screen_info` linear framebuffer, when the loader described
    /// one. Text-mode / headless kexec legitimately has none.
    pub framebuffer: Option<FramebufferInfo>,
    /// `[code32_start, code32_start + init_size)`: the loaded kernel
    /// image span the caller carves out of usable RAM. `None` when
    /// the header does not describe one (the frame allocator still
    /// reserves the image bounds it derives from the slide/delta).
    pub kernel_range: Option<(u64, u64)>,
}

fn e820_kind(ty: u32) -> MemRegionKind {
    match ty {
        1 => MemRegionKind::Usable,
        3 => MemRegionKind::AcpiReclaimable,
        4 => MemRegionKind::AcpiNvs,
        // 2 reserved, 5 unusable, 6 disabled, 7 persistent memory,
        // 12 legacy PRAM, anything unknown: not RAM we may donate.
        _ => MemRegionKind::Reserved,
    }
}

/// Parse a zero page into `out` / `out_types` (the raw e820 type per
/// region, for `/sys/firmware/memmap`), returning the region count
/// and the rest of the handoff.
///
/// The e820 table is normalized the way Linux's sanitizer leaves it:
/// zero-size entries dropped, adjacent contiguous entries of the same
/// type coalesced (a kexec e820 from a big machine can carry more
/// than the 64 regions the other handoffs keep; coalescing is what
/// makes the common case fit, and overflow is still an honest
/// [`BootError::MemoryMapTooLarge`], never a truncation). Overlaps
/// and wrapping ranges are *not* repaired here — the caller's
/// `validate_memory_map` rejects them, same as every other handoff.
pub fn parse_zero_page(
    page: &[u8],
    out: &mut [MemRegion],
    out_types: &mut [u32],
) -> Result<(usize, ParsedBootParams), BootError> {
    if page.len() < ZERO_PAGE_SIZE {
        return Err(BootError::MalformedBootInfo);
    }
    let setup = read_setup_header(page)?;

    let entries = usize::from(rd_u8(page, off::E820_ENTRIES)?);
    if entries == 0 || entries > E820_MAX_ENTRIES {
        return Err(BootError::MalformedBootInfo);
    }
    let mut count = 0usize;
    for i in 0..entries {
        let at = off::E820_TABLE + i * off::E820_ENTRY_SIZE;
        let addr = rd_u64(page, at)?;
        let size = rd_u64(page, at + 8)?;
        let ty = rd_u32(page, at + 16)?;
        if size == 0 {
            continue;
        }
        addr.checked_add(size).ok_or(BootError::AddressOverflow)?;
        let kind = e820_kind(ty);
        // Coalesce with the previous region when contiguous and the
        // same raw type: one region, one type, no information lost.
        if count > 0 {
            let prev = &mut out[count - 1];
            if out_types[count - 1] == ty
                && prev.kind == kind
                && prev.start.raw().checked_add(prev.len) == Some(addr)
            {
                prev.len = prev
                    .len
                    .checked_add(size)
                    .ok_or(BootError::AddressOverflow)?;
                continue;
            }
        }
        if count >= out.len() || count >= out_types.len() {
            return Err(BootError::MemoryMapTooLarge);
        }
        out[count] = MemRegion {
            start: PhysAddr::new(addr),
            len: size,
            kind,
        };
        out_types[count] = ty;
        count += 1;
    }
    if count == 0 {
        return Err(BootError::NoUsableRam);
    }

    let rsdp_raw = rd_u64(page, off::ACPI_RSDP_ADDR)?;
    let rsdp = (rsdp_raw != 0 && rsdp_raw % 16 == 0).then_some(rsdp_raw);

    let cmdline_ptr =
        u64::from(setup.cmd_line_ptr) | (u64::from(rd_u32(page, off::EXT_CMD_LINE_PTR)?) << 32);

    let ramdisk_image =
        u64::from(setup.ramdisk_image) | (u64::from(rd_u32(page, off::EXT_RAMDISK_IMAGE)?) << 32);
    let ramdisk_size =
        u64::from(setup.ramdisk_size) | (u64::from(rd_u32(page, off::EXT_RAMDISK_SIZE)?) << 32);
    let initramfs = if ramdisk_size == 0 {
        None
    } else {
        if ramdisk_image == 0 {
            return Err(BootError::MalformedBootInfo);
        }
        ramdisk_image
            .checked_add(ramdisk_size)
            .ok_or(BootError::AddressOverflow)?;
        Some((ramdisk_image, ramdisk_size))
    };

    let kernel_range = if setup.code32_start == 0 || setup.init_size == 0 {
        None
    } else {
        let lo = u64::from(setup.code32_start);
        let hi = lo
            .checked_add(u64::from(setup.init_size))
            .ok_or(BootError::AddressOverflow)?;
        Some((lo, hi))
    };

    let framebuffer = parse_screen_info(page)?;

    Ok((
        count,
        ParsedBootParams {
            setup,
            rsdp,
            cmdline_ptr,
            initramfs,
            framebuffer,
            kernel_range,
        },
    ))
}

/// `screen_info` → [`FramebufferInfo`], or `None` when the loader
/// left text mode / no linear framebuffer described. A half-described
/// framebuffer is `None`, not an error: the serial console path is
/// the fallback every other handoff already has.
fn parse_screen_info(page: &[u8]) -> Result<Option<FramebufferInfo>, BootError> {
    let width = u32::from(rd_u16(page, off::SCREEN_LFB_WIDTH)?);
    let height = u32::from(rd_u16(page, off::SCREEN_LFB_HEIGHT)?);
    let depth = rd_u16(page, off::SCREEN_LFB_DEPTH)?;
    let pitch = u32::from(rd_u16(page, off::SCREEN_LFB_LINELENGTH)?);
    let mut base = u64::from(rd_u32(page, off::SCREEN_LFB_BASE)?);
    if rd_u32(page, off::SCREEN_CAPABILITIES)? & VIDEO_CAPABILITY_64BIT_BASE != 0 {
        base |= u64::from(rd_u32(page, off::SCREEN_EXT_LFB_BASE)?) << 32;
    }
    if width == 0 || height == 0 || pitch == 0 || base == 0 || depth == 0 || depth > 32 {
        return Ok(None);
    }
    Ok(Some(FramebufferInfo {
        addr: PhysAddr::new(base),
        width,
        height,
        pitch,
        bpp: depth as u8,
    }))
}

/// How one cmdline token relates to NARF's parameter namespace. See
/// the module docs: `append=` is transport, only
/// [`ParamClass::Recognized`] tokens are ever honored.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ParamClass {
    /// A parameter NARF implements (`args.rs` consumers).
    Recognized,
    /// For userspace (`systemd.*`): echoed in `/proc/cmdline`, never
    /// consumed by the kernel.
    Userspace,
    /// A Linux parameter NARF does not implement: ignored and
    /// counted, never silently honored, never fatal.
    Unknown,
    /// After `--`: init argv, verbatim.
    InitArgv,
}

/// The kernel-recognized parameter keys. This is the classification
/// mirror of the `args.rs` consumers (and the list in `lib.rs` module
/// docs); a key that gains a consumer gains an entry here, or it
/// keeps classifying as unknown — which is the safe direction.
pub const RECOGNIZED_PARAMS: &[&str] = &[
    "safe_mode",
    "stop_at",
    "nosmp",
    "root",
    "init",
    "no_redis",
    "hugepages_2m",
    "hugepages_1g",
    "mt_echo_threads",
    "rcu_stall_panic",
    "mitigations",
    "spec_store_bypass_disable",
    "nospec_store_bypass_disable",
    "quiet",
    "debug",
    "loglevel",
    "trace_comm",
    "test_subsystem",
    "test_subsystem_exclude",
    "bpf_bench",
    "bpf_bench_n",
    "bpf_fuzz_n",
    "bpf_fuzz_seed",
    "bpf_fuzz_trace",
];

/// Classify every token of `cmdline`, in order.
pub fn classify_cmdline(cmdline: &str) -> impl Iterator<Item = (&str, ParamClass)> {
    let mut after_separator = false;
    cmdline.split_ascii_whitespace().filter_map(move |token| {
        if after_separator {
            return Some((token, ParamClass::InitArgv));
        }
        if token == "--" {
            after_separator = true;
            return None;
        }
        let key = token.split_once('=').map_or(token, |(k, _)| k);
        let class = if RECOGNIZED_PARAMS.contains(&key)
            || key.strip_suffix(".dyndbg").is_some_and(|m| !m.is_empty())
        {
            ParamClass::Recognized
        } else if key.starts_with("systemd.") {
            ParamClass::Userspace
        } else {
            ParamClass::Unknown
        };
        Some((token, class))
    })
}

static UNKNOWN_CMDLINE_PARAMS: AtomicU32 = AtomicU32::new(0);

/// Record the unknown-parameter count of the live cmdline. Called
/// once by `parse_raw` on the bzImage path.
pub fn record_cmdline_classification(cmdline: &str) {
    let unknown = classify_cmdline(cmdline)
        .filter(|(_, class)| *class == ParamClass::Unknown)
        .count();
    UNKNOWN_CMDLINE_PARAMS.store(unknown as u32, Ordering::Release);
}

/// How many tokens of the live cmdline were Linux parameters NARF
/// does not implement and therefore ignored. Zero on non-bzImage
/// boots (classification is a kexec-namespace concern) and before
/// `parse_raw`. Exposed so the boot log can say what was dropped
/// instead of the drop being silent.
#[must_use]
pub fn unknown_cmdline_param_count() -> u32 {
    UNKNOWN_CMDLINE_PARAMS.load(Ordering::Acquire)
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use crate::info::validate_memory_map;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn put_u8(page: &mut [u8], at: usize, v: u8) {
        page[at] = v;
    }
    fn put_u16(page: &mut [u8], at: usize, v: u16) {
        page[at..at + 2].copy_from_slice(&v.to_le_bytes());
    }
    fn put_u32(page: &mut [u8], at: usize, v: u32) {
        page[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn put_u64(page: &mut [u8], at: usize, v: u64) {
        page[at..at + 8].copy_from_slice(&v.to_le_bytes());
    }

    fn e820(page: &mut [u8], i: usize, addr: u64, size: u64, ty: u32) {
        let at = off::E820_TABLE + i * off::E820_ENTRY_SIZE;
        put_u64(page, at, addr);
        put_u64(page, at + 8, size);
        put_u32(page, at + 16, ty);
    }

    /// A synthetic zero page as kexec would build it: header stamped
    /// by the builder, loader fields filled, three e820 entries.
    fn zero_page() -> [u8; ZERO_PAGE_SIZE] {
        let mut page = [0u8; ZERO_PAGE_SIZE];
        let params = SetupParams {
            setup_sects: 4,
            syssize_paragraphs: 0x50_0000,
            code32_start: 0x1000_0000,
            kernel_alignment: 0x20_0000,
            init_size: 0x600_0000,
            cmdline_size: 2048,
            initrd_addr_max: 0x7fff_ffff,
        };
        if write_setup_header(&mut page, &params).is_err() {
            // Fixture construction failure surfaces as a parse failure
            // in every test that uses the page.
            return page;
        }
        // Loader-filled fields.
        put_u32(&mut page, off::HDR_RAMDISK_IMAGE, 0x2000_0000);
        put_u32(&mut page, off::HDR_RAMDISK_SIZE, 0x40_0000);
        put_u32(&mut page, off::HDR_CMD_LINE_PTR, 0x8000);
        put_u64(&mut page, off::ACPI_RSDP_ADDR, 0x7f000);
        // screen_info: 1024x768x32, pitch 4096, base above 4 GiB via
        // the 64-bit capability.
        put_u16(&mut page, off::SCREEN_LFB_WIDTH, 1024);
        put_u16(&mut page, off::SCREEN_LFB_HEIGHT, 768);
        put_u16(&mut page, off::SCREEN_LFB_DEPTH, 32);
        put_u32(&mut page, off::SCREEN_LFB_BASE, 0x8000_0000);
        put_u16(&mut page, off::SCREEN_LFB_LINELENGTH, 4096);
        put_u32(
            &mut page,
            off::SCREEN_CAPABILITIES,
            VIDEO_CAPABILITY_64BIT_BASE,
        );
        put_u32(&mut page, off::SCREEN_EXT_LFB_BASE, 1);
        put_u8(&mut page, off::E820_ENTRIES, 3);
        e820(&mut page, 0, 0, 0x9_fc00, 1);
        e820(&mut page, 1, 0x10_0000, 0x7ff0_0000, 1);
        e820(&mut page, 2, 0x8000_0000, 0x10_0000, 2);
        page
    }

    fn blank_map() -> ([MemRegion; 8], [u32; 8]) {
        (
            [MemRegion {
                start: PhysAddr::new(0),
                len: 0,
                kind: MemRegionKind::Reserved,
            }; 8],
            [0; 8],
        )
    }

    fn smoke_setup_header_byte_layout() -> TestResult {
        let page = zero_page();
        // Byte-level pins at the protocol offsets.
        if &page[0x202..0x206] != b"HdrS" {
            return TestResult::Fail("HdrS not at 0x202");
        }
        if page[0x1f1] != 4 || page[0x200] != 0xeb {
            return TestResult::Fail("setup_sects/jump wrong");
        }
        if rd_u16(&page, 0x1fe) != Ok(0xaa55) {
            return TestResult::Fail("boot_flag not 0xAA55 at 0x1fe");
        }
        if rd_u16(&page, 0x206) != Ok(PROTOCOL_VERSION) {
            return TestResult::Fail("protocol version not 2.12 at 0x206");
        }
        if rd_u32(&page, 0x230) != Ok(0x20_0000) {
            return TestResult::Fail("kernel_alignment not 2 MiB at 0x230");
        }
        if page[0x234] != 0 {
            return TestResult::Fail("relocatable must be honestly 0");
        }
        if page[0x235] != 21 {
            return TestResult::Fail("min_alignment not 21 at 0x235");
        }
        if rd_u16(&page, 0x236) != Ok(XLF_KERNEL_64) {
            return TestResult::Fail("xloadflags not XLF_KERNEL_64 only");
        }
        if rd_u64(&page, 0x258) != Ok(0x1000_0000) {
            return TestResult::Fail("pref_address not the load base");
        }
        if rd_u32(&page, 0x260) != Ok(0x600_0000) {
            return TestResult::Fail("init_size wrong at 0x260");
        }
        // And the reader round-trips what the builder wrote.
        let Ok(hdr) = read_setup_header(&page) else {
            return TestResult::Fail("builder output rejected by reader");
        };
        if hdr.code32_start != 0x1000_0000 || hdr.relocatable || hdr.setup_sects != 4 {
            return TestResult::Fail("header round-trip mismatch");
        }
        TestResult::Pass
    }
    kernel_test_in!("boot/bzimage", smoke_setup_header_byte_layout);

    fn smoke_parse_valid_zero_page() -> TestResult {
        let page = zero_page();
        let (mut out, mut types) = blank_map();
        let Ok((count, parsed)) = parse_zero_page(&page, &mut out, &mut types) else {
            return TestResult::Fail("valid zero page rejected");
        };
        if count != 3 || validate_memory_map(&out[..count]).is_err() {
            return TestResult::Fail("e820 map wrong or invalid");
        }
        if out[1].kind != MemRegionKind::Usable || types[2] != 2 {
            return TestResult::Fail("e820 kinds/types wrong");
        }
        if parsed.rsdp != Some(0x7f000) || parsed.cmdline_ptr != 0x8000 {
            return TestResult::Fail("rsdp/cmdline_ptr wrong");
        }
        if parsed.initramfs != Some((0x2000_0000, 0x40_0000)) {
            return TestResult::Fail("initramfs range wrong");
        }
        if parsed.kernel_range != Some((0x1000_0000, 0x1600_0000)) {
            return TestResult::Fail("kernel range wrong");
        }
        let Some(fb) = parsed.framebuffer else {
            return TestResult::Fail("framebuffer dropped");
        };
        if fb.addr.raw() != 0x1_8000_0000 || fb.width != 1024 || fb.bpp != 32 || fb.pitch != 4096 {
            return TestResult::Fail("framebuffer fields wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("boot/bzimage", smoke_parse_valid_zero_page);

    fn smoke_rejects_malformed_zero_pages() -> TestResult {
        let (mut out, mut types) = blank_map();

        let mut page = zero_page();
        page[0x202] = b'X';
        if parse_zero_page(&page, &mut out, &mut types).err() != Some(BootError::BadMagic) {
            return TestResult::Fail("bad HdrS accepted");
        }

        let mut page = zero_page();
        put_u16(&mut page, off::HDR_VERSION, 0x020a);
        if parse_zero_page(&page, &mut out, &mut types).is_ok() {
            return TestResult::Fail("protocol 2.10 accepted");
        }

        let mut page = zero_page();
        put_u16(&mut page, off::HDR_XLOADFLAGS, 0);
        if parse_zero_page(&page, &mut out, &mut types).is_ok() {
            return TestResult::Fail("missing XLF_KERNEL_64 accepted");
        }

        let mut page = zero_page();
        put_u8(&mut page, off::E820_ENTRIES, 0);
        if parse_zero_page(&page, &mut out, &mut types).is_ok() {
            return TestResult::Fail("empty e820 accepted");
        }

        let page = zero_page();
        if parse_zero_page(&page[..2048], &mut out, &mut types).is_ok() {
            return TestResult::Fail("short zero page accepted");
        }

        // Ramdisk size without an image is malformed, not "no initrd".
        let mut page = zero_page();
        put_u32(&mut page, off::HDR_RAMDISK_IMAGE, 0);
        if parse_zero_page(&page, &mut out, &mut types).is_ok() {
            return TestResult::Fail("ramdisk size without image accepted");
        }
        TestResult::Pass
    }
    kernel_test_in!("boot/bzimage", smoke_rejects_malformed_zero_pages);

    fn smoke_e820_overlap_overflow_and_coalescing() -> TestResult {
        let (mut out, mut types) = blank_map();

        // Overlapping entries parse but fail the shared validation.
        let mut page = zero_page();
        e820(&mut page, 2, 0x20_0000, 0x10_0000, 2);
        let Ok((count, _)) = parse_zero_page(&page, &mut out, &mut types) else {
            return TestResult::Fail("overlap fixture did not parse");
        };
        if validate_memory_map(&out[..count]) != Err(BootError::OverlappingRegions) {
            return TestResult::Fail("overlapping e820 accepted");
        }

        // A wrapping entry is an overflow, caught in the parser.
        let mut page = zero_page();
        e820(&mut page, 1, u64::MAX - 0xfff, 0x2000, 1);
        if parse_zero_page(&page, &mut out, &mut types).err() != Some(BootError::AddressOverflow) {
            return TestResult::Fail("wrapping e820 accepted");
        }

        // Adjacent same-type entries coalesce; zero-size entries drop.
        let mut page = zero_page();
        put_u8(&mut page, off::E820_ENTRIES, 4);
        e820(&mut page, 0, 0, 0x10_0000, 1);
        e820(&mut page, 1, 0x10_0000, 0x10_0000, 1);
        e820(&mut page, 2, 0x20_0000, 0, 1);
        e820(&mut page, 3, 0x20_0000, 0x10_0000, 2);
        let Ok((count, _)) = parse_zero_page(&page, &mut out, &mut types) else {
            return TestResult::Fail("coalescing fixture did not parse");
        };
        if count != 2 || out[0].len != 0x20_0000 || out[1].kind != MemRegionKind::Reserved {
            return TestResult::Fail("e820 coalescing wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("boot/bzimage", smoke_e820_overlap_overflow_and_coalescing);

    fn smoke_cmdline_namespace_classification() -> TestResult {
        let line = "init=/usr/lib/systemd/systemd root=PARTLABEL=NARF_ROOT quiet \
                    console=ttyS0 rootwait iommu=pt systemd.unit=multi-user.target \
                    nosmp module.dyndbg=+p -- --verbose";
        let classes: [(ParamClass, usize); 4] = [
            (ParamClass::Recognized, 5),
            (ParamClass::Userspace, 1),
            (ParamClass::Unknown, 3),
            (ParamClass::InitArgv, 1),
        ];
        for (want_class, want_count) in classes {
            let got = classify_cmdline(line)
                .filter(|(_, class)| *class == want_class)
                .count();
            if got != want_count {
                return TestResult::Fail("cmdline classification count wrong");
            }
        }
        // The unknown ones are exactly the Linux params NARF does not
        // implement — ignored, never honored.
        let mut unknown = classify_cmdline(line)
            .filter(|(_, class)| *class == ParamClass::Unknown)
            .map(|(token, _)| token);
        if unknown.next() != Some("console=ttyS0")
            || unknown.next() != Some("rootwait")
            || unknown.next() != Some("iommu=pt")
            || unknown.next().is_some()
        {
            return TestResult::Fail("unknown-param set wrong");
        }
        record_cmdline_classification(line);
        if unknown_cmdline_param_count() != 3 {
            return TestResult::Fail("unknown-param count not recorded");
        }
        TestResult::Pass
    }
    kernel_test_in!("boot/bzimage", smoke_cmdline_namespace_classification);
}
