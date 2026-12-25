// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux bzImage / `boot_params` (zero page) handoff — the kexec path
//! (issue #4008, slices 1+2).
//!
//! A source kernel (Linux today; NARF itself once it grows a kexec
//! source, #4274) loads NARF with `kexec -c -l`; purgatory enters
//! either the 32-bit entry at `code32_start` (`%esi` = zero page,
//! the userspace-loader path) or the 64-bit entry at
//! `code32_start + 0x200` in long mode (`%rsi` = zero page). The
//! entry stubs in `frame/src/x86_64/boot.S` (`bzimage_entry32` /
//! `bzimage_entry64`) both reach the 32-bit `_start` with
//! `eax = BOOT_MAGIC`, `ebx = boot_params`, so the slide / relocation /
//! paging bring-up is the one the PVH and multiboot2 paths already
//! exercise, and `parse_raw` discriminates on the magic. This module is
//! the parser behind that magic. The setup-header byte layout itself
//! lives in `narf_boot_protocol::bzimage`, shared with the slice-1b
//! image post-processor (`cargo narf build bzimage`) that stamps the
//! header into the emitted file: one writer, one reader, so the
//! header the build emits is the header this parser validates.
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

/// The setup-header layout, builder and reader are shared with the
/// host image post-processor; see `narf_boot_protocol::bzimage` for
/// the honesty contract on the fixed fields (`relocatable = 1` pref-bounded,
/// `xloadflags = XLF_KERNEL_64` only, loader-filled initrd/cmdline).
pub use narf_boot_protocol::bzimage::{
    SetupHeader, SetupParams, LOADED_HIGH, PROTOCOL_MIN, PROTOCOL_VERSION, SETUP_HEADER_END,
    SETUP_HEADER_OFFSET, XLF_KERNEL_64,
};

/// `e820_table` capacity in the zero page (protocol ABI).
pub const E820_MAX_ENTRIES: usize = 128;

// Zero-page field offsets (Linux `struct boot_params`, boot protocol
// documentation). The setup-header offsets alias the shared module
// so the parser, the builder and the fixtures cannot drift apart.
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
    /// `efi_info` (32 bytes): loader signature, systab, memdesc
    /// size/version, memmap, systab/memmap high halves.
    pub const EFI_INFO: usize = 0x1c0;
    /// `secure_boot` byte the loader carries from the first kernel.
    pub const SECURE_BOOT: usize = 0x1ec;
    pub const E820_ENTRIES: usize = 0x1e8;
    /// `hdr.type_of_loader`: the loader's ID, high nibble the type.
    pub const HDR_TYPE_OF_LOADER: usize = 0x210;
    /// `hdr.setup_data`: head of the `setup_data` chain.
    pub const HDR_SETUP_DATA: usize = 0x250;
    // Only the test fixtures stamp these header fields; the parser
    // reads them via `SetupHeader`, so the re-export is test-only.
    #[cfg(any(test, feature = "kernel-test"))]
    pub use narf_boot_protocol::bzimage::off::{
        HDR_CMD_LINE_PTR, HDR_RAMDISK_IMAGE, HDR_RAMDISK_SIZE, HDR_VERSION, HDR_XLOADFLAGS,
    };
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

fn map_protocol_error(error: narf_boot_protocol::Error) -> BootError {
    match error {
        narf_boot_protocol::Error::BadMagic => BootError::BadMagic,
        _ => BootError::MalformedBootInfo,
    }
}

/// Read and validate the setup header at [`SETUP_HEADER_OFFSET`] in
/// `page` (a zero page or the head of a bzImage file — the header
/// sits at the same offset in both). The shared reader validates
/// `HdrS` magic, the `0xAA55` boot flag, protocol >= 2.12 within
/// major version 2, and `XLF_KERNEL_64`.
pub fn read_setup_header(page: &[u8]) -> Result<SetupHeader, BootError> {
    narf_boot_protocol::bzimage::read_setup_header(page).map_err(map_protocol_error)
}

/// Zero-page variant of [`read_setup_header`]: the loader built
/// this page, so zeroed file marks (`HdrS` / boot flag) are
/// accepted; see `narf_boot_protocol::bzimage::read_boot_params_header`.
pub fn read_boot_params_header(page: &[u8]) -> Result<SetupHeader, BootError> {
    narf_boot_protocol::bzimage::read_boot_params_header(page).map_err(map_protocol_error)
}

/// Stamp a setup header into `image[0x1f1..0x26c]`. Kernel-side
/// wrapper over the shared builder the image post-processor uses;
/// the fixtures below round-trip it through [`read_setup_header`]
/// and [`parse_zero_page`] exactly as a loader's zero page arrives.
pub fn write_setup_header(image: &mut [u8], params: &SetupParams) -> Result<(), BootError> {
    narf_boot_protocol::bzimage::write_setup_header(image, params).map_err(map_protocol_error)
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
    /// `efi_info`, when the loader carried EFI state (signature
    /// `EL64` and a nonzero systab). Both kexec loaders populate it
    /// on an EFI-booted host; `None` on a BIOS host or a loader that
    /// dropped it. Presence is recorded, not adopted: runtime
    /// services stay absent until the adoption slice (#4269).
    pub efi: Option<EfiInfo>,
    /// `hdr.setup_data`: physical head of the `setup_data` chain,
    /// 0 when the loader appended none. Walked by
    /// [`walk_setup_data`], never trusted raw.
    pub setup_data: u64,
    /// `secure_boot` byte as carried by the loader. Recorded for
    /// the adoption slice; not trusted for policy (Secure Boot
    /// mode stays `Unknown` without runtime services).
    pub secure_boot: u8,
    /// A kernel handed over, not firmware: `hdr.type_of_loader` is a
    /// kexec loader's (see [`kexec_loader`]).
    pub after_kexec: bool,
}

/// Whether `type_of_loader` names a kexec loader. The high nibble is
/// the loader type (Linux `Documentation/arch/x86/boot.rst`): 0xD is
/// kexec-tools, and Linux's `kexec_file_load` writes the same
/// (`arch/x86/kernel/kexec-bzimage64.c`). 0xF is "no assigned ID",
/// which NARF's own kexec writes
/// (`narf_boot_protocol::kexec::build_zero_page`). GRUB (0x7), QEMU
/// (0xB) and the other IDs are loaders that firmware started.
pub const fn kexec_loader(type_of_loader: u8) -> bool {
    matches!(type_of_loader >> 4, 0xd | 0xf)
}

/// The `efi_info` block of the zero page, decoded. Addresses are
/// physical; `memmap` is the loader's copy of the EFI runtime
/// memory map (descriptors carry the `virtual_start` Linux chose
/// in `SetVirtualAddressMap`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct EfiInfo {
    pub systab: u64,
    pub memmap: u64,
    pub memmap_size: u32,
    pub memdesc_size: u32,
    pub memdesc_version: u32,
}

/// `efi_loader_signature` for a 64-bit EFI loader (`EL64`).
const EFI64_LOADER_SIGNATURE: u32 = 0x3436_4c45;

/// `setup_data` type for the EFI carryover node (Linux
/// `include/uapi/asm/setup_data.h`: `SETUP_EFI`).
pub const SETUP_EFI: u32 = 4;
/// Chain bound: loaders append a handful of nodes (EFI, RNG seed,
/// DTB); more is malformed, not a longer walk.
const SETUP_DATA_MAX_NODES: usize = 16;
/// Per-node payload bound. The EFI node is 96 bytes; 1 MiB is far
/// beyond any real node and keeps a corrupt `len` from being
/// treated as a reservation.
const SETUP_DATA_MAX_LEN: u32 = 1 << 20;

/// `struct efi_setup_data`'s physical addresses (the second field
/// is `__unused`, formerly `runtime`; the runtime table pointer is
/// read from the systab in the adoption slice, not from here).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct EfiSetupData {
    pub fw_vendor: u64,
    /// Physical address of the configuration-table array. This —
    /// not the systab's `ConfigurationTable` field, which
    /// `SetVirtualAddressMap` converted to Linux's runtime VA —
    /// is the array a kexec kernel may walk.
    pub tables: u64,
    pub smbios: u64,
}

/// Outcome of walking the `setup_data` chain.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SetupDataSummary {
    pub nodes: u32,
    pub efi: Option<EfiSetupData>,
    /// The walk stopped early (unreadable node, cycle, oversize
    /// `len`, node bound). An `efi` node decoded before the stop
    /// is kept; nothing after the stop is trusted.
    pub malformed: bool,
}

/// Walk the `setup_data` chain at physical `head` through `read`
/// (`false` = unreadable; the caller bounds reads to the identity
/// window). Bounded and cycle-safe: a corrupt chain ends the walk
/// with `malformed`, never loops and never fails the boot — the
/// chain is carryover data, not a boot requirement.
pub fn walk_setup_data(head: u64, read: &dyn Fn(u64, &mut [u8]) -> bool) -> SetupDataSummary {
    let mut summary = SetupDataSummary {
        nodes: 0,
        efi: None,
        malformed: false,
    };
    let mut visited = [0u64; SETUP_DATA_MAX_NODES];
    let mut at = head;
    while at != 0 {
        if summary.nodes as usize >= SETUP_DATA_MAX_NODES
            || visited[..summary.nodes as usize].contains(&at)
        {
            summary.malformed = true;
            break;
        }
        visited[summary.nodes as usize] = at;
        // struct setup_data { u64 next; u32 type; u32 len; u8 data[] }
        let mut hdr = [0u8; 16];
        if !read(at, &mut hdr) {
            summary.malformed = true;
            break;
        }
        let next = u64::from_le_bytes(hdr[0..8].try_into().unwrap());
        let ty = u32::from_le_bytes(hdr[8..12].try_into().unwrap());
        let len = u32::from_le_bytes(hdr[12..16].try_into().unwrap());
        if len > SETUP_DATA_MAX_LEN {
            summary.malformed = true;
            break;
        }
        summary.nodes += 1;
        if ty == SETUP_EFI && summary.efi.is_none() {
            // fw_vendor, __unused, tables, smbios: 32 bytes minimum
            // of the 96-byte struct; reserved tail is not read.
            let mut payload = [0u8; 32];
            if len < 32 || !read(at.wrapping_add(16), &mut payload) {
                summary.malformed = true;
                break;
            }
            summary.efi = Some(EfiSetupData {
                fw_vendor: u64::from_le_bytes(payload[0..8].try_into().unwrap()),
                tables: u64::from_le_bytes(payload[16..24].try_into().unwrap()),
                smbios: u64::from_le_bytes(payload[24..32].try_into().unwrap()),
            });
        }
        at = next;
    }
    summary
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
    let setup = read_boot_params_header(page)?;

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

    let efi = parse_efi_info(page)?;
    let setup_data = rd_u64(page, off::HDR_SETUP_DATA)?;
    let secure_boot = rd_u8(page, off::SECURE_BOOT)?;
    let after_kexec = kexec_loader(rd_u8(page, off::HDR_TYPE_OF_LOADER)?);

    Ok((
        count,
        ParsedBootParams {
            setup,
            rsdp,
            cmdline_ptr,
            initramfs,
            framebuffer,
            kernel_range,
            efi,
            setup_data,
            secure_boot,
            after_kexec,
        },
    ))
}

/// `efi_info` → [`EfiInfo`], or `None` when the loader carried no
/// EFI state. A half-described block (wrong signature, no systab)
/// is `None`, not an error: a BIOS host legitimately has none, and
/// EFI carryover must never fail an otherwise bootable handoff.
fn parse_efi_info(page: &[u8]) -> Result<Option<EfiInfo>, BootError> {
    let at = off::EFI_INFO;
    if rd_u32(page, at)? != EFI64_LOADER_SIGNATURE {
        return Ok(None);
    }
    let systab = u64::from(rd_u32(page, at + 4)?) | (u64::from(rd_u32(page, at + 24)?) << 32);
    if systab == 0 {
        return Ok(None);
    }
    let info = EfiInfo {
        systab,
        memmap: u64::from(rd_u32(page, at + 16)?) | (u64::from(rd_u32(page, at + 28)?) << 32),
        memmap_size: rd_u32(page, at + 20)?,
        memdesc_size: rd_u32(page, at + 8)?,
        memdesc_version: rd_u32(page, at + 12)?,
    };
    // Half-described is absent, not recorded garbage: a memmap
    // pointer/size/descriptor geometry the adoption slice
    // cannot walk must not be carried as firmware truth.
    // Descriptor size floor is the EFI 1.x descriptor (40
    // bytes); memmap_size must hold at least one descriptor
    // (it is a buffer size, not a descriptor multiple).
    if info.memmap == 0
        || info.memdesc_size < 40
        || info.memdesc_version == 0
        || info.memmap_size == 0
        || info.memmap_size < info.memdesc_size
    {
        return Ok(None);
    }
    Ok(Some(info))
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
        if page[0x234] != 1 {
            return TestResult::Fail("relocatable must be 1 (pref-bounded)");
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
        if hdr.code32_start != 0x1000_0000 || !hdr.relocatable || hdr.setup_sects != 4 {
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

    /// Only a kexec loader's ID says that a kernel ran before this one.
    fn smoke_kexec_loader_id() -> TestResult {
        for (id, kexec) in [
            (0xd0, true),  // kexec-tools, kexec_file_load
            (0xff, true),  // NARF's own kexec
            (0x72, false), // GRUB 2
            (0xb0, false), // QEMU
            (0x00, false),
        ] {
            let mut page = zero_page();
            put_u8(&mut page, off::HDR_TYPE_OF_LOADER, id);
            let (mut out, mut types) = blank_map();
            let Ok((_, parsed)) = parse_zero_page(&page, &mut out, &mut types) else {
                return TestResult::Fail("valid zero page rejected");
            };
            if parsed.after_kexec != kexec {
                return TestResult::Fail("wrong verdict on the loader ID");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("boot/bzimage", smoke_kexec_loader_id);

    fn smoke_efi_carryover_parse_and_chain_walk() -> TestResult {
        // Zero page with efi_info + setup_data head + secure_boot,
        // as kexec_file_load's setup_efi_state leaves them.
        let mut page = zero_page();
        put_u32(&mut page, off::EFI_INFO, EFI64_LOADER_SIGNATURE);
        put_u32(&mut page, off::EFI_INFO + 4, 0x1000); // systab lo
        put_u32(&mut page, off::EFI_INFO + 8, 40); // memdesc_size
        put_u32(&mut page, off::EFI_INFO + 12, 1); // memdesc_version
        put_u32(&mut page, off::EFI_INFO + 16, 0x2000); // memmap lo
        put_u32(&mut page, off::EFI_INFO + 20, 400); // memmap_size
        put_u64(&mut page, off::HDR_SETUP_DATA, 0x3000);
        put_u8(&mut page, off::SECURE_BOOT, 1);
        let (mut out, mut types) = blank_map();
        let Ok((_, parsed)) = parse_zero_page(&page, &mut out, &mut types) else {
            return TestResult::Fail("efi zero page rejected");
        };
        if parsed.efi
            != Some(EfiInfo {
                systab: 0x1000,
                memmap: 0x2000,
                memmap_size: 400,
                memdesc_size: 40,
                memdesc_version: 1,
            })
            || parsed.setup_data != 0x3000
            || parsed.secure_boot != 1
        {
            return TestResult::Fail("efi_info/setup_data/secure_boot decode wrong");
        }
        // No signature: no EFI carryover, still boots.
        put_u32(&mut page, off::EFI_INFO, 0);
        let Ok((_, parsed)) = parse_zero_page(&page, &mut out, &mut types) else {
            return TestResult::Fail("non-efi zero page rejected");
        };
        if parsed.efi.is_some() {
            return TestResult::Fail("efi_info accepted without EL64 signature");
        }

        // Chain: unknown node -> SETUP_EFI node -> end.
        let mut mem = [0u8; 0x4000];
        let node = |mem: &mut [u8], at: usize, next: u64, ty: u32, len: u32| {
            mem[at..at + 8].copy_from_slice(&next.to_le_bytes());
            mem[at + 8..at + 12].copy_from_slice(&ty.to_le_bytes());
            mem[at + 12..at + 16].copy_from_slice(&len.to_le_bytes());
        };
        node(&mut mem, 0x3000, 0x3100, 0x1234, 8);
        node(&mut mem, 0x3100, 0, SETUP_EFI, 96);
        mem[0x3110..0x3118].copy_from_slice(&0x5000u64.to_le_bytes()); // fw_vendor
        mem[0x3120..0x3128].copy_from_slice(&0x6000u64.to_le_bytes()); // tables
        mem[0x3128..0x3130].copy_from_slice(&0x7000u64.to_le_bytes()); // smbios
        fn read_mem(mem: &[u8], phys: u64, buf: &mut [u8]) -> bool {
            let start = phys as usize;
            match start.checked_add(buf.len()) {
                Some(end) if end <= mem.len() => {
                    buf.copy_from_slice(&mem[start..end]);
                    true
                }
                _ => false,
            }
        }
        let summary = walk_setup_data(0x3000, &|phys, buf| read_mem(&mem, phys, buf));
        if summary.nodes != 2
            || summary.malformed
            || summary.efi
                != Some(EfiSetupData {
                    fw_vendor: 0x5000,
                    tables: 0x6000,
                    smbios: 0x7000,
                })
        {
            return TestResult::Fail("setup_data chain walk wrong");
        }
        // Cycle and oversize len stop the walk as malformed; an
        // unreadable head is malformed with no nodes trusted.
        node(&mut mem, 0x3100, 0x3000, SETUP_EFI, 96);
        let summary = walk_setup_data(0x3000, &|phys, buf| read_mem(&mem, phys, buf));
        if !summary.malformed || summary.efi.is_none() {
            return TestResult::Fail("setup_data cycle not refused");
        }
        node(&mut mem, 0x3000, 0, SETUP_EFI, u32::MAX);
        if !walk_setup_data(0x3000, &|phys, buf| read_mem(&mem, phys, buf)).malformed {
            return TestResult::Fail("oversize setup_data len accepted");
        }
        let summary = walk_setup_data(0x9000, &|phys, buf| read_mem(&mem, phys, buf));
        if !summary.malformed || summary.nodes != 0 || summary.efi.is_some() {
            return TestResult::Fail("unreadable setup_data head trusted");
        }
        if walk_setup_data(0, &|phys, buf| read_mem(&mem, phys, buf)).nodes != 0 {
            return TestResult::Fail("empty chain walked");
        }
        TestResult::Pass
    }
    kernel_test_in!("boot/bzimage", smoke_efi_carryover_parse_and_chain_walk);

    fn smoke_rejects_malformed_zero_pages() -> TestResult {
        let (mut out, mut types) = blank_map();

        let mut page = zero_page();
        page[0x202] = b'X';
        if parse_zero_page(&page, &mut out, &mut types).err() != Some(BootError::BadMagic) {
            return TestResult::Fail("bad HdrS accepted");
        }

        // A loader-constructed zero page may carry zeroed file marks
        // (HdrS / boot flag); that page parses (kexec-guest run
        // 50388929838 failed BadMagic here and panicked later on
        // the missing memory map).
        let mut page = zero_page();
        page[0x202..0x206].fill(0);
        page[0x1fe..0x200].fill(0);
        if parse_zero_page(&page, &mut out, &mut types).is_err() {
            return TestResult::Fail("zeroed file marks rejected");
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

    /// NARF-to-NARF: the zero page the loader builds
    /// (`narf_boot_protocol::kexec::build_zero_page`) parses back
    /// through this module with every handoff field intact — the
    /// builder and parser cannot drift apart.
    fn smoke_kexec_zero_page_round_trip() -> TestResult {
        use narf_boot_protocol::kexec::{
            build_zero_page, E820Entry, EfiCarryover, Framebuffer, Handoff,
        };
        let e820 = [
            E820Entry {
                addr: 0,
                size: 0x9_fc00,
                kind: 1,
            },
            E820Entry {
                addr: 0x10_0000,
                size: 0x7ff0_0000,
                kind: 1,
            },
            E820Entry {
                addr: 0x8000_0000,
                size: 0x10_0000,
                kind: 2,
            },
        ];
        let handoff = Handoff {
            setup: SetupParams {
                setup_sects: 4,
                syssize_paragraphs: 0x50_0000,
                code32_start: 0x1000_0000,
                kernel_alignment: 0x20_0000,
                init_size: 0x600_0000,
                cmdline_size: 2048,
                initrd_addr_max: 0x7fff_ffff,
            },
            e820: &e820,
            rsdp: 0x7f000,
            cmdline_ptr: 0x8000,
            ramdisk: (0x2000_0000, 0x40_0000),
            framebuffer: Some(Framebuffer {
                base: 0x1_8000_0000,
                width: 1024,
                height: 768,
                depth: 32,
                pitch: 4096,
            }),
            setup_data: 0x9000,
            efi: Some(EfiCarryover {
                systab: 0x1_0000_1000,
                memmap: 0x1_0000_2000,
                memmap_size: 4096,
                memdesc_size: 48,
                memdesc_version: 1,
                secure_boot: 1,
            }),
        };
        let mut page = [0u8; ZERO_PAGE_SIZE];
        if build_zero_page(&mut page, &handoff).is_err() {
            return TestResult::Fail("kexec zero-page build failed");
        }
        let (mut map, mut types) = blank_map();
        let Ok((count, parsed)) = parse_zero_page(&page, &mut map, &mut types) else {
            return TestResult::Fail("kexec zero page did not parse");
        };
        if count != 3
            || parsed.rsdp != Some(0x7f000)
            || parsed.cmdline_ptr != 0x8000
            || parsed.initramfs != Some((0x2000_0000, 0x40_0000))
            || parsed.setup_data != 0x9000
            || parsed.secure_boot != 1
            || !parsed.after_kexec
            || parsed.framebuffer.is_none()
            || parsed.efi.map(|efi| efi.systab) != Some(0x1_0000_1000)
            || parsed.kernel_range != Some((0x1000_0000, 0x7000_0000))
        {
            return TestResult::Fail("kexec handoff fields did not round-trip");
        }
        TestResult::Pass
    }
    kernel_test_in!("boot/bzimage", smoke_kexec_zero_page_round_trip);
}
