// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux bzImage setup header + image emission — the kexec path
//! (issue #4008, slices 1+2 header, slice 1b emission).
//!
//! This module is the single home of the setup-header byte layout,
//! shared by the kernel-side `boot_params` parser
//! (`boot/src/x86_64/bzimage.rs`, which re-exports these types and
//! maps [`Error`] onto its `BootError`) and the host-side image
//! post-processor (`cargo narf build bzimage`). One writer, one
//! reader, host fixture tests over both — the header the build stamps
//! is the header the kernel validates, by construction.
//!
//! File layout emitted by [`emit_bzimage`]:
//!
//! ```text
//! [0, 2560)                 setup area: zero except the setup header
//! [0x1f1, 0x26c)            struct setup_header (protocol 2.12)
//! [2560, 2560 + syssize*16) protected-mode payload: the kernel ELF's
//!                           PT_LOAD span flattened at its physical
//!                           load addresses, gaps and the `.bss` tail
//!                           zero-filled (see below)
//! ```
//!
//! A kexec loader copies the payload to a placement it chooses from
//! the header and purgatory enters it at one of two protocol
//! entries: `code32_start` in 32-bit protected mode with `%esi` =
//! `boot_params` (`bzimage_entry32`, image offset 0), or
//! `code32_start + 0x200` in long mode with `%rsi` = `boot_params`
//! (`bzimage_entry64`, image offset `0x200`). The linker script pins
//! both offsets with `ASSERT`s, and the host command additionally
//! verifies the symbols in the ELF it flattens. Both entries exist
//! because loader choice is not ours: the bzImage64 loaders
//! (kexec-tools' and the kernel's `kexec_file_load` alike) require
//! `XLF_CAN_BE_LOADED_ABOVE_4G` and probe-reject an image without
//! it, falling back to the 32-bit-entry userspace loader — which,
//! before `bzimage_entry32` existed, would have jumped into padding
//! (#4158).
//!
//! Honesty contract, because loaders act on these fields:
//!
//! - `relocatable_kernel = 1`, `pref_address = code32_start` = the
//!   ELF load base (256 MiB today), `kernel_alignment` = 2 MiB. The
//!   stub runs the image on the 2 MiB grid at or above its link
//!   base and below 4 GiB, never below the base: `_start` stops
//!   visibly on any other placement. The protocol's runtime-start
//!   algorithm (load at `pref_address`, or the next aligned address
//!   above it that is free) is exactly the supported window, and
//!   loaders that honor `pref_address` (kexec-tools ≥ 2.0.30, the
//!   kernel file loader) place inside it. The named caveat: the
//!   protocol also permits a loader to place a relocatable image
//!   *below* `pref_address` expecting self-relocation to the
//!   runtime start; NARF does not self-relocate, so a loader that
//!   ignores `pref_address` (kexec-tools < 2.0.30 placed a
//!   relocatable kernel bottom-up from 1 MiB) gets a visible stop
//!   in `_start`, not a boot. `relocatable_kernel = 0` was tried
//!   first and is unloadable in practice: the userspace loader
//!   then pins the payload at 1 MiB regardless of `pref_address`,
//!   below the link base, so no loader could ever place the image
//!   where it runs (#4158). Self-relocation to `pref_address` (or
//!   negative-delta support) would retire the caveat; it is a
//!   later slice, not a claim made here.
//! - `xloadflags = XLF_KERNEL_64` only. No EFI handover, no
//!   above-4 GiB load, no 5-level paging claim: none is implemented
//!   on this path, so none is advertised. In particular the
//!   above-4 GiB bit stays clear even though setting it would make
//!   the bzImage64/file-load probes pass: those loaders place
//!   top-down with no 4 GiB cap, and the shim's 32-bit delta
//!   arithmetic cannot run an image placed above 4 GiB, so the
//!   claim would crash on big-RAM hosts instead of failing at load
//!   time. EFI runtime services are absent on a kexec boot.
//! - `loadflags = LOADED_HIGH` only. No `KASLR_FLAG` (loader-side
//!   placement randomization is not accepted; the stub's own slide
//!   still applies), no `CAN_USE_HEAP` (there is no real-mode setup
//!   code — BIOS boot of the bzImage is not supported, the header
//!   exists for kexec loaders to parse).
//! - The payload carries the `.bss` zero tail in the file. Linux
//!   relies on its decompressor to zero `.bss`; NARF has no
//!   decompressor and the x86_64 stub does not clear `.bss` (every
//!   other loader zeroes it from the ELF `p_memsz`), while kexec
//!   copies exactly `syssize` paragraphs. Trimming the tail waits on
//!   a stub that clears `.bss` itself; until then the file is bigger
//!   and correct rather than smaller and corrupt.
//! - `ramdisk_image`/`ramdisk_size`/`cmd_line_ptr` are zero in the
//!   file: initrd and cmdline are loader-supplied (`kexec --initrd=`,
//!   `--append=`), never embedded. `initrd_addr_max` advertises
//!   2 GiB − 1 and `cmdline_size` the kernel's 2048-byte buffer.

use crate::{ElfImage, Error, CMDLINE_CAP};

/// Offset of `struct setup_header` inside the zero page (and inside
/// the bzImage file).
pub const SETUP_HEADER_OFFSET: usize = 0x1f1;

/// End of the setup header at protocol 2.12+ (`kernel_info_offset`
/// included). The builder writes exactly `[0x1f1, 0x26c)`.
pub const SETUP_HEADER_END: usize = 0x26c;

/// Oldest boot protocol whose fields the parser relies on
/// (`xloadflags` arrived in 2.12).
pub const PROTOCOL_MIN: u16 = 0x020c;

/// Protocol version the builder stamps. 2.12 is the floor above; we
/// claim no field newer than that.
pub const PROTOCOL_VERSION: u16 = 0x020c;

/// `xloadflags`: a 64-bit entry exists at `code32_start + 0x200`.
pub const XLF_KERNEL_64: u16 = 1 << 0;

/// `loadflags`: the protected-mode kernel is loaded high (above
/// 1 MiB), which the 256 MiB load base always is.
pub const LOADED_HIGH: u8 = 1 << 0;

/// Setup-area size in 512-byte sectors, minus the boot sector. The
/// payload starts at `(SETUP_SECTS + 1) * 512` = 2560 in the file.
/// Nonzero on purpose: 0 means "4" to legacy loaders, exactly the
/// ambiguity an honest header avoids. There is no setup code in the
/// area; it exists so the header sits at its protocol offset with
/// room a future setup stub could use.
pub const SETUP_SECTS: u8 = 4;

/// Byte offset of the protected-mode payload in the emitted file.
pub const PAYLOAD_OFFSET: usize = (SETUP_SECTS as usize + 1) * 512;

/// Offset of the 64-bit entry (`bzimage_entry64`) within the payload,
/// fixed by the boot protocol.
pub const ENTRY64_OFFSET: usize = 0x200;

/// Offset of the 32-bit entry (`bzimage_entry32`) within the payload:
/// the payload base itself, fixed by the boot protocol.
pub const ENTRY32_OFFSET: usize = 0;

/// Alignment the image placement must satisfy: the 2 MiB grid the
/// stub's delta arithmetic and kernel window require.
pub const KERNEL_ALIGNMENT: u32 = 0x20_0000;

/// `min_alignment`: [`KERNEL_ALIGNMENT`] as a power of two.
pub const MIN_ALIGNMENT_LOG2: u8 = 21;

/// Highest address the loader may place the initrd at. The parser
/// accepts the `ext_ramdisk_*` high halves if a loader goes higher,
/// but 2 GiB − 1 is the bound every kexec loader already honors for
/// a bzImage and keeps the initrd inside the stub's identity window
/// with room to spare, so it is the honest bound to advertise.
pub const INITRD_ADDR_MAX: u32 = 0x7fff_ffff;

const HDRS_MAGIC: &[u8; 4] = b"HdrS";
const BOOT_FLAG: u16 = 0xaa55;

/// Setup-header field offsets (Linux `struct setup_header`, boot
/// protocol documentation). Named once here so the writer, the
/// reader, the kernel parser and the fixtures cannot drift apart.
pub mod off {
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
}

fn rd_u8(page: &[u8], at: usize) -> Result<u8, Error> {
    page.get(at).copied().ok_or(Error::Truncated)
}

fn rd_u16(page: &[u8], at: usize) -> Result<u16, Error> {
    let bytes = page.get(at..at + 2).ok_or(Error::Truncated)?;
    Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn rd_u32(page: &[u8], at: usize) -> Result<u32, Error> {
    let bytes = page.get(at..at + 4).ok_or(Error::Truncated)?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn rd_u64(page: &[u8], at: usize) -> Result<u64, Error> {
    let bytes = page.get(at..at + 8).ok_or(Error::Truncated)?;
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
/// and `XLF_KERNEL_64` set (we are entered through the 64-bit entry;
/// a header that does not claim one is not describing this image).
pub fn read_setup_header(page: &[u8]) -> Result<SetupHeader, Error> {
    read_setup_header_inner(page, true)
}

/// Read the setup header from a loader-constructed zero page
/// (`boot_params`), as opposed to the head of a bzImage file.
///
/// The `HdrS` magic and `0xAA55` boot flag are file-format marks:
/// the loader validates them in the file, then builds the zero page
/// itself, and not every loader carries the marks into the page it
/// constructs (Linux's protected-mode kernel does not re-validate
/// them in `boot_params` either). A zeroed `HdrS` is therefore
/// accepted here and a wrong one is still [`Error::BadMagic`]; the
/// boot flag is not judged at all in a zero page — kexec-tools
/// delivers it as `0x0055` (kexec-guest 50401852026 header dump:
/// `HdrS` intact, version/xloadflags/cmdline/ramdisk/e820 all
/// sane, boot_flag half-zeroed). Every other field — protocol
/// version, `XLF_KERNEL_64` — is validated exactly as in the file.
pub fn read_boot_params_header(page: &[u8]) -> Result<SetupHeader, Error> {
    read_setup_header_inner(page, false)
}

fn read_setup_header_inner(page: &[u8], file_marks_required: bool) -> Result<SetupHeader, Error> {
    if page.len() < SETUP_HEADER_END {
        return Err(Error::Truncated);
    }
    let magic = &page[off::HDR_MAGIC..off::HDR_MAGIC + 4];
    if magic != HDRS_MAGIC && (file_marks_required || magic != [0; 4]) {
        return Err(Error::BadMagic);
    }
    if file_marks_required && rd_u16(page, off::HDR_BOOT_FLAG)? != BOOT_FLAG {
        return Err(Error::BadMagic);
    }
    let version = rd_u16(page, off::HDR_VERSION)?;
    if !(PROTOCOL_MIN..0x0300).contains(&version) {
        return Err(Error::InvalidBzImage);
    }
    let xloadflags = rd_u16(page, off::HDR_XLOADFLAGS)?;
    if xloadflags & XLF_KERNEL_64 == 0 {
        return Err(Error::InvalidBzImage);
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

/// Inputs the image post-processor measures from the linked kernel
/// ELF and hands to [`write_setup_header`]. Everything the header
/// claims is derived from these; nothing is invented here.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SetupParams {
    /// Setup area size in 512-byte sectors, minus the boot sector:
    /// the protected-mode payload starts at `(setup_sects + 1) * 512`
    /// in the file. Must be nonzero — 0 means "4" to legacy loaders,
    /// which is exactly the ambiguity an honest header avoids.
    pub setup_sects: u8,
    /// Protected-mode payload size in 16-byte paragraphs (`syssize`).
    pub syssize_paragraphs: u32,
    /// The kernel link load base: stamped as both `code32_start`
    /// and `pref_address`, the floor of the placement window the
    /// stub can run from (module docs).
    pub code32_start: u32,
    /// Alignment the image placement must satisfy. NARF's stub
    /// requires the 2 MiB grid, so this is 2 MiB in practice.
    pub kernel_alignment: u32,
    /// Linear memory the kernel needs from `code32_start` while
    /// initializing: image span including `.bss`, from the ELF.
    pub init_size: u32,
    /// Longest cmdline the kernel buffer accepts (2048 today).
    pub cmdline_size: u32,
    /// Highest address the initrd may occupy.
    pub initrd_addr_max: u32,
}

/// Stamp a setup header into `image[0x1f1..0x26c]`, where `image` is
/// the head of the bzImage file (at least [`SETUP_HEADER_END`] bytes;
/// bytes outside the header are left alone). See the module docs for
/// the honesty contract on the fixed fields.
pub fn write_setup_header(image: &mut [u8], params: &SetupParams) -> Result<(), Error> {
    if image.len() < SETUP_HEADER_END {
        return Err(Error::BufferTooSmall);
    }
    if params.setup_sects == 0
        || params.kernel_alignment == 0
        || !params.kernel_alignment.is_power_of_two()
        || params.init_size == 0
        || params.syssize_paragraphs == 0
    {
        return Err(Error::InvalidBzImage);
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
    // emits. There is no setup code behind it (see module docs); the
    // field exists so header parsers that sanity-check it see a sane
    // value.
    let jump =
        u8::try_from(SETUP_HEADER_END - (off::HDR_JUMP + 2)).map_err(|_| Error::InvalidBzImage)?;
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
    // Relocatable with pref_address at the link base: the placement
    // window loaders derive from these fields is the window the
    // stub runs in (module docs, including the below-pref caveat).
    put(off::HDR_RELOCATABLE, &[1]);
    put(off::HDR_MIN_ALIGNMENT, &[MIN_ALIGNMENT_LOG2]);
    put(off::HDR_XLOADFLAGS, &XLF_KERNEL_64.to_le_bytes());
    put(off::HDR_CMDLINE_SIZE, &params.cmdline_size.to_le_bytes());
    put(
        off::HDR_PREF_ADDRESS,
        &u64::from(params.code32_start).to_le_bytes(),
    );
    put(off::HDR_INIT_SIZE, &params.init_size.to_le_bytes());
    Ok(())
}

/// What [`emit_bzimage`] produced / [`verify_bzimage`] found.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct BzImageInfo {
    pub header: SetupHeader,
    /// Byte offset of the payload in the file,
    /// `(setup_sects + 1) * 512`.
    pub payload_offset: usize,
    /// Payload size in bytes: `syssize * 16`, including the `.bss`
    /// zero tail.
    pub payload_len: usize,
    /// Total file size: `payload_offset + payload_len`, exactly —
    /// no trailing bytes a loader could misread as payload.
    pub file_len: usize,
}

/// Measure an ELF into header params + payload/file sizes, applying
/// every placement rule the stub actually has. Shared by
/// [`bzimage_len`] and [`emit_bzimage`] so the size a caller
/// allocates is the size the emitter writes.
fn plan(elf: &ElfImage<'_>) -> Result<(SetupParams, usize, usize), Error> {
    // The stub runs the image on the 2 MiB grid at or above its link
    // base, and the header's address fields are 32-bit: an ELF that
    // does not already sit on that grid below 4 GiB cannot be
    // described honestly, so refuse it instead of rounding a claim.
    if elf.load_start % u64::from(KERNEL_ALIGNMENT) != 0 || elf.load_start < 0x10_0000 {
        return Err(Error::InvalidBzImage);
    }
    let code32_start = u32::try_from(elf.load_start).map_err(|_| Error::InvalidBzImage)?;
    // The ELF entry is the 32-bit `_start`, which sits after the
    // 64-bit shim at image offset 0x200. An entry at or below the
    // shim means this ELF's layout is not the one the protocol
    // entry point assumes.
    let entry = u64::from(elf.entry);
    if entry <= elf.load_start + ENTRY64_OFFSET as u64 || entry >= elf.load_end {
        return Err(Error::InvalidBzImage);
    }
    // Payload span: load base to the highest segment memory end,
    // `.bss` included (module docs: the zero tail rides in the
    // file), rounded up to whole 16-byte paragraphs for `syssize`.
    let mut mem_end = elf.load_start;
    for segment in elf.segments() {
        let end = segment
            .physical
            .checked_add(segment.memory_size as u64)
            .ok_or(Error::Overflow)?;
        mem_end = mem_end.max(end);
    }
    let span = mem_end - elf.load_start;
    let payload_len = span
        .checked_add(15)
        .ok_or(Error::Overflow)?
        .checked_div(16)
        .ok_or(Error::Overflow)?
        .checked_mul(16)
        .ok_or(Error::Overflow)?;
    let payload_len = usize::try_from(payload_len).map_err(|_| Error::Overflow)?;
    if payload_len <= ENTRY64_OFFSET {
        return Err(Error::InvalidBzImage);
    }
    let syssize_paragraphs = u32::try_from(payload_len / 16).map_err(|_| Error::InvalidBzImage)?;
    // init_size: the page-rounded reservation (`load_end` includes
    // BSS and page rounding), the linear span the loader must keep
    // clear from code32_start. Never smaller than the payload.
    let init_size =
        u32::try_from(elf.load_end - elf.load_start).map_err(|_| Error::InvalidBzImage)?;
    if u64::from(init_size) < payload_len as u64 {
        return Err(Error::InvalidBzImage);
    }
    let file_len = PAYLOAD_OFFSET
        .checked_add(payload_len)
        .ok_or(Error::Overflow)?;
    Ok((
        SetupParams {
            setup_sects: SETUP_SECTS,
            syssize_paragraphs,
            code32_start,
            kernel_alignment: KERNEL_ALIGNMENT,
            init_size,
            cmdline_size: CMDLINE_CAP as u32,
            initrd_addr_max: INITRD_ADDR_MAX,
        },
        payload_len,
        file_len,
    ))
}

/// Exact byte size of the bzImage [`emit_bzimage`] will write for
/// this ELF.
pub fn bzimage_len(elf: &ElfImage<'_>) -> Result<usize, Error> {
    Ok(plan(elf)?.2)
}

/// Flatten a validated kernel ELF into a kexec-loadable bzImage in
/// `out` (at least [`bzimage_len`] bytes; bytes past the image are
/// left alone). The setup area, inter-segment gaps and the `.bss`
/// tail are zeroed regardless of what `out` held before, segment
/// file bytes land at `PAYLOAD_OFFSET + (p_paddr - load_start)`, and
/// the result is round-tripped through [`verify_bzimage`] — which
/// reads it back with the same [`read_setup_header`] the kernel
/// parser uses — before success is reported.
pub fn emit_bzimage(elf: &ElfImage<'_>, out: &mut [u8]) -> Result<BzImageInfo, Error> {
    let (params, _payload_len, file_len) = plan(elf)?;
    let image = out.get_mut(..file_len).ok_or(Error::BufferTooSmall)?;
    image.fill(0);
    for segment in elf.segments() {
        if segment.file_size == 0 {
            continue;
        }
        let at = PAYLOAD_OFFSET
            + usize::try_from(segment.physical - elf.load_start).map_err(|_| Error::Overflow)?;
        let bytes = elf.segment_bytes(segment).ok_or(Error::Truncated)?;
        image
            .get_mut(at..at + bytes.len())
            .ok_or(Error::Overflow)?
            .copy_from_slice(bytes);
    }
    write_setup_header(image, &params)?;
    let info = verify_bzimage(image)?;
    // The verifier checks the honesty fields; also pin the measured
    // ones, so a writer/verifier pair that drifted together still
    // cannot silently misdescribe this ELF.
    if info.header.code32_start != params.code32_start
        || info.header.syssize != params.syssize_paragraphs
        || info.header.init_size != params.init_size
        || info.file_len != file_len
    {
        return Err(Error::InvalidBzImage);
    }
    Ok(info)
}

/// Verify a NARF bzImage file: header parses with the kernel's own
/// reader, every honesty field matches what [`emit_bzimage`] stamps,
/// sizes are exact (`file = setup area + syssize * 16`, no trailing
/// bytes), the setup area outside the header is zero (no setup code
/// is claimed or smuggled), and both entry slots — the 32-bit entry
/// at the payload base and the 64-bit shim at payload + 0x200 — hold
/// code, not padding. This is deliberately a NARF-image verifier,
/// not a generic bzImage validator: a Linux bzImage fails it,
/// correctly.
pub fn verify_bzimage(image: &[u8]) -> Result<BzImageInfo, Error> {
    let header = read_setup_header(image)?;
    if header.setup_sects == 0 || header.syssize == 0 {
        return Err(Error::InvalidBzImage);
    }
    let payload_offset = (usize::from(header.setup_sects) + 1) * 512;
    let payload_len =
        usize::try_from(u64::from(header.syssize) * 16).map_err(|_| Error::Overflow)?;
    let file_len = payload_offset
        .checked_add(payload_len)
        .ok_or(Error::Overflow)?;
    if image.len() != file_len || payload_len <= ENTRY64_OFFSET {
        return Err(Error::InvalidBzImage);
    }
    let honest = header.version == PROTOCOL_VERSION
        && header.loadflags == LOADED_HIGH
        && header.relocatable
        && header.pref_address == u64::from(header.code32_start)
        && header.code32_start >= 0x10_0000
        && header.code32_start % KERNEL_ALIGNMENT == 0
        && header.kernel_alignment == KERNEL_ALIGNMENT
        && header.min_alignment == MIN_ALIGNMENT_LOG2
        && header.xloadflags == XLF_KERNEL_64
        && header.cmdline_size == CMDLINE_CAP as u32
        && header.initrd_addr_max == INITRD_ADDR_MAX
        // Loader-filled in the zero page; an image that pre-fills
        // them is claiming an initrd/cmdline it does not carry.
        && header.ramdisk_image == 0
        && header.ramdisk_size == 0
        && header.cmd_line_ptr == 0
        && u64::from(header.init_size) >= payload_len as u64
        && header.init_size % 4096 == 0;
    if !honest {
        return Err(Error::InvalidBzImage);
    }
    let setup_area = &image[..payload_offset];
    if setup_area[..SETUP_HEADER_OFFSET].iter().any(|&b| b != 0)
        || setup_area[SETUP_HEADER_END..].iter().any(|&b| b != 0)
    {
        return Err(Error::InvalidBzImage);
    }
    let entry32 = &image[payload_offset + ENTRY32_OFFSET..payload_offset + ENTRY32_OFFSET + 16];
    if entry32.iter().all(|&b| b == 0) {
        return Err(Error::InvalidBzImage);
    }
    let shim = &image[payload_offset + ENTRY64_OFFSET..payload_offset + ENTRY64_OFFSET + 16];
    if shim.iter().all(|&b| b == 0) {
        return Err(Error::InvalidBzImage);
    }
    Ok(BzImageInfo {
        header,
        payload_offset,
        payload_len,
        file_len,
    })
}

/// A usable-RAM range, end exclusive: one `System RAM` entry from
/// `/sys/firmware/memmap` (whose `end` file is inclusive — callers
/// add one) or the equivalent e820 entry. Source-kernel agnostic:
/// Linux and NARF publish the same map, which is what makes the
/// placement plan below reusable by a NARF kexec source (#4275/#4274), not only
/// by reasoning about a Linux one (#4158).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RamRange {
    pub start: u64,
    pub end: u64,
}

/// Segment placements for one bzImage load, as a kexec source kernel
/// must choose them before copying anything. Addresses are physical;
/// choosing one does not authorize dereferencing it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct LoadPlan {
    /// Payload placement (`code32_start` in the zero page): on the
    /// `kernel_alignment` grid at or above `pref_address`, below
    /// 4 GiB, with `init_size` bytes of RAM from here.
    pub kernel: u64,
    /// `boot_params` + cmdline segment, below 640 KiB where the
    /// 32-bit entry contract expects the setup area.
    pub setup: u64,
    /// Purgatory (the copy-and-jump stub), below 640 KiB for the
    /// 32-bit entry path, at or above 0x3000 as kexec-tools bounds
    /// it.
    pub purgatory: u64,
    /// Initrd placement, top-down below `initrd_addr_max`, or
    /// `None` when no initrd is loaded.
    pub initrd: Option<u64>,
}

/// Find a free area of `size` bytes in `ranges`, kexec-tools'
/// `locate_hole` semantics: `align` (a power of two), bounded to
/// `[min, max)`, avoiding every `reserved` span, bottom-up or
/// top-down. An empty range list finds nothing — that is the
/// kexec-tools auto-mode regression shape (memory ranges never
/// fetched, every hole lookup fails with "Could not find a free
/// area"), reproduced here so the failure is a tested case, not a
/// mystery (#4158).
pub fn locate_hole(
    ranges: &[RamRange],
    reserved: &[(u64, u64)],
    size: u64,
    align: u64,
    min: u64,
    max: u64,
    top_down: bool,
) -> Option<u64> {
    if size == 0 || align == 0 || !align.is_power_of_two() || min >= max {
        return None;
    }
    let align_up = |v: u64| v.checked_add(align - 1).map(|v| v & !(align - 1));
    let align_down = |v: u64| v & !(align - 1);
    let fits = |cand: u64, lo: u64, hi: u64| {
        cand >= lo && cand.checked_add(size).is_some_and(|end| end <= hi)
    };
    let overlaps = |cand: u64| {
        reserved
            .iter()
            .find(|&&(s, e)| cand < e && s < cand.saturating_add(size))
            .copied()
    };
    let mut try_range = |range: &RamRange| -> Option<u64> {
        let lo = range.start.max(min);
        let hi = range.end.min(max);
        if lo >= hi {
            return None;
        }
        if top_down {
            let mut cand = align_down(hi.checked_sub(size)?);
            loop {
                if !fits(cand, lo, hi) {
                    return None;
                }
                match overlaps(cand) {
                    None => return Some(cand),
                    Some((s, _)) => cand = align_down(s.checked_sub(size)?),
                }
            }
        } else {
            let mut cand = align_up(lo)?;
            loop {
                if !fits(cand, lo, hi) {
                    return None;
                }
                match overlaps(cand) {
                    None => return Some(cand),
                    Some((_, e)) => cand = align_up(e)?,
                }
            }
        }
    };
    if top_down {
        ranges.iter().rev().find_map(&mut try_range)
    } else {
        ranges.iter().find_map(&mut try_range)
    }
}

/// Plan segment placement for loading the bzImage `header`
/// describes into the RAM `ranges` describe, with `setup_len` /
/// `purgatory_len` / `initrd_len` the caller's segment sizes
/// (initrd 0 = none). This is the placement core a kexec source
/// kernel needs — today it serves preflight-style reasoning and
/// fixture tests; wiring it to a `kexec_load` handler is the
/// NARF-as-source slice, and nothing here claims that exists yet.
///
/// Rules, each from the stub or the protocol, none invented: kernel
/// bottom-up from `pref_address` on the alignment grid (the runtime
/// -start algorithm), capped below 4 GiB because the entry stub's
/// delta arithmetic is 32-bit; setup and purgatory below 640 KiB
/// for the 32-bit entry; initrd top-down under `initrd_addr_max`.
/// Every segment must fit one RAM range and avoid the others; any
/// failure is [`Error::InvalidBzImage`], reported before a byte is
/// copied.
pub fn plan_bzimage_load(
    ranges: &[RamRange],
    header: &SetupHeader,
    setup_len: u64,
    purgatory_len: u64,
    initrd_len: u64,
) -> Result<LoadPlan, Error> {
    if !header.relocatable
        || header.kernel_alignment == 0
        || !header.kernel_alignment.is_power_of_two()
        || header.min_alignment > 31
        || header.init_size == 0
        || setup_len == 0
        || purgatory_len == 0
    {
        return Err(Error::InvalidBzImage);
    }
    // Effective placement grid: the protocol's min_alignment
    // (log2) can demand a coarser grid than kernel_alignment
    // names; placing on the finer grid would break the stub's
    // delta arithmetic the header advertised.
    let align = u64::from(header.kernel_alignment).max(1u64 << header.min_alignment);
    let kernel = locate_hole(
        ranges,
        &[],
        u64::from(header.init_size),
        align,
        header.pref_address,
        0x1_0000_0000,
        false,
    )
    .ok_or(Error::InvalidBzImage)?;
    let mut reserved = [
        (kernel, kernel + u64::from(header.init_size)),
        (0, 0),
        (0, 0),
    ];
    let setup = locate_hole(
        ranges,
        &reserved[..1],
        setup_len,
        0x1000,
        0,
        0xa_0000,
        false,
    )
    .ok_or(Error::InvalidBzImage)?;
    reserved[1] = (setup, setup + setup_len);
    let purgatory = locate_hole(
        ranges,
        &reserved[..2],
        purgatory_len,
        0x1000,
        0x3000,
        0xa_0000,
        false,
    )
    .ok_or(Error::InvalidBzImage)?;
    reserved[2] = (purgatory, purgatory + purgatory_len);
    let initrd = if initrd_len == 0 {
        None
    } else {
        Some(
            locate_hole(
                ranges,
                &reserved[..3],
                initrd_len,
                0x1000,
                0,
                u64::from(header.initrd_addr_max) + 1,
                true,
            )
            .ok_or(Error::InvalidBzImage)?,
        )
    };
    Ok(LoadPlan {
        kernel,
        setup,
        purgatory,
        initrd,
    })
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use crate::ElfImage;
    use std::{vec, vec::Vec};

    /// Synthetic kernel ELF: two PT_LOADs on the 2 MiB grid at the
    /// real 256 MiB load base, a gap between them, and a `.bss` tail
    /// (memsz > filesz) on the second. Entry `_start` sits after the
    /// shim slot; entry32 bytes are planted at image offset 0 and
    /// shim bytes at image offset 0x200.
    fn kernel_elf() -> Vec<u8> {
        let mut image = vec![0u8; 0x8000];
        image[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        image[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        image[18..20].copy_from_slice(&62u16.to_le_bytes()); // x86_64
        image[20..24].copy_from_slice(&1u32.to_le_bytes());
        // e_entry = load base + 0x280 (_start, after the shim).
        image[24..32].copy_from_slice(&0x1000_0280u64.to_le_bytes());
        image[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        image[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        image[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        image[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum
                                                            // Segment 0: .boot, file 0x1000..0x2000 at 0x1000_0000, R-X.
        let ph = 64;
        image[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes());
        image[ph + 4..ph + 8].copy_from_slice(&5u32.to_le_bytes());
        image[ph + 8..ph + 16].copy_from_slice(&0x1000u64.to_le_bytes());
        image[ph + 16..ph + 24].copy_from_slice(&0x1000_0000u64.to_le_bytes());
        image[ph + 24..ph + 32].copy_from_slice(&0x1000_0000u64.to_le_bytes());
        image[ph + 32..ph + 40].copy_from_slice(&0x1000u64.to_le_bytes());
        image[ph + 40..ph + 48].copy_from_slice(&0x1000u64.to_le_bytes());
        image[ph + 48..ph + 56].copy_from_slice(&0x1000u64.to_le_bytes());
        // Segment 1: data+bss, file 0x3000..0x3800 at +0x4000 (gap
        // 0x1000..0x4000 in the image), memsz extends to +0x6000.
        let ph = 64 + 56;
        image[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes());
        image[ph + 4..ph + 8].copy_from_slice(&6u32.to_le_bytes());
        image[ph + 8..ph + 16].copy_from_slice(&0x3000u64.to_le_bytes());
        image[ph + 16..ph + 24].copy_from_slice(&0xffff_ffff_8000_4000u64.to_le_bytes());
        image[ph + 24..ph + 32].copy_from_slice(&0x1000_4000u64.to_le_bytes());
        image[ph + 32..ph + 40].copy_from_slice(&0x800u64.to_le_bytes());
        image[ph + 40..ph + 48].copy_from_slice(&0x2000u64.to_le_bytes());
        image[ph + 48..ph + 56].copy_from_slice(&0x1000u64.to_le_bytes());
        // Entry markers at image offsets 0 and 0x200, payload markers.
        image[0x1000..0x1010].copy_from_slice(b"BZIMAGE-ENTRY32!");
        image[0x1000 + 0x200..0x1000 + 0x210].copy_from_slice(b"BZIMAGE-SHIM-64!");
        image[0x3000..0x3010].copy_from_slice(b"DATA-SEGMENT-OK!");
        image
    }

    fn emitted() -> Vec<u8> {
        let elf_bytes = kernel_elf();
        let elf = ElfImage::parse(&elf_bytes).unwrap();
        let mut out = vec![0xa5u8; bzimage_len(&elf).unwrap()];
        let info = emit_bzimage(&elf, &mut out).unwrap();
        assert_eq!(info.file_len, out.len());
        out
    }

    #[test]
    fn emit_round_trips_through_the_kernel_header_reader() {
        let image = emitted();
        // Byte-level pins at the protocol offsets.
        assert_eq!(&image[0x202..0x206], b"HdrS");
        assert_eq!(image[0x1f1], SETUP_SECTS);
        assert_eq!(u16::from_le_bytes([image[0x1fe], image[0x1ff]]), 0xaa55);
        assert_eq!(
            u16::from_le_bytes([image[0x206], image[0x207]]),
            PROTOCOL_VERSION
        );
        assert_eq!(image[0x200], 0xeb, "jump over the header");
        assert_eq!(image[0x234], 1, "relocatable, pref-bounded (module docs)");
        assert_eq!(image[0x235], 21, "min_alignment 2 MiB");
        // The reader the kernel parser uses round-trips the writer.
        let hdr = read_setup_header(&image).unwrap();
        assert_eq!(hdr.code32_start, 0x1000_0000);
        assert_eq!(hdr.pref_address, 0x1000_0000);
        assert_eq!(hdr.kernel_alignment, 0x20_0000);
        assert_eq!(hdr.xloadflags, XLF_KERNEL_64);
        assert_eq!(hdr.loadflags, LOADED_HIGH);
        assert_eq!(hdr.cmdline_size, 2048);
        assert_eq!(hdr.initrd_addr_max, 0x7fff_ffff);
        assert_eq!(
            (hdr.ramdisk_image, hdr.ramdisk_size, hdr.cmd_line_ptr),
            (0, 0, 0),
            "initrd/cmdline are loader-filled, never embedded"
        );
        // Sizes: payload covers gap + bss tail to +0x6000; init_size
        // is the page-rounded reservation (same here).
        assert_eq!(hdr.syssize, 0x6000 / 16);
        assert_eq!(hdr.init_size, 0x6000);
        let info = verify_bzimage(&image).unwrap();
        assert_eq!(info.payload_offset, 2560);
        assert_eq!(info.payload_len, 0x6000);
        assert_eq!(info.file_len, 2560 + 0x6000);
    }

    #[test]
    fn emit_places_segments_gaps_and_bss_tail() {
        let image = emitted();
        let payload = &image[PAYLOAD_OFFSET..];
        // 32-bit entry at the payload base and 64-bit shim at
        // payload + 0x200: the two places purgatory can jump.
        assert_eq!(&payload[0..0x10], b"BZIMAGE-ENTRY32!");
        assert_eq!(&payload[0x200..0x210], b"BZIMAGE-SHIM-64!");
        // Second segment at its physical offset, gap zero-filled
        // (the 0xa5 prefill must not survive anywhere it should not).
        assert_eq!(&payload[0x4000..0x4010], b"DATA-SEGMENT-OK!");
        assert!(payload[0x1000..0x4000].iter().all(|&b| b == 0), "gap");
        // .bss tail (+0x4800..+0x6000) rides in the file as zeros:
        // kexec copies syssize bytes and nothing else zeroes it.
        assert!(payload[0x4800..0x6000].iter().all(|&b| b == 0), "bss");
        // Setup area outside the header is zero: no setup code.
        assert!(image[..SETUP_HEADER_OFFSET].iter().all(|&b| b == 0));
        assert!(image[SETUP_HEADER_END..PAYLOAD_OFFSET]
            .iter()
            .all(|&b| b == 0));
    }

    #[test]
    fn emit_rejects_unplaceable_elfs_and_short_buffers() {
        // Load base off the 2 MiB grid: cannot describe honestly.
        let mut bytes = kernel_elf();
        bytes[64 + 16..64 + 24].copy_from_slice(&0x1000_1000u64.to_le_bytes());
        bytes[64 + 24..64 + 32].copy_from_slice(&0x1000_1000u64.to_le_bytes());
        bytes[24..32].copy_from_slice(&0x1000_1280u64.to_le_bytes());
        // Second segment moves with it to keep the ELF itself valid.
        let ph = 64 + 56;
        bytes[ph + 24..ph + 32].copy_from_slice(&0x1000_5000u64.to_le_bytes());
        let elf = ElfImage::parse(&bytes).unwrap();
        assert_eq!(bzimage_len(&elf), Err(Error::InvalidBzImage));

        // Entry at the shim slot itself: not the _start layout.
        let mut bytes = kernel_elf();
        bytes[24..32].copy_from_slice(&0x1000_0200u64.to_le_bytes());
        let elf = ElfImage::parse(&bytes).unwrap();
        assert_eq!(bzimage_len(&elf), Err(Error::InvalidBzImage));

        // Short output buffer.
        let bytes = kernel_elf();
        let elf = ElfImage::parse(&bytes).unwrap();
        let mut out = vec![0u8; bzimage_len(&elf).unwrap() - 1];
        assert_eq!(emit_bzimage(&elf, &mut out), Err(Error::BufferTooSmall));
    }

    #[test]
    fn verify_rejects_dishonest_or_damaged_images() {
        let good = emitted();
        let corrupt = |at: usize, byte: u8| {
            let mut image = good.clone();
            image[at] = byte;
            verify_bzimage(&image)
        };
        assert_eq!(corrupt(0x202, b'X'), Err(Error::BadMagic));
        // Dropping the relocatable claim (which would pin placement
        // at 1 MiB in the userspace loader), claiming EFI handover,
        // or pre-filling loader fields must fail verification.
        assert_eq!(corrupt(off::HDR_RELOCATABLE, 0), Err(Error::InvalidBzImage));
        assert_eq!(
            corrupt(off::HDR_XLOADFLAGS, (XLF_KERNEL_64 | 2) as u8),
            Err(Error::InvalidBzImage)
        );
        assert_eq!(
            corrupt(off::HDR_RAMDISK_SIZE, 1),
            Err(Error::InvalidBzImage)
        );
        assert_eq!(corrupt(0x10, 1), Err(Error::InvalidBzImage), "setup code");
        // Truncation and trailing garbage both break exact sizing.
        assert!(verify_bzimage(&good[..good.len() - 16]).is_err());
        let mut long = good.clone();
        long.extend_from_slice(&[0u8; 16]);
        assert_eq!(verify_bzimage(&long), Err(Error::InvalidBzImage));
        // A zeroed entry slot is padding where purgatory would jump.
        let mut image = good.clone();
        image[PAYLOAD_OFFSET + ENTRY32_OFFSET..PAYLOAD_OFFSET + ENTRY32_OFFSET + 16].fill(0);
        assert_eq!(verify_bzimage(&image), Err(Error::InvalidBzImage));
        let mut image = good;
        image[PAYLOAD_OFFSET + ENTRY64_OFFSET..PAYLOAD_OFFSET + ENTRY64_OFFSET + 16].fill(0);
        assert_eq!(verify_bzimage(&image), Err(Error::InvalidBzImage));
    }

    #[test]
    fn header_writer_reader_round_trip_and_param_validation() {
        let params = SetupParams {
            setup_sects: SETUP_SECTS,
            syssize_paragraphs: 0x600,
            code32_start: 0x1000_0000,
            kernel_alignment: KERNEL_ALIGNMENT,
            init_size: 0x6000,
            cmdline_size: CMDLINE_CAP as u32,
            initrd_addr_max: INITRD_ADDR_MAX,
        };
        let mut page = [0u8; 4096];
        write_setup_header(&mut page, &params).unwrap();
        let hdr = read_setup_header(&page).unwrap();
        assert_eq!(hdr.setup_sects, params.setup_sects);
        assert_eq!(hdr.syssize, params.syssize_paragraphs);
        assert_eq!(hdr.init_size, params.init_size);
        assert!(hdr.relocatable);
        // Zero setup_sects / non-power-of-two alignment are refused,
        // and a short buffer is BufferTooSmall, not a panic.
        let mut bad = params;
        bad.setup_sects = 0;
        assert_eq!(
            write_setup_header(&mut page, &bad),
            Err(Error::InvalidBzImage)
        );
        bad = params;
        bad.kernel_alignment = 3;
        assert_eq!(
            write_setup_header(&mut page, &bad),
            Err(Error::InvalidBzImage)
        );
        assert_eq!(
            write_setup_header(&mut page[..0x100], &params),
            Err(Error::BufferTooSmall)
        );
        assert_eq!(read_setup_header(&page[..0x100]), Err(Error::Truncated));
    }

    #[test]
    fn boot_params_header_accepts_zeroed_file_marks_only() {
        let params = SetupParams {
            setup_sects: SETUP_SECTS,
            syssize_paragraphs: 0x600,
            code32_start: 0x1000_0000,
            kernel_alignment: KERNEL_ALIGNMENT,
            init_size: 0x6000,
            cmdline_size: CMDLINE_CAP as u32,
            initrd_addr_max: INITRD_ADDR_MAX,
        };
        let mut page = [0u8; 4096];
        write_setup_header(&mut page, &params).unwrap();
        // A loader-constructed zero page with the file marks zeroed
        // parses through the boot-params reader and only there.
        page[off::HDR_MAGIC..off::HDR_MAGIC + 4].fill(0);
        page[off::HDR_BOOT_FLAG..off::HDR_BOOT_FLAG + 2].fill(0);
        assert_eq!(read_setup_header(&page), Err(Error::BadMagic));
        let hdr = read_boot_params_header(&page).unwrap();
        assert_eq!(hdr.code32_start, params.code32_start);
        assert_eq!(hdr.version, PROTOCOL_VERSION);
        // A wrong HdrS is still BadMagic in both readers.
        page[off::HDR_MAGIC] = b'X';
        assert_eq!(read_boot_params_header(&page), Err(Error::BadMagic));
        page[off::HDR_MAGIC..off::HDR_MAGIC + 4].fill(0);
        // The boot flag as kexec-tools delivers it (0x0055): judged
        // in a file, ignored in a zero page.
        page[off::HDR_BOOT_FLAG] = 0x55;
        assert_eq!(read_setup_header(&page), Err(Error::BadMagic));
        assert!(read_boot_params_header(&page).is_ok());
    }

    /// The guest memmap from the failing kexec-guest run (#4158):
    /// low RAM to 0x9fbff, main RAM 1 MiB..0x7ffdffff. A 0x9000
    /// purgatory below 640 KiB and a pref-sized kernel both fit;
    /// the load failed in kexec-tools because its range list was
    /// empty, not because the holes were absent.
    fn guest_ranges() -> [RamRange; 2] {
        [
            RamRange {
                start: 0x1000,
                end: 0x9_fc00,
            },
            RamRange {
                start: 0x10_0000,
                end: 0x7ffe_0000,
            },
        ]
    }

    #[test]
    fn plan_places_every_segment_in_the_guest_map() {
        let image = emitted();
        let mut hdr = read_setup_header(&image).unwrap();
        // The emitted fixture is tiny; plan with the real image's
        // shape (init_size ~0x134f6000 in the failing run).
        hdr.init_size = 0x134f_6000;
        let plan = plan_bzimage_load(&guest_ranges(), &hdr, 0x1_0000, 0x9000, 0x20_0000).unwrap();
        assert_eq!(plan.kernel, 0x1000_0000, "runtime start = pref_address");
        assert!(plan.setup < 0xa_0000 && plan.setup + 0x1_0000 <= 0xa_0000);
        assert!(plan.purgatory >= 0x3000 && plan.purgatory + 0x9000 <= 0xa_0000);
        assert!(
            plan.setup + 0x1_0000 <= plan.purgatory || plan.purgatory + 0x9000 <= plan.setup,
            "setup and purgatory must not overlap"
        );
        let initrd = plan.initrd.unwrap();
        assert!(initrd + 0x20_0000 <= u64::from(hdr.initrd_addr_max) + 1);
        assert!(
            initrd + 0x20_0000 <= plan.kernel || initrd >= plan.kernel + u64::from(hdr.init_size),
            "initrd must not overlap the kernel reservation"
        );
        // No initrd is a plan with initrd: None, not an error.
        let plan = plan_bzimage_load(&guest_ranges(), &hdr, 0x1_0000, 0x9000, 0).unwrap();
        assert_eq!(plan.initrd, None);
    }

    #[test]
    fn plan_refuses_maps_that_cannot_hold_the_image() {
        let image = emitted();
        let mut hdr = read_setup_header(&image).unwrap();
        hdr.init_size = 0x134f_6000;
        // Empty range list: the kexec-tools auto-mode regression
        // shape — every hole lookup fails, including purgatory's.
        assert_eq!(
            locate_hole(&[], &[], 0x9000, 0x1000, 0x3000, 0xa_0000, false),
            None
        );
        assert_eq!(
            plan_bzimage_load(&[], &hdr, 0x1_0000, 0x9000, 0),
            Err(Error::InvalidBzImage)
        );
        // RAM only below pref_address: no placement the stub can run.
        let low_only = [RamRange {
            start: 0x10_0000,
            end: 0x800_0000,
        }];
        assert_eq!(
            plan_bzimage_load(&low_only, &hdr, 0x1_0000, 0x9000, 0),
            Err(Error::InvalidBzImage)
        );
        // Kernel fits only above 4 GiB: refused, not claimed.
        let high_only = [
            RamRange {
                start: 0x1000,
                end: 0x9_fc00,
            },
            RamRange {
                start: 0x1_0000_0000,
                end: 0x2_0000_0000,
            },
        ];
        assert_eq!(
            plan_bzimage_load(&high_only, &hdr, 0x1_0000, 0x9000, 0),
            Err(Error::InvalidBzImage)
        );
        // Initrd that cannot fit under initrd_addr_max clear of the
        // kernel reservation.
        assert_eq!(
            plan_bzimage_load(&guest_ranges(), &hdr, 0x1_0000, 0x9000, 0x7000_0000),
            Err(Error::InvalidBzImage)
        );
        // A non-relocatable header is not a plan this code makes.
        hdr.relocatable = false;
        assert_eq!(
            plan_bzimage_load(&guest_ranges(), &hdr, 0x1_0000, 0x9000, 0),
            Err(Error::InvalidBzImage)
        );
    }

    #[test]
    fn locate_hole_honors_bounds_alignment_and_reserved() {
        let ranges = guest_ranges();
        // Bottom-up from pref, 2 MiB grid.
        assert_eq!(
            locate_hole(
                &ranges,
                &[],
                0x1000,
                0x20_0000,
                0x1000_0000,
                0x1_0000_0000,
                false
            ),
            Some(0x1000_0000)
        );
        // Reserved span at pref pushes the hole to the next grid slot.
        assert_eq!(
            locate_hole(
                &ranges,
                &[(0x1000_0000, 0x1020_0000)],
                0x1000,
                0x20_0000,
                0x1000_0000,
                0x1_0000_0000,
                false
            ),
            Some(0x1020_0000)
        );
        // Top-down under a cap, avoiding a reserved tail.
        assert_eq!(
            locate_hole(
                &ranges,
                &[(0x7ff0_0000, 0x7ffe_0000)],
                0x10_0000,
                0x1000,
                0,
                0x8000_0000,
                true
            ),
            Some(0x7fe0_0000)
        );
        // A hole may not straddle the gap between ranges.
        assert_eq!(
            locate_hole(&ranges, &[], 0x20_0000, 0x1000, 0, 0x20_0000, false),
            None
        );
    }
}
