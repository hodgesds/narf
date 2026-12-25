// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! NARF-to-NARF kexec: the loader half of the bzImage handoff
//! (issue #4008, reverse/general direction).
//!
//! Linux-to-NARF already works through the setup header + zero-page
//! parser ([`crate::bzimage`], `boot/src/x86_64/bzimage.rs`). This
//! module is what a NARF kernel needs to be the *loader*: validate a
//! `kexec_load(2)` segment list or a `kexec_file_load(2)` bzImage the
//! way Linux's compat personality promises, and build the zero page
//! (`struct boot_params`) the next kernel's parser will read —
//! e820 map, cmdline pointer, initramfs region, ACPI RSDP,
//! `screen_info` framebuffer, `setup_data` chain head, and the EFI
//! carryover block, at exactly the offsets the parser reads.
//!
//! Honesty contract, same as the header module: everything this
//! module cannot yet do is refused *by name* ([`Refusal`]), never
//! silently approximated. Crash-kernel (kdump) images, preserve-
//! context, foreign-arch images, and EFI runtime-service adoption
//! are named refusals; the quiesce-and-jump execute step (AP
//! parking, DMA/MSI quiesce, purgatory) is the next slice and is
//! likewise refused by name at the syscall surface until it lands.
//! Validation here is pure: it authorizes no dereference of the
//! physical addresses it checks.

use crate::bzimage::{off, read_setup_header, write_setup_header, SetupHeader, SetupParams};
use crate::Error;

/// `kexec_load` flags (`include/uapi/linux/kexec.h`).
pub const KEXEC_ON_CRASH: u64 = 0x0000_0001;
pub const KEXEC_PRESERVE_CONTEXT: u64 = 0x0000_0002;
pub const KEXEC_ARCH_MASK: u64 = 0xffff_0000;
/// `KEXEC_ARCH_X86_64` = `EM_X86_64 << 16`.
pub const KEXEC_ARCH_X86_64: u64 = 62 << 16;
/// `KEXEC_ARCH_AARCH64` = `EM_AARCH64 << 16`.
pub const KEXEC_ARCH_AARCH64: u64 = 183 << 16;

/// `kexec_file_load` flags (`include/uapi/linux/kexec.h`).
pub const KEXEC_FILE_UNLOAD: u64 = 0x0000_0001;
pub const KEXEC_FILE_ON_CRASH: u64 = 0x0000_0002;
pub const KEXEC_FILE_NO_INITRAMFS: u64 = 0x0000_0004;
pub const KEXEC_FILE_DEBUG: u64 = 0x0000_0008;
pub const KEXEC_FILE_NO_CMA: u64 = 0x0000_0010;

/// `KEXEC_SEGMENT_MAX`: Linux's cap on `kexec_load` segments.
pub const KEXEC_SEGMENT_MAX: usize = 16;

/// `LINUX_REBOOT_CMD_KEXEC`: `reboot(2)` executes a loaded image.
pub const REBOOT_CMD_KEXEC: u64 = 0x4558_4543;

/// Size of `struct boot_params`. The zero page is one page by ABI.
pub const ZERO_PAGE_SIZE: usize = 4096;

/// `e820_table` capacity in the zero page (protocol ABI).
pub const E820_MAX_ENTRIES: usize = 128;

/// A named refusal: a kexec request this kernel understands and
/// deliberately does not perform yet. The syscall surface maps
/// these to Linux errnos; the name is what logs and docs cite, so a
/// refusal is never mistaken for a malformed request.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// `KEXEC_ON_CRASH` / `KEXEC_FILE_ON_CRASH`: no crash-kernel
    /// (kdump) reservation or panic-path jump exists yet.
    CrashKernel,
    /// `KEXEC_PRESERVE_CONTEXT`: no context save/restore exists.
    PreserveContext,
    /// The image names a different architecture than the loader.
    ArchMismatch,
    /// EFI runtime services are recorded on carryover, not adopted
    /// (`SetVirtualAddressMap` already ran under the first kernel).
    EfiRuntimeAdoption,
    /// The execute step — AP parking, DMA/MSI quiesce, purgatory
    /// jump — is the next slice; a validated load is not staged.
    ExecuteNotYet,
    /// Execute authority is not the initial pid namespace's
    /// `CAP_SYS_BOOT`: a container owner must not kexec the host.
    ExecuteAuthority,
}

impl Refusal {
    pub const fn name(self) -> &'static str {
        match self {
            Refusal::CrashKernel => "kexec crash-kernel (kdump) image",
            Refusal::PreserveContext => "kexec preserve-context",
            Refusal::ArchMismatch => "kexec foreign-arch image",
            Refusal::EfiRuntimeAdoption => "kexec EFI runtime-service adoption",
            Refusal::ExecuteNotYet => "kexec execute (quiesce + purgatory jump)",
            Refusal::ExecuteAuthority => "kexec execute without initial-namespace CAP_SYS_BOOT",
        }
    }
}

/// Why a kexec request was rejected: malformed (Linux `-EINVAL`
/// territory) or understood-but-refused ([`Refusal`]).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum KexecError {
    Invalid(Error),
    Refused(Refusal),
}

impl From<Error> for KexecError {
    fn from(error: Error) -> Self {
        KexecError::Invalid(error)
    }
}

/// One `struct kexec_segment` as copied from userspace: copy
/// `bufsz` bytes from user buffer `buf` to physical `mem`, zeroing
/// up to `memsz`. Addresses are integers; nothing here dereferences
/// them.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Segment {
    pub buf: u64,
    pub bufsz: u64,
    pub mem: u64,
    pub memsz: u64,
}

/// A validated `kexec_load` request.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct LoadPlan {
    pub entry: u64,
    pub segment_count: usize,
    /// Total physical span the segments occupy, bytes.
    pub total_memsz: u64,
}

/// Validate a `kexec_load(entry, nr_segments, segments, flags)`
/// request for an x86_64 loader. Linux order: flags first (unknown
/// bits and the arch field), then the segment list. A segment must
/// be page-aligned in `mem`/`memsz`, hold its buffer
/// (`bufsz <= memsz`), not overlap another segment, and the entry
/// point must land inside a segment — purgatory jumps there, so an
/// entry outside the loaded image is a jump into whatever RAM
/// happens to hold.
pub fn validate_kexec_load(
    entry: u64,
    segments: &[Segment],
    flags: u64,
) -> Result<LoadPlan, KexecError> {
    if flags & KEXEC_ON_CRASH != 0 {
        return Err(KexecError::Refused(Refusal::CrashKernel));
    }
    if flags & KEXEC_PRESERVE_CONTEXT != 0 {
        return Err(KexecError::Refused(Refusal::PreserveContext));
    }
    // Arch field: 0 means "native" to Linux's loader; anything but
    // native-or-x86_64 is a foreign image, refused by name rather
    // than loaded and jumped into.
    match flags & KEXEC_ARCH_MASK {
        0 | KEXEC_ARCH_X86_64 => {}
        _ => return Err(KexecError::Refused(Refusal::ArchMismatch)),
    }
    if flags & !(KEXEC_ON_CRASH | KEXEC_PRESERVE_CONTEXT | KEXEC_ARCH_MASK) != 0 {
        return Err(Error::InvalidSegment.into());
    }
    if segments.is_empty() || segments.len() > KEXEC_SEGMENT_MAX {
        return Err(Error::InvalidSegment.into());
    }
    let mut total_memsz: u64 = 0;
    let mut entry_covered = false;
    for (i, segment) in segments.iter().enumerate() {
        let end = segment
            .mem
            .checked_add(segment.memsz)
            .ok_or(Error::Overflow)?;
        // The user buffer range must not wrap either: staging will
        // copy `bufsz` bytes from `buf`, and a wrapping range would
        // pass a naive end-pointer check and copy from low memory.
        // (Range-in-user-space is the syscall layer's check; this
        // pure validator only refuses arithmetic that cannot name
        // a real buffer.)
        segment
            .buf
            .checked_add(segment.bufsz)
            .ok_or(Error::Overflow)?;
        if segment.memsz == 0
            || segment.bufsz > segment.memsz
            || segment.mem % crate::PAGE_SIZE != 0
            || segment.memsz % crate::PAGE_SIZE != 0
            || (segment.bufsz != 0 && segment.buf == 0)
        {
            return Err(Error::InvalidSegment.into());
        }
        for other in &segments[..i] {
            let other_end = other.mem + other.memsz;
            if segment.mem < other_end && other.mem < end {
                return Err(Error::Overlap.into());
            }
        }
        total_memsz = total_memsz
            .checked_add(segment.memsz)
            .ok_or(Error::Overflow)?;
        entry_covered |= entry >= segment.mem && entry < end;
    }
    if !entry_covered {
        return Err(Error::InvalidSegment.into());
    }
    Ok(LoadPlan {
        entry,
        segment_count: segments.len(),
        total_memsz,
    })
}

/// A validated `kexec_file_load` request: the image is a bzImage
/// whose setup header this kernel's own parser accepts, so a
/// NARF-emitted image (#4056) and a Linux bzImage take the same
/// path — general-purpose kexec, not a NARF-only format.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FileLoadPlan {
    pub header: SetupHeader,
    /// Payload offset in the file: `(setup_sects + 1) * 512`.
    pub payload_offset: usize,
    /// Payload bytes to place at `code32_start`: `syssize * 16`.
    pub payload_len: usize,
    pub no_initramfs: bool,
}

/// Validate `kexec_file_load(kernel_fd, initrd_fd, cmdline_len,
/// cmdline, flags)` given the start of the kernel image, which
/// holds its setup header, and the length of the whole file.
/// The caller need not have the image in memory. `cmdline_len`
/// includes the terminating NUL, as Linux counts it; the image's
/// advertised `cmdline_size` is the bound, so an over-long cmdline
/// is refused at load instead of truncated at boot.
pub fn validate_kexec_file_load(
    head: &[u8],
    image_len: usize,
    cmdline_len: usize,
    flags: u64,
) -> Result<FileLoadPlan, KexecError> {
    if flags & KEXEC_FILE_ON_CRASH != 0 {
        return Err(KexecError::Refused(Refusal::CrashKernel));
    }
    let known =
        KEXEC_FILE_UNLOAD | KEXEC_FILE_ON_CRASH | KEXEC_FILE_NO_INITRAMFS | KEXEC_FILE_DEBUG;
    // KEXEC_FILE_NO_CMA is a placement hint with no meaning without
    // a CMA allocator; accept-and-ignore would be a silent lie, so
    // it falls in the unknown-bits refusal below.
    if flags & !known != 0 {
        return Err(Error::InvalidSegment.into());
    }
    if flags & KEXEC_FILE_UNLOAD != 0 {
        // Unload names no image; the caller handles it before
        // reading the fd. Reaching here with an image is malformed.
        return Err(Error::InvalidSegment.into());
    }
    let header = read_setup_header(head)?;
    let payload_offset = (usize::from(header.setup_sects) + 1) * 512;
    let payload_len =
        usize::try_from(u64::from(header.syssize) * 16).map_err(|_| Error::Overflow)?;
    if header.syssize == 0
        || payload_offset
            .checked_add(payload_len)
            .is_none_or(|end| end > image_len)
    {
        return Err(Error::Truncated.into());
    }
    if header.code32_start == 0 || header.init_size == 0 {
        return Err(Error::InvalidBzImage.into());
    }
    // Header geometry the placement slice will trust:
    // setup_sects 0 is the legacy "means 4" ambiguity an honest
    // header avoids (payload offset above would be wrong);
    // init_size must cover the payload it reserves for;
    // alignment fields must describe a real grid.
    if header.setup_sects == 0
        || u64::from(header.init_size) < payload_len as u64
        || header.kernel_alignment == 0
        || !header.kernel_alignment.is_power_of_two()
        || header.min_alignment > 31
    {
        return Err(Error::InvalidBzImage.into());
    }
    if cmdline_len > header.cmdline_size as usize {
        return Err(Error::InvalidCommandLine.into());
    }
    Ok(FileLoadPlan {
        header,
        payload_offset,
        payload_len,
        no_initramfs: flags & KEXEC_FILE_NO_INITRAMFS != 0,
    })
}

/// A physical range `[start, start + len)` the staging planner
/// must keep clear of. Addresses are integers; planning authorizes
/// no dereference.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PhysRange {
    pub start: u64,
    pub len: u64,
}

impl PhysRange {
    fn end(self) -> Result<u64, KexecError> {
        self.start
            .checked_add(self.len)
            .ok_or(Error::Overflow.into())
    }

    fn overlaps(self, start: u64, end: u64) -> bool {
        self.len != 0 && start < self.start + self.len && self.start < end
    }
}

/// Where a validated load will be staged before execute (#4274
/// slice 1): one staging buffer per segment, plus a contiguous
/// control block holding the purgatory page, the zero page, and
/// the cmdline. Staging is the copy purgatory reads from after
/// quiesce, so no staging range may overlap a segment
/// *destination* — the copy would overwrite its own source — nor
/// a reserved range, nor memory the running kernel still owns.
/// Destinations, by contrast, may overwrite the running kernel:
/// that is the point of kexec, and it happens only after AP
/// parking and DMA/MSI quiesce on the execute slice.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct StagingPlan {
    pub entry: u64,
    /// Staging base per segment, in segment order; entries past
    /// `segment_count` are 0.
    pub segment_staging: [u64; KEXEC_SEGMENT_MAX],
    pub segment_count: usize,
    /// Purgatory page (control block base).
    pub purgatory: u64,
    /// Zero page (`struct boot_params`), one page past purgatory.
    pub zero_page: u64,
    /// Cmdline buffer past the zero page; 0 when `cmdline_len`
    /// is 0 (no cmdline staged).
    pub cmdline: u64,
    /// Total staged bytes: segments plus the control block.
    pub total_staged: u64,
}

/// Plan staging for a `kexec_load` request against the loader's
/// e820 map. Pure: allocates nothing, copies nothing.
///
/// - `reserved`: ranges neither a destination nor staging may
///   touch (firmware, ACPI NVS/reclaim the next kernel still
///   needs, device BAR windows described as RAM, …).
/// - `staging_excluded`: ranges staging may not touch but a
///   destination may overwrite after quiesce (the running
///   kernel image, its allocator arenas).
/// - `cmdline_len` includes the terminating NUL, as Linux
///   counts it; 0 stages no cmdline.
///
/// Every destination must lie wholly inside one usable (kind 1)
/// e820 range — a destination spanning a reserved hole would
/// have purgatory write the hole. Staging is placed top-down
/// (highest usable RAM first) so low memory stays free for the
/// next kernel's early allocations, page-aligned, outside every
/// destination, reserved, and excluded range. No fit is
/// [`Error::InvalidMemoryMap`], never a partial plan.
pub fn plan_staging(
    entry: u64,
    segments: &[Segment],
    flags: u64,
    e820: &[E820Entry],
    reserved: &[PhysRange],
    staging_excluded: &[PhysRange],
    cmdline_len: usize,
) -> Result<StagingPlan, KexecError> {
    let load = validate_kexec_load(entry, segments, flags)?;
    if e820.is_empty() || e820.len() > E820_MAX_ENTRIES {
        return Err(Error::InvalidMemoryMap.into());
    }
    if cmdline_len > crate::CMDLINE_CAP {
        return Err(Error::InvalidCommandLine.into());
    }
    for range in reserved.iter().chain(staging_excluded) {
        range.end()?;
    }
    // Usable ranges, validated once.
    let mut usable = [PhysRange { start: 0, len: 0 }; E820_MAX_ENTRIES];
    let mut usable_count = 0;
    for entry in e820 {
        let range = PhysRange {
            start: entry.addr,
            len: entry.size,
        };
        range.end()?;
        if entry.kind == 1 && entry.size != 0 {
            usable[usable_count] = range;
            usable_count += 1;
        }
    }
    if usable_count == 0 {
        return Err(Error::InvalidMemoryMap.into());
    }
    let usable = &usable[..usable_count];

    // Destinations: wholly inside one usable range, clear of
    // reserved. Overwriting the running kernel (staging_excluded)
    // is allowed here and only here.
    for segment in segments {
        let end = segment.mem + segment.memsz;
        if !usable
            .iter()
            .any(|r| segment.mem >= r.start && end <= r.start + r.len)
            || reserved.iter().any(|r| r.overlaps(segment.mem, end))
            // A non-usable e820 entry overlapping the destination
            // is a hole in the map itself (reserved/NVS/unusable
            // described twice): purgatory must not write it even
            // if a usable entry also covers the range.
            || e820.iter().any(|entry| {
                entry.kind != 1
                    && entry.size != 0
                    && segment.mem < entry.addr + entry.size
                    && entry.addr < end
            })
        {
            return Err(Error::InvalidMemoryMap.into());
        }
    }

    let cmdline_pages = (cmdline_len as u64).div_ceil(crate::PAGE_SIZE);
    let control_len = (2 + cmdline_pages) * crate::PAGE_SIZE;
    let mut allocated = [PhysRange { start: 0, len: 0 }; KEXEC_SEGMENT_MAX + 1];
    let mut allocated_count = 0;
    let mut total_staged: u64 = 0;

    // Top-down first fit for one page-aligned block, outside
    // destinations, reserved, excluded, and prior allocations.
    let place = |size: u64, allocated: &[PhysRange]| -> Result<u64, KexecError> {
        // Candidate ranges in descending end order without
        // sorting the caller's map: repeatedly take the highest
        // usable end not yet tried.
        let mut tried_above = u64::MAX;
        loop {
            let mut best: Option<PhysRange> = None;
            for range in usable {
                let end = range.start + range.len;
                if end < tried_above && best.is_none_or(|b: PhysRange| end > b.start + b.len) {
                    best = Some(*range);
                }
            }
            let Some(range) = best else {
                return Err(Error::InvalidMemoryMap.into());
            };
            tried_above = range.start + range.len;
            if range.len < size {
                continue;
            }
            let mut candidate = (range.start + range.len - size) & !(crate::PAGE_SIZE - 1);
            loop {
                if candidate < range.start {
                    break;
                }
                let end = candidate + size;
                if end > range.start + range.len {
                    // Alignment pushed the block past the range
                    // end only when the range itself is unaligned;
                    // step down one page and retry.
                    if candidate == 0 {
                        break;
                    }
                    candidate -= crate::PAGE_SIZE;
                    continue;
                }
                let blocker = segments
                    .iter()
                    .map(|s| PhysRange {
                        start: s.mem,
                        len: s.memsz,
                    })
                    .chain(reserved.iter().copied())
                    .chain(staging_excluded.iter().copied())
                    .chain(allocated.iter().copied())
                    .find(|r| r.overlaps(candidate, end));
                match blocker {
                    None => return Ok(candidate),
                    Some(blocker) => {
                        // Slide below the blocker; strictly
                        // decreasing, so this terminates.
                        if blocker.start < size {
                            break;
                        }
                        candidate = (blocker.start - size) & !(crate::PAGE_SIZE - 1);
                    }
                }
            }
        }
    };

    let control = place(control_len, &allocated[..allocated_count])?;
    allocated[allocated_count] = PhysRange {
        start: control,
        len: control_len,
    };
    allocated_count += 1;
    total_staged = total_staged
        .checked_add(control_len)
        .ok_or(Error::Overflow)?;

    let mut segment_staging = [0u64; KEXEC_SEGMENT_MAX];
    for (i, segment) in segments.iter().enumerate() {
        let base = place(segment.memsz, &allocated[..allocated_count])?;
        segment_staging[i] = base;
        allocated[allocated_count] = PhysRange {
            start: base,
            len: segment.memsz,
        };
        allocated_count += 1;
        total_staged = total_staged
            .checked_add(segment.memsz)
            .ok_or(Error::Overflow)?;
    }

    Ok(StagingPlan {
        entry: load.entry,
        segment_staging,
        segment_count: load.segment_count,
        purgatory: control,
        zero_page: control + crate::PAGE_SIZE,
        cmdline: if cmdline_len == 0 {
            0
        } else {
            control + 2 * crate::PAGE_SIZE
        },
        total_staged,
    })
}

/// One ordered step of the execute sequence (#4274). The
/// order is the safety argument: APs park first so no other
/// CPU runs loader code while devices quiesce; DMA/MSI
/// quiesce and IOMMU teardown precede the staging copy so no
/// device writes into a destination mid-copy; the purgatory
/// jump is last and never returns.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ExecuteStep {
    /// INIT every AP and wait for it to park (the BSP need
    /// not be MADT CPU 0 after a kexec handoff).
    ParkAps,
    /// Park every device's bus mastering and MSI/MSI-X
    /// delivery (the send side of #4204/#4268).
    QuiesceDmaMsi,
    /// Tear down IOMMU translation so no stale table walks
    /// loader memory after the jump.
    TeardownIommu,
    /// Purgatory copies each staging buffer to its segment
    /// destination (destinations may overwrite the loader).
    CopyStagingToDestinations,
    /// Jump to the entry point with `%rsi` = zero page
    /// (`code32_start + 0x200` for a bzImage payload).
    JumpPurgatory,
}

/// A validated execute request: everything the quiesce-and-
/// jump slice will consume, decided before anything parks.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ExecutePlan {
    pub entry: u64,
    pub purgatory: u64,
    pub zero_page: u64,
    pub steps: [ExecuteStep; 5],
}

/// Inputs to [`plan_execute`], reduced to what the planner
/// decides. `staging` is the plan [`plan_staging`] produced
/// for the loaded image, once staging ownership exists.
#[derive(Copy, Clone, Debug)]
pub struct ExecuteRequest {
    pub staging: Option<StagingPlan>,
    /// `kexec_load` flags the image was loaded with.
    pub flags: u64,
    /// Caller holds `CAP_SYS_BOOT` over the *initial* pid
    /// namespace's user namespace (not a container's).
    pub initial_ns_cap_sys_boot: bool,
    /// The request asks to adopt EFI runtime services.
    pub efi_runtime_adoption: bool,
}

/// Plan `reboot(LINUX_REBOOT_CMD_KEXEC)` execution, or refuse
/// by name. Pure: parks nothing, copies nothing, jumps
/// nowhere — the execute slice runs [`ExecutePlan::steps`]
/// in order and any step failure before the copy leaves the
/// loader running (after the copy starts there is no way
/// back, which is why every refusal is decidable here).
///
/// Authority is checked first, as Linux checks
/// `CAP_SYS_BOOT` before looking at the request: a container
/// owner holding the capability over its own namespace gets
/// the named refusal, never a host kexec.
pub fn plan_execute(request: &ExecuteRequest) -> Result<ExecutePlan, KexecError> {
    if !request.initial_ns_cap_sys_boot {
        return Err(KexecError::Refused(Refusal::ExecuteAuthority));
    }
    if request.flags & KEXEC_ON_CRASH != 0 {
        return Err(KexecError::Refused(Refusal::CrashKernel));
    }
    if request.flags & KEXEC_PRESERVE_CONTEXT != 0 {
        return Err(KexecError::Refused(Refusal::PreserveContext));
    }
    if request.efi_runtime_adoption {
        return Err(KexecError::Refused(Refusal::EfiRuntimeAdoption));
    }
    let staging = request
        .staging
        .ok_or(KexecError::Refused(Refusal::ExecuteNotYet))?;
    // Revalidate the staging plan's own geometry: the copy
    // step trusts these addresses after quiesce, when there is
    // no way back, so a hand-built plan with an unaligned or
    // overlapping control block must refuse here, decidably.
    if staging.segment_count == 0
        || staging.segment_count > KEXEC_SEGMENT_MAX
        || staging.entry == 0
        || staging.purgatory == 0
        || staging.purgatory % crate::PAGE_SIZE != 0
        || staging.zero_page != staging.purgatory + crate::PAGE_SIZE
        || (staging.cmdline != 0 && staging.cmdline != staging.zero_page + crate::PAGE_SIZE)
    {
        return Err(Error::InvalidSegment.into());
    }
    for (i, base) in staging.segment_staging[..staging.segment_count]
        .iter()
        .enumerate()
    {
        if *base == 0
            || base % crate::PAGE_SIZE != 0
            || staging.segment_staging[..i].contains(base)
            || *base == staging.purgatory
            || *base == staging.zero_page
        {
            return Err(Error::InvalidSegment.into());
        }
    }
    Ok(ExecutePlan {
        entry: staging.entry,
        purgatory: staging.purgatory,
        zero_page: staging.zero_page,
        steps: [
            ExecuteStep::ParkAps,
            ExecuteStep::QuiesceDmaMsi,
            ExecuteStep::TeardownIommu,
            ExecuteStep::CopyStagingToDestinations,
            ExecuteStep::JumpPurgatory,
        ],
    })
}

/// Lifecycle of the single normal-kexec image slot (#4274
/// staging ownership): the state `/sys/kernel/kexec_loaded`
/// reports and the execute path consumes. Linux keeps one
/// loaded image; a second load replaces it only through an
/// explicit unload or a fresh load that frees the old staging
/// first, and execute is one-way. Modelling the transitions
/// here, pure, means the syscall/sysfs wiring cannot invent a
/// state (loaded-but-not-staged, executing-but-unloadable)
/// the planners never validated.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LoadedState {
    /// Nothing staged: `kexec_loaded` reads 0, execute refuses
    /// [`Refusal::ExecuteNotYet`], unload is a successful no-op
    /// (Linux `KEXEC_FILE_UNLOAD` on an empty slot).
    Empty,
    /// A validated image owns its staging pages: `kexec_loaded`
    /// reads 1. The plan is the one [`plan_staging`] produced;
    /// execute revalidates it through [`plan_execute`].
    Staged(StagingPlan),
    /// Execute has begun (APs parking / quiesce running): the
    /// slot is frozen. Load and unload refuse — freeing staging
    /// pages under a running quiesce is how purgatory copies
    /// from reused RAM.
    Executing(StagingPlan),
}

/// The loaded-image slot: state plus a generation that bumps on
/// every transition, so a sysfs reader or a second loader can
/// tell "same image" from "replaced under me" without comparing
/// plans.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct LoadedImage {
    state: LoadedState,
    generation: u64,
}

impl Default for LoadedImage {
    fn default() -> Self {
        Self::new()
    }
}

impl LoadedImage {
    /// An empty slot at generation 0 (boot state).
    pub const fn new() -> Self {
        Self {
            state: LoadedState::Empty,
            generation: 0,
        }
    }

    /// Current state.
    pub const fn state(&self) -> LoadedState {
        self.state
    }

    /// Transition generation; bumps on load, unload and
    /// execute-begin, never wraps silently (saturates, and a
    /// saturated generation still distinguishes every state a
    /// boot can realistically reach).
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// `/sys/kernel/kexec_loaded` value: 1 only when an image
    /// is actually staged (or executing), never for a merely
    /// validated request.
    pub const fn kexec_loaded(&self) -> u8 {
        match self.state {
            LoadedState::Empty => 0,
            LoadedState::Staged(_) | LoadedState::Executing(_) => 1,
        }
    }

    /// `/sys/kernel/kexec_crash_loaded` value: crash images are
    /// refused by name ([`Refusal::CrashKernel`]) at load, so
    /// this is honestly always 0 until kdump exists.
    pub const fn kexec_crash_loaded(&self) -> u8 {
        0
    }

    /// Stage `plan`, replacing any staged image. Returns the
    /// replaced plan so the caller frees its staging pages
    /// *after* the new image is recorded — never before, or a
    /// failed replacement leaves the slot claiming an image
    /// whose pages were freed. Refuses while executing, and
    /// refuses crash/preserve flags by name exactly as
    /// [`validate_kexec_load`] does, so the slot cannot be used
    /// to launder a refused load into a staged one.
    pub fn load(
        &mut self,
        plan: StagingPlan,
        flags: u64,
    ) -> Result<Option<StagingPlan>, KexecError> {
        if flags & KEXEC_ON_CRASH != 0 {
            return Err(KexecError::Refused(Refusal::CrashKernel));
        }
        if flags & KEXEC_PRESERVE_CONTEXT != 0 {
            return Err(KexecError::Refused(Refusal::PreserveContext));
        }
        match self.state {
            LoadedState::Executing(_) => Err(KexecError::Refused(Refusal::ExecuteNotYet)),
            LoadedState::Empty => {
                self.state = LoadedState::Staged(plan);
                self.generation = self.generation.saturating_add(1);
                Ok(None)
            }
            LoadedState::Staged(old) => {
                self.state = LoadedState::Staged(plan);
                self.generation = self.generation.saturating_add(1);
                Ok(Some(old))
            }
        }
    }

    /// Unload the staged image, returning its plan so the
    /// caller frees the staging pages. Empty-slot unload is a
    /// successful no-op (Linux semantics); unload while
    /// executing refuses.
    pub fn unload(&mut self) -> Result<Option<StagingPlan>, KexecError> {
        match self.state {
            LoadedState::Empty => Ok(None),
            LoadedState::Staged(plan) => {
                self.state = LoadedState::Empty;
                self.generation = self.generation.saturating_add(1);
                Ok(Some(plan))
            }
            LoadedState::Executing(_) => Err(KexecError::Refused(Refusal::ExecuteNotYet)),
        }
    }

    /// Begin execute: plan it through [`plan_execute`] (which
    /// revalidates authority, flags and staging geometry) and,
    /// only on success, freeze the slot in
    /// [`LoadedState::Executing`]. A refused execute leaves the
    /// slot exactly as it was — still staged, still unloadable.
    pub fn begin_execute(
        &mut self,
        flags: u64,
        initial_ns_cap_sys_boot: bool,
        efi_runtime_adoption: bool,
    ) -> Result<ExecutePlan, KexecError> {
        let staging = match self.state {
            LoadedState::Staged(plan) => Some(plan),
            LoadedState::Empty => None,
            LoadedState::Executing(_) => return Err(KexecError::Refused(Refusal::ExecuteNotYet)),
        };
        let plan = plan_execute(&ExecuteRequest {
            staging,
            flags,
            initial_ns_cap_sys_boot,
            efi_runtime_adoption,
        })?;
        if let LoadedState::Staged(staged) = self.state {
            self.state = LoadedState::Executing(staged);
            self.generation = self.generation.saturating_add(1);
        }
        Ok(plan)
    }

    /// Abort an execute that failed before the staging copy
    /// started (the only point of no return is
    /// [`ExecuteStep::CopyStagingToDestinations`]): the slot
    /// returns to staged so the operator can unload or retry.
    /// Aborting a non-executing slot is a no-op refusal-free
    /// `false`, so error paths can call it unconditionally.
    pub fn abort_execute(&mut self) -> bool {
        match self.state {
            LoadedState::Executing(plan) => {
                self.state = LoadedState::Staged(plan);
                self.generation = self.generation.saturating_add(1);
                true
            }
            _ => false,
        }
    }
}

/// One e820 entry as the zero page carries it. `kind` is the raw
/// e820 type (1 usable, 2 reserved, 3 ACPI reclaimable, 4 NVS,
/// 5 unusable) — the next kernel's parser maps it, the loader
/// copies it verbatim from its own memory map.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct E820Entry {
    pub addr: u64,
    pub size: u64,
    pub kind: u32,
}

/// `screen_info` linear framebuffer to carry over, when the loader
/// has one. `None` is a legitimate headless/text handoff.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Framebuffer {
    pub base: u64,
    pub width: u16,
    pub height: u16,
    pub depth: u16,
    pub pitch: u16,
}

/// EFI carryover to stamp into `efi_info` + `secure_boot`. Recorded
/// for the next kernel's DMI/TPM/config-table carryover (#4269);
/// runtime services are *not* adopted (see
/// [`Refusal::EfiRuntimeAdoption`]).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct EfiCarryover {
    pub systab: u64,
    pub memmap: u64,
    pub memmap_size: u32,
    pub memdesc_size: u32,
    pub memdesc_version: u32,
    pub secure_boot: u8,
}

/// Everything the loader stamps into the zero page. Physical
/// addresses of buffers the loader has already placed (cmdline,
/// initramfs, `setup_data` chain); 0 means absent.
#[derive(Copy, Clone, Debug)]
pub struct Handoff<'a> {
    pub setup: SetupParams,
    pub e820: &'a [E820Entry],
    pub rsdp: u64,
    pub cmdline_ptr: u64,
    /// `(start, size)`; size 0 means no initramfs.
    pub ramdisk: (u64, u64),
    pub framebuffer: Option<Framebuffer>,
    pub setup_data: u64,
    pub efi: Option<EfiCarryover>,
}

// Zero-page offsets the setup header does not own (Linux
// `struct boot_params`); the parser in `boot/src/x86_64/bzimage.rs`
// reads exactly these.
mod zp {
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
    pub const EFI_INFO: usize = 0x1c0;
    pub const SECURE_BOOT: usize = 0x1ec;
    pub const E820_ENTRIES: usize = 0x1e8;
    pub const HDR_SETUP_DATA: usize = 0x250;
    pub const E820_TABLE: usize = 0x2d0;
    pub const E820_ENTRY_SIZE: usize = 20;
    /// `efi_loader_signature` for a 64-bit EFI loader (`EL64`).
    pub const EFI64_LOADER_SIGNATURE: u32 = 0x3436_4c45;
    /// `screen_info.capabilities`: 64-bit `lfb_base`.
    pub const VIDEO_CAPABILITY_64BIT_BASE: u32 = 1 << 1;
    /// `type_of_loader`: 0xD is kexec-tools, which Linux's own
    /// `kexec_file_load` gives too. It tells the next kernel that a
    /// kernel ran before it; 0xFF (no assigned ID) would not.
    pub const TYPE_OF_LOADER_KEXEC: u8 = 0xd0;
}

/// Build the zero page for the next kernel into `page` (zeroed
/// first; exactly [`ZERO_PAGE_SIZE`] bytes). The setup header is
/// stamped by the same writer that emits bzImage files, then the
/// loader-filled fields (`code32_start` already in `setup`,
/// ramdisk/cmdline pointers with their `ext_*` high halves, e820,
/// RSDP, framebuffer, EFI carryover) are filled in — the mirror
/// image of the parser, pinned by round-trip tests on both sides.
pub fn build_zero_page(page: &mut [u8], handoff: &Handoff<'_>) -> Result<(), KexecError> {
    if page.len() != ZERO_PAGE_SIZE {
        return Err(Error::BufferTooSmall.into());
    }
    if handoff.e820.is_empty() || handoff.e820.len() > E820_MAX_ENTRIES {
        return Err(Error::InvalidMemoryMap.into());
    }
    for entry in handoff.e820 {
        if entry.size == 0 || entry.addr.checked_add(entry.size).is_none() {
            return Err(Error::InvalidMemoryMap.into());
        }
    }
    let (ramdisk_image, ramdisk_size) = handoff.ramdisk;
    if ramdisk_size != 0 {
        // The header advertises `initrd_addr_max`; placing the
        // initrd above the bound the image declared would break
        // the contract the next kernel parsed. Refuse, don't clip.
        let end = ramdisk_image
            .checked_add(ramdisk_size)
            .ok_or(Error::Overflow)?;
        if ramdisk_image == 0 || end - 1 > u64::from(handoff.setup.initrd_addr_max) {
            return Err(Error::InvalidModule.into());
        }
    }
    if let Some(efi) = handoff.efi {
        // Stamp only a carryover block the next kernel can
        // parse: systab/memmap present and aligned, descriptor
        // geometry sane (memmap_size a whole number of
        // descriptors), secure_boot a boolean byte. A half-
        // described block stamped anyway would be recorded as
        // firmware truth by the receiving parser (#4269).
        if efi.systab == 0
            || efi.systab % 8 != 0
            || efi.memmap == 0
            || efi.memmap % 8 != 0
            || efi.memdesc_size < 40
            || efi.memdesc_version == 0
            || efi.memmap_size == 0
            || efi.memmap_size < efi.memdesc_size
            || efi.secure_boot > 1
        {
            return Err(Error::InvalidMemoryMap.into());
        }
    }
    if handoff.setup_data % 8 != 0 {
        return Err(Error::InvalidMemoryMap.into());
    }
    if handoff.rsdp != 0 && handoff.rsdp % 16 != 0 {
        return Err(Error::InvalidMemoryMap.into());
    }
    if let Some(fb) = handoff.framebuffer {
        let min_pitch = u32::from(fb.width) * u32::from(fb.depth) / 8;
        if fb.base == 0
            || fb.width == 0
            || fb.height == 0
            || fb.depth == 0
            || u32::from(fb.pitch) < min_pitch
        {
            return Err(Error::InvalidModule.into());
        }
    }

    page.fill(0);
    write_setup_header(page, &handoff.setup)?;
    let mut put = |at: usize, bytes: &[u8]| {
        page[at..at + bytes.len()].copy_from_slice(bytes);
    };
    put(off::HDR_TYPE_OF_LOADER, &[zp::TYPE_OF_LOADER_KEXEC]);
    put(
        off::HDR_RAMDISK_IMAGE,
        &(ramdisk_image as u32).to_le_bytes(),
    );
    put(
        zp::EXT_RAMDISK_IMAGE,
        &((ramdisk_image >> 32) as u32).to_le_bytes(),
    );
    put(off::HDR_RAMDISK_SIZE, &(ramdisk_size as u32).to_le_bytes());
    put(
        zp::EXT_RAMDISK_SIZE,
        &((ramdisk_size >> 32) as u32).to_le_bytes(),
    );
    put(
        off::HDR_CMD_LINE_PTR,
        &(handoff.cmdline_ptr as u32).to_le_bytes(),
    );
    put(
        zp::EXT_CMD_LINE_PTR,
        &((handoff.cmdline_ptr >> 32) as u32).to_le_bytes(),
    );
    put(zp::ACPI_RSDP_ADDR, &handoff.rsdp.to_le_bytes());
    put(zp::HDR_SETUP_DATA, &handoff.setup_data.to_le_bytes());
    put(zp::E820_ENTRIES, &[handoff.e820.len() as u8]);
    for (i, entry) in handoff.e820.iter().enumerate() {
        let at = zp::E820_TABLE + i * zp::E820_ENTRY_SIZE;
        put(at, &entry.addr.to_le_bytes());
        put(at + 8, &entry.size.to_le_bytes());
        put(at + 16, &entry.kind.to_le_bytes());
    }
    if let Some(fb) = handoff.framebuffer {
        put(zp::SCREEN_LFB_WIDTH, &fb.width.to_le_bytes());
        put(zp::SCREEN_LFB_HEIGHT, &fb.height.to_le_bytes());
        put(zp::SCREEN_LFB_DEPTH, &fb.depth.to_le_bytes());
        put(zp::SCREEN_LFB_BASE, &(fb.base as u32).to_le_bytes());
        put(
            zp::SCREEN_EXT_LFB_BASE,
            &((fb.base >> 32) as u32).to_le_bytes(),
        );
        put(zp::SCREEN_LFB_LINELENGTH, &fb.pitch.to_le_bytes());
        put(
            zp::SCREEN_CAPABILITIES,
            &zp::VIDEO_CAPABILITY_64BIT_BASE.to_le_bytes(),
        );
    }
    if let Some(efi) = handoff.efi {
        let at = zp::EFI_INFO;
        put(at, &zp::EFI64_LOADER_SIGNATURE.to_le_bytes());
        put(at + 4, &(efi.systab as u32).to_le_bytes());
        put(at + 8, &efi.memdesc_size.to_le_bytes());
        put(at + 12, &efi.memdesc_version.to_le_bytes());
        put(at + 16, &(efi.memmap as u32).to_le_bytes());
        put(at + 20, &efi.memmap_size.to_le_bytes());
        put(at + 24, &((efi.systab >> 32) as u32).to_le_bytes());
        put(at + 28, &((efi.memmap >> 32) as u32).to_le_bytes());
        put(zp::SECURE_BOOT, &[efi.secure_boot]);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use crate::bzimage::{KERNEL_ALIGNMENT, SETUP_SECTS};
    use std::vec;

    fn segment(mem: u64, memsz: u64) -> Segment {
        Segment {
            buf: 0x1000,
            bufsz: memsz,
            mem,
            memsz,
        }
    }

    #[test]
    fn load_accepts_native_and_x86_64_arch() {
        let segments = [segment(0x1000_0000, 0x20_0000), segment(0x8000, 0x1000)];
        for flags in [0, KEXEC_ARCH_X86_64] {
            let plan = validate_kexec_load(0x1000_0200, &segments, flags).unwrap();
            assert_eq!(plan.segment_count, 2);
            assert_eq!(plan.total_memsz, 0x20_1000);
        }
    }

    #[test]
    fn load_refuses_by_name() {
        let segments = [segment(0x1000_0000, 0x1000)];
        assert_eq!(
            validate_kexec_load(0x1000_0000, &segments, KEXEC_ON_CRASH),
            Err(KexecError::Refused(Refusal::CrashKernel))
        );
        assert_eq!(
            validate_kexec_load(0x1000_0000, &segments, KEXEC_PRESERVE_CONTEXT),
            Err(KexecError::Refused(Refusal::PreserveContext))
        );
        assert_eq!(
            validate_kexec_load(0x1000_0000, &segments, KEXEC_ARCH_AARCH64),
            Err(KexecError::Refused(Refusal::ArchMismatch))
        );
    }

    #[test]
    fn load_rejects_malformed_segments() {
        let good = segment(0x1000_0000, 0x2000);
        // Entry outside every segment.
        assert!(validate_kexec_load(0x2000_0000, &[good], 0).is_err());
        // Overlap.
        assert_eq!(
            validate_kexec_load(0x1000_0000, &[good, segment(0x1000_1000, 0x1000)], 0),
            Err(KexecError::Invalid(Error::Overlap))
        );
        // bufsz > memsz, unaligned mem, empty list, unknown flag.
        let mut bad = good;
        bad.bufsz = bad.memsz + 1;
        assert!(validate_kexec_load(0x1000_0000, &[bad], 0).is_err());
        assert!(validate_kexec_load(0x1000_0001, &[segment(0x1000_0001, 0x1000)], 0).is_err());
        assert!(validate_kexec_load(0x1000_0000, &[], 0).is_err());
        assert!(validate_kexec_load(0x1000_0000, &[good], 0x4).is_err());
        let many = vec![good; KEXEC_SEGMENT_MAX + 1];
        assert!(validate_kexec_load(0x1000_0000, &many, 0).is_err());
        // Wrapping user buffer range and wrapping physical range.
        let mut wrap_buf = good;
        wrap_buf.buf = u64::MAX - 0xfff;
        wrap_buf.bufsz = 0x1000;
        assert_eq!(
            validate_kexec_load(0x1000_0000, &[wrap_buf], 0),
            Err(KexecError::Invalid(Error::Overflow))
        );
        let wrap_mem = segment(u64::MAX - 0xfff, 0x1000);
        assert_eq!(
            validate_kexec_load(u64::MAX - 0xfff, &[wrap_mem], 0),
            Err(KexecError::Invalid(Error::Overflow))
        );
        // Null buffer with bytes to copy.
        let mut null_buf = good;
        null_buf.buf = 0;
        assert!(validate_kexec_load(0x1000_0000, &[null_buf], 0).is_err());
    }

    fn bzimage_file() -> std::vec::Vec<u8> {
        let mut image = vec![0u8; 2560 + 0x10_0000];
        write_setup_header(
            &mut image,
            &SetupParams {
                setup_sects: SETUP_SECTS,
                syssize_paragraphs: 0x10_0000 / 16,
                code32_start: 0x1000_0000,
                kernel_alignment: KERNEL_ALIGNMENT,
                init_size: 0x20_0000,
                cmdline_size: crate::CMDLINE_CAP as u32,
                initrd_addr_max: crate::bzimage::INITRD_ADDR_MAX,
            },
        )
        .unwrap();
        image
    }

    #[test]
    fn file_load_accepts_bzimage_and_bounds_cmdline() {
        let image = bzimage_file();
        let plan = validate_kexec_file_load(&image[..1024], image.len(), 64, 0).unwrap();
        assert_eq!(plan.payload_offset, 2560);
        assert_eq!(plan.payload_len, 0x10_0000);
        assert!(!plan.no_initramfs);
        assert!(
            validate_kexec_file_load(&image[..1024], image.len(), crate::CMDLINE_CAP + 1, 0)
                .is_err()
        );
        assert_eq!(
            validate_kexec_file_load(&image[..1024], image.len(), 0, KEXEC_FILE_ON_CRASH),
            Err(KexecError::Refused(Refusal::CrashKernel))
        );
        assert!(
            validate_kexec_file_load(&image[..1024], image.len(), 0, KEXEC_FILE_NO_CMA).is_err()
        );
        // Truncated payload and non-bzImage are malformed, not refused.
        assert!(validate_kexec_file_load(&image[..1024], 3000, 0, 0).is_err());
        assert!(validate_kexec_file_load(&[0u8; 1024], 4096, 0, 0).is_err());
    }

    fn handoff<'a>(e820: &'a [E820Entry]) -> Handoff<'a> {
        Handoff {
            setup: SetupParams {
                setup_sects: SETUP_SECTS,
                syssize_paragraphs: 0x50_0000,
                code32_start: 0x1000_0000,
                kernel_alignment: KERNEL_ALIGNMENT,
                init_size: 0x600_0000,
                cmdline_size: crate::CMDLINE_CAP as u32,
                initrd_addr_max: crate::bzimage::INITRD_ADDR_MAX,
            },
            e820,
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
        }
    }

    #[test]
    fn zero_page_round_trips_header_and_loader_fields() {
        let e820 = [
            E820Entry {
                addr: 0,
                size: 0x9fc00,
                kind: 1,
            },
            E820Entry {
                addr: 0x100000,
                size: 0x7ff0_0000,
                kind: 1,
            },
        ];
        let mut page = [0xa5u8; ZERO_PAGE_SIZE];
        build_zero_page(&mut page, &handoff(&e820)).unwrap();
        let header = read_setup_header(&page).unwrap();
        assert_eq!(header.code32_start, 0x1000_0000);
        assert_eq!(header.ramdisk_image, 0x2000_0000);
        assert_eq!(header.ramdisk_size, 0x40_0000);
        assert_eq!(header.cmd_line_ptr, 0x8000);
        assert_eq!(page[zp::E820_ENTRIES], 2);
        assert_eq!(
            u64::from_le_bytes(
                page[zp::ACPI_RSDP_ADDR..zp::ACPI_RSDP_ADDR + 8]
                    .try_into()
                    .unwrap()
            ),
            0x7f000
        );
        assert_eq!(
            u64::from_le_bytes(
                page[zp::HDR_SETUP_DATA..zp::HDR_SETUP_DATA + 8]
                    .try_into()
                    .unwrap()
            ),
            0x9000
        );
        assert_eq!(page[zp::SECURE_BOOT], 1);
    }

    #[test]
    fn zero_page_refuses_unhonest_handoffs() {
        let e820 = [E820Entry {
            addr: 0,
            size: 0x100000,
            kind: 1,
        }];
        let mut page = [0u8; ZERO_PAGE_SIZE];
        // Initrd above the advertised initrd_addr_max.
        let mut bad = handoff(&e820);
        bad.ramdisk = (0x8000_0000, 0x1000);
        assert!(build_zero_page(&mut page, &bad).is_err());
        // Unaligned RSDP, empty map, short page.
        let mut bad = handoff(&e820);
        bad.rsdp = 0x7f001;
        assert!(build_zero_page(&mut page, &bad).is_err());
        assert!(build_zero_page(&mut page, &handoff(&[])).is_err());
        assert!(build_zero_page(&mut page[..2048], &handoff(&e820)).is_err());
    }

    fn usable_map() -> [E820Entry; 3] {
        [
            E820Entry {
                addr: 0,
                size: 0x9fc00,
                kind: 1,
            },
            E820Entry {
                addr: 0x9fc00,
                size: 0x60400,
                kind: 2,
            },
            E820Entry {
                addr: 0x10_0000,
                size: 0x3f00_0000,
                kind: 1,
            },
        ]
    }

    #[test]
    fn staging_places_outside_destinations_and_excluded() {
        let e820 = usable_map();
        // Destination at the pref address; the running kernel
        // occupies the top 16 MiB staging would otherwise take.
        let segments = [segment(0x1000_0000, 0x20_0000), segment(0x8000, 0x1000)];
        let excluded = [PhysRange {
            start: 0x3f00_0000,
            len: 0x100_0000,
        }];
        let plan = plan_staging(0x1000_0200, &segments, 0, &e820, &[], &excluded, 64).unwrap();
        assert_eq!(plan.segment_count, 2);
        assert_eq!(plan.zero_page, plan.purgatory + 0x1000);
        assert_eq!(plan.cmdline, plan.purgatory + 0x2000);
        assert_eq!(plan.total_staged, 0x3000 + 0x20_0000 + 0x1000);
        let staged = [
            (plan.purgatory, 0x3000),
            (plan.segment_staging[0], 0x20_0000),
            (plan.segment_staging[1], 0x1000),
        ];
        for (base, len) in staged {
            assert_eq!(base % 0x1000, 0);
            // Inside usable RAM above 1 MiB, below the excluded
            // running kernel, clear of both destinations.
            assert!(base >= 0x10_0000 && base + len <= 0x3f00_0000);
            for segment in &segments {
                assert!(base + len <= segment.mem || base >= segment.mem + segment.memsz);
            }
        }
        // Staged blocks do not overlap each other.
        for (i, (base, len)) in staged.iter().enumerate() {
            for (other, other_len) in &staged[..i] {
                assert!(base + len <= *other || *base >= other + other_len);
            }
        }
        // No cmdline: control block is purgatory + zero page only.
        let plan = plan_staging(0x1000_0200, &segments, 0, &e820, &[], &[], 0).unwrap();
        assert_eq!(plan.cmdline, 0);
        assert_eq!(plan.total_staged, 0x2000 + 0x20_0000 + 0x1000);
    }

    #[test]
    fn staging_refuses_unusable_destinations_and_no_fit() {
        let e820 = usable_map();
        // Destination spanning the reserved hole below 1 MiB.
        assert_eq!(
            plan_staging(0x9f000, &[segment(0x9f000, 0x2000)], 0, &e820, &[], &[], 0),
            Err(KexecError::Invalid(Error::InvalidMemoryMap))
        );
        // Destination inside a caller-reserved range.
        let reserved = [PhysRange {
            start: 0x1000_0000,
            len: 0x20_0000,
        }];
        assert!(plan_staging(
            0x1000_0000,
            &[segment(0x1000_0000, 0x1000)],
            0,
            &e820,
            &reserved,
            &[],
            0
        )
        .is_err());
        // Destination may overwrite the running kernel
        // (staging_excluded), but staging may not sit in it:
        // exclude everything except the destination itself and
        // there is nowhere to stage.
        let excluded = [
            PhysRange {
                start: 0,
                len: 0x1000_0000,
            },
            PhysRange {
                start: 0x1000_1000,
                len: 0x2fff_f000,
            },
        ];
        assert!(plan_staging(
            0x1000_0000,
            &[segment(0x1000_0000, 0x1000)],
            0,
            &e820,
            &[],
            &excluded,
            0
        )
        .is_err());
        // Refusals and malformed loads pass through by name.
        assert_eq!(
            plan_staging(
                0x1000_0000,
                &[segment(0x1000_0000, 0x1000)],
                KEXEC_ON_CRASH,
                &e820,
                &[],
                &[],
                0
            ),
            Err(KexecError::Refused(Refusal::CrashKernel))
        );
        assert!(plan_staging(
            0x1000_0000,
            &[segment(0x1000_0000, 0x1000)],
            0,
            &e820,
            &[],
            &[],
            crate::CMDLINE_CAP + 1
        )
        .is_err());
        assert!(plan_staging(
            0x1000_0000,
            &[segment(0x1000_0000, 0x1000)],
            0,
            &[],
            &[],
            &[],
            0
        )
        .is_err());
    }

    #[test]
    fn execute_plan_orders_quiesce_before_copy_and_jump() {
        let e820 = usable_map();
        let staging = plan_staging(
            0x1000_0000,
            &[segment(0x1000_0000, 0x1000)],
            0,
            &e820,
            &[],
            &[],
            0,
        )
        .unwrap();
        let request = ExecuteRequest {
            staging: Some(staging),
            flags: 0,
            initial_ns_cap_sys_boot: true,
            efi_runtime_adoption: false,
        };
        let plan = plan_execute(&request).unwrap();
        assert_eq!(plan.entry, staging.entry);
        assert_eq!(
            plan.steps,
            [
                ExecuteStep::ParkAps,
                ExecuteStep::QuiesceDmaMsi,
                ExecuteStep::TeardownIommu,
                ExecuteStep::CopyStagingToDestinations,
                ExecuteStep::JumpPurgatory,
            ]
        );
        // Container authority refuses first, even with a
        // staged image and crash flags also present.
        let container = ExecuteRequest {
            initial_ns_cap_sys_boot: false,
            flags: KEXEC_ON_CRASH,
            ..request
        };
        assert_eq!(
            plan_execute(&container),
            Err(KexecError::Refused(Refusal::ExecuteAuthority))
        );
        // Named refusals stand; nothing staged is not yet.
        for (flags, efi, want) in [
            (KEXEC_ON_CRASH, false, Refusal::CrashKernel),
            (KEXEC_PRESERVE_CONTEXT, false, Refusal::PreserveContext),
            (0, true, Refusal::EfiRuntimeAdoption),
        ] {
            let refused = ExecuteRequest {
                flags,
                efi_runtime_adoption: efi,
                ..request
            };
            assert_eq!(plan_execute(&refused), Err(KexecError::Refused(want)));
        }
        let unstaged = ExecuteRequest {
            staging: None,
            ..request
        };
        assert_eq!(
            plan_execute(&unstaged),
            Err(KexecError::Refused(Refusal::ExecuteNotYet))
        );
    }
}

/// One purgatory copy: `len` bytes from staging `src` to segment
/// destination `dst`, then `zero_len` zero bytes at `dst + len`
/// (the `memsz - bufsz` tail `kexec_load` promises zeroed).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PurgatoryCopy {
    pub src: u64,
    pub dst: u64,
    pub len: u64,
    pub zero_len: u64,
}

/// The ordered work purgatory performs after quiesce (#4008
/// execute slice, plan half): copy every staged segment to its
/// destination, zero each tail, then jump to `entry` with
/// `%rsi = zero_page`. Pure planning: AP parking, DMA/MSI
/// quiesce and the jump itself remain [`Refusal::ExecuteNotYet`]
/// until the execute slice wires them. (Re-land: this plan
/// merged in #4440 but its content is absent on current main,
/// clobbered in the merge burst; verified by grep.)
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PurgatoryPlan {
    pub entry: u64,
    pub zero_page: u64,
    pub copies: [PurgatoryCopy; KEXEC_SEGMENT_MAX],
    pub copy_count: usize,
    /// Total bytes copied plus zeroed; equals total `memsz`.
    pub total_written: u64,
}

/// Build the purgatory copy list from a staging plan. Refuses a
/// hand-built or stale staging plan whose destinations would
/// clobber the control block (purgatory/zero page/cmdline) or
/// another segment's staging source — purgatory runs from the
/// control block, so a destination overlapping it would
/// overwrite the code performing the copy — and an entry point
/// no segment covers.
pub fn plan_purgatory(
    staging: &StagingPlan,
    segments: &[Segment],
) -> Result<PurgatoryPlan, KexecError> {
    if segments.len() != staging.segment_count
        || segments.is_empty()
        || segments.len() > KEXEC_SEGMENT_MAX
    {
        return Err(Error::InvalidSegment.into());
    }
    let control_len = if staging.cmdline == 0 {
        2 * crate::PAGE_SIZE
    } else {
        3 * crate::PAGE_SIZE
    };
    if staging.purgatory == 0
        || staging.zero_page != staging.purgatory + crate::PAGE_SIZE
        || (staging.cmdline != 0 && staging.cmdline != staging.purgatory + 2 * crate::PAGE_SIZE)
    {
        return Err(Error::InvalidSegment.into());
    }
    let control = PhysRange {
        start: staging.purgatory,
        len: control_len,
    };
    let mut copies = [PurgatoryCopy {
        src: 0,
        dst: 0,
        len: 0,
        zero_len: 0,
    }; KEXEC_SEGMENT_MAX];
    let mut total_written: u64 = 0;
    let mut entry_covered = false;
    for (i, segment) in segments.iter().enumerate() {
        let dst_end = segment
            .mem
            .checked_add(segment.memsz)
            .ok_or(Error::Overflow)?;
        if segment.memsz == 0 || segment.bufsz > segment.memsz {
            return Err(Error::InvalidSegment.into());
        }
        if control.overlaps(segment.mem, dst_end) {
            return Err(Error::Overlap.into());
        }
        for (j, other) in segments.iter().enumerate() {
            let src = staging.segment_staging[j];
            if src == 0 {
                return Err(Error::InvalidSegment.into());
            }
            let src_range = PhysRange {
                start: src,
                len: other.memsz,
            };
            if src_range.overlaps(segment.mem, dst_end) {
                return Err(Error::Overlap.into());
            }
        }
        if staging.entry >= segment.mem && staging.entry < dst_end {
            entry_covered = true;
        }
        copies[i] = PurgatoryCopy {
            src: staging.segment_staging[i],
            dst: segment.mem,
            len: segment.bufsz,
            zero_len: segment.memsz - segment.bufsz,
        };
        total_written = total_written
            .checked_add(segment.memsz)
            .ok_or(Error::Overflow)?;
    }
    if !entry_covered {
        return Err(Error::InvalidSegment.into());
    }
    Ok(PurgatoryPlan {
        entry: staging.entry,
        zero_page: staging.zero_page,
        copies,
        copy_count: segments.len(),
        total_written,
    })
}

#[cfg(test)]
mod w2l5_purgatory_tests {
    use super::*;

    fn staging() -> StagingPlan {
        StagingPlan {
            entry: 0x10_0000,
            segment_staging: {
                let mut a = [0u64; KEXEC_SEGMENT_MAX];
                a[0] = 0x40_0000;
                a
            },
            segment_count: 1,
            purgatory: 0x50_0000,
            zero_page: 0x50_1000,
            cmdline: 0,
            total_staged: 0x1_2000,
        }
    }

    #[test]
    fn copy_list_zeroes_tail_and_covers_entry() {
        let seg = Segment {
            buf: 0x1000,
            bufsz: 0x8000,
            mem: 0x10_0000,
            memsz: 0x1_0000,
        };
        let plan = plan_purgatory(&staging(), &[seg]).expect("valid plan");
        assert_eq!(plan.copy_count, 1);
        assert_eq!(plan.copies[0].len, 0x8000);
        assert_eq!(plan.copies[0].zero_len, 0x8000);
        assert_eq!(plan.total_written, 0x1_0000);
        assert_eq!(plan.zero_page, 0x50_1000);
    }

    #[test]
    fn destination_clobbering_control_or_source_refused() {
        let mut seg = Segment {
            buf: 0x1000,
            bufsz: 0x1000,
            mem: 0x50_0000,
            memsz: 0x1000,
        };
        assert!(plan_purgatory(&staging(), &[seg]).is_err());
        seg.mem = 0x40_0000;
        assert!(plan_purgatory(&staging(), &[seg]).is_err());
        seg.mem = 0x20_0000;
        assert!(plan_purgatory(&staging(), &[seg]).is_err());
    }
    fn staged_plan() -> StagingPlan {
        StagingPlan {
            entry: 0x10_0000,
            segment_staging: {
                let mut a = [0u64; KEXEC_SEGMENT_MAX];
                a[0] = 0x80_0000;
                a
            },
            segment_count: 1,
            purgatory: 0x90_0000,
            zero_page: 0x90_0000 + crate::PAGE_SIZE,
            cmdline: 0,
            total_staged: 0x1_0000,
        }
    }

    #[test]
    fn loaded_image_lifecycle_is_honest() {
        let mut slot = LoadedImage::new();
        assert_eq!(slot.kexec_loaded(), 0);
        assert_eq!(slot.kexec_crash_loaded(), 0);
        // Empty unload succeeds (Linux); empty execute refuses.
        assert_eq!(slot.unload(), Ok(None));
        assert!(slot.begin_execute(0, true, false).is_err());
        // Crash/preserve loads refuse by name, slot untouched.
        assert_eq!(
            slot.load(staged_plan(), KEXEC_ON_CRASH),
            Err(KexecError::Refused(Refusal::CrashKernel))
        );
        assert_eq!(slot.kexec_loaded(), 0);
        // Load, replace (old plan returned for freeing), unload.
        assert_eq!(slot.load(staged_plan(), 0), Ok(None));
        assert_eq!(slot.kexec_loaded(), 1);
        let gen = slot.generation();
        let mut newer = staged_plan();
        newer.entry = 0x20_0000;
        assert_eq!(slot.load(newer, 0).unwrap().unwrap().entry, 0x10_0000);
        assert!(slot.generation() > gen);
        assert_eq!(slot.unload().unwrap().unwrap().entry, 0x20_0000);
        assert_eq!(slot.kexec_loaded(), 0);
    }

    #[test]
    fn executing_slot_is_frozen_and_abort_restores() {
        let mut slot = LoadedImage::new();
        slot.load(staged_plan(), 0).unwrap();
        // Authority refusal leaves the slot staged + unloadable.
        assert_eq!(
            slot.begin_execute(0, false, false),
            Err(KexecError::Refused(Refusal::ExecuteAuthority))
        );
        assert!(matches!(slot.state(), LoadedState::Staged(_)));
        let plan = slot.begin_execute(0, true, false).unwrap();
        assert_eq!(plan.steps[0], ExecuteStep::ParkAps);
        assert_eq!(slot.kexec_loaded(), 1);
        // Frozen: no load, no unload, no second execute.
        assert!(slot.load(staged_plan(), 0).is_err());
        assert!(slot.unload().is_err());
        assert!(slot.begin_execute(0, true, false).is_err());
        // Abort before the copy restores staged; second abort no-ops.
        assert!(slot.abort_execute());
        assert!(!slot.abort_execute());
        assert!(slot.unload().unwrap().is_some());
    }
}
