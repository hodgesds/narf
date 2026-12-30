// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! ELF loader — translate an `ExecImage` into an `AddressSpace`.
//!
//! Spec: `userspace/specification/spec.md`. The real loader:
//!
//! 1. Parses ELF64 headers from a file-backed or in-memory buffer.
//! 2. For each `PT_LOAD` segment: allocate physical frames for its file
//!    image, copy `file_size` bytes in, retain a zeroed partial-page tail,
//!    and record every full BSS page as demand-zero backing.
//! 3. If `kind == ExecKind::Elf64Dyn`, apply relocations from
//!    `PT_DYNAMIC`.
//! 4. Allocate a user stack region and push `argv` / `envp` /
//!    `auxv` in the SysV psABI layout.
//!
//! The real ELF parse (step 1) needs a whole `elf` reader we don't
//! carry, and relocation (step 3) is a multi-entry state machine.
//! What we land at this Stage-4 stage is the structural plumbing:
//! `load_into(image, phys_pool, addr_space) -> Result<EntryPoint>`
//! that walks the pre-parsed `ExecImage::segments` and calls
//! `map_region` on each. The per-segment physical frames come from
//! a caller-supplied pool (an iterator of `PhysAddr`); the loader
//! doesn't call the frame allocator directly so tests can hand it a
//! deterministic sequence.

use alloc::sync::Arc;
use narf_lib::tcb_arena::TcbArc;

use narf_memory::{AddressSpace, AddressSpaceError, PhysAddr, Region, RegionPerms, VirtAddr};

use crate::new_frames::NewFrames;
use crate::{DynEntry, ExecImage, Segment, SegmentFlags};

/// Entry point the loader hands back for the scheduler to branch
/// into once the address space is activated.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct EntryPoint(pub VirtAddr);

/// Errors raised during `load_into`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LoadError {
    AddressSpace(AddressSpaceError),
    NoPhysFrames,
    NoSegments,
    BadEntry,
}

impl From<AddressSpaceError> for LoadError {
    fn from(e: AddressSpaceError) -> Self {
        LoadError::AddressSpace(e)
    }
}

/// Convert `SegmentFlags` (ELF PF_*) into `RegionPerms`.
/// Whether this image's executable pages may be marked Guarded for aarch64
/// Branch Target Identification.
///
/// Requires BOTH halves, and neither is optional:
///
///   - the image declared `GNU_PROPERTY_AARCH64_FEATURE_1_BTI` in its
///     `PT_GNU_PROPERTY` note, meaning every indirect branch target in it was
///     compiled with a `BTI` landing pad. Guarding a binary that did not declare
///     it kills it on its first PLT call, so this can never come from policy;
///   - the CPU implements FEAT_BTI. The GP bit is ignored by hardware that does
///     not, but gating here keeps the page tables honest about what is enforced
///     rather than relying on that.
///
/// x86_64 always returns false: its equivalent (CET's IBT) is MSR state and a
/// shadow stack, not a page attribute, so the recorded `x86_ibt` property has no
/// page-table effect to apply yet.
fn image_wants_guarded_pages(image: &ExecImage) -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        image.properties.aarch64_bti && narf_arch::aarch64::bti::caps()
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let _ = image;
        false
    }
}

fn perms_of(aspace: &AddressSpace, f: SegmentFlags) -> RegionPerms {
    let mut p = RegionPerms::default();
    if f.contains(SegmentFlags::READ) {
        p = p | RegionPerms::READ;
    }
    if f.contains(SegmentFlags::WRITE) {
        p = p | RegionPerms::WRITE;
    }
    if f.contains(SegmentFlags::EXEC) {
        p = p | RegionPerms::EXEC;
    }
    if p == RegionPerms::EXEC {
        // As for `mmap`. The PKRU that a program starts with denies the key.
        let key = aspace.protection_keys().execute_only_or_alloc();
        p = p.with_pkey(key.unwrap_or(0));
    }
    p
}

/// Walk `image.segments` and install each as a region in
/// `addr_space`. The physical-frame pool is consumed one
/// page-sized frame per page of `mem_size` — Stage-4 structural
/// form is contiguous-frame mapping; the real loader with a
/// scatter list lands when the arch paging primitives do.
pub fn load_into<I>(
    image: &ExecImage,
    mut phys_pool: I,
    addr_space: &AddressSpace,
) -> Result<EntryPoint, LoadError>
where
    I: Iterator<Item = PhysAddr>,
{
    if image.segments.is_empty() {
        return Err(LoadError::NoSegments);
    }
    if image.entry == 0 {
        return Err(LoadError::BadEntry);
    }

    // One decision for the whole image, as above: declared BTI or not.
    let guarded = if image_wants_guarded_pages(image) {
        RegionPerms::GUARDED
    } else {
        RegionPerms::default()
    };
    for seg in &image.segments {
        // Drain `pages` frames from the pool into a per-page scatter
        // list. The freelist allocator returns frames in arbitrary
        // order — collecting them per page is what makes multi-page
        // and multi-segment loads correct.
        let pages = (seg.mem_size + 0xFFF) >> 12;
        let mut phys: alloc::vec::Vec<PhysAddr> = alloc::vec::Vec::with_capacity(pages as usize);
        for _ in 0..pages {
            phys.push(phys_pool.next().ok_or(LoadError::NoPhysFrames)?);
        }

        addr_space.map_region(Region {
            base: VirtAddr::new(seg.vaddr),
            len: pages << 12,
            perms: perms_of(addr_space, seg.flags) | guarded,
            phys: phys.into(),
        })?;
    }

    Ok(EntryPoint(VirtAddr::new(image.entry)))
}

// ── Convenience: `bytes → Arc<AddressSpace>` ───────────────────────

/// Errors that the `load_elf_bytes` end-to-end path can surface.
/// Composes `ElfError` + `LoadError` + frame-allocator failure.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LoadBytesError {
    /// The image's `PT_LOAD` span does not fit the one PML4 slot a program is
    /// placed in ([`PROGRAM_WINDOW_BYTES`] minus the ASLR slack). Mapping it
    /// anyway would put VA outside the slot, which faults fatally on first
    /// touch rather than failing the exec. Or a segment ends past the user half
    /// of the address space, `TASK_SIZE - p_memsz < k` in `load_elf_binary`.
    ImageWindowOverflow,
    /// A `PT_LOAD` of a file has its bytes at another offset within the page
    /// than its address says, so no page of the file can be mapped there.
    /// Linux's `elf_map` gets `-EINVAL` for it from `vm_mmap`.
    MisalignedSegment,
    /// A `PT_LOAD` segment lies below the lowest address a program may map
    /// (`mmap_min_addr`). Linux's `elf_map` gets `-EPERM` for it from
    /// `security_mmap_addr`, as `mmap(2)` does.
    BelowMmapMinAddr,
    Elf(crate::ElfError),
    Load(LoadError),
    /// There was no memory for the image. It says nothing about the image.
    NoFrame,
    /// A segment that is copied ends past the image, or those of an image
    /// without a file add up to more than twice its size.
    ByteCopyOutOfBounds,
    /// PT_DYNAMIC named a relocation table whose file-region
    /// pointers (DT_RELA / DT_JMPREL) couldn't be located in the
    /// ELF bytes — typically because the dynamic-linker fixed
    /// in-memory addresses aren't covered by any PT_LOAD's file
    /// span, so we can't read the entries.
    RelaOutOfBounds,
    /// Encountered a relocation type we don't implement yet
    /// (anything outside R_X86_64_RELATIVE / _64 / _GLOB_DAT /
    /// _JUMP_SLOT) or a relocation that needs symbol resolution
    /// (which the Stage-4 first cut hasn't wired up).
    UnsupportedRelocation,
    /// A relocation's `r_offset` (after `vaddr_bias`) isn't backed
    /// by a materialised page in the address space, so we can't
    /// reach the patch site.
    RelocTargetUnmapped,
    /// A symbol-resolved relocation (R_X86_64_64 / GLOB_DAT /
    /// JUMP_SLOT) named a sym_idx whose `Elf64_Sym` slot has
    /// `st_value == 0 && st_shndx == SHN_UNDEF (0)` — i.e. the
    /// symbol is declared but not defined in this image. External
    /// symbol resolution is out of scope until a host-provided
    /// resolver lands; the loader walks DT_STRTAB so callers see
    /// the symbol *name* alongside the index, which is what they
    /// actually need to diagnose "where did this come from?".
    ///
    /// `name` holds the first 32 bytes of the NUL-terminated
    /// symbol string captured from DT_STRTAB, NUL-padded if the
    /// name is shorter and truncated if longer. An all-zero buffer
    /// means lookup failed (DT_STRTAB missing, `st_name == 0`, or
    /// the offset walked past any PT_LOAD segment).
    UnresolvedSymbol {
        idx: u32,
        name: [u8; 32],
    },
    /// A symbol-resolved relocation referenced a sym_idx whose
    /// `Elf64_Sym` slot at `DT_SYMTAB + sym_idx * 24` lies outside
    /// any PT_LOAD segment's file region — either DT_SYMTAB itself
    /// is missing or the index walks past the table's tail.
    SymtabOutOfBounds,
}

impl From<crate::ElfError> for LoadBytesError {
    fn from(e: crate::ElfError) -> Self {
        LoadBytesError::Elf(e)
    }
}
impl From<LoadError> for LoadBytesError {
    fn from(e: LoadError) -> Self {
        LoadBytesError::Load(e)
    }
}

/// Parse ELF `bytes`, allocate fresh frames for the file image of every
/// `PT_LOAD` segment, copy bytes in, and push regions onto the existing
/// `addr_space` with each segment's vaddr biased by `vaddr_bias`. Full BSS
/// pages are published as private anonymous demand-zero backing; only the
/// partial page containing the last file byte is allocated and zero-padded.
/// Returns the (biased) entry point. Does NOT call `materialize` —
/// the caller batches a single materialize call after every image
/// has been staged so PT_INTERP can share an AS with the program.
///
/// `vaddr_bias = 0` reproduces the historical behaviour for an
/// `ET_EXEC` program; non-zero biases place a `PT_DYN` interpreter
/// (or PIE program) at a chosen base.
///
/// # Safety
/// Same identity-mapping + frame-allocator contract as
/// [`load_elf_bytes`].
pub unsafe fn load_elf_into_at(
    bytes: &[u8],
    addr_space: &AddressSpace,
    vaddr_bias: u64,
) -> Result<u64, LoadBytesError> {
    // SAFETY: forwarding this function's own contract; `None` selects the
    // historical eager-copy path unchanged — with no file there is no
    // demand-paged segment. The writable flag is moot without a file.
    unsafe { load_elf_into_at_file(bytes, addr_space, vaddr_bias, None, true, None) }
}

/// [`load_elf_into_at`], optionally demand-paging the file image.
///
/// With `file = Some(ops)`, a PT_LOAD whose biased vaddr is page-congruent
/// with its file offset is mapped as a private `FILE_DEMAND` region instead of
/// having its pages allocated and copied: exactly the registration `mmap`
/// builds for a `MAP_PRIVATE` file mapping, so faults are served by the same
/// `mapped_file::demand_frame` hook. Pages are then read once, on first touch,
/// rather than every exec paying for the whole image. There is no eager
/// page-in: like Linux's `binfmt_elf`, which maps with `elf_map` and reads
/// zero file bytes inside `execve`, every demand-paged page faults in after
/// the new image starts — the exec path itself pays only for the pages the
/// image touches before it can run.
///
/// Short segments keep the eager path, as does every caller passing `None`
/// (the in-memory execve flavour, a registered interpreter, and the tests). A
/// segment of a file that is not congruent is refused, as by `elf_map`.
///
/// `demand_writable_segments` selects whether writable segments may be
/// demand-paged too. The program image passes `true`: nothing in the exec
/// path writes its pages before first touch. The interpreter passes `true`
/// as well, for the same reason: Linux never relocates any interpreter
/// (ld.so relocates itself in bootstrap), so no kernel pass writes its
/// targets through page-table translation any more. The parameter stays
/// because a future caller that DOES write an image's pages before first
/// touch must keep the segments it writes eager — translation cannot
/// fault a demand-paged page in, and an absent writable page would fail
/// the exec with `RelocTargetUnmapped`.
///
/// The BSS suffix deliberately stays OUTSIDE the `FILE_DEMAND` region:
/// `load_file_demand_page` reports no page past EOF, so a BSS page routed to
/// the file hook would fault fatally instead of reading as zero. The page the
/// BSS *shares* with the file image does stay in the region, with a
/// `zero_from` window on the owner so the fault clears its tail — the same
/// bytes `binfmt_elf` produces by calling `padzero()` after `elf_map`.
///
/// One behaviour genuinely changes, and it changes TOWARDS Linux: a read error
/// or a truncation discovered after the load no longer fails the `execve` with
/// `ENOEXEC` — it kills the running process on the fault, as a truncated
/// `mmap`ped text segment does on Linux. Demand paging cannot preserve the old
/// answer, because the read that would have detected the problem is precisely
/// the read it defers.
///
/// # Safety
/// Same contract as [`load_elf_into_at`].
///
/// Returns the entry point. Demand-paged segments fault in on first touch
/// after the new image starts; there is no eager page-in.
#[inline(never)]
pub(crate) unsafe fn load_elf_into_at_file<S: crate::elf::ExecBytes + ?Sized>(
    src: &S,
    addr_space: &AddressSpace,
    vaddr_bias: u64,
    file: Option<&TcbArc<dyn narf_filesystem::FileOps>>,
    demand_writable_segments: bool,
    provenance: Option<&alloc::sync::Arc<crate::mapped_file::MappingProvenance>>,
) -> Result<u64, LoadBytesError> {
    let image = crate::elf::parse_from(src)?;
    // An image goes only into an address space laid out for its class: an
    // i386 object into a `TASK_SIZE_32` one, a 64-bit object into a native
    // one. This is the interpreter's `elf_check_arch` in `load_elf_binary`
    // (`-ELIBBAD` there): a 32-bit program naming a 64-bit `ld.so`, or the
    // reverse, cannot run.
    if image.is_compat32() != addr_space.is_compat32_layout() {
        return Err(LoadBytesError::Elf(crate::ElfError::WrongMachine));
    }
    // SAFETY: forwarding this function's own contract.
    unsafe {
        load_image_into_at(
            &image,
            src,
            addr_space,
            vaddr_bias,
            file,
            demand_writable_segments,
            provenance,
        )
    }
}

/// [`load_elf_into_at_file`] for a caller that has already parsed the image.
///
/// Parsing is no longer free: a file-backed source pays real reads for the
/// header and the program headers, so an image that was parsed once and then
/// re-parsed twice on the way down cost three round trips to the device for
/// bytes it already had. Every caller inside this crate threads the parsed
/// image through instead.
///
/// # Safety
/// Same contract as [`load_elf_into_at_file`]; additionally `image` must be the
/// parse of `src`, since the segment offsets it carries are used to read it.
///
/// `provenance`, when given, is what each demand-paged segment's owner row
/// carries (`vma->vm_file`): its identity and the reference on the mount
/// the file was opened through. The program's own segments pass `None`:
/// the exec image table names them, and `mm->exe_file` holds their mount.
unsafe fn load_image_into_at<S: crate::elf::ExecBytes + ?Sized>(
    image: &ExecImage,
    src: &S,
    addr_space: &AddressSpace,
    vaddr_bias: u64,
    file: Option<&TcbArc<dyn narf_filesystem::FileOps>>,
    demand_writable_segments: bool,
    provenance: Option<&alloc::sync::Arc<crate::mapped_file::MappingProvenance>>,
) -> Result<u64, LoadBytesError> {
    if image.segments.is_empty() {
        return Err(LoadBytesError::Load(LoadError::NoSegments));
    }
    if image.entry == 0 {
        return Err(LoadBytesError::Load(LoadError::BadEntry));
    }
    // Any task that can open a device node was loaded here first, so the
    // caller accessor drivers name their submitters with (a GPU
    // devcoredump's "Process:") is installed here, lazily, as the mmap
    // truncate hook is below.
    narf_filesystem::caller::install_hook(crate::handlers::caller_identity);

    // Per-segment file and memory page counts, accounting for an in-page
    // offset. A PT_LOAD whose biased vaddr isn't 4 KiB-aligned
    // (musl's RW data segment merges .init_array/.got/.data/.bss
    // and lands at the same in-page offset as the file image —
    // 0xf78 in the canonical layout) needs the rounding handled
    // here, otherwise `(mem_size+0xFFF)>>12` undercounts and
    // `map_region` rejects the misaligned base with
    // `AlignmentMismatch`.
    let page_counts = image
        .segments
        .iter()
        .map(|seg| {
            // `elf_load` maps nothing for an empty segment, wherever it says
            // it lies.
            if seg.mem_size == 0 {
                return Ok((0, 0));
            }
            let vaddr = seg.vaddr.wrapping_add(vaddr_bias);
            // Neither the counts below nor the end of a region can overflow.
            if vaddr
                .checked_add(seg.mem_size)
                .is_none_or(|end| end > AddressSpace::USER_HALF_END)
            {
                return Err(LoadBytesError::ImageWindowOverflow);
            }
            let in_page = (vaddr & 0xFFF) as usize;
            let memory_pages = ((in_page + seg.mem_size as usize + 0xFFF) >> 12).max(1);
            let file_pages = if seg.file_size == 0 {
                0
            } else {
                ((in_page + seg.file_size as usize + 0xFFF) >> 12).min(memory_pages)
            };
            Ok((file_pages, memory_pages))
        })
        .collect::<Result<alloc::vec::Vec<(usize, usize)>, LoadBytesError>>()?;

    // `security_mmap_addr` of each segment `elf_map` places. The bias is in the
    // address already, so a PIE's segments at link address 0 are far above
    // the floor.
    let floor = crate::handlers::user_fixed_floor(addr_space);
    if image
        .segments
        .iter()
        .zip(&page_counts)
        .any(|(seg, &(_, memory_pages))| {
            memory_pages != 0 && seg.vaddr.wrapping_add(vaddr_bias) & !0xFFF < floor
        })
    {
        return Err(LoadBytesError::BelowMmapMinAddr);
    }

    // `elf_map`: a whole VA page can only be served by a whole file page when
    // `vaddr` and `file_off` agree modulo the page size. The ELF ABI guarantees
    // it and real binaries honour it (redis-server's RW segment sits at off
    // 0x283c90 / vaddr 0x284c90 — both 0xc90). Nothing is mapped from the file
    // for a segment without file bytes. An image without a file is copied from
    // the kernel's own memory, wherever its bytes lie there.
    if file.is_some()
        && image.segments.iter().any(|seg| {
            seg.file_size != 0 && (seg.vaddr.wrapping_add(vaddr_bias) ^ seg.file_off) & 0xFFF != 0
        })
    {
        return Err(LoadBytesError::MisalignedSegment);
    }

    // Which segments will be demand-paged. A demand-paged segment reserves no
    // frames at all — that saving is the point.
    //
    // Short ones are not. There is no fault-around here yet — each page of a
    // FILE_DEMAND segment costs its own fault, file read, frame allocation and
    // leaf install — so for a segment of a few pages the faults cost more than
    // the bulk copy they replace, and demand paging would be a latency
    // regression on exactly the small binaries a shell runs most (`true`,
    // `echo`). Above the floor the saving dominates, and a process that never
    // touches a page never pays for it at all. When fault-around lands this
    // floor should drop, not disappear: the crossover moves, it does not
    // vanish.
    //
    // 64 KiB is not arbitrary. Linux maps a file fault's neighbours in a window
    // of exactly that size — `fault_around_pages = 65536 >> PAGE_SHIFT` in
    // mm/memory.c — so below it Linux itself resolves an image in roughly one
    // fault's worth of mapping work, and lazy mapping buys nothing there
    // either.
    const DEMAND_MIN_FILE_BYTES: u64 = 64 * 1024;
    let demand: alloc::vec::Vec<bool> = image
        .segments
        .iter()
        .map(|seg| {
            file.is_some()
                && seg.file_size >= DEMAND_MIN_FILE_BYTES
                // A caller that writes an image's pages before first touch
                // must keep the segments it writes eager: translation cannot
                // fault a demand-paged page in. No in-tree caller does
                // today — the interpreter's kernel relocation pass, the
                // only such writer, is gone. See `load_elf_into_at_file`.
                && (demand_writable_segments
                    || !seg.flags.contains(crate::SegmentFlags::WRITE))
        })
        .collect();
    if file.is_some() && demand.iter().any(|d| *d) {
        // Installed here for the same reason `sys_mmap` installs it lazily:
        // the hook is only meaningful once a FILE_DEMAND region exists.
        narf_memory::install_file_fault_hook(crate::mapped_file::demand_frame);
        narf_memory::install_file_batch_fault_hook(crate::mapped_file::demand_frames_batch);
        // Truncate hook: paired with the fault hooks (see `sys_mmap`'s
        // deferred-shared branch for why).
        narf_filesystem::install_mmap_truncate_hook(crate::mapped_file::truncate_file_mappings);
    }

    // The bytes that are copied now must all be there. Asked for every segment
    // before memory is taken for one. A demand-paged segment past the end of
    // the file faults when it is touched, as a mapping of the file does.
    let mut copied: u64 = 0;
    for (seg, &is_demand) in image.segments.iter().zip(&demand) {
        if seg.file_size == 0 {
            continue;
        }
        let file_end = seg
            .file_off
            .checked_add(seg.file_size)
            .ok_or(LoadBytesError::ByteCopyOutOfBounds)?;
        if is_demand {
            continue;
        }
        if file_end > src.size() {
            return Err(LoadBytesError::ByteCopyOutOfBounds);
        }
        copied = copied.saturating_add(seg.file_size);
    }
    // Without a file every segment is copied, also those that name the same
    // bytes, so the size of the image has to bound their sum. A linker puts
    // each byte into one segment, which leaves half of this to spare.
    if file.is_none() && copied > src.size().saturating_mul(2) {
        return Err(LoadBytesError::ByteCopyOutOfBounds);
    }

    // Push an exact-scatter file prefix plus, when present, a sparse anonymous
    // BSS suffix. Keeping the split page in the file prefix mirrors Linux's
    // elf_load(): padzero() clears that page and vm_brk_flags() creates only
    // the following full pages as anonymous demand-zero memory. Allocating them
    // here inflated every exec, fork COW retain, and child teardown in
    // proportion to an ELF's untouched BSS (stress-ng reserves about 6.8 MiB).
    // One decision for the whole image: a binary either declared BTI or it did
    // not, so every executable segment is guarded or none is.
    let guarded = if image_wants_guarded_pages(image) {
        RegionPerms::GUARDED
    } else {
        RegionPerms::default()
    };

    // A demand segment faults through its registered owner for the life
    // of the image, so it takes the same publication pin as a file
    // mapping (`FileOps::mmap_pinned_file`): an overlay executable must
    // not switch layers under a running image.
    let pinned_file = file.map(|ops| ops.mmap_pinned_file(narf_lib::tcb_arena::TcbArc::clone(ops)));

    for (index, (seg, &(file_pages, memory_pages))) in
        image.segments.iter().zip(page_counts.iter()).enumerate()
    {
        let is_demand = demand[index];
        let vaddr = seg.vaddr.wrapping_add(vaddr_bias);
        let region_base = vaddr & !0xFFF;
        let perms = perms_of(addr_space, seg.flags) | guarded;

        if file_pages != 0 {
            if is_demand {
                let ops = pinned_file.as_ref().expect("demand implies a file source");
                let len = (file_pages as u64) << 12;
                let region = Region {
                    base: VirtAddr::new(region_base),
                    len,
                    perms: perms | RegionPerms::FILE_DEMAND,
                    // A sparse FILE_DEMAND region represents every page as
                    // absent until the first touch grows it.
                    phys: alloc::vec::Vec::new().into(),
                };
                // The owner has to become visible atomically with the mapping,
                // or a fault could reach a FILE_DEMAND region with no owner to
                // read from — hence the VMA transaction and the locked receipt
                // variant, which is the shape `sys_mmap`'s private lazy-file
                // path uses.
                addr_space
                    .with_vma_transaction(|| {
                        crate::mapped_file::publish_current_mapping(
                            addr_space.identity(),
                            crate::mapped_file::MappingOwnerRegistration {
                                base: region_base,
                                len,
                                file_offset: seg.file_off & !0xFFF,
                                ops: narf_lib::tcb_arena::TcbArc::clone(ops),
                                lifetime: None,
                                fallback: false,
                                futex_identity: None,
                                private_copy: true,
                                replace: false,
                                // `binfmt_elf`'s `padzero()`. When `p_memsz`
                                // exceeds `p_filesz` the file image ends
                                // mid-page and the rest of that page is `.bss`,
                                // which must read as zero — while the file
                                // almost always continues there with the next
                                // segment or the section headers. Linux clears
                                // it with `clear_user` straight after
                                // `elf_map`, faulting the page in to do so;
                                // handing the window to the fault instead keeps
                                // the page lazy and lands the same bytes.
                                //
                                // Linux also gives up on this zeroing when the
                                // segment is not writable (`clear_user` fails
                                // and the error is ignored unless PROT_WRITE),
                                // leaving file bytes in a read-only segment's
                                // `.bss` head. Nothing needs that bug
                                // reproduced.
                                zero_from: (seg.mem_size > seg.file_size)
                                    .then(|| seg.file_off.wrapping_add(seg.file_size)),
                                // The program's identity lives in the exec
                                // image table (`/proc/<pid>/maps` consults it
                                // after owners); an interpreter's segments
                                // carry theirs, with its mount, as any
                                // `vm_file` mapping does.
                                provenance: provenance.cloned(),
                                vm_flags: narf_filesystem::MmapVmFlags::default(),
                            },
                            || {
                                // SAFETY: the VMA transaction and the owner
                                // bucket stay locked until the owner is
                                // visible, which is the contract this variant
                                // documents.
                                unsafe {
                                    addr_space.map_region_locked_limited_receipt(
                                        region,
                                        false,
                                        u64::MAX,
                                        false,
                                    )
                                }
                            },
                            |_receipt| Ok(()),
                        )
                    })
                    .map(|_| ())
                    .map_err(|e| LoadBytesError::Load(LoadError::AddressSpace(e)))?;
            } else {
                map_copied_segment(src, seg, addr_space, vaddr, file_pages, perms)?;
            }
        }

        if memory_pages > file_pages {
            addr_space
                .map_region(Region {
                    base: VirtAddr::new(region_base + ((file_pages as u64) << 12)),
                    len: ((memory_pages - file_pages) as u64) << 12,
                    // This suffix is genuinely private anonymous memory, not
                    // an absent file page. The marker permits a short backing
                    // vector and preserves anonymous VMA semantics for later
                    // mprotect/mremap operations.
                    perms: perms | RegionPerms::ANON_MERGEABLE,
                    phys: alloc::vec::Vec::new().into(),
                })
                .map_err(|e| LoadBytesError::Load(LoadError::AddressSpace(e)))?;
        }
    }

    Ok(image.entry.wrapping_add(vaddr_bias))
}

/// Copy the file bytes of `seg` into fresh pages and map those: `pages` pages
/// from the one that holds `vaddr`, the segment's address. The rest of the
/// first and of the last page stays zero.
///
/// The image is READ here, one page at a time, rather than indexed out of a
/// whole-file buffer: a file-backed source reads only the bytes an eager
/// segment actually needs.
#[inline(never)]
fn map_copied_segment<S: crate::elf::ExecBytes + ?Sized>(
    src: &S,
    seg: &Segment,
    addr_space: &AddressSpace,
    vaddr: u64,
    pages: usize,
    perms: RegionPerms,
) -> Result<(), LoadBytesError> {
    let total = seg.file_size as usize;
    // Zero for page-aligned segments, 0xf78 for musl's RW chunk.
    let mut dst_off = (vaddr & 0xFFF) as usize;
    let mut frames = NewFrames::default();
    let mut written: usize = 0;
    for index in 0..pages {
        let frame = frames.add(index).map_err(|_| LoadBytesError::NoFrame)?;
        let chunk = core::cmp::min(4096 - dst_off, total - written);
        // SAFETY: `frame` is a 4 KiB frame that nothing else refers to yet,
        // reached through the kernel's direct map; chunk + dst_off <= 4 KiB.
        let dst = unsafe {
            core::slice::from_raw_parts_mut(frame.kernel_mut_ptr::<u8>().add(dst_off), chunk)
        };
        src.read_exact_at(seg.file_off + written as u64, dst)
            .map_err(LoadBytesError::Elf)?;
        written += chunk;
        dst_off = 0;
    }
    frames
        .map(addr_space, vaddr & !0xFFF, pages, perms)
        .map_err(|e| LoadBytesError::Load(LoadError::AddressSpace(e)))
}

/// Everything [`load_elf_bytes_file`] hands back for a loaded image.
/// A struct rather than a tuple so each piece is named at the call
/// site — in particular `program_bias`, which is the bias the loader
/// actually used (see [`program_load_bias`]) and must not be confused
/// with the entry point it sits next to.
#[derive(Debug)]
pub struct LoadedElf {
    /// The fresh address space, with every `PT_LOAD` installed and
    /// materialized, ready to attach to a `spawn_user` task.
    pub address_space: Arc<AddressSpace>,
    /// Entry point (already biased) to hand to the scheduler.
    pub program_entry: EntryPoint,
    /// Load bias actually applied to the image's segments: 0 for
    /// `ET_EXEC`, the randomised base for `ET_DYN`.
    pub program_bias: u64,
    /// The parsed image the address space was built from.
    pub image: ExecImage,
}

/// One-shot: parse ELF bytes, allocate a fresh user `AddressSpace`, map every
/// `PT_LOAD` segment, materialize its file image, and leave full BSS pages
/// demand-zero. Segment data is copied from `bytes` into the file-image
/// backing frames. Returns the
/// `Arc<AddressSpace>` ready to attach to a `spawn_user` task, plus
/// the entry point.
///
/// BSS (the `mem_size > file_size` tail) reads as zero: the last partial file
/// page is pre-zeroed, and following full pages allocate zeroed frames on
/// first access.
///
/// # Safety
/// - `bytes` must be a live slice for the duration of this call.
/// - The kernel must be running with the low 4 GiB identity-mapped
///   so `phys.kernel_mut_ptr::<u8>()` writes reach the backing storage.
/// - Frame allocator must be initialised.
pub unsafe fn load_elf_bytes(
    bytes: &[u8],
) -> Result<(Arc<AddressSpace>, EntryPoint, u64), LoadBytesError> {
    // SAFETY: forwarding this function's contract; `None` keeps the eager path.
    unsafe { load_elf_bytes_file(bytes, None) }.map(|loaded| {
        (
            loaded.address_space,
            loaded.program_entry,
            loaded.program_bias,
        )
    })
}

/// [`load_elf_bytes`], demand-paging the program image from `file` when it is
/// page-congruent. See [`load_elf_into_at_file`].
///
/// # Safety
/// Same contract as [`load_elf_bytes`].
#[inline(never)]
pub unsafe fn load_elf_bytes_file<S: crate::elf::ExecBytes + ?Sized>(
    src: &S,
    file: Option<&TcbArc<dyn narf_filesystem::FileOps>>,
) -> Result<LoadedElf, LoadBytesError> {
    let (image, address_space) = prepare_elf(src)?;
    // SAFETY: forwarding this function's contract.
    unsafe { map_prepared_elf(image, address_space, src, file) }
}

/// The first half of [`load_elf_bytes_file`]: read the headers, and make an address
/// space for the image, without a mapping. What fails here leaves an exec's caller as
/// it was.
#[inline(never)]
pub(crate) fn prepare_elf<S: crate::elf::ExecBytes + ?Sized>(
    src: &S,
) -> Result<(ExecImage, Arc<AddressSpace>), LoadBytesError> {
    // Parse first: the image's class decides which address-space layout it
    // gets (`SET_PERSONALITY` runs before `setup_new_exec` lays the mm out).
    let image = crate::elf::parse_from(src)?;
    // It fails for want of memory alone.
    // SAFETY: `new_for_user` contract — caller is in kernel mode
    // with paging up.
    // SAFETY: Valid memory or trusted environment
    let addr_space =
        unsafe { new_address_space_for(&image) }.map_err(|_| LoadBytesError::NoFrame)?;
    let address_space = Arc::new(addr_space);
    narf_memory::as_origin::note_arc(&address_space);
    Ok((image, address_space))
}

/// The second half of [`load_elf_bytes_file`]: map the image that [`prepare_elf`] read
/// from `src` into the address space it made.
///
/// # Safety
/// Same contract as [`load_elf_bytes`].
#[inline(never)]
pub(crate) unsafe fn map_prepared_elf<S: crate::elf::ExecBytes + ?Sized>(
    image: ExecImage,
    address_space: Arc<AddressSpace>,
    src: &S,
    file: Option<&TcbArc<dyn narf_filesystem::FileOps>>,
) -> Result<LoadedElf, LoadBytesError> {
    let addr_space = &*address_space;
    // ET_EXEC names absolute load addresses in its PT_LOAD vaddrs (NARF's
    // own statics link in PML4[1] — see `init.ld` / `hello_static_x86_64.S`;
    // an i386 one at 0x08048000), so its bias is 0.
    // An IA-32 image is placed in its 32-bit window rather than a PML4 slot.
    #[cfg(target_arch = "x86_64")]
    if image.is_compat32() {
        let bias = compat32_program_load_bias(&image, addr_space);
        compat32_check_image_window(&image, addr_space, bias)?;
        // SAFETY: forwarding the caller's identity-map + allocator contract;
        // the bias was chosen and checked against the compat window above.
        // The program image demand-pages writable segments too: nothing
        // writes its pages before first touch (see `load_elf_into_at_file`).
        let entry = unsafe { load_image_into_at(&image, src, addr_space, bias, file, true, None) }?;
        // SAFETY: AS constructed by `new_for_user_compat32`; regions just
        // pushed by `load_image_into_at`.
        unsafe { addr_space.materialize() }
            .map_err(|e| LoadBytesError::Load(LoadError::AddressSpace(e)))?;
        return Ok(LoadedElf {
            address_space,
            program_entry: EntryPoint(VirtAddr::new(entry)),
            program_bias: bias,
            image,
        });
    }
    // An image is placed inside one PML4 slot. Check it fits before mapping
    // anything: VA that falls outside the slot is either another mapping's or,
    // on the old slot-1 layout, kernel MMIO — and a region mapped there faults
    // fatally on first touch instead of failing the exec.
    if image.kind == crate::ExecKind::Elf64Dyn {
        let span = image
            .segments
            .iter()
            .try_fold(0u64, |acc, seg| {
                seg.vaddr.checked_add(seg.mem_size).map(|end| acc.max(end))
            })
            .ok_or(LoadBytesError::ImageWindowOverflow)?;
        let usable = (PROGRAM_WINDOW_BYTES - (1u64 << narf_memory::kaslr::USER_ELF_RANDOM_BITS))
            .checked_sub(image.max_align)
            .ok_or(LoadBytesError::ImageWindowOverflow)?;
        if span > usable {
            return Err(LoadBytesError::ImageWindowOverflow);
        }
    }
    let bias = program_load_bias(image.kind, image.max_align);
    // SAFETY: forwarding the caller's identity-map + allocator
    // contract; bias derived from the ELF type above.
    // SAFETY: Valid memory or trusted environment
    // The program image demand-pages writable segments too: nothing
    // writes its pages before first touch (see `load_elf_into_at_file`).
    let entry = unsafe { load_image_into_at(&image, src, addr_space, bias, file, true, None) }?;

    // Install PTEs.
    // SAFETY: AS constructed by `new_for_user`; regions just pushed
    // via `load_elf_into_at`.
    // SAFETY: Valid memory or trusted environment
    unsafe { addr_space.materialize() }
        .map_err(|e| LoadBytesError::Load(LoadError::AddressSpace(e)))?;

    Ok(LoadedElf {
        address_space,
        program_entry: EntryPoint(VirtAddr::new(entry)),
        program_bias: bias,
        image,
    })
}

/// PML4 slot 2 (1 TiB) — the nominal bottom of the ET_DYN load window, and
/// the base [`program_load_bias`] randomises above. Public because the
/// canonical (ASLR-off) layout is asserted by tests, which should read the one
/// definition rather than restate the number.
///
/// This used to be PML4 slot 1 (512 GiB), which capped a PIE image at **1 GiB**
/// — not by policy but by accident of the page tables. Slot 1 is shared: the
/// kernel's high-MMIO identity window occupies virt 512 GiB..1 TiB as 1 GiB
/// huge pages in PDPT[1..512], and `new_user_pml4` copies those into every
/// address space (kernel code servicing a syscall touches MMIO under the user's
/// CR3, so the inheritance is load-bearing) leaving the program only PDPT[0].
/// A PIE image larger than that mapped without complaint — the VMA layer knows
/// nothing of the inherited entries — and then died on the first fault past
/// 513 GiB with `EncounteredHugePage`, because the walk hit kernel MMIO.
///
/// Slot 2 is one of the "reserved-zero" user-half slots (see the slot map in
/// `paging.rs`), so the image gets a private 512 GiB with no inherited
/// anything. ET_EXEC statics still link into slot 1 at 0x0000_0080_0000_1000
/// (`init.ld`), where 1 GiB is ample, so `new_user_pml4` keeps its slot-1
/// handling.
pub const PROGRAM_DYN_BASE: u64 = 0x0000_0100_0000_0000;

/// How much contiguous VA a program image may occupy: one PML4 slot.
///
/// The randomisation slack is drawn inside this, so the usable span for an
/// image is the window minus that slack. An image that does not fit is
/// rejected rather than mapped into VA it could never fault — the failure mode
/// the 1 GiB slot-1 ceiling used to produce.
pub const PROGRAM_WINDOW_BYTES: u64 = 512u64 << 30;

/// Pick the load bias for a program image.
///
/// ET_EXEC binaries name absolute load addresses in their PT_LOAD
/// vaddrs, so their bias is 0. ET_DYN (PIE) declares segments at vaddr 0
/// and leaves the base to the loader: it goes in PML4[1] (bit 39 set,
/// bit 47 clear → user range, not the kernel high half; PML4[0] is
/// kernel-shared with U=0, so vaddr 0 + bias 0 is unmapped from user
/// mode), randomised within [`narf_memory::kaslr::USER_ELF_RANDOM_BITS`]
/// of slack above that base.
///
/// This is the ONLY place the program base is chosen. It used to be
/// computed here *and* independently in `process.rs`, with a comment on
/// each telling the reader to keep them in sync — which a randomised
/// base turns from a maintenance note into a bug, since two draws
/// disagree. `load_elf_bytes` now returns the bias it used and callers
/// consume that.
pub fn program_load_bias(kind: crate::ExecKind, max_align: u64) -> u64 {
    match kind {
        crate::ExecKind::Elf64Dyn => {
            // `ADDR_NO_RANDOMIZE` opts this task out, exactly as
            // `randomize_va_space = 0` opts the whole system out — see
            // `handlers::randomize_user_layout`.
            let slot = if crate::handlers::randomize_user_layout() {
                narf_memory::kaslr::user_elf_slot(PROGRAM_DYN_BASE)
            } else {
                PROGRAM_DYN_BASE
            };
            if max_align <= 4096 {
                return slot;
            }
            // `binfmt_elf`: `load_bias &= ~(alignment - 1)` — the randomised
            // base is rounded DOWN to the alignment the image asked for, so a
            // 2 MiB-aligned text segment lands where hardware can back it with
            // one entry. Rounding up instead would push the image toward the
            // top of its window for no benefit.
            let aligned = slot & !(max_align - 1);
            // One NARF-specific guard. `PROGRAM_DYN_BASE` is itself 2 MiB
            // aligned, so rounding down can land exactly on it — and the
            // nominal base must stay unmapped, because several ABI tests use it
            // as a known-bad user pointer and `user_elf_slot` never returns it.
            // Only nudge up when randomisation actually moved the base: with
            // ASLR pinned off the slot IS the nominal base and the canonical
            // layout must be preserved exactly.
            if slot > PROGRAM_DYN_BASE && aligned <= PROGRAM_DYN_BASE {
                aligned + max_align
            } else {
                aligned
            }
        }
        _ => 0,
    }
}

/// A fresh address space laid out for `image`'s class: the native layout, or
/// on x86_64 the IA-32 one (`TASK_SIZE_32`) for an i386 ELF32 image.
///
/// # Safety
/// Same contract as [`AddressSpace::new_for_user`].
unsafe fn new_address_space_for(image: &ExecImage) -> Result<AddressSpace, AddressSpaceError> {
    #[cfg(target_arch = "x86_64")]
    if image.is_compat32() {
        // SAFETY: forwarded caller contract.
        return unsafe { AddressSpace::new_for_user_compat32() };
    }
    #[cfg(not(target_arch = "x86_64"))]
    let _ = image;
    // SAFETY: forwarded caller contract.
    unsafe { AddressSpace::new_for_user() }
}

/// The load bias of an IA-32 program image (`load_elf_binary` for Elf32):
///
///   * ET_EXEC: 0 — it names its own addresses (0x08048000 classically);
///   * ET_DYN with PT_INTERP (a PIE): `ELF_ET_DYN_BASE`, 0x400000 for
///     `mmap_is_ia32()`, plus `arch_mmap_rnd()`, rounded down to the image's
///     largest PT_LOAD alignment;
///   * ET_DYN without PT_INTERP (a loader such as `ld-linux.so.2` run as the
///     program): "loaders are loaded into the independently randomized mmap
///     region" — here the bottom of the compat mmap window, this address
///     space's randomized floor, rounded up to the alignment.
#[cfg(target_arch = "x86_64")]
fn compat32_program_load_bias(image: &ExecImage, addr_space: &AddressSpace) -> u64 {
    if !image.kind.is_dyn() {
        return 0;
    }
    let align = image.max_align.max(4096);
    if image.interp.is_some() {
        let base = crate::compat32::mm::ET_DYN_BASE;
        let slot = if crate::handlers::randomize_user_layout() {
            narf_memory::kaslr::user_elf_slot(base)
        } else {
            base
        };
        slot & !(align - 1)
    } else {
        addr_space.mmap_floor().saturating_add(align - 1) & !(align - 1)
    }
}

/// Every PT_LOAD of an IA-32 image, at `bias`, must lie in its 32-bit
/// window: an ET_EXEC or a loader below `COMPAT32_MMAP_WINDOW_TOP` (under the
/// stack reservation), a PIE below the compat mmap floor that the
/// interpreter and every later mmap start from. An image that does not fit
/// is refused before anything is mapped, as an ET_DYN that outgrows its PML4
/// slot is.
#[cfg(target_arch = "x86_64")]
fn compat32_check_image_window(
    image: &ExecImage,
    addr_space: &AddressSpace,
    bias: u64,
) -> Result<(), LoadBytesError> {
    let end = image
        .segments
        .iter()
        .try_fold(0u64, |acc, seg| {
            seg.vaddr
                .checked_add(bias)
                .and_then(|start| start.checked_add(seg.mem_size))
                .map(|end| acc.max(end))
        })
        .ok_or(LoadBytesError::ImageWindowOverflow)?;
    let limit = if image.kind.is_dyn() && image.interp.is_some() {
        addr_space.mmap_floor()
    } else {
        AddressSpace::COMPAT32_MMAP_WINDOW_TOP
    };
    if end > limit {
        return Err(LoadBytesError::ImageWindowOverflow);
    }
    Ok(())
}

// ── PT_DYNAMIC relocation processing ────────────────────────────────
//
// PIE programs and dynamic libraries record relocations in the
// `.rela.dyn` (covering data + GOT slots) and `.rela.plt` (covering
// PLT jump slots) sections. PT_DYNAMIC's DT_RELA / DT_RELASZ and
// DT_JMPREL / DT_PLTRELSZ tags name the in-memory addresses + sizes
// of those tables; the linker's ld.so walks them and patches each
// `r_offset` site.
//
// This first cut handles R_X86_64_RELATIVE end-to-end (the only
// relocation a self-contained PIE actually needs — it expresses
// "add the load bias to this slot") and refuses everything else
// with `LoadBytesError::UnsupportedRelocation`. Symbol-resolving
// relocations (R_X86_64_64 / GLOB_DAT / JUMP_SLOT) need a symbol
// table and string table; we lay the parsing groundwork here so a
// later round just plugs in `resolve_symbol`.

// DT_* tag wire constants we care about. The "currently-unused"
// SYMTAB/STRTAB/STRSZ/RELACOUNT entries are kept here so the
// follow-up symbol-resolution pass can pick them up without
// re-deriving the wire numbers.
const DT_PLTRELSZ: i64 = 2;
// DT_STRTAB drives symbol-name lookup for the unresolved-import
// path: when an external symbol triggers `UnresolvedSymbol`, we
// follow `st_name` into the string table so the error carries a
// name (truncated to 32 bytes), not just an opaque sym_idx.
const DT_STRTAB: i64 = 5;
const DT_SYMTAB: i64 = 6;
const DT_RELA: i64 = 7;
const DT_RELASZ: i64 = 8;
const DT_RELAENT: i64 = 9;
#[allow(dead_code)]
const DT_STRSZ: i64 = 10;
const DT_PLTREL: i64 = 20;
const DT_JMPREL: i64 = 23;
// DT_RELR / DT_RELRSZ / DT_RELRENT — the packed relative-relocation
// table (SysV gABI, "-z pack-relative-relocs"). Modern toolchains
// (Debian 13 glibc/ld-linux) emit RELATIVE relocations here in a
// bitmap-compressed form instead of full 24-byte RELA entries; an
// object using RELR is broken unless its relocator applies them.
const DT_RELR: i64 = 0x24;
const DT_RELRSZ: i64 = 0x23;
const DT_RELRENT: i64 = 0x25;
#[allow(dead_code)]
const DT_RELACOUNT: i64 = 0x6FFFFFF9;

/// `sizeof(Elf64_Sym)` per the ELF64 ABI:
/// `{ st_name: u32, st_info: u8, st_other: u8, st_shndx: u16,
///    st_value: u64, st_size: u64 }`.
const ELF64_SYM_SIZE: u64 = 24;
/// `SHN_UNDEF` — the section index meaning "this symbol isn't
/// defined here". Combined with `st_value == 0` it identifies a
/// purely-external symbol; non-zero `st_shndx` means defined-in-image.
const SHN_UNDEF: u16 = 0;

// Relocation type codes (low 32 bits of `r_info`), named by what they MEAN
// rather than by one arch's spelling, because the numbers are per-arch while
// the arithmetic below is not:
//
//   meaning                       x86_64  aarch64
//   ------------------------------ ------  -------
//   no-op                              0        0   NONE
//   S + A (absolute, 64-bit)           1      257   _64 / ABS64
//   S (GOT slot)                       6     1025   GLOB_DAT
//   S (PLT slot)                       7     1026   JUMP_SLOT
//   B + A (load-bias only)             8     1027   RELATIVE
//   resolver-produced address         37     1032   IRELATIVE
//
// References: AMD64 psABI v1.0 §4.4.1; "ELF for the Arm 64-bit Architecture"
// §5.7.4 "Relocation codes". Only the running arch's set is compiled, so the
// match below has no overlapping patterns.
//
// This used to be the x86_64 numbers only, which meant a genuine aarch64
// ET_DYN — whose RELATIVE entries are type 1027, not 8 — fell through to the
// catch-all and failed the whole load with `UnsupportedRelocation`.
#[cfg(target_arch = "x86_64")]
const R_NONE: u32 = 0;
#[cfg(target_arch = "x86_64")]
const R_ABS64: u32 = 1;
#[cfg(target_arch = "x86_64")]
const R_GLOB_DAT: u32 = 6;
#[cfg(target_arch = "x86_64")]
const R_JUMP_SLOT: u32 = 7;
#[cfg(target_arch = "x86_64")]
const R_RELATIVE: u32 = 8;
#[cfg(target_arch = "x86_64")]
const R_IRELATIVE: u32 = 37;

#[cfg(target_arch = "aarch64")]
const R_NONE: u32 = 0;
#[cfg(target_arch = "aarch64")]
const R_ABS64: u32 = 257;
#[cfg(target_arch = "aarch64")]
const R_GLOB_DAT: u32 = 1025;
#[cfg(target_arch = "aarch64")]
const R_JUMP_SLOT: u32 = 1026;
#[cfg(target_arch = "aarch64")]
const R_RELATIVE: u32 = 1027;
#[cfg(target_arch = "aarch64")]
const R_IRELATIVE: u32 = 1032;

// TLS relocations. ld-musl uses these to relocate the program's
// PT_TLS template at interpreter startup.
//   DTPMOD64 — module ID for general-dynamic / local-dynamic TLS.
//     With a single TLS module (static-tls model — our only mode),
//     the resolved value is always 1.
//   DTPOFF64 — symbol offset within the TLS template image.
//   TPOFF64  — initial-exec offset from the thread pointer (FS_BASE).
//     For a static-tls layout this is `S - tls_block_size + A` so
//     `mov rax, fs:[offset]` reaches the variable's storage at
//     NEGATIVE offsets from FS_BASE (matches `tls.rs::stage_tls`'s
//     `[ TLS image | TCB ]` layout with `fs_base = image_end`).
//
// x86_64 only, deliberately. The aarch64 numbers exist (TLS_DTPMOD 1028,
// TLS_DTPREL 1029, TLS_TPREL 1030) but the TPOFF arithmetic above is
// variant-II: the TLS block sits BELOW the thread pointer, so offsets are
// negative. aarch64 is variant-I — the block sits above TPIDR_EL0 past a
// two-word TCB — so the same formula would be wrong by the whole block size
// plus the TCB, and NARF does not stage an aarch64 thread pointer at all yet
// (`process.rs` leaves `fs_base` None off x86_64). Emitting a plausible wrong
// offset is worse than refusing, so these fall to the catch-all on aarch64
// and report `UnsupportedRelocation` by type number.
#[cfg(target_arch = "x86_64")]
const R_DTPMOD64: u32 = 16;
#[cfg(target_arch = "x86_64")]
const R_DTPOFF64: u32 = 17;
#[cfg(target_arch = "x86_64")]
const R_TPOFF64: u32 = 18;

// aarch64 equivalents. The TPREL arithmetic is no longer variant-II-specific:
// it asks `tls::block_displacement_from_tp` where the block sits relative to
// the thread pointer, which is negative on variant II and positive on
// variant I, so the same `displacement + S + A` serves both.
#[cfg(target_arch = "aarch64")]
const R_DTPMOD64: u32 = 1028; // R_AARCH64_TLS_DTPMOD
#[cfg(target_arch = "aarch64")]
const R_DTPOFF64: u32 = 1029; // R_AARCH64_TLS_DTPREL
#[cfg(target_arch = "aarch64")]
const R_TPOFF64: u32 = 1030; // R_AARCH64_TLS_TPREL

/// Lookup helper — return the value paired with the *first*
/// occurrence of `tag` in `dynamic`. PT_DYNAMIC duplicates would
/// be malformed; we treat first-wins as the spec does.
fn dt_lookup(dynamic: &[DynEntry], tag: i64) -> Option<u64> {
    dynamic.iter().find(|e| e.tag == tag).map(|e| e.val)
}

/// Translate a DT_* in-memory address to a FILE OFFSET. The dynamic-linker
/// tables (DT_RELA / DT_JMPREL pointers) are recorded as the *vaddr* the
/// linker assigned them at link time; we resolve them back to file offsets by
/// matching against each PT_LOAD's `[vaddr, vaddr + file_size)` span and
/// applying the same `(file_off - vaddr)` translation.
///
/// This used to hand back a sub-slice of a whole-file buffer. It returns an
/// offset instead so the caller can READ that range from an image it does not
/// hold in memory — the point of the exercise. Bounds against the image's own
/// length move to the readers below, which know its size.
fn dt_file_offset(image: &ExecImage, dt_addr: u64, needed: u64) -> Option<u64> {
    for seg in &image.segments {
        // A DT_* pointer is in-bounds for a segment when it lies in
        // [vaddr, vaddr + file_size). file_size (not mem_size) is the
        // right ceiling because relocation tables are file-resident.
        if dt_addr < seg.vaddr {
            continue;
        }
        let off_in_seg = dt_addr - seg.vaddr;
        if off_in_seg >= seg.file_size {
            continue;
        }
        let avail = seg.file_size - off_in_seg;
        if avail < needed {
            return None;
        }
        return seg.file_off.checked_add(off_in_seg);
    }
    None
}

/// Read a DT_*-addressed range into `dst`, which fixes the length.
///
/// Used for the fixed-size reads — an `Elf64_Sym` is 24 bytes, a symbol name
/// at most 32 — so these stay allocation-free on a stack buffer, as the
/// slice-indexing version was.
fn read_dt_exact<S: crate::elf::ExecBytes + ?Sized>(
    src: &S,
    image: &ExecImage,
    dt_addr: u64,
    dst: &mut [u8],
) -> Option<()> {
    let off = dt_file_offset(image, dt_addr, dst.len() as u64)?;
    if off.checked_add(dst.len() as u64)? > src.size() {
        return None;
    }
    src.read_exact_at(off, dst).ok()
}

/// How much of a relocation table is held in memory at once.
///
/// A table's size comes from the image (DT_RELASZ, DT_PLTRELSZ, DT_RELRSZ), so
/// it must never become the size of an allocation: a multi-gigabyte binary can
/// name a relocation table larger than anything worth holding in kernel memory,
/// and a malformed one can name a table larger than memory. One window is read
/// at a time, and the window is this size whatever the table is.
const RELOC_STREAM_BYTES: usize = 4096;

/// A bounded window onto a DT_*-addressed table, plus where it starts.
///
/// Validating the whole table's span up front keeps the old behaviour — a table
/// running off the end of its segment or the image is rejected before a single
/// entry is applied, rather than half-applied and then failed.
struct DtTableWindow {
    file_off: u64,
    buf: alloc::vec::Vec<u8>,
}

impl DtTableWindow {
    /// `needed` is the table's full byte length; it is bounded against the
    /// segment (by `dt_file_offset`) and the image, but never allocated.
    fn open<S: crate::elf::ExecBytes + ?Sized>(
        src: &S,
        image: &ExecImage,
        dt_addr: u64,
        needed: u64,
        entsize: usize,
    ) -> Option<Self> {
        let file_off = dt_file_offset(image, dt_addr, needed)?;
        if file_off.checked_add(needed)? > src.size() {
            return None;
        }
        // The window must hold at least one whole entry, so an absurd entsize
        // is rejected here rather than silently making no progress.
        if entsize == 0 || entsize > RELOC_STREAM_BYTES {
            return None;
        }
        let window = (RELOC_STREAM_BYTES / entsize) * entsize;
        let mut buf = alloc::vec::Vec::new();
        buf.try_reserve_exact(window).ok()?;
        buf.resize(window, 0u8);
        Some(Self { file_off, buf })
    }

    /// Entries per window — at least one.
    fn stride(&self, entsize: usize) -> usize {
        self.buf.len() / entsize
    }

    /// Fill the window with `entries` entries starting at entry index `from`.
    fn fill<S: crate::elf::ExecBytes + ?Sized>(
        &mut self,
        src: &S,
        from: u64,
        entries: usize,
        entsize: usize,
    ) -> Result<&[u8], LoadBytesError> {
        let bytes = entries
            .checked_mul(entsize)
            .ok_or(LoadBytesError::RelaOutOfBounds)?;
        let at = from
            .checked_mul(entsize as u64)
            .and_then(|skip| self.file_off.checked_add(skip))
            .ok_or(LoadBytesError::RelaOutOfBounds)?;
        src.read_exact_at(at, &mut self.buf[..bytes])
            .map_err(LoadBytesError::Elf)?;
        Ok(&self.buf[..bytes])
    }
}

/// Walk a DT_RELA-shaped table (DT_RELA or DT_JMPREL) in bounded windows,
/// patching every entry.
///
/// Entries are independent, so streaming gives exactly the result reading the
/// whole table gave — with an allocation that no longer tracks the image.
///
/// # Safety
/// Same contract as [`process_rela_array`], which this forwards each window to.
unsafe fn stream_rela_table<S: crate::elf::ExecBytes + ?Sized>(
    src: &S,
    image: &ExecImage,
    addr_space: &AddressSpace,
    vaddr_bias: u64,
    dt_addr: u64,
    count: u64,
    entsize: u64,
) -> Result<(), LoadBytesError> {
    let needed = count
        .checked_mul(entsize)
        .ok_or(LoadBytesError::RelaOutOfBounds)?;
    let entsize = usize::try_from(entsize).map_err(|_| LoadBytesError::RelaOutOfBounds)?;
    let mut window = DtTableWindow::open(src, image, dt_addr, needed, entsize)
        .ok_or(LoadBytesError::RelaOutOfBounds)?;
    let stride = window.stride(entsize);
    let mut done: u64 = 0;
    while done < count {
        let n = core::cmp::min(stride as u64, count - done) as usize;
        let slice = window.fill(src, done, n, entsize)?;
        // SAFETY: the window holds exactly `n * entsize` in-bounds bytes of the
        // image, so each `Elf64_Rela` entry is fully backed; `addr_space` is the
        // target space whose pages this relocation patches. Forwarding this
        // function's own contract.
        unsafe {
            process_rela_array(slice, n, entsize, src, image, addr_space, vaddr_bias)?;
        }
        done += n as u64;
    }
    Ok(())
}

#[inline]
fn read_u64_le(bytes: &[u8]) -> u64 {
    u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ])
}

/// Resolve a user vaddr (after `vaddr_bias`) to a kernel-writable
/// pointer through the active address space. Mirrors
/// `process::resolve_user_phys_byte` so the relocation processor
/// can reach freshly-materialised pages without depending on the
/// stack-init code path.
#[cfg(target_arch = "x86_64")]
fn user_vaddr_to_kernel_ptr(addr_space: &AddressSpace, vaddr: u64) -> Option<*mut u8> {
    let page = vaddr & !0xFFFu64;
    let off = vaddr & 0xFFFu64;
    let p =
        // SAFETY: `addr_space.root` is the live PML4 physical frame of the
        // address space being loaded into; `translate` only reads page-table
        // memory reachable from that root and `page` is a page-aligned virtual
        // address, so the walk stays within valid table entries.
        // SAFETY: Valid memory or trusted environment
        unsafe { narf_memory::x86_64::paging::translate(addr_space.root, VirtAddr::new(page)) }?;
    Some(narf_memory::PhysAddr::new(p.as_u64() + off).kernel_mut_ptr::<u8>())
}

/// aarch64 form of the above. `narf_memory::aarch64::paging::translate`
/// has the same signature and return convention as the x86_64 one
/// (blocks fold in the in-block offset, a 4 KiB page returns the frame
/// base), so this is the same three lines against a different module.
///
/// This used to be a `None` stub whose comment said aarch64
/// `paging::translate` "isn't wired in narf-memory yet". It has been
/// there for a while — the stub simply outlived it, which made every
/// ET_DYN needing relocation fail on aarch64 with
/// `RelocTargetUnmapped`.
#[cfg(target_arch = "aarch64")]
fn user_vaddr_to_kernel_ptr(addr_space: &AddressSpace, vaddr: u64) -> Option<*mut u8> {
    let page = vaddr & !0xFFFu64;
    let off = vaddr & 0xFFFu64;
    let p =
        // SAFETY: `addr_space.root` is the live top-level (L0/TTBR0) table
        // of the address space being loaded into; `translate` only reads
        // descriptors reachable from it and `page` is page-aligned.
        unsafe { narf_memory::aarch64::paging::translate(addr_space.root, VirtAddr::new(page)) }?;
    Some(narf_memory::PhysAddr::new(p.as_u64() + off).kernel_mut_ptr::<u8>())
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn user_vaddr_to_kernel_ptr(_addr_space: &AddressSpace, _vaddr: u64) -> Option<*mut u8> {
    // No page-table walker for this arch: callers surface the miss as
    // `RelocTargetUnmapped`.
    None
}

/// Resolve an `Elf64_Sym` index against `DT_SYMTAB` to a runtime
/// (biased) virtual address.
///
/// The symbol table has no `DT_SYMSZ` in the standard tags — its
/// length is implicit, derived from the largest sym_idx used by any
/// relocation. We don't know that bound up front, so we read the
/// `Elf64_Sym` directly at `DT_SYMTAB + sym_idx * 24` and require
/// the read to land inside a PT_LOAD segment's file region (via
/// `resolve_dt_pointer`); if it doesn't, the index is out of bounds.
///
/// Internal symbol policy:
/// - `st_shndx == SHN_UNDEF (0)` and `st_value == 0`: declared but
///   not defined — external. Returns `UnresolvedSymbol`.
/// - Otherwise: defined-in-image. Returns `st_value + vaddr_bias`.
///
/// String-table walking (DT_STRTAB / DT_STRSZ) is intentionally not
/// performed: this round only resolves internally-defined symbols
/// where sym_idx is sufficient. External symbol resolution needs
/// `st_name → string table → host resolver` and lands later.
fn resolve_symbol<S: crate::elf::ExecBytes + ?Sized>(
    src: &S,
    image: &ExecImage,
    sym_idx: u32,
    vaddr_bias: u64,
) -> Result<u64, LoadBytesError> {
    let symtab_addr =
        dt_lookup(&image.dynamic, DT_SYMTAB).ok_or(LoadBytesError::SymtabOutOfBounds)?;
    let entry_addr = symtab_addr
        .checked_add(
            (sym_idx as u64)
                .checked_mul(ELF64_SYM_SIZE)
                .ok_or(LoadBytesError::SymtabOutOfBounds)?,
        )
        .ok_or(LoadBytesError::SymtabOutOfBounds)?;
    let mut sym = [0u8; ELF64_SYM_SIZE as usize];
    read_dt_exact(src, image, entry_addr, &mut sym).ok_or(LoadBytesError::SymtabOutOfBounds)?;
    let slice = &sym[..];

    // Layout: st_name(4) | st_info(1) | st_other(1) | st_shndx(2)
    //       | st_value(8) | st_size(8).
    let st_shndx = u16::from_le_bytes([slice[6], slice[7]]);
    let st_value = read_u64_le(&slice[8..16]);

    if st_value == 0 && st_shndx == SHN_UNDEF {
        let name = resolve_symbol_name(src, image, sym_idx);
        return Err(LoadBytesError::UnresolvedSymbol { idx: sym_idx, name });
    }
    Ok(st_value.wrapping_add(vaddr_bias))
}

/// Best-effort lookup of an `Elf64_Sym`'s name through DT_STRTAB.
/// Returns a fixed 32-byte buffer holding the NUL-terminated name's
/// leading bytes (NUL-padded if shorter than 32, truncated if longer).
///
/// Returns the all-zero buffer when:
/// - `DT_SYMTAB` is missing or the sym_idx walks off any PT_LOAD,
/// - `DT_STRTAB` is missing (no string-table pointer),
/// - `st_name == 0` (SysV's "no name" convention — the strtab's
///   leading byte is reserved as the empty string),
/// - the strtab offset walks off any PT_LOAD segment.
///
/// The fixed-size buffer keeps the loader path alloc-free; the
/// 32-byte cap is sized for typical libc symbols (`printf`, `malloc`,
/// `__libc_start_main`) and documented as truncating for longer ones.
fn resolve_symbol_name<S: crate::elf::ExecBytes + ?Sized>(
    src: &S,
    image: &ExecImage,
    sym_idx: u32,
) -> [u8; 32] {
    let empty = [0u8; 32];

    // Walk to the Elf64_Sym slot to read st_name. We mirror
    // `resolve_symbol`'s arithmetic but swallow any failure into the
    // empty buffer — name lookup is best-effort.
    let symtab_addr = match dt_lookup(&image.dynamic, DT_SYMTAB) {
        Some(a) => a,
        None => return empty,
    };
    let entry_addr = match (sym_idx as u64)
        .checked_mul(ELF64_SYM_SIZE)
        .and_then(|off| symtab_addr.checked_add(off))
    {
        Some(a) => a,
        None => return empty,
    };
    let mut sym_buf = [0u8; ELF64_SYM_SIZE as usize];
    if read_dt_exact(src, image, entry_addr, &mut sym_buf).is_none() {
        return empty;
    }
    let sym_slice = &sym_buf[..];
    let st_name = u32::from_le_bytes([sym_slice[0], sym_slice[1], sym_slice[2], sym_slice[3]]);
    // st_name == 0 → SysV "no name" convention; strtab[0] is the
    // canonical empty string and we treat it the same as missing.
    if st_name == 0 {
        return empty;
    }

    let strtab_addr = match dt_lookup(&image.dynamic, DT_STRTAB) {
        Some(a) => a,
        None => return empty,
    };
    let name_addr = match strtab_addr.checked_add(st_name as u64) {
        Some(a) => a,
        None => return empty,
    };

    // We don't know the symbol-name length up front, and
    // `resolve_dt_pointer` rejects reads that would walk off a
    // segment's tail. Try the maximum 32-byte read first; if the
    // strtab tail leaves fewer bytes available, shrink the request
    // until it fits — this is at most 32 attempts so the cost is
    // bounded. Once we have a slice, scan for the NUL terminator
    // and copy the prefix.
    let mut out = [0u8; 32];
    let mut name_buf = [0u8; 32];
    for cap in (1usize..=32).rev() {
        if read_dt_exact(src, image, name_addr, &mut name_buf[..cap]).is_some() {
            for (i, &b) in name_buf[..cap].iter().enumerate() {
                // Stop on NUL: terminator is not part of the name,
                // and the buffer's already pre-zeroed so the trailing
                // bytes naturally NUL-pad.
                if b == 0 {
                    return out;
                }
                out[i] = b;
            }
            return out;
        }
    }
    empty
}

/// Read an `Elf64_Sym`'s `st_value` field for a TLS relocation.
///
/// TLS-relocation `S` operands name an offset inside the program's
/// PT_TLS template image, not a load-time virtual address. We mirror
/// `resolve_symbol`'s arithmetic (DT_SYMTAB-relative entry walk) but
/// return `st_value` raw — no `vaddr_bias`, no defined/undefined
/// gating. An undefined symbol returns 0 (the conventional template
/// base), matching how ld-musl emits TPOFF64 with `sym_ix == 0` for
/// the program's own TLS template.
fn resolve_tls_symbol_offset<S: crate::elf::ExecBytes + ?Sized>(
    src: &S,
    image: &ExecImage,
    sym_idx: u32,
) -> Result<u64, LoadBytesError> {
    let symtab_addr =
        dt_lookup(&image.dynamic, DT_SYMTAB).ok_or(LoadBytesError::SymtabOutOfBounds)?;
    let entry_addr = symtab_addr
        .checked_add(
            (sym_idx as u64)
                .checked_mul(ELF64_SYM_SIZE)
                .ok_or(LoadBytesError::SymtabOutOfBounds)?,
        )
        .ok_or(LoadBytesError::SymtabOutOfBounds)?;
    let mut sym = [0u8; ELF64_SYM_SIZE as usize];
    read_dt_exact(src, image, entry_addr, &mut sym).ok_or(LoadBytesError::SymtabOutOfBounds)?;
    Ok(read_u64_le(&sym[8..16]))
}

/// Walk DT_RELA + DT_JMPREL and patch each entry.
///
/// `vaddr_bias` is the load offset applied to PT_LOAD vaddrs and
/// to RELATIVE addends — `0` for an ET_EXEC program,
/// non-zero for an ET_DYN interpreter loaded at a chosen base.
///
/// `apply_relr` gates the DT_RELR pass. A self-relocating object — an
/// ELF interpreter (ld.so / ld-musl) loaded with a correct AT_BASE, or
/// a static-PIE via rcrt1 — applies its OWN packed relative relocations
/// in its bootstrap. RELR is read-modify-write (`*slot += bias`), so if
/// the kernel ALSO applies it the bias lands twice and every RELR-fixed
/// pointer goes non-canonical. The interpreter path therefore passes
/// `false` (RELATIVE via DT_RELA is still applied — idempotent absolute
/// writes musl's ld relies on — but RELR is left to the self-relocator).
///
/// # Safety
/// - `addr_space` must already be `materialize()`-d so each
///   relocated `r_offset` is reachable through the AS.
/// - The kernel must be running with the low 4 GiB identity-mapped
///   (we write through `paging::translate`'s phys output cast to a
///   raw pointer).
pub unsafe fn apply_relocations<S: crate::elf::ExecBytes + ?Sized>(
    src: &S,
    image: &ExecImage,
    addr_space: &AddressSpace,
    vaddr_bias: u64,
    apply_relr: bool,
) -> Result<(), LoadBytesError> {
    if image.dynamic.is_empty() {
        return Ok(());
    }

    // DT_RELA — the .rela.dyn array.
    if let Some(rela_addr) = dt_lookup(&image.dynamic, DT_RELA) {
        let relasz = dt_lookup(&image.dynamic, DT_RELASZ).unwrap_or(0);
        let relaent = dt_lookup(&image.dynamic, DT_RELAENT).unwrap_or(24);
        // DT_RELACOUNT, when present, is authoritative for the count
        // of *contiguous R_X86_64_RELATIVE entries at the start of
        // the array* (linker emits them in a block to allow a fast
        // path). When absent we fall back to RELASZ/RELAENT.
        let count = if relaent != 0 { relasz / relaent } else { 0 };
        if count > 0 {
            // SAFETY: forwarding this function's contract; the table's span is
            // validated against its segment and the image before any entry is
            // applied.
            unsafe {
                stream_rela_table(
                    src, image, addr_space, vaddr_bias, rela_addr, count, relaent,
                )?;
            }
        }
    }

    // DT_JMPREL — the .rela.plt array. We only walk it if DT_PLTREL
    // signals RELA-format entries (DT_PLTREL == DT_RELA); REL-format
    // doesn't appear on x86_64 in practice.
    if let Some(jmprel_addr) = dt_lookup(&image.dynamic, DT_JMPREL) {
        let pltrel = dt_lookup(&image.dynamic, DT_PLTREL).unwrap_or(0) as i64;
        if pltrel == DT_RELA {
            let pltrelsz = dt_lookup(&image.dynamic, DT_PLTRELSZ).unwrap_or(0);
            let relaent = dt_lookup(&image.dynamic, DT_RELAENT).unwrap_or(24);
            let count = if relaent != 0 { pltrelsz / relaent } else { 0 };
            if count > 0 {
                // SAFETY: as for DT_RELA above — forwarding this function's
                // contract, with the table's span validated before any entry is
                // applied.
                unsafe {
                    stream_rela_table(
                        src,
                        image,
                        addr_space,
                        vaddr_bias,
                        jmprel_addr,
                        count,
                        relaent,
                    )?;
                }
            }
        } else if pltrel != 0 {
            // DT_REL-format PLT relocations aren't implemented.
            return Err(LoadBytesError::UnsupportedRelocation);
        }
    }

    // DT_RELR — packed relative relocations. Each slot the table names
    // holds a link-time-relative value that needs `vaddr_bias` added:
    // an implicit R_X86_64_RELATIVE whose addend is the slot's own
    // current contents (read-modify-write), NOT a RELA addend. Modern
    // glibc/ld-linux (Debian 13) put most RELATIVE relocs here, so an
    // interpreter loaded without this pass runs with wild pointers.
    if let Some(relr_addr) = dt_lookup(&image.dynamic, DT_RELR).filter(|_| apply_relr) {
        let relrsz = dt_lookup(&image.dynamic, DT_RELRSZ).unwrap_or(0);
        let relrent = dt_lookup(&image.dynamic, DT_RELRENT).unwrap_or(8);
        if relrsz > 0 {
            // The gABI fixes RELR entries at 8 bytes; anything else is
            // a malformed table we won't guess at.
            if relrent != 8 {
                return Err(LoadBytesError::UnsupportedRelocation);
            }
            // Streamed in bounded windows like the RELA tables, carrying the
            // decoder's cursor across window boundaries so the table still
            // decodes as the single stream it is. RELR is dense — one 8-byte
            // entry covers up to 63 slots — but its size still comes from the
            // image, and nothing that comes from the image gets to size an
            // allocation.
            let entries = relrsz / 8;
            let mut window = DtTableWindow::open(src, image, relr_addr, relrsz, 8)
                .ok_or(LoadBytesError::RelaOutOfBounds)?;
            let stride = window.stride(8);
            let mut cursor: u64 = 0;
            let mut done: u64 = 0;
            // `for_each_relr_target_from` is a pure decoder; the closure does
            // the per-slot read-modify-write. A closure can't return an
            // error mid-walk, so the first unmapped slot latches into
            // `err` and later slots short-circuit.
            let mut err: Result<(), LoadBytesError> = Ok(());
            while done < entries {
                let n = core::cmp::min(stride as u64, entries - done) as usize;
                let slice = window.fill(src, done, n, 8)?;
                cursor = for_each_relr_target_from(slice, cursor, |slot_va| {
                    if err.is_err() {
                        return;
                    }
                    let target_va = slot_va.wrapping_add(vaddr_bias);
                    match user_vaddr_to_kernel_ptr(addr_space, target_va) {
                        // SAFETY: `dst` points into an identity-mapped phys
                        // frame backing the user's mapped page; the slot is
                        // 8 bytes wide and RELR r_offsets are 8-aligned by
                        // construction. Read the link-time value, add the
                        // load bias, write it back.
                        // SAFETY: Valid memory or trusted environment
                        Some(dst) => unsafe {
                            let cur = core::ptr::read_unaligned(dst as *const u64);
                            core::ptr::write_unaligned(
                                dst as *mut u64,
                                cur.wrapping_add(vaddr_bias),
                            );
                            narf_memory::icache::flush_written_user(addr_space.root, target_va, 8);
                        },
                        None => err = Err(LoadBytesError::RelocTargetUnmapped),
                    }
                });
                if err.is_err() {
                    break;
                }
                done += n as u64;
            }
            err?;
        }
    }

    Ok(())
}

/// Decode a DT_RELR table, invoking `visit(link_time_vaddr)` once for
/// each relocated slot's *un-biased* r_offset, in table order. Pure
/// decoding with no memory access, so the bitmap walk is unit-testable.
///
/// RELR encoding (SysV gABI): the table is a stream of 8-byte words.
/// An even word is an *address* — the link-time vaddr of the first
/// relocated slot; it relocates that slot and sets the cursor to the
/// next 8-byte word. An odd word is a *bitmap*: bits 1..=63 mark which
/// of the 63 slots starting at the cursor are relocated (bit 0 is the
/// tag). A bitmap always advances the cursor by 63 slots regardless of
/// which bits were set, so runs of bitmaps chain contiguously.
/// Walk a DT_RELR bitmap, resumable across a chunk boundary.
///
/// RELR is a stream, not an array: an even entry sets the cursor and an odd one
/// is a bitmap of the 63 slots following it. The only state carried between
/// entries is that cursor, so handing it in and getting it back lets a caller
/// walk a table in bounded windows and still decode it as one stream. A whole
/// table read into one buffer is the `cursor = 0` case.
pub(crate) fn for_each_relr_target_from(
    relr: &[u8],
    start_cursor: u64,
    mut visit: impl FnMut(u64),
) -> u64 {
    let n = relr.len() / 8;
    let mut cursor: u64 = start_cursor;
    for i in 0..n {
        let e = read_u64_le(&relr[i * 8..i * 8 + 8]);
        if e & 1 == 0 {
            cursor = e;
            visit(cursor);
            cursor = cursor.wrapping_add(8);
        } else {
            let mut bits = e >> 1;
            let mut slot = cursor;
            while bits != 0 {
                if bits & 1 != 0 {
                    visit(slot);
                }
                slot = slot.wrapping_add(8);
                bits >>= 1;
            }
            cursor = cursor.wrapping_add(63 * 8);
        }
    }
    cursor
}

/// Iterate `Elf64_Rela { r_offset, r_info, r_addend }` entries and
/// patch each one. Encapsulated so DT_RELA + DT_JMPREL can share
/// the per-entry decoding without duplicating the loop.
unsafe fn process_rela_array<S: crate::elf::ExecBytes + ?Sized>(
    slice: &[u8],
    count: usize,
    entsize: usize,
    src: &S,
    image: &ExecImage,
    addr_space: &AddressSpace,
    vaddr_bias: u64,
) -> Result<(), LoadBytesError> {
    if entsize < 24 {
        return Err(LoadBytesError::RelaOutOfBounds);
    }
    if slice.len()
        < count
            .checked_mul(entsize)
            .ok_or(LoadBytesError::RelaOutOfBounds)?
    {
        return Err(LoadBytesError::RelaOutOfBounds);
    }

    for i in 0..count {
        let off = i * entsize;
        let r_offset = read_u64_le(&slice[off..off + 8]);
        let r_info = read_u64_le(&slice[off + 8..off + 16]);
        let r_addend = read_u64_le(&slice[off + 16..off + 24]) as i64;

        let rtype = (r_info & 0xFFFF_FFFF) as u32;
        let sym_ix = (r_info >> 32) as u32;

        // Compute the value we'll write.
        let value: u64 = match rtype {
            R_RELATIVE => {
                // S = 0 (no symbol). Result = B + A, where B is the
                // load bias we're applying and A is r_addend.
                vaddr_bias.wrapping_add(r_addend as u64)
            }
            R_ABS64 => {
                // S + A — symbol address (biased) plus addend.
                let s = resolve_symbol(src, image, sym_ix, vaddr_bias)?;
                s.wrapping_add(r_addend as u64)
            }
            R_GLOB_DAT | R_JUMP_SLOT => {
                // S — bare symbol address. The addend slot is reserved
                // by the ABI for these two types; ignore it.
                resolve_symbol(src, image, sym_ix, vaddr_bias)?
            }
            R_DTPMOD64 => {
                // Module ID. The static-tls model has exactly one TLS
                // module (the program's PT_TLS template), so the value
                // is always 1 regardless of sym_ix. Addend is reserved.
                1
            }
            R_DTPOFF64 => {
                // Offset of `sym` within its TLS template image, plus
                // addend. sym_ix == 0 is the common "anonymous" form
                // emitted for the TLS template itself; we treat that
                // as offset 0 so the result is just `A`.
                let s = if sym_ix == 0 {
                    0
                } else {
                    resolve_tls_symbol_offset(src, image, sym_ix)?
                };
                s.wrapping_add(r_addend as u64)
            }
            R_TPOFF64 => {
                // Initial-exec offset from the thread pointer. A variable at
                // template offset `s` lives at
                // `tp + block_displacement_from_tp(template) + s`, so the value
                // the patch site needs is that displacement plus `s + A`.
                //
                // `tls::block_displacement_from_tp` is the single definition of
                // where the block sits relative to `tp`, shared with
                // `tls::stage_tls`, which physically places it. It is negative
                // on variant II (x86_64: block below the thread pointer, so
                // `mov fs:[negative]`) and positive on variant I (aarch64:
                // block above the ABI-reserved TCB words). Restating the
                // arithmetic here instead would let the relocation and the
                // staging drift apart, which is exactly the failure mode that
                // two copies of PROGRAM_DYN_BASE produced once the value
                // stopped being a constant.
                let s = if sym_ix == 0 {
                    0
                } else {
                    resolve_tls_symbol_offset(src, image, sym_ix)?
                };
                let template = image
                    .tls
                    .as_ref()
                    .ok_or(LoadBytesError::UnsupportedRelocation)?;
                let disp = crate::tls::block_displacement_from_tp(template)
                    .ok_or(LoadBytesError::UnsupportedRelocation)?;
                disp.wrapping_add(s as i64).wrapping_add(r_addend) as u64
            }
            R_IRELATIVE | R_NONE => {
                // Cannot resolve IRELATIV in kernel space. Skip it.
                // Musl static-pie binaries have an internal __reloc_self
                // routine that runs in userspace before main() and will
                // resolve this.
                continue;
            }
            _ => {
                use core::fmt::Write;
                let _ = writeln!(
                    narf_console::Writer,
                    "Unsupported relocation type: {}",
                    rtype
                );
                return Err(LoadBytesError::UnsupportedRelocation);
            }
        };

        // Patch site. r_offset is the link-time vaddr of the slot;
        // for a PIE we add `vaddr_bias` to land in the runtime image.
        let target_va = r_offset.wrapping_add(vaddr_bias);
        let dst = user_vaddr_to_kernel_ptr(addr_space, target_va)
            .ok_or(LoadBytesError::RelocTargetUnmapped)?;
        // SAFETY: dst points into an identity-mapped phys frame
        // backing the user's mapped page; the slot is 8 bytes wide
        // and aligned by construction (linker emits 8-aligned r_offsets
        // for R_X86_64_64-class relocations).
        // SAFETY: Valid memory or trusted environment
        unsafe {
            core::ptr::write_unaligned(dst as *mut u64, value);
            // The slot can be in a segment that is run (`DT_TEXTREL`).
            narf_memory::icache::flush_written_user(addr_space.root, target_va, 8);
        }
    }

    Ok(())
}
