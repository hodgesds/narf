// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `kexec_load(2)` / `kexec_file_load(2)` / execute — NARF as
//! the kexec loader, general-purpose: the next image may be
//! NARF or Linux (issues #4008, #4274).
//!
//! Load stages the image in pages this kernel owns outside
//! allocator reuse: each segment is copied into freshly
//! allocated staging chunks (never overlapping a segment
//! destination, so purgatory cannot overwrite its own
//! source), a control block holds purgatory + zero page +
//! cmdline + identity page tables + the EFI carryover node,
//! and `/sys/kernel/kexec_loaded` reads 1 only while that
//! staging is held. A second load replaces the first only
//! after the new image is fully staged; unload frees exactly
//! the owned chunks. Crash-kernel, preserve-context and
//! foreign-arch requests refuse by name in the pure validator
//! (`narf_boot::kexec`), as do i386 compat numbers at their
//! own dispatch.
//!
//! Execute (`reboot(LINUX_REBOOT_CMD_KEXEC)`, routed here by
//! `sys_reboot` after its CAP_SYS_BOOT + magic + initial-pid-
//! namespace checks) runs the ordered quiesce: device shutdown
//! hooks, PCI bus-master/MSI/MSI-X/PME park with readback on
//! every enumerated function, IOMMU translation teardown, the
//! move to the boot CPU, INIT to every other CPU, then one asm
//! sequence that resets the control registers, loads
//! purgatory's page tables (the identity map and the page of
//! that sequence), and jumps to purgatory —
//! which copies staging to destinations and enters the new
//! kernel at `entry` with `%rsi` = zero page
//! (`code32_start + 0x200` for a bzImage payload).
//! Failure before AP parking aborts with the image still
//! staged; after INIT there is no way back and the only
//! continuation is the jump.

#[allow(unused_imports)]
use narf_lib::tcb_arena::TcbArc;
use super::*;

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_boot::kexec::{KexecError, Refusal, Segment};
use narf_boot::kexec_purgatory::{
    build_identity_tables, build_purgatory, locate_destination, CopyEntry, MAX_COPY_ENTRIES,
};
#[cfg(target_arch = "x86_64")]
use narf_boot::kexec_purgatory::{map_switch_page, SwitchPage};

const PAGE: u64 = 4096;
/// Largest staging chunk order (32 MiB contiguous).
const MAX_CHUNK_ORDER: u8 = 13;
/// Control block: purgatory, zero page, cmdline, PML4, PDPT,
/// setup_data node, config-tables array, the stack, and the
/// three tables that map `kexec_switch`'s page.
const CONTROL_ORDER: u8 = 4;
/// Total staged cap: a load larger than this is `-ENOMEM`,
/// never a partial staging.
const MAX_STAGED_BYTES: u64 = 512 << 20;
/// The control block and the EFI memory map are below 4 GiB:
/// the image's entry code and the zero page's parser take no
/// higher address.
const CONTROL_LIMIT: u64 = 0xffff_ffff;
/// Last byte of the window purgatory's tables map.
const STAGING_LIMIT: u64 = narf_boot::kexec_purgatory::IDENTITY_LIMIT - 1;
/// Most bytes of an image file one read asks for.
const READ_CHUNK: usize = 1 << 20;

#[derive(Copy, Clone, Debug)]
struct OwnedChunk {
    phys: u64,
    order: u8,
}

impl OwnedChunk {
    fn len(self) -> u64 {
        PAGE << self.order
    }
    fn free(self) {
        narf_memory::free_pages(
            narf_memory::PhysFrame::new(narf_memory::PhysAddr::new(self.phys)),
            self.order,
        );
    }
    fn bytes_mut(self) -> &'static mut [u8] {
        // SAFETY: chunk is owned staging, identity/direct-map
        // reachable through kernel_mut_ptr, and no other
        // reference to it exists while staged.
        unsafe {
            core::slice::from_raw_parts_mut(
                narf_memory::PhysAddr::new(self.phys).kernel_mut_ptr::<u8>(),
                self.len() as usize,
            )
        }
    }
}

#[derive(Debug)]
struct StagedImage {
    entry: u64,
    zero_page: u64,
    purgatory: u64,
    pml4: u64,
    stack_top: u64,
    control: OwnedChunk,
    chunks: Vec<OwnedChunk>,
    copies: Vec<CopyEntry>,
}

impl StagedImage {
    fn free(self) {
        for chunk in self.chunks {
            chunk.free();
        }
        self.control.free();
    }
}

static SLOT: narf_lib::sync::IrqSafeSpinLock<Option<StagedImage>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);
static EXECUTING: AtomicBool = AtomicBool::new(false);

fn kexec_authorised() -> bool {
    #[cfg(feature = "container")]
    {
        let task = current_task_id();
        let pid_ns = crate::pid_ns::current_pid_ns(task);
        task_ns_capable(task, &pid_ns.owner_user_ns(), CAP_SYS_BOOT)
    }
    #[cfg(not(feature = "container"))]
    {
        capable(CAP_SYS_BOOT)
    }
}

fn refuse(ctx: &mut dyn TrapContext, error: KexecError) {
    match error {
        KexecError::Refused(refusal) => {
            use core::fmt::Write;
            let _ = writeln!(
                narf_console::Writer,
                "kexec: refused by name: {}",
                refusal.name()
            );
            ctx.set_return(errno_ret(ENOSYS));
        }
        KexecError::Invalid(_) => ctx.set_return(errno_ret(EINVAL)),
    }
}

fn overlaps(a: u64, a_len: u64, b: u64, b_len: u64) -> bool {
    a_len != 0 && b_len != 0 && a < b + b_len && b < a + a_len
}

/// Allocate a zeroed chunk of `order` that ends at or below
/// `limit` and overlaps none of `avoid`.
/// Allocations that land in a destination are held aside (so
/// the allocator cannot hand the same pages back) and freed
/// before returning. Each one held is a different block of a
/// destination, which bounds the loop.
fn alloc_avoiding(order: u8, limit: u64, avoid: &[(u64, u64)]) -> Option<OwnedChunk> {
    let mut aside: Vec<OwnedChunk> = Vec::new();
    let mut found = None;
    while let Ok(frame) = narf_memory::alloc_pages_below(order, limit) {
        let chunk = OwnedChunk {
            phys: frame.start_address().raw(),
            order,
        };
        if !avoid
            .iter()
            .any(|&(start, len)| overlaps(chunk.phys, chunk.len(), start, len))
        {
            found = Some(chunk);
            break;
        }
        if aside.try_reserve(1).is_err() {
            chunk.free();
            break;
        }
        aside.push(chunk);
    }
    for chunk in aside {
        chunk.free();
    }
    let chunk = found?;
    chunk.bytes_mut().fill(0);
    Some(chunk)
}

// The last code of this kernel that runs: `rdi` purgatory's
// PML4, `rsi` the top of the control stack, `rdx` purgatory,
// `rcx` CR4.
//
// Purgatory's tables map this one page of the kernel, so it may
// not reach into the next: it is shorter than its alignment.
//
// The next kernel gets the control registers Linux leaves
// (`relocate_kernel`). CR4 has PAE alone: without PGE no global
// translation of this kernel outlives the CR3 load, and with
// PCIDE the next kernel could not turn paging off on its way to
// 32-bit mode. CR0 loses TS and EM, with which its first FPU
// instruction would trap, and WP and AM. CET needs WP, so CR4
// comes first.
#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".pushsection .text.kexec_switch, \"ax\"",
    ".balign 64",
    ".globl narf_kexec_switch",
    ".type narf_kexec_switch, @function",
    "narf_kexec_switch:",
    "cli",
    "mov cr4, rcx",
    "mov rax, cr0",
    "and eax, 0xfffafff3",
    "mov cr0, rax",
    "mov cr3, rdi",
    "mov rsp, rsi",
    "xor ebp, ebp",
    "jmp rdx",
    "int3",
    ".size narf_kexec_switch, . - narf_kexec_switch",
    ".popsection",
);

#[cfg(target_arch = "x86_64")]
unsafe extern "C" {
    #[link_name = "narf_kexec_switch"]
    fn kexec_switch(pml4: u64, stack_top: u64, purgatory: u64, cr4: u64) -> !;
}

/// Map the page of [`kexec_switch`] in purgatory's tables, at the
/// address where this kernel runs it.
#[cfg(target_arch = "x86_64")]
fn map_kexec_switch(
    staging: &Staging,
    pml4: u64,
    write: &mut dyn FnMut(u64, &[u8]),
) -> Result<(), i64> {
    use narf_memory::x86_64::paging;
    let virt = kexec_switch as *const () as u64 & !(PAGE - 1);
    // SAFETY: the live tables of this CPU, which map the kernel's text for good.
    let phys = unsafe { paging::translate(paging::read_cr3(), narf_memory::VirtAddr::new(virt)) }
        .ok_or(EINVAL)?
        .raw();
    let page = SwitchPage {
        virt,
        phys,
        pdpt: staging.control_page(8),
        pd: staging.control_page(9),
        pt: staging.control_page(10),
    };
    map_switch_page(pml4, &page, write).map_err(|_| EINVAL)
}

struct Staging {
    control: OwnedChunk,
    chunks: Vec<OwnedChunk>,
    copies: Vec<CopyEntry>,
}

impl Staging {
    fn abort(self) {
        for chunk in self.chunks {
            chunk.free();
        }
        self.control.free();
    }
    fn control_page(&self, index: u64) -> u64 {
        self.control.phys + index * PAGE
    }
}

/// Fills a chunk of a segment with the bytes from the given
/// offset of the segment on.
type SegmentFill<'a> = dyn FnMut(&mut [u8], u64) -> Result<(), i64> + 'a;

/// Stage one segment for `dst`: allocate chunks outside every
/// destination and fill them through `write` (called with each
/// chunk's bytes and its offset in the segment). Allocation
/// zeroes what `write` leaves alone. Without a free chunk of
/// one size, smaller ones serve, as many as purgatory's copy
/// list holds.
fn stage_segment(
    staging: &mut Staging,
    destinations: &[(u64, u64)],
    dst: u64,
    memsz: u64,
    write: &mut SegmentFill<'_>,
) -> Result<(), i64> {
    let mut offset = 0u64;
    let mut order = MAX_CHUNK_ORDER;
    while offset < memsz {
        while PAGE << order > memsz - offset {
            order -= 1;
        }
        if staging.copies.len() == MAX_COPY_ENTRIES {
            return Err(ENOMEM);
        }
        let Some(chunk) = alloc_avoiding(order, STAGING_LIMIT, destinations) else {
            order = order.checked_sub(1).ok_or(ENOMEM)?;
            continue;
        };
        // Owned by the staging from here on: a failed `write`
        // frees it with the rest.
        staging.chunks.push(chunk);
        write(chunk.bytes_mut(), offset)?;
        staging.copies.push(CopyEntry {
            src: chunk.phys,
            dst: dst + offset,
            len: chunk.len(),
        });
        offset += chunk.len();
    }
    Ok(())
}

/// Record the new image. Execute uses the old one without the
/// lock, so once that has begun the new image is refused.
fn install(staged: StagedImage) -> Result<(), i64> {
    let replaced = {
        let mut slot = SLOT.lock();
        if EXECUTING.load(Ordering::Acquire) {
            Err(staged)
        } else {
            let old = slot.replace(staged);
            narf_boot::kexec_state::set_kexec_loaded(true);
            Ok(old)
        }
    };
    match replaced {
        Ok(old) => {
            // Replacement frees the old staging only after the new
            // image is recorded (LoadedImage rule).
            if let Some(old) = old {
                old.free();
            }
            Ok(())
        }
        Err(staged) => {
            staged.free();
            Err(EBUSY)
        }
    }
}

fn unload() -> Result<(), i64> {
    let old = {
        let mut slot = SLOT.lock();
        if EXECUTING.load(Ordering::Acquire) {
            return Err(EBUSY);
        }
        narf_boot::kexec_state::set_kexec_loaded(false);
        slot.take()
    };
    if let Some(old) = old {
        old.free();
    }
    Ok(())
}

/// Finish staging: build identity tables + purgatory into the
/// control block and install the slot. `zero_page` is the
/// physical boot_params address `%rsi` will name.
fn finish(mut staging: Staging, entry: u64, zero_page: u64) -> Result<(), i64> {
    let purgatory = staging.control_page(0);
    let pml4 = staging.control_page(3);
    let pdpt = staging.control_page(4);
    let write = &mut |phys: u64, bytes: &[u8]| {
        // SAFETY: phys names a control-block page this staging
        // owns; direct-map reachable, single writer.
        unsafe {
            core::slice::from_raw_parts_mut(
                narf_memory::PhysAddr::new(phys).kernel_mut_ptr::<u8>(),
                bytes.len(),
            )
            .copy_from_slice(bytes);
        }
    };
    if build_identity_tables(pml4, pdpt, write).is_err() {
        staging.abort();
        return Err(EINVAL);
    }
    #[cfg(target_arch = "x86_64")]
    if let Err(e) = map_kexec_switch(&staging, pml4, write) {
        staging.abort();
        return Err(e);
    }
    let mut page = [0u8; 4096];
    if build_purgatory(&mut page, purgatory, entry, zero_page, &staging.copies).is_err() {
        staging.abort();
        return Err(EINVAL);
    }
    // SAFETY: purgatory page is owned control staging.
    unsafe {
        core::slice::from_raw_parts_mut(
            narf_memory::PhysAddr::new(purgatory).kernel_mut_ptr::<u8>(),
            PAGE as usize,
        )
        .copy_from_slice(&page);
    }
    // The control block must survive its own copies; the copy
    // list validation already refused destinations over the
    // purgatory/zero pages, and staging allocation avoided
    // every destination for chunks and control alike.
    let stack_top = staging.control_page(8);
    install(StagedImage {
        entry,
        zero_page,
        purgatory,
        pml4,
        stack_top,
        control: staging.control,
        chunks: core::mem::take(&mut staging.chunks),
        copies: core::mem::take(&mut staging.copies),
    })
}

fn begin_staging(destinations: &[(u64, u64)]) -> Result<Staging, i64> {
    let control = alloc_avoiding(CONTROL_ORDER, CONTROL_LIMIT, destinations).ok_or(ENOMEM)?;
    Ok(Staging {
        control,
        chunks: Vec::new(),
        copies: Vec::new(),
    })
}

pub(crate) fn sys_kexec_load(ctx: &mut dyn TrapContext) {
    use narf_boot::kexec::{validate_kexec_load, KEXEC_SEGMENT_MAX};
    let a = *ctx.args();
    if !kexec_authorised() {
        ctx.set_return(errno_ret(EPERM));
        return;
    }
    if EXECUTING.load(Ordering::Acquire) {
        ctx.set_return(errno_ret(EBUSY));
        return;
    }
    let entry = a.arg0;
    let nr_segments = a.arg1;
    let segments_ptr = a.arg2;
    let flags = a.arg3;
    if nr_segments == 0 || nr_segments > KEXEC_SEGMENT_MAX as u64 {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    let mut raw = [0u8; KEXEC_SEGMENT_MAX * 32];
    let raw_len = nr_segments as usize * 32;
    // SAFETY: copy_from_user range-validates and fault-guards.
    if unsafe { copy_from_user(&mut raw[..raw_len], segments_ptr) }.is_err() {
        ctx.set_return(errno_ret(EFAULT));
        return;
    }
    let mut segments = [Segment {
        buf: 0,
        bufsz: 0,
        mem: 0,
        memsz: 0,
    }; KEXEC_SEGMENT_MAX];
    for (i, chunk) in raw[..raw_len].chunks_exact(32).enumerate() {
        let word = |at: usize| u64::from_le_bytes(chunk[at..at + 8].try_into().unwrap());
        segments[i] = Segment {
            buf: word(0),
            bufsz: word(8),
            mem: word(16),
            memsz: word(24),
        };
    }
    let segments = &segments[..nr_segments as usize];
    let plan = match validate_kexec_load(entry, segments, flags) {
        Ok(plan) => plan,
        Err(error) => return refuse(ctx, error),
    };
    if plan.total_memsz > MAX_STAGED_BYTES
        || segments
            .iter()
            .any(|s| s.mem + s.memsz > narf_boot::kexec_purgatory::IDENTITY_LIMIT)
    {
        ctx.set_return(errno_ret(ENOMEM));
        return;
    }
    let destinations: Vec<(u64, u64)> = segments.iter().map(|s| (s.mem, s.memsz)).collect();
    let mut staging = match begin_staging(&destinations) {
        Ok(s) => s,
        Err(e) => return ctx.set_return(errno_ret(e)),
    };
    // Zero page: the segment whose staged contents carry a
    // setup header (`HdrS` at 0x202), as kexec-tools lays out
    // boot_params; otherwise the control zero page (zeroed).
    let mut zero_page = staging.control_page(1);
    for segment in segments {
        let buf = segment.buf;
        let bufsz = segment.bufsz;
        let mut write = |bytes: &mut [u8], offset: u64| -> Result<(), i64> {
            if offset < bufsz {
                let n = ((bufsz - offset) as usize).min(bytes.len());
                // SAFETY: copy_from_user validates the range.
                unsafe { copy_from_user(&mut bytes[..n], buf + offset) }.map_err(|_| EFAULT)?;
            }
            Ok(())
        };
        if let Err(e) = stage_segment(
            &mut staging,
            &destinations,
            segment.mem,
            segment.memsz,
            &mut write,
        ) {
            staging.abort();
            ctx.set_return(errno_ret(e));
            return;
        }
        if segment.memsz >= PAGE && segment.bufsz >= 0x206 {
            let mut magic = [0u8; 4];
            // SAFETY: as above.
            if unsafe { copy_from_user(&mut magic, segment.buf + 0x202) }.is_ok()
                && &magic == b"HdrS"
            {
                zero_page = segment.mem;
            }
        }
    }
    match finish(staging, entry, zero_page) {
        Ok(()) => ctx.set_return(SyscallReturn::ok(0)),
        Err(e) => ctx.set_return(errno_ret(e)),
    }
}

/// An image file of `kexec_file_load` (Linux `kernel_read_file`).
/// Its bytes go from the file to their staging chunk: a kernel
/// image is hundreds of MiB, too much for a second copy in this
/// kernel's heap.
struct ImageFile {
    ops: TcbArc<dyn narf_filesystem::FileOps>,
    len: u64,
    /// Nobody writes the file while it is read.
    _deny_write: Option<TcbArc<narf_filesystem::write_count::WriteCount>>,
    _description: crate::fd::Description,
}

impl ImageFile {
    fn open(fd: u32) -> Result<Self, i64> {
        let (ops, description) = fd::with_table(current_task_id(), |t| {
            Some((t.get(fd)?.ops.clone(), t.description(fd)?))
        })
        .flatten()
        .ok_or(EBADF)?;
        let status = description.status_flags();
        if status & crate::fd::O_PATH != 0 || status & crate::fd::O_ACCMODE == crate::fd::O_WRONLY {
            return Err(EBADF);
        }
        let stat = poll_io_to_completion(ops.stat_async())
            .ok_or(EIO)?
            .map_err(copy_fs_errno)?;
        if stat.mode.file_type != narf_filesystem::FileType::File {
            return Err(EINVAL);
        }
        let deny_write =
            crate::fd::deny_write_access(&ops, description.mount_reference().as_deref())?;
        if stat.size == 0 {
            return Err(EINVAL);
        }
        if stat.size > MAX_STAGED_BYTES {
            return Err(EFBIG);
        }
        description.accessed(&*ops);
        Ok(Self {
            ops,
            len: stat.size,
            _deny_write: deny_write,
            _description: description,
        })
    }

    /// Fill `buf` from `offset`. A file that ends before that is
    /// `EIO`, as a short `kernel_read_file` is.
    fn read_exact_at(&self, mut offset: u64, mut buf: &mut [u8]) -> Result<(), i64> {
        while !buf.is_empty() {
            let want = buf.len().min(READ_CHUNK);
            let n = poll_io_to_completion(self.ops.read(offset, &mut buf[..want]))
                .ok_or(EIO)?
                .map_err(copy_fs_errno)?
                .min(want);
            if n == 0 {
                return Err(EIO);
            }
            offset += n as u64;
            buf = &mut buf[n..];
            cond_resched();
        }
        Ok(())
    }

    /// Fill a staging chunk with the bytes at `offset` of the
    /// `len` bytes that start at `start` in the file.
    fn fill(&self, start: u64, len: u64, bytes: &mut [u8], offset: u64) -> Result<(), i64> {
        let n = len.saturating_sub(offset).min(bytes.len() as u64) as usize;
        self.read_exact_at(start + offset, &mut bytes[..n])
    }
}

pub(crate) fn sys_kexec_file_load(ctx: &mut dyn TrapContext) {
    use narf_boot::kexec::{
        validate_kexec_file_load, E820Entry, Handoff, KEXEC_FILE_NO_INITRAMFS, KEXEC_FILE_ON_CRASH,
        KEXEC_FILE_UNLOAD,
    };
    let a = *ctx.args();
    if !kexec_authorised() {
        ctx.set_return(errno_ret(EPERM));
        return;
    }
    let kernel_fd = a.arg0 as u32;
    let initrd_fd = a.arg1 as i64;
    let cmdline_len = a.arg2;
    let cmdline_ptr = a.arg3;
    let flags = a.arg4;
    if flags & KEXEC_FILE_ON_CRASH != 0 {
        refuse(ctx, KexecError::Refused(Refusal::CrashKernel));
        return;
    }
    if flags & KEXEC_FILE_UNLOAD != 0 {
        match unload() {
            Ok(()) => ctx.set_return(SyscallReturn::ok(0)),
            Err(e) => ctx.set_return(errno_ret(e)),
        }
        return;
    }
    if EXECUTING.load(Ordering::Acquire) {
        ctx.set_return(errno_ret(EBUSY));
        return;
    }
    let cmdline = if cmdline_len > 0 {
        match copy_user_cstr_checked(cmdline_ptr, narf_boot::kexec::ZERO_PAGE_SIZE) {
            Ok(cmdline) => {
                if cmdline.len() as u64 + 1 > cmdline_len {
                    ctx.set_return(errno_ret(EINVAL));
                    return;
                }
                cmdline
            }
            Err(_) => {
                ctx.set_return(errno_ret(EFAULT));
                return;
            }
        }
    } else {
        alloc::string::String::new()
    };
    let image = match ImageFile::open(kernel_fd) {
        Ok(image) => image,
        Err(e) => return ctx.set_return(errno_ret(e)),
    };
    // The setup header is within the first 1 KiB.
    let mut head = [0u8; 1024];
    let head_len = (image.len as usize).min(head.len());
    if let Err(e) = image.read_exact_at(0, &mut head[..head_len]) {
        return ctx.set_return(errno_ret(e));
    }
    let plan = match validate_kexec_file_load(
        &head[..head_len],
        image.len as usize,
        cmdline.len() + 1,
        flags,
    ) {
        Ok(plan) => plan,
        Err(error) => return refuse(ctx, error),
    };
    let initramfs = if flags & KEXEC_FILE_NO_INITRAMFS != 0 || initrd_fd < 0 {
        None
    } else {
        match ImageFile::open(initrd_fd as u32) {
            Ok(file) => Some(file),
            Err(e) => return ctx.set_return(errno_ret(e)),
        }
    };
    let code32 = u64::from(plan.header.code32_start);
    let payload_memsz = (u64::from(plan.header.init_size)).div_ceil(PAGE) * PAGE;
    let initramfs_memsz = initramfs
        .as_ref()
        .map_or(0, |file| file.len.div_ceil(PAGE) * PAGE);
    if payload_memsz + initramfs_memsz > MAX_STAGED_BYTES
        || code32 + payload_memsz > narf_boot::kexec_purgatory::IDENTITY_LIMIT
    {
        ctx.set_return(errno_ret(ENOMEM));
        return;
    }
    // The next kernel reads the initramfs as one range, which
    // staging chunks are not. So it has a destination of its own,
    // below the header's initrd_addr_max.
    let mut destinations = [(code32, payload_memsz), (0, 0)];
    if initramfs.is_some() {
        let limit = u64::from(plan.header.initrd_addr_max) + 1;
        let ram = narf_memory::boot_memory_ranges();
        let Some(dst) = locate_destination(&ram, initramfs_memsz, limit, &destinations) else {
            ctx.set_return(errno_ret(ENOMEM));
            return;
        };
        destinations[1] = (dst, initramfs_memsz);
    }
    let mut staging = match begin_staging(&destinations) {
        Ok(s) => s,
        Err(e) => return ctx.set_return(errno_ret(e)),
    };
    // Payload segment: bzImage payload at code32_start, zero
    // tail to init_size.
    let (payload_offset, payload_len) = (plan.payload_offset as u64, plan.payload_len as u64);
    if let Err(e) = stage_segment(
        &mut staging,
        &destinations,
        code32,
        payload_memsz,
        &mut |bytes: &mut [u8], offset: u64| image.fill(payload_offset, payload_len, bytes, offset),
    ) {
        staging.abort();
        ctx.set_return(errno_ret(e));
        return;
    }
    let mut ramdisk = (0u64, 0u64);
    if let Some(file) = &initramfs {
        let (dst, memsz) = destinations[1];
        if let Err(e) = stage_segment(
            &mut staging,
            &destinations,
            dst,
            memsz,
            &mut |bytes: &mut [u8], offset: u64| file.fill(0, file.len, bytes, offset),
        ) {
            staging.abort();
            ctx.set_return(errno_ret(e));
            return;
        }
        ramdisk = (dst, file.len);
    }
    // Cmdline page.
    let cmdline_phys = staging.control_page(2);
    if !cmdline.is_empty() {
        // SAFETY: owned control page.
        let bytes = unsafe {
            core::slice::from_raw_parts_mut(
                narf_memory::PhysAddr::new(cmdline_phys).kernel_mut_ptr::<u8>(),
                PAGE as usize,
            )
        };
        bytes[..cmdline.len()].copy_from_slice(cmdline.as_bytes());
    }
    // EFI carryover: systab + recorded memmap copy + a
    // synthesized SETUP_EFI node naming a config-tables array
    // rebuilt from the recorded entries, so DMI/TPM/ESRT/
    // BGRT/memattr and runtime adoption survive the handoff
    // (#4269). Absent firmware state stamps no efi_info.
    let (efi, setup_data) = build_efi_carryover(&mut staging, &destinations);
    // e820: usable boot ranges + the low reserved hole.
    let mut e820: Vec<E820Entry> = Vec::new();
    e820.push(E820Entry {
        addr: 0,
        size: 0x9fc00,
        kind: 1,
    });
    e820.push(E820Entry {
        addr: 0x9fc00,
        size: 0x100000 - 0x9fc00,
        kind: 2,
    });
    for (start, len) in narf_memory::boot_memory_ranges() {
        if start >= 0x100000 && len != 0 && e820.len() < narf_boot::kexec::E820_MAX_ENTRIES {
            e820.push(E820Entry {
                addr: start,
                size: len,
                kind: 1,
            });
        }
    }
    let rsdp = narf_boot::efi_config_tables()
        .and_then(|t| t.acpi_rsdp())
        .unwrap_or(0);
    let zero_phys = staging.control_page(1);
    let mut page = [0u8; 4096];
    let handoff = Handoff {
        setup: narf_boot::bzimage_protocol::SetupParams {
            setup_sects: plan.header.setup_sects,
            syssize_paragraphs: plan.header.syssize,
            code32_start: plan.header.code32_start,
            kernel_alignment: plan.header.kernel_alignment,
            init_size: plan.header.init_size,
            cmdline_size: plan.header.cmdline_size,
            initrd_addr_max: plan.header.initrd_addr_max,
        },
        e820: &e820,
        rsdp,
        cmdline_ptr: if cmdline.is_empty() { 0 } else { cmdline_phys },
        ramdisk,
        framebuffer: None,
        setup_data,
        efi,
    };
    if narf_boot::kexec::build_zero_page(&mut page, &handoff).is_err() {
        staging.abort();
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    // SAFETY: owned control zero page.
    unsafe {
        core::slice::from_raw_parts_mut(
            narf_memory::PhysAddr::new(zero_phys).kernel_mut_ptr::<u8>(),
            PAGE as usize,
        )
        .copy_from_slice(&page);
    }
    match finish(staging, code32 + 0x200, zero_phys) {
        Ok(()) => ctx.set_return(SyscallReturn::ok(0)),
        Err(e) => ctx.set_return(errno_ret(e)),
    }
}

/// Build the EFI carryover block into control pages 5 (setup_data
/// node) and 6 (config-tables array) plus a memmap staging
/// chunk. Returns `(efi_info, setup_data_phys)`; `(None, 0)`
/// when this kernel has no EFI state to carry.
fn build_efi_carryover(
    staging: &mut Staging,
    destinations: &[(u64, u64)],
) -> (Option<narf_boot::kexec::EfiCarryover>, u64) {
    let systab = narf_boot::kexec_firmware()
        .map(|fw| fw.systab)
        .or_else(|| narf_boot::firmware_handoff().efi_system_table);
    let Some(systab) = systab else {
        return (None, 0);
    };
    let Some(map) = narf_boot::firmware::efi_memory_map() else {
        return (None, 0);
    };
    if map.is_empty() {
        return (None, 0);
    }
    // Memmap copy: descriptors at the recorded stride (40-byte
    // canonical prefix per descriptor, as recorded).
    let desc_size = narf_boot::firmware::efi_memory_map_descriptor_size().max(40);
    let memmap_bytes = map.len() * desc_size;
    // The next kernel reads it as one range: one chunk.
    let order = (memmap_bytes as u64)
        .div_ceil(PAGE)
        .next_power_of_two()
        .trailing_zeros() as u8;
    let Some(memmap) = alloc_avoiding(order, CONTROL_LIMIT, destinations) else {
        return (None, 0);
    };
    staging.chunks.push(memmap);
    let memmap_phys = memmap.phys;
    for (out, descriptor) in memmap.bytes_mut().chunks_exact_mut(desc_size).zip(map) {
        out[0..4].copy_from_slice(&descriptor.memory_type.to_le_bytes());
        out[8..16].copy_from_slice(&descriptor.physical_start.to_le_bytes());
        out[16..24].copy_from_slice(&descriptor.virtual_start.to_le_bytes());
        out[24..32].copy_from_slice(&descriptor.number_of_pages.to_le_bytes());
        out[32..40].copy_from_slice(&descriptor.attribute.to_le_bytes());
    }
    // Config-tables array rebuilt from recorded entries.
    let tables_phys = staging.control_page(6);
    let mut entries: Vec<([u8; 16], u64)> = Vec::new();
    if let Some(t) = narf_boot::efi_config_tables() {
        use narf_boot::firmware::{
            ACPI_20_TABLE_GUID, ACPI_TABLE_GUID, SMBIOS3_TABLE_GUID, SMBIOS_TABLE_GUID,
        };
        if let Some(v) = t.smbios3 {
            entries.push((SMBIOS3_TABLE_GUID, v));
        }
        if let Some(v) = t.smbios {
            entries.push((SMBIOS_TABLE_GUID, v));
        }
        if let Some(v) = t.tpm_log {
            entries.push((narf_boot::firmware::TPM_LOG_GUID, v));
        }
        if let Some(v) = t.tpm_final_log {
            entries.push((narf_boot::firmware::TPM_FINAL_LOG_GUID, v));
        }
        if let Some(v) = t.acpi20 {
            entries.push((ACPI_20_TABLE_GUID, v));
        }
        if let Some(v) = t.acpi {
            entries.push((ACPI_TABLE_GUID, v));
        }
        if let Some(v) = t.esrt {
            entries.push((narf_boot::esrt::EFI_SYSTEM_RESOURCE_TABLE_GUID, v));
        }
        if let Some(v) = t.memattr {
            entries.push((narf_boot::firmware::MEMATTR_GUID, v));
        }
    }
    // SAFETY: owned control page.
    let table_bytes = unsafe {
        core::slice::from_raw_parts_mut(
            narf_memory::PhysAddr::new(tables_phys).kernel_mut_ptr::<u8>(),
            PAGE as usize,
        )
    };
    for (i, (guid, addr)) in entries.iter().enumerate() {
        table_bytes[i * 24..i * 24 + 16].copy_from_slice(guid);
        table_bytes[i * 24 + 16..i * 24 + 24].copy_from_slice(&addr.to_le_bytes());
    }
    // SETUP_EFI setup_data node: next=0, type=4, len=40,
    // then efi_setup_data { fw_vendor, __unused, tables,
    // smbios, reserved[8] } — the parser reads tables/smbios
    // at the offsets the receive side pins.
    let node_phys = staging.control_page(5);
    // SAFETY: owned control page.
    let node = unsafe {
        core::slice::from_raw_parts_mut(
            narf_memory::PhysAddr::new(node_phys).kernel_mut_ptr::<u8>(),
            PAGE as usize,
        )
    };
    node[8..12].copy_from_slice(&4u32.to_le_bytes()); // SETUP_EFI
    node[12..16].copy_from_slice(&96u32.to_le_bytes());
    // fw_vendor (node[16..24]) and __unused stay 0: the
    // systab travels in efi_info, not in this node.
    node[32..40].copy_from_slice(&tables_phys.to_le_bytes());
    let smbios = narf_boot::efi_config_tables()
        .and_then(|t| t.smbios3.or(t.smbios))
        .unwrap_or(0);
    node[40..48].copy_from_slice(&smbios.to_le_bytes());
    let secure_boot = narf_boot::kexec_firmware()
        .map(|fw| fw.secure_boot)
        .unwrap_or(0);
    (
        Some(narf_boot::kexec::EfiCarryover {
            systab,
            memmap: memmap_phys,
            memmap_size: memmap_bytes as u32,
            memdesc_size: desc_size as u32,
            memdesc_version: narf_boot::firmware::efi_memory_map_descriptor_version(),
            secure_boot,
        }),
        node_phys,
    )
}

/// Execute the staged image. Returns an errno on abort
/// (before the other CPUs are parked); on success it never
/// returns.
pub(crate) fn kexec_execute() -> i64 {
    use core::fmt::Write;
    {
        let slot = SLOT.lock();
        let Some(staged) = slot.as_ref() else {
            return ENOSYS;
        };
        if EXECUTING.swap(true, Ordering::AcqRel) {
            return EBUSY;
        }
        let StagedImage {
            entry,
            zero_page,
            purgatory,
            pml4,
            stack_top,
            ..
        } = *staged;
        let copies = staged.copies.len();
        drop(slot);
        let _ = writeln!(
            narf_console::Writer,
            "kexec: executing staged image entry={entry:#x} zero_page={zero_page:#x} \
             copies={copies} purgatory={purgatory:#x} pml4={pml4:#x} stack={stack_top:#x}"
        );
    }
    // 1. Device shutdown hooks and the bound drivers' own
    //    (`kernel_restart_prepare`, `device_shutdown`).
    narf_power::system::before_transition();
    narf_power::system::pci_device_shutdown(narf_bus::SystemState::Restart);
    let authority = narf_bus::bootstrap_registry_authority();
    // 2. Park every enumerated PCI function: bus mastering,
    //    MSI/MSI-X/PME, readback-verified.
    let mut park_errors = 0usize;
    for device in narf_bus::devices() {
        if !matches!(device.kind, narf_bus::BusKind::Pcie { .. }) {
            continue;
        }
        let Ok((_handle, cap)) = narf_bus::claim_device_cap(&authority, device.addr) else {
            continue;
        };
        match narf_bus::pci::park_inherited_mastering(&cap, &device) {
            Ok(_) | Err(narf_bus::pci::PciError::NotReady) => {}
            Err(_) => park_errors += 1,
        }
        match narf_bus::pci::park_inherited_interrupts(&cap, &device) {
            Ok(_)
            | Err(narf_bus::pci::PciError::NotReady)
            | Err(narf_bus::pci::PciError::NotPcie) => {}
            Err(_) => park_errors += 1,
        }
    }
    if park_errors != 0 {
        let _ = writeln!(
            narf_console::Writer,
            "kexec: aborting execute: {park_errors} device park errors"
        );
        EXECUTING.store(false, Ordering::Release);
        return EIO;
    }
    // 3. IOMMU teardown: no unit walks this kernel's tables
    //    while purgatory copies or after the jump.
    match narf_io::iommu::teardown_for_kexec() {
        Ok(n) => {
            let _ = writeln!(
                narf_console::Writer,
                "kexec: IOMMU teardown: {n} units disabled"
            );
        }
        Err(e) => {
            let _ = writeln!(
                narf_console::Writer,
                "kexec: aborting execute: IOMMU teardown failed: {e:?}"
            );
            EXECUTING.store(false, Ordering::Release);
            return EIO;
        }
    }
    // 4. The boot CPU takes over (`migrate_to_reboot_cpu`), parks
    //    the others and jumps. There is no abort from here on.
    #[cfg(target_arch = "x86_64")]
    {
        let _ = writeln!(narf_console::Writer, "kexec: jumping to purgatory");
        narf_power::reboot::migrate_to_reboot_cpu(park_and_jump)
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        EXECUTING.store(false, Ordering::Release);
        ENOSYS
    }
}

/// Park every other CPU and jump to purgatory. Runs on the boot
/// CPU: INIT makes any other wait for the SIPI that the next
/// kernel sends, but restarts the boot CPU at the reset vector.
///
/// A CPU may be parked with any lock held, so from the first
/// INIT on nothing here takes one or prints.
#[cfg(target_arch = "x86_64")]
fn park_and_jump() -> ! {
    // `EXECUTING` keeps the image that `kexec_execute` saw.
    let staged = SLOT
        .lock()
        .as_ref()
        .map(|s| (s.purgatory, s.pml4, s.stack_top));
    let Some((purgatory, pml4, stack_top)) = staged else {
        panic!("kexec: the staged image is gone");
    };
    let current = narf_acpi::boot_cpu_apic_id_from_cpuid();
    if narf_acpi::apic_id_of_cpu(0) != Some(current) {
        use core::fmt::Write;
        let _ = writeln!(
            narf_console::Writer,
            "kexec: the boot CPU did not take over; parking it may reset the machine"
        );
    }
    // The clock's rate is read under a lock too, so before INIT.
    let settle = narf_time::steer::ns_to_cycles(10_000_000);
    // SAFETY: CPL 0; this CPU never needs an interrupt again.
    unsafe { narf_arch::disable_interrupts() };
    for cpu in 0..narf_acpi::cpu_count_from_madt() as usize {
        let Some(apic) = narf_acpi::apic_id_of_cpu(cpu) else {
            continue;
        };
        if apic != current {
            // SAFETY: LAPIC initialised at boot; INIT parks the CPU
            // in wait-for-SIPI, the kexec AP-park contract.
            unsafe { narf_interrupts::x86_64::apic::send_init_ipi(apic) };
        }
    }
    // INIT settle (Intel SDM: 10 ms) before the copy, so no CPU
    // is still retiring this kernel's instructions.
    let settled = narf_time::Deadline::after_cycles(settle);
    while !settled.expired() {
        core::hint::spin_loop();
    }
    /// CR4.PAE, which long mode needs.
    const CR4_PAE: u64 = 1 << 5;
    // SAFETY: the devices, the IOMMU and the other CPUs are
    // stopped, so nothing else runs or does DMA. `finish` built
    // the tables at `pml4`: they map the page of `kexec_switch` at
    // the address where it runs, and the purgatory page and the
    // control stack at their physical addresses. Neither they nor
    // the code there need more of CR4 than PAE.
    unsafe { kexec_switch(pml4, stack_top, purgatory, CR4_PAE) }
}
