// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Userspace ELF coredump generator.

use crate::handlers::{poll_blocking, resolve_from_pin, resolve_parent_dir_async};
#[cfg(target_arch = "x86_64")]
use crate::user_task::with_user_task_ctx;
use crate::user_task::UserState;
use alloc::{boxed::Box, string::String, sync::Arc, vec::Vec};
use core::{
    future::Future,
    pin::Pin,
    sync::atomic::{AtomicU64, Ordering},
    task::{Context, Poll},
};
use narf_filesystem::{FileOps, FsError};
use narf_memory::PhysAddr;

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
struct Elf64_Ehdr {
    e_ident: [u8; 16],
    e_type: u16,
    e_machine: u16,
    e_version: u32,
    e_entry: u64,
    e_phoff: u64,
    e_shoff: u64,
    e_flags: u32,
    e_ehsize: u16,
    e_phentsize: u16,
    e_phnum: u16,
    e_shentsize: u16,
    e_shnum: u16,
    e_shstrndx: u16,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
struct Elf64_Phdr {
    p_type: u32,
    p_flags: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_paddr: u64,
    p_filesz: u64,
    p_memsz: u64,
    p_align: u64,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
struct Elf64_Nhdr {
    n_namesz: u32,
    n_descsz: u32,
    n_type: u32,
}

#[cfg(target_arch = "x86_64")]
#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct user_regs_struct {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub rbp: u64,
    pub rbx: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rax: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub orig_rax: u64,
    pub rip: u64,
    pub cs: u64,
    pub eflags: u64,
    pub rsp: u64,
    pub ss: u64,
    pub fs_base: u64,
    pub gs_base: u64,
    pub ds: u64,
    pub es: u64,
    pub fs: u64,
    pub gs: u64,
}

#[cfg(target_arch = "aarch64")]
#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct user_regs_struct {
    pub regs: [u64; 31],
    pub sp: u64,
    pub pc: u64,
    pub pstate: u64,
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct user_regs_struct {
    pub regs: [u64; 31],
    pub sp: u64,
    pub pc: u64,
    pub pstate: u64,
}

fn align_up(val: u64) -> u64 {
    (val + 4095) & !4095
}

fn metadata_offsets(headers: usize, notes: usize) -> (u64, u64, u64) {
    // ELF permits notes before the program-header table. A real greeter
    // dump stopped during that table (822/853 headers), losing every
    // register and identity note. Keep those at the beginning instead.
    let note_offset = core::mem::size_of::<Elf64_Ehdr>() as u64;
    let phoff = (note_offset + notes as u64 + 7) & !7;
    let end = phoff + core::mem::size_of::<Elf64_Phdr>() as u64 * headers as u64;
    (phoff, note_offset, align_up(end))
}

unsafe fn slice_from_ref<T>(val: &T) -> &[u8] {
    // SAFETY: caller must ensure val is safe to read.
    unsafe { core::slice::from_raw_parts(val as *const T as *const u8, core::mem::size_of::<T>()) }
}

#[derive(Debug, PartialEq, Eq)]
enum DumpWriteError {
    Killed,
    Filesystem(FsError),
    Unavailable,
}

type OwnedDumpWrite = Pin<Box<dyn Future<Output = Result<usize, FsError>> + Send>>;

fn dump_interrupted(task: u64) -> bool {
    // Linux fs/coredump.c::dump_interrupted: SIGKILL aborts a core dump.
    crate::handlers::task_fatal_signal_pending(task)
}

fn drain_dump_write(write: OwnedDumpWrite) {
    // A pending filesystem write may own DMA or transaction resources. Keep
    // its owned file and buffer alive until terminal completion; this task
    // never refers to the dying process's address space or borrowed memory.
    // On any CPU, like the dumping task it finishes for: it may hold the
    // filesystem's transaction.
    narf_scheduler::spawn_with_spec(
        async move {
            let _ = write.await;
        },
        narf_scheduler::TaskSpec::kernel_any(),
    );
}

/// One already-authorized file write, with a SIGKILL wake independent of
/// filesystem progress. At most this one operation survives cancellation.
struct DumpWrite {
    task: u64,
    write: Option<OwnedDumpWrite>,
    started: bool,
    drain: fn(OwnedDumpWrite),
}

impl Future for DumpWrite {
    type Output = Result<usize, DumpWriteError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        // Register before checking SIGKILL or polling I/O. A never-waking
        // filesystem future must not strand the process during shutdown.
        crate::handlers::register_signal_waker(this.task, cx.waker().clone());
        if dump_interrupted(this.task) {
            return Poll::Ready(Err(DumpWriteError::Killed));
        }
        this.started = true;
        match this
            .write
            .as_mut()
            .expect("live core write")
            .as_mut()
            .poll(cx)
        {
            Poll::Ready(result) => {
                this.write = None;
                Poll::Ready(result.map_err(DumpWriteError::Filesystem))
            }
            Poll::Pending if dump_interrupted(this.task) => {
                Poll::Ready(Err(DumpWriteError::Killed))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl Drop for DumpWrite {
    fn drop(&mut self) {
        crate::handlers::drop_signal_waker(self.task);
        if let Some(write) = self.write.take() {
            if self.started {
                // Called after poll returns, without a registry/driver lock.
                // Re-polling in the drain task installs its own I/O waker.
                (self.drain)(write);
            }
        }
    }
}

/// Emit `buf` at `offset`, clipped to the RLIMIT_CORE ceiling.
///
/// `fs/coredump.c::__dump_emit` stops writing once `cprm->written + nr`
/// would exceed `cprm->limit`, so an over-large dump is TRUNCATED rather
/// than abandoned — a partial core still identifies the faulting frame,
/// which is the whole reason to set a non-zero limit instead of zero. This
/// writer addresses the file by absolute offset rather than sequentially,
/// so the equivalent test is on the end of the range.
///
/// A pipe sink ignores `offset` and `limit`: for pipes Linux sets
/// `cprm.limit = RLIM_INFINITY` and `RLIMIT_CORE` does not truncate, and
/// the bytes go to the helper's stdin as a sequential stream.
fn write_at(
    task: u64,
    sink: &DumpSink,
    limit: u64,
    offset: u64,
    buf: &[u8],
) -> Result<(), DumpWriteError> {
    match sink {
        DumpSink::Pipe(pipe) => write_pipe(task, pipe, buf),
        DumpSink::File(file) => {
            if offset >= limit {
                return Ok(());
            }
            let room = (limit - offset) as usize;
            let buf = if buf.len() > room { &buf[..room] } else { buf };
            let mut written = 0;
            while written < buf.len() {
                if dump_interrupted(task) {
                    return Err(DumpWriteError::Killed);
                }
                // Bound even the metadata operation. Payload is copied before the
                // async write so cancellation can release the process's RAM safely.
                let chunk = &buf[written..buf.len().min(written + 64 * 1024)];
                let bytes = chunk.to_vec();
                let target = file.clone();
                let at = offset + written as u64;
                let write = DumpWrite {
                    task,
                    write: Some(Box::pin(async move { target.write(at, &bytes).await })),
                    started: false,
                    drain: drain_dump_write,
                };
                let n = match poll_blocking(write) {
                    Some(result) => result?,
                    None => return Err(DumpWriteError::Unavailable),
                };
                if n == 0 || n > chunk.len() {
                    return Err(DumpWriteError::Filesystem(FsError::InvalidData));
                }
                written += n;
            }
            Ok(())
        }
    }
}

fn write_metadata(
    task: u64,
    sink: &DumpSink,
    limit: u64,
    ehdr: &Elf64_Ehdr,
    phdrs: &[Elf64_Phdr],
    notes: &[u8],
) -> Result<(), DumpWriteError> {
    let stride = core::mem::size_of::<Elf64_Phdr>();
    let end = ehdr.e_phoff as usize + core::mem::size_of_val(phdrs);
    let mut bytes = alloc::vec![0; end];
    // SAFETY: these initialized ELF records have their declared C layouts.
    let header = unsafe { slice_from_ref(ehdr) };
    bytes[..header.len()].copy_from_slice(header);
    let note_at = phdrs[0].p_offset as usize;
    bytes[note_at..note_at + notes.len()].copy_from_slice(notes);
    for (i, phdr) in phdrs.iter().enumerate() {
        let start = ehdr.e_phoff as usize + i * stride;
        // SAFETY: same initialized ELF record layout.
        bytes[start..start + stride].copy_from_slice(unsafe { slice_from_ref(phdr) });
    }
    // Sequential bounded writes rather than a small write per VMA.
    // A short/interrupted write retains the notes before the large table.
    write_at(task, sink, limit, 0, &bytes)
}

/// Where core bytes go: a file at absolute offsets, or a helper's stdin as a
/// sequential stream. Linux `cprm->file` is the same `struct file *` either
/// way; the pipe write end is just a file that ignores the offset.
pub(crate) enum DumpSink {
    File(Arc<dyn FileOps>),
    Pipe(Arc<crate::pipe::PipeWrite>),
}

/// What `emit_dump` reports: the write error, and whether it happened while
/// writing the ELF header + notes (the file path logs that stage; a segment
/// failure stays silent, as today).
struct EmitFailure {
    error: DumpWriteError,
    metadata: bool,
}

/// Concurrent pipe-dump count (Linux `core_pipe_count`), incremented on
/// entry to a pipe dump and decremented on every exit by `PipeLimitGuard`.
static CORE_PIPE_COUNT: AtomicU64 = AtomicU64::new(0);

/// Linux's `core_pipe_count` guard: `core_pipe_limit` (default 0 =
/// unlimited) caps concurrent pipe dumps; a dump over the limit is skipped.
/// The count is decremented in `Drop`, so every exit path — spawn failure,
/// `BrokenPipe`, SIGKILL — releases it.
struct PipeLimitGuard;

impl PipeLimitGuard {
    fn acquire() -> Option<Self> {
        let limit = narf_filesystem::procfs::sys_kernel::core_pipe_limit();
        loop {
            let count = CORE_PIPE_COUNT.load(Ordering::Acquire);
            if limit != 0 && count >= u64::from(limit) {
                return None;
            }
            if CORE_PIPE_COUNT
                .compare_exchange(count, count + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Some(Self);
            }
        }
    }
}

impl Drop for PipeLimitGuard {
    fn drop(&mut self) {
        CORE_PIPE_COUNT.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Ids for pipe-dump readiness waiters: one per `PipeDumpWrite` /
/// `PipeReaderClosed` instance. `arm`/`disarm` pair by id, so each future's
/// park is its own.
static NEXT_PIPE_DUMP_WAITER: AtomicU64 = AtomicU64::new(1);

/// One blocking pipe write for the core dumper: `PipeWrite::write` answers
/// `Ok(0)` when the 64 KiB ring is full instead of pending (the `write(2)`
/// syscall layer parks and re-executes on that answer), so a plain
/// `poll_blocking` loop over it would spin. This future turns the 0 into a
/// park on the pipe's readiness cell (`POLL_OUT`, armed with the task's own
/// waker), exactly as the syscall layer does, and reports a closed reader
/// as `BrokenPipe`. The signal waker + `dump_interrupted` arm is copied
/// from `DumpWrite`: SIGKILL ends the dump even mid-park.
///
/// No drain is needed on drop: the inner write owns only its pipe Arc and
/// the caller's buffer, and bytes already copied into the ring are
/// published — the only drop duty is disarming the readiness waiter.
struct PipeDumpWrite<'a> {
    task: u64,
    pipe: &'a crate::pipe::PipeWrite,
    buf: &'a [u8],
    write: Option<narf_filesystem::FsFuture<'a, usize>>,
    waiter_id: u64,
}

impl<'a> PipeDumpWrite<'a> {
    fn new(task: u64, pipe: &'a crate::pipe::PipeWrite, buf: &'a [u8]) -> Self {
        Self {
            task,
            pipe,
            buf,
            write: None,
            waiter_id: NEXT_PIPE_DUMP_WAITER.fetch_add(1, Ordering::Relaxed),
        }
    }
}

impl Future for PipeDumpWrite<'_> {
    type Output = Result<usize, DumpWriteError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        use narf_filesystem::{POLL_ERR, POLL_OUT};
        let this = self.get_mut();
        // Register before checking SIGKILL or polling I/O, as `DumpWrite` does.
        crate::handlers::register_signal_waker(this.task, cx.waker().clone());
        if dump_interrupted(this.task) {
            return Poll::Ready(Err(DumpWriteError::Killed));
        }
        loop {
            if let Some(write) = this.write.as_mut() {
                match write.as_mut().poll(cx) {
                    Poll::Ready(Ok(n)) => {
                        this.write = None;
                        if n > 0 {
                            return Poll::Ready(Ok(n));
                        }
                        // `n == 0`: the ring was full when the write ran.
                        // Fall through and arm on room below.
                    }
                    Poll::Ready(Err(error)) => {
                        this.write = None;
                        return Poll::Ready(Err(DumpWriteError::Filesystem(error)));
                    }
                    Poll::Pending => return Poll::Pending,
                }
            }
            // A closed reader is `BrokenPipe` even on a full pipe: the
            // `PipeRead` drop latches `POLL_ERR` into the cell, so this
            // check and the arm below cannot miss the close.
            if this.pipe.poll_readiness() & POLL_ERR != 0 {
                return Poll::Ready(Err(DumpWriteError::Filesystem(FsError::BrokenPipe)));
            }
            // Arm on room (or a close racing us): `Ready` means room freed
            // or the reader closed since the write ran — retry the write.
            // `Pending` means park until a drain or a close wakes us. The
            // cell's level is maintained on every transfer (`POLL_OUT`
            // clears when the ring fills), so a full pipe arms `Pending`
            // and this loop cannot spin.
            match this
                .pipe
                .readiness()
                .map(|cell| cell.arm(this.waiter_id, POLL_OUT | POLL_ERR, cx.waker()))
            {
                Some(Poll::Ready(_)) => {}
                Some(Poll::Pending) => return Poll::Pending,
                None => return Poll::Ready(Err(DumpWriteError::Unavailable)),
            }
            this.write = Some(this.pipe.write(0, this.buf));
        }
    }
}

impl Drop for PipeDumpWrite<'_> {
    fn drop(&mut self) {
        crate::handlers::drop_signal_waker(self.task);
        if let Some(cell) = self.pipe.readiness() {
            cell.disarm(self.waiter_id);
        }
    }
}

/// Stream `buf` to the helper's stdin, parking when the ring is full and
/// stopping on `BrokenPipe` or SIGKILL. The file path's `write_at` loop,
/// with the pipe's 0-means-full answered by parking instead of erroring.
fn write_pipe(
    task: u64,
    pipe: &Arc<crate::pipe::PipeWrite>,
    buf: &[u8],
) -> Result<(), DumpWriteError> {
    let mut written = 0;
    while written < buf.len() {
        if dump_interrupted(task) {
            return Err(DumpWriteError::Killed);
        }
        let chunk = &buf[written..buf.len().min(written + 64 * 1024)];
        let n = match poll_blocking(PipeDumpWrite::new(task, pipe, chunk)) {
            Some(result) => result?,
            None => return Err(DumpWriteError::Unavailable),
        };
        if n == 0 || n > chunk.len() {
            return Err(DumpWriteError::Filesystem(FsError::InvalidData));
        }
        written += n;
    }
    Ok(())
}

/// Wait for the helper to finish reading (Linux `wait_for_dump_helpers`):
/// park until the read end closes (`POLL_ERR` latched into the shared cell
/// by the `PipeRead` drop), or SIGKILL ends the wait. Only used when
/// `core_pipe_limit` is nonzero — the default 0 means the dumper does not
/// wait. The caller must already have signalled EOF
/// (`PipeWrite::shutdown_write`) so the helper can finish reading at all.
struct PipeReaderClosed<'a> {
    task: u64,
    pipe: &'a crate::pipe::PipeWrite,
    waiter_id: u64,
}

impl<'a> PipeReaderClosed<'a> {
    fn new(task: u64, pipe: &'a crate::pipe::PipeWrite) -> Self {
        Self {
            task,
            pipe,
            waiter_id: NEXT_PIPE_DUMP_WAITER.fetch_add(1, Ordering::Relaxed),
        }
    }
}

impl Future for PipeReaderClosed<'_> {
    type Output = Result<(), DumpWriteError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        use narf_filesystem::POLL_ERR;
        let this = self.get_mut();
        crate::handlers::register_signal_waker(this.task, cx.waker().clone());
        if dump_interrupted(this.task) {
            return Poll::Ready(Err(DumpWriteError::Killed));
        }
        if this.pipe.poll_readiness() & POLL_ERR != 0 {
            return Poll::Ready(Ok(()));
        }
        match this
            .pipe
            .readiness()
            .map(|cell| cell.arm(this.waiter_id, POLL_ERR, cx.waker()))
        {
            Some(Poll::Ready(_)) => Poll::Ready(Ok(())),
            Some(Poll::Pending) => Poll::Pending,
            None => Poll::Ready(Err(DumpWriteError::Unavailable)),
        }
    }
}

impl Drop for PipeReaderClosed<'_> {
    fn drop(&mut self) {
        crate::handlers::drop_signal_waker(self.task);
        if let Some(cell) = self.pipe.readiness() {
            cell.disarm(self.waiter_id);
        }
    }
}

/// `struct elf_prpsinfo` — the note that tells a debugger *which* process this
/// core belongs to. Without it `gdb` opens a core with registers and memory but
/// no program name or command line.
#[repr(C)]
#[derive(Copy, Clone)]
pub(crate) struct ElfPrpsinfo {
    pr_state: u8,
    pr_sname: u8,
    pr_zomb: u8,
    pr_nice: i8,
    pr_flag: u64,
    pr_uid: u32,
    pr_gid: u32,
    pr_pid: i32,
    pr_ppid: i32,
    pr_pgrp: i32,
    pr_sid: i32,
    /// Short name, `comm`-style, NUL-padded.
    pr_fname: [u8; 16],
    /// The command line, space-separated and NUL-padded — Linux fills this
    /// from the first 80 bytes of the process's argv area.
    pr_psargs: [u8; 80],
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub(crate) struct ElfSiginfo {
    pub(crate) si_signo: i32,
    pub(crate) si_code: i32,
    pub(crate) si_errno: i32,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub(crate) struct ElfTimeval {
    pub(crate) tv_sec: i64,
    pub(crate) tv_usec: i64,
}

/// Linux `struct elf_prstatus` for `NT_PRSTATUS` (note type 1).
/// 336 bytes on x86_64, with `pr_reg` at offset 112.
#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub(crate) struct ElfPrstatus {
    pub(crate) pr_info: ElfSiginfo,
    pub(crate) pr_cursig: i16,
    pub(crate) _pad0: [u8; 2],
    pub(crate) pr_sigpend: u64,
    pub(crate) pr_sighold: u64,
    pub(crate) pr_pid: i32,
    pub(crate) pr_ppid: i32,
    pub(crate) pr_pgrp: i32,
    pub(crate) pr_sid: i32,
    pub(crate) pr_utime: ElfTimeval,
    pub(crate) pr_stime: ElfTimeval,
    pub(crate) pr_cutime: ElfTimeval,
    pub(crate) pr_cstime: ElfTimeval,
    pub(crate) pr_reg: user_regs_struct,
    pub(crate) pr_fpvalid: i32,
    pub(crate) _pad1: i32,
}

impl Default for ElfPrstatus {
    fn default() -> Self {
        Self {
            pr_info: ElfSiginfo::default(),
            pr_cursig: 0,
            _pad0: [0; 2],
            pr_sigpend: 0,
            pr_sighold: 0,
            pr_pid: 0,
            pr_ppid: 0,
            pr_pgrp: 0,
            pr_sid: 0,
            pr_utime: ElfTimeval::default(),
            pr_stime: ElfTimeval::default(),
            pr_cutime: ElfTimeval::default(),
            pr_cstime: ElfTimeval::default(),
            pr_reg: user_regs_struct::default(),
            pr_fpvalid: 1,
            _pad1: 0,
        }
    }
}

impl Default for ElfPrpsinfo {
    fn default() -> Self {
        Self {
            pr_state: 0,
            pr_sname: 0,
            pr_zomb: 0,
            pr_nice: 0,
            pr_flag: 0,
            pr_uid: 0,
            pr_gid: 0,
            pr_pid: 0,
            pr_ppid: 0,
            pr_pgrp: 0,
            pr_sid: 0,
            pr_fname: [0; 16],
            pr_psargs: [0; 80],
        }
    }
}

/// Test-only: a prpsinfo carrying just a pid and a short name, so the note
/// format can be exercised without the /proc plumbing.
#[doc(hidden)]
pub(crate) fn __test_prpsinfo(pid: i32, name: &[u8]) -> ElfPrpsinfo {
    let mut info = ElfPrpsinfo {
        pr_pid: pid,
        ..ElfPrpsinfo::default()
    };
    let take = core::cmp::min(name.len(), info.pr_fname.len() - 1);
    info.pr_fname[..take].copy_from_slice(&name[..take]);
    info
}

/// Append one ELF note: header, name padded to 4, descriptor padded to 4.
///
/// `n_namesz` counts the terminating NUL (a "CORE" note declares 5), and both
/// the name and the descriptor are padded to a 4-byte boundary. Getting this
/// wrong does not fail loudly — a debugger walking the segment simply lands
/// mid-header on the next note and stops reading, silently dropping every note
/// after the malformed one.
fn push_note(buf: &mut Vec<u8>, name: &[u8], n_type: u32, desc: &[u8]) {
    let namesz = name.len() as u32 + 1;
    let nhdr = Elf64_Nhdr {
        n_namesz: namesz,
        n_descsz: desc.len() as u32,
        n_type,
    };
    // SAFETY: `nhdr` is a live local of exactly this size with no padding
    // beyond its three u32 fields.
    buf.extend_from_slice(unsafe { slice_from_ref(&nhdr) });
    buf.extend_from_slice(name);
    buf.push(0);
    while buf.len() % 4 != 0 {
        buf.push(0);
    }
    buf.extend_from_slice(desc);
    while buf.len() % 4 != 0 {
        buf.push(0);
    }
}

/// Build the whole `PT_NOTE` payload.
///
/// Linux's `elf_core_dump` writes NT_PRSTATUS, NT_PRPSINFO, NT_SIGINFO,
/// NT_AUXV, NT_FILE and the FP register sets. This kernel wrote only
/// NT_PRSTATUS, which gives a debugger registers and memory but no idea what
/// program it is looking at. NT_PRPSINFO and NT_AUXV are added here because
/// both have a source already: `comm`/argv from the /proc bookkeeping, and the
/// auxv the process was started with.
///
/// Still missing, and deliberately not faked: NT_FILE, which needs a path per
/// file-backed mapping and the VMA layer keeps none (only the executable's own
/// path is retained). Emitting it with invented contents would be worse than
/// omitting it — a debugger trusts NT_FILE to locate shared objects. The
/// thread's FP and other regsets follow ([`thread_regset_notes`]).
pub(crate) fn build_note_segment(
    regs: &user_regs_struct,
    prpsinfo: &ElfPrpsinfo,
    auxv: &[u8],
) -> Vec<u8> {
    build_note_segment_with_signal(regs, 0, prpsinfo, auxv)
}

pub(crate) fn build_note_segment_with_signal(
    regs: &user_regs_struct,
    signum: u32,
    prpsinfo: &ElfPrpsinfo,
    auxv: &[u8],
) -> Vec<u8> {
    build_note_segment_with_regsets(regs, signum, prpsinfo, auxv, &[])
}

/// A regset note of a thread: its name, type and contents.
pub(crate) type RegsetNote = (&'static [u8], u32, Vec<u8>);

/// [`build_note_segment_with_signal`] with the thread's regset notes after
/// the process ones, as `write_note_info` writes the first thread.
pub(crate) fn build_note_segment_with_regsets(
    regs: &user_regs_struct,
    signum: u32,
    prpsinfo: &ElfPrpsinfo,
    auxv: &[u8],
    regsets: &[RegsetNote],
) -> Vec<u8> {
    let mut buf = Vec::new();
    let prstatus = ElfPrstatus {
        pr_info: ElfSiginfo {
            si_signo: signum as i32,
            si_code: 0,
            si_errno: 0,
        },
        pr_cursig: signum as i16,
        _pad0: [0; 2],
        pr_sigpend: 0,
        pr_sighold: 0,
        pr_pid: prpsinfo.pr_pid,
        pr_ppid: prpsinfo.pr_ppid,
        pr_pgrp: prpsinfo.pr_pgrp,
        pr_sid: prpsinfo.pr_sid,
        pr_utime: ElfTimeval::default(),
        pr_stime: ElfTimeval::default(),
        pr_cutime: ElfTimeval::default(),
        pr_cstime: ElfTimeval::default(),
        pr_reg: *regs,
        pr_fpvalid: 1,
        _pad1: 0,
    };
    // SAFETY: `prstatus` is a live local of exactly this size (336 bytes on x86_64).
    push_note(&mut buf, b"CORE", 1, unsafe { slice_from_ref(&prstatus) });
    // SAFETY: `prpsinfo` is a live reference to a `#[repr(C)]` struct of
    // exactly this size, read as bytes for the note descriptor.
    push_note(&mut buf, b"CORE", 3, unsafe { slice_from_ref(prpsinfo) });
    if !auxv.is_empty() {
        push_note(&mut buf, b"CORE", 6, auxv);
    }
    for (name, n_type, desc) in regsets {
        push_note(&mut buf, name, *n_type, desc);
    }
    buf
}

/// `fill_thread_core_info`'s regset notes of the dying thread `task`: each
/// regset of its view after `NT_PRSTATUS` whose `get` works and that is
/// active, under its `core_note_name`. `fp` is the FP/SIMD state where the
/// trap frame holds it (arm64).
///
/// x86_64: `NT_PRFPREG` and `NT_X86_XSTATE` (no `NT_386_IOPERM`: no thread
/// has an I/O bitmap). arm64: `NT_PRFPREG`, `NT_ARM_TLS`, `NT_ARM_HW_BREAK`,
/// `NT_ARM_HW_WATCH`, `NT_ARM_SYSTEM_CALL` and, with address authentication,
/// `NT_ARM_PAC_MASK` and `NT_ARM_PAC_ENABLED_KEYS`.
#[allow(unused_variables)]
pub(crate) fn thread_regset_notes(
    task: u64,
    fp: Option<&crate::syscall::UserFpBytes>,
) -> Vec<RegsetNote> {
    let mut notes = Vec::new();
    #[cfg(target_arch = "x86_64")]
    {
        use crate::ptrace::regset::{uabi, Mode};
        let running = crate::user_task::current_user_task().is_some()
            && narf_scheduler::current_task_id().raw() == task;
        let image = if running {
            crate::user_task::current_fpu_image()
        } else {
            crate::user_task::with_task_fpu(task, |area| area.to_vec())
        };
        if let Some(image) = image {
            let pkru = if running && narf_arch::x86_64::pku::enabled() {
                // SAFETY: CPL0 with CR4.PKE set; the dying thread's own PKRU.
                unsafe { narf_arch::x86_64::pku::read() }
            } else {
                0
            };
            notes.push((&b"CORE"[..], 2, uabi(&image, Mode::Fx, pkru)));
            if narf_arch::x86_64::xsave::task_xfeatures() != 0 {
                notes.push((&b"LINUX"[..], 0x202, uabi(&image, Mode::Xsave, pkru)));
            }
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        if let Some(fp) = fp {
            let mut st = alloc::vec![0u8; 528];
            st[..512].copy_from_slice(&fp[..512]);
            st[512..516].copy_from_slice(&fp[520..524]); // fpsr
            st[516..520].copy_from_slice(&fp[512..516]); // fpcr
            notes.push((&b"CORE"[..], 2, st));
        }
        let tp: u64;
        // SAFETY: TPIDR_EL0 is readable at EL1 without side effects; the
        // dying thread's own.
        unsafe {
            core::arch::asm!(
                "mrs {v}, tpidr_el0",
                v = out(reg) tp,
                options(nomem, nostack, preserves_flags),
            );
        }
        let mut tls = tp.to_ne_bytes().to_vec();
        tls.extend_from_slice(&[0; 8]);
        notes.push((&b"LINUX"[..], 0x401, tls));
        use crate::ptrace::hwdebug;
        notes.push((
            &b"LINUX"[..],
            hwdebug::NT_ARM_HW_BREAK,
            hwdebug::get(task, false),
        ));
        notes.push((
            &b"LINUX"[..],
            hwdebug::NT_ARM_HW_WATCH,
            hwdebug::get(task, true),
        ));
        // `syscallno`, which `do_signal` has made NO_SYSCALL by the time
        // `get_signal` dumps.
        notes.push((&b"LINUX"[..], 0x404, (-1i32).to_ne_bytes().to_vec()));
        if crate::hwcap::hwcaps().0 & (1 << 30) != 0 {
            let mask: u64 = 0x007f_0000_0000_0000;
            let mut pac = mask.to_ne_bytes().to_vec();
            pac.extend_from_slice(&mask.to_ne_bytes());
            notes.push((&b"LINUX"[..], 0x406, pac));
            notes.push((&b"LINUX"[..], 0x40a, 0u64.to_ne_bytes().to_vec()));
        }
    }
    notes
}

/// `MMF_DUMP_*`, as bits of `/proc/<pid>/coredump_filter`. NARF has no DAX, and
/// its dumps leave hugetlb mappings out.
mod filter {
    pub(super) const ANON_PRIVATE: u32 = 1 << 0;
    pub(super) const ANON_SHARED: u32 = 1 << 1;
    pub(super) const MAPPED_PRIVATE: u32 = 1 << 2;
    pub(super) const MAPPED_SHARED: u32 = 1 << 3;
    pub(super) const ELF_HEADERS: u32 = 1 << 4;
}

/// Bytes of `r` written to the core, by `/proc/<pid>/coredump_filter`: Linux
/// `vma_dump_size`. What is left out keeps its PT_LOAD, with `p_filesz = 0`.
///
/// Nothing is dumped of `VM_IO`/`VM_PFNMAP` mappings. Here those are the device
/// mappings a region marks with a non-write-back memory type (DRM GEM VRAM BAR
/// frames, which may lie far above the kernel direct map, e.g. a ReBAR at
/// 992 GiB).
///
/// LINUX-GAP: a region does not say whether a file mapping was written to
/// (`vma->anon_vma`) nor whether its file still has a name. A writable private
/// one counts as written, and shared memory as unnamed.
fn dump_len(r: &narf_memory::address_space::Region, filters: u32) -> u64 {
    use narf_memory::address_space::RegionPerms;
    let device = narf_memory::memtype::region_may_request(r.perms)
        && r.perms.memory_type() != narf_memory::MemoryType::WriteBack;
    if device || r.phys.is_empty() {
        return 0;
    }
    let has = |perms| r.perms.contains(perms);
    let wanted = |bit| filters & bit != 0;
    let whole = if has(RegionPerms::SHARED) {
        let file = (has(RegionPerms::FILE_DEMAND) || has(RegionPerms::EXTERNAL_REFS))
            && !has(RegionPerms::SHMEM)
            && !has(RegionPerms::SYSV_SHM);
        wanted(if file {
            filter::MAPPED_SHARED
        } else {
            filter::ANON_SHARED
        })
    } else {
        let file = has(RegionPerms::FILE_DEMAND);
        (!file || has(RegionPerms::WRITE)) && wanted(filter::ANON_PRIVATE)
            || file && wanted(filter::MAPPED_PRIVATE)
    };
    if whole {
        // Dump up to the highest backed page, bounded by r.len.
        // Trimming unmaterialized tails avoids writing tens of megabytes of zeroes
        // for sparse thread arenas (e.g. 64 MB thread arenas with only a few pages resident)
        // and keeps the crash dump from exhausting RLIMIT_CORE before thread stacks are written.
        return r
            .phys
            .indexed()
            .rfind(|(_, phys)| phys.raw() != 0)
            .map_or(0, |(idx, _)| {
                ((idx as u64) + 1).saturating_mul(4096).min(r.len)
            });
    }
    // "If this is the beginning of an executable file mapping, dump the first
    // page to aid in determining what was mapped here": it holds the build id.
    let headers = wanted(filter::ELF_HEADERS)
        && !has(RegionPerms::SHARED)
        && has(RegionPerms::FILE_DEMAND)
        && has(RegionPerms::READ)
        && r.phys
            .get(0)
            .is_some_and(|phys| starts_with_elf_magic(*phys));
    if headers {
        4096
    } else {
        0
    }
}

/// [`dump_len`] after `vma_dump_size`'s `if (vma->vm_flags & VM_DONTDUMP)
/// return 0;`, which no `coredump_filter` bit overrides: `dont_dump` are the
/// address space's `VM_DONTDUMP` mappings (`mapped_file::dont_dump_ranges`;
/// perf rings, private PFN mappings), in address order. Such a mapping is
/// one region (splits refused or not merged), so overlap is enough.
fn vma_dump_size(
    r: &narf_memory::address_space::Region,
    filters: u32,
    dont_dump: &[(u64, u64)],
) -> u64 {
    let base = r.base.as_u64();
    let end = base.saturating_add(r.len);
    if dont_dump
        .iter()
        .any(|&(start, len)| start < end && base < start.saturating_add(len))
    {
        return 0;
    }
    dump_len(r, filters)
}

/// `dump_vma_snapshot`'s look for `ELFMAG` at the start of a mapping.
fn starts_with_elf_magic(page: PhysAddr) -> bool {
    if page.raw() == 0 || !narf_memory::frame::is_system_ram(page) {
        return false;
    }
    // SAFETY: a System RAM frame of the dying task's address space, which its
    // region keeps, read through the kernel's direct map.
    let start = unsafe { page.kernel_ptr::<[u8; 4]>().read() };
    start == *b"\x7fELF"
}

/// Where `kernel.core_pattern` sends a dump (`fs/coredump.c` `core_type`).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum CoreTarget {
    /// `COREDUMP_FILE`: the expanded file name, relative to the crashing
    /// task's working directory unless it starts with `/`.
    File(String),
    /// `COREDUMP_PIPE`: `|program args` — the dump goes to a helper's stdin
    /// and nothing is written to any directory. `argv` is the pattern split
    /// on spaces *before* `%` expansion (Linux `coredump_parse`), so a
    /// specifier expanding to a space does not split. `needs_pidfd` is set
    /// when a `%F` was expanded: the crashing tgid's pidfd is installed at
    /// fd 3 in the helper and `3` is the substituted value.
    Pipe {
        argv: Vec<String>,
        needs_pidfd: bool,
    },
    /// `COREDUMP_SOCK`: `@path` — the dump goes to an `AF_UNIX` socket.
    Socket,
}

/// What `coredump_parse` substitutes into a core file name.
pub(crate) struct CoreNameArgs<'a> {
    /// Thread-group id (`%p`, `%P`).
    pub(crate) tgid: u64,
    /// The dumping thread's id (`%i`, `%I`).
    pub(crate) tid: u64,
    /// Real uid and gid (`%u`, `%g`).
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    /// `__get_dumpable()` (`%d`).
    pub(crate) dumpable: u32,
    pub(crate) signal: u32,
    /// `ktime_get_real_seconds()` (`%t`).
    pub(crate) time: i64,
    pub(crate) hostname: &'a str,
    pub(crate) comm: &'a str,
    /// The executable's path, when it is known (`%f`, `%E`).
    pub(crate) exe: Option<&'a str>,
    /// `rlimit(RLIMIT_CORE)` (`%c`).
    pub(crate) limit: u64,
    pub(crate) cpu: u32,
}

/// `cn_esc_printf`: a substituted string must not add path components.
fn push_escaped(name: &mut String, text: &str) {
    name.extend(text.chars().map(|c| if c == '/' { '!' } else { c }));
}

/// Expand one `%`-template token (one argv element, or a whole file name).
/// Returns the expansion and whether a `%p` was used (the file path appends
/// `.<tgid>` when `core_uses_pid` is set and no `%p` appeared; a pipe never
/// does). `pipe` selects the pipe-mode `%F`: in pipe mode it substitutes
/// `COREDUMP_PIDFD_NUMBER` (3) and sets `pidfd`, in file mode it means
/// nothing and is dropped — in both modes an unknown specifier and a lone
/// trailing `%` are dropped.
fn expand_core_token(
    token: &str,
    args: &CoreNameArgs<'_>,
    pipe: bool,
    pidfd: &mut bool,
) -> (String, bool) {
    use core::fmt::Write;
    let mut name = String::new();
    let mut pid_in_token = false;
    let mut chars = token.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            name.push(c);
            continue;
        }
        // A single `%` at the end is dropped.
        let Some(specifier) = chars.next() else {
            break;
        };
        let _ = match specifier {
            '%' => {
                name.push('%');
                Ok(())
            }
            'p' => {
                pid_in_token = true;
                write!(name, "{}", args.tgid)
            }
            'P' => write!(name, "{}", args.tgid),
            'i' | 'I' => write!(name, "{}", args.tid),
            'u' => write!(name, "{}", args.uid),
            'g' => write!(name, "{}", args.gid),
            'd' => write!(name, "{}", args.dumpable),
            's' => write!(name, "{}", args.signal),
            't' => write!(name, "{}", args.time),
            'h' => {
                push_escaped(&mut name, args.hostname);
                Ok(())
            }
            'e' => {
                push_escaped(&mut name, args.comm);
                Ok(())
            }
            // `cn_print_exe_file(cn, true)`: the executable's file name.
            'f' => {
                match args.exe {
                    Some(exe) => name.push_str(exe.rsplit('/').next().unwrap_or(exe)),
                    None => {
                        push_escaped(&mut name, args.comm);
                        name.push_str(" (path unknown)");
                    }
                }
                Ok(())
            }
            // `cn_print_exe_file(cn, false)`: its whole path, escaped.
            'E' => {
                match args.exe {
                    Some(exe) => push_escaped(&mut name, exe),
                    None => {
                        push_escaped(&mut name, args.comm);
                        name.push_str(" (path unknown)");
                    }
                }
                Ok(())
            }
            'c' => write!(name, "{}", args.limit),
            'C' => write!(name, "{}", args.cpu),
            // `%F` (a pidfd for the helper) substitutes
            // `COREDUMP_PIDFD_NUMBER` (3) in pipe mode and means nothing
            // for a file; an unknown specifier is dropped.
            'F' => {
                if pipe {
                    *pidfd = true;
                    write!(name, "3")
                } else {
                    Ok(())
                }
            }
            _ => Ok(()),
        };
    }
    (name, pid_in_token)
}

/// `fs/coredump.c::coredump_parse` for the pattern `pattern`.
///
/// A pattern starting with `|` is a helper: it is split on spaces *before*
/// `%` expansion, then each token is expanded the same way a file name is
/// (so `%e`/`%E` expanding to a space does not split an argument); a bare
/// `|` is an empty argv, which is a parse failure at spawn time. A pattern
/// starting with `@` is a socket. Anything else is a file name template:
/// `%%` is a percent sign, an unknown specifier and a lone trailing `%`
/// are dropped, `%e`/`%h`/`%E` have every `/` replaced by `!`, and with
/// `core_uses_pid` set a name whose pattern had no `%p` gets `.<tgid>`
/// appended.
pub(crate) fn core_target(pattern: &str, uses_pid: bool, args: &CoreNameArgs<'_>) -> CoreTarget {
    use core::fmt::Write;
    match pattern.as_bytes().first() {
        Some(b'|') => {
            let mut pidfd = false;
            let argv = pattern[1..]
                .split_ascii_whitespace()
                .map(|token| expand_core_token(token, args, true, &mut pidfd).0)
                .collect();
            return CoreTarget::Pipe {
                argv,
                needs_pidfd: pidfd,
            };
        }
        Some(b'@') => return CoreTarget::Socket,
        _ => {}
    }
    let mut pidfd = false;
    let (mut name, pid_in_pattern) = expand_core_token(pattern, args, false, &mut pidfd);
    if uses_pid && !pid_in_pattern {
        let _ = write!(name, ".{}", args.tgid);
    }
    CoreTarget::File(name)
}

/// Remove an old core file, ended by SIGKILL (`dump_interrupted`).
///
/// The directory and the name are owned by the operation, which runs to its
/// own completion if this task is killed first: an unlink abandoned half-way
/// would leave the filesystem's operation lock and its open batch in
/// whatever state that moment had. Its outcome is not reported: "If it
/// doesn't exist, that's fine. If there's some other problem, we'll catch it
/// at the filp_open()."
fn dump_unlink(parent: &Arc<dyn narf_filesystem::DirOps>, leaf: &str) {
    let parent = parent.clone();
    let leaf = String::from(leaf);
    let _ = crate::killable_wait::wait(Box::pin(async move { parent.unlink(&leaf).await }));
}

/// Create the core file `0600`, owned by `uid:gid` — `filp_open(O_CREAT |
/// O_EXCL, 0600)` under the crashing task's fsuid/fsgid. Ended by SIGKILL
/// and owned like [`dump_unlink`].
fn dump_create(
    parent: &Arc<dyn narf_filesystem::DirOps>,
    leaf: &str,
    uid: u32,
    gid: u32,
) -> Option<Arc<dyn FileOps>> {
    let parent = parent.clone();
    let leaf = String::from(leaf);
    // Retry once (#2402): on real hardware the first
    // create can fail transiently (killable wait with no
    // executor to park on in trap context, or a stale
    // entry racing the unlink); a second attempt after
    // re-unlinking distinguishes transient from permanent.
    for attempt in 0..2 {
        let parent2 = parent.clone();
        let leaf2 = leaf.clone();
        let created = crate::killable_wait::wait(Box::pin(async move {
            parent2.create_with_attrs(&leaf2, 0o600, uid, gid).await
        }));
        match created {
            Ok(Some(Ok(file))) => return Some(file),
            _ if attempt == 0 => {
                let parent3 = parent.clone();
                let leaf3 = leaf.clone();
                let _ =
                    crate::killable_wait::wait(Box::pin(
                        async move { parent3.unlink(&leaf3).await },
                    ));
            }
            _ => return None,
        }
    }
    None
}

pub fn write_coredump(
    task: u64,
    signum: u32,
    state: &UserState,
    fp: Option<&crate::syscall::UserFpBytes>,
) {
    // Fatal path only: publish the cause before any optional dump-file I/O
    // can fail or stall. This also covers RLIMIT_CORE=0. Do not put this
    // diagnostic on the normal trap/syscall path.
    let pid = crate::handlers::task_to_pid_raw(task).unwrap_or(task);
    let exe = crate::handlers::proc_exe_path(pid);
    use core::fmt::Write;
    #[cfg(target_arch = "x86_64")]
    let _ = writeln!(
        narf_console::Writer,
        "coredump: fatal pid={pid} tid={task} exe={} signal={signum} rip={:#x} rsp={:#x} rbp={:#x} rax={:#x} rdi={:#x} rsi={:#x} rdx={:#x}",
        exe.as_deref().unwrap_or("?"), state.rip, state.rsp, state.rbp,
        state.rax, state.rdi, state.rsi, state.rdx
    );
    #[cfg(not(target_arch = "x86_64"))]
    let _ = writeln!(
        narf_console::Writer,
        "coredump: fatal pid={pid} tid={task} exe={} signal={signum} pc={:#x} sp={:#x} lr={:#x} x0={:#x} x1={:#x}",
        exe.as_deref().unwrap_or("?"), state.pc, state.sp, state.x[30],
        state.x[0], state.x[1]
    );
    let limit = crate::handlers::coredump_limit(task);
    let identity = crate::handlers::coredump_identity(task);
    // `vfs_coredump`: `if (!coredump_parse(..)) return; if (!__get_dumpable(
    // cprm.mm_flags)) return;` — a process that is not dumpable (a set-uid
    // image, `PR_SET_DUMPABLE(0)`) leaves no core anywhere.
    if !identity.dumpable {
        // #2402: this bail-out was silent, so a missing core with
        // RLIMIT_CORE=unlimited was indistinguishable from a
        // dumper bug. Name it (fatal path only, once per crash).
        let _ = writeln!(
            narf_console::Writer,
            "coredump: pid={pid} not dumpable (PR_SET_DUMPABLE/set-uid); skipping core dump"
        );
        return;
    }
    // `kernel.core_pattern` decides where the dump goes. This used to write
    // `<cwd>/core` whatever the pattern said, so on a system whose pattern is
    // systemd-coredump's `|/usr/lib/systemd/systemd-coredump ...` every
    // crashing service wrote a core file into its working directory — `/`
    // for a system service — where Linux writes none.
    let comm = crate::handlers::proc_comm_of(pid).unwrap_or_default();
    let hostname = crate::handlers::uts_hostname_for_current();
    let target = core_target(
        &narf_filesystem::procfs::sys_kernel::core_pattern(),
        narf_filesystem::procfs::sys_kernel::core_uses_pid(),
        &CoreNameArgs {
            tgid: pid,
            tid: crate::handlers::linux_tid_for_task(task),
            uid: identity.uid,
            gid: identity.gid,
            dumpable: 1,
            signal: signum,
            time: narf_scheduler::narf_time::now_wall().secs,
            hostname: &hostname,
            comm: &comm,
            exe: exe.as_deref(),
            limit,
            cpu: narf_lib::percpu::current_cpu() as u32,
        },
    );
    match target {
        CoreTarget::File(name) => {
            dump_to_file(task, signum, state, fp, pid, identity, limit, &name);
        }
        CoreTarget::Pipe { argv, needs_pidfd } => {
            dump_to_pipe(task, signum, state, fp, pid, argv, needs_pidfd);
        }
        CoreTarget::Socket => {
            // `coredump_sock` connects to a coredump server. NARF cannot
            // serve that yet, which is Linux's "helper could not be
            // started" case: report it and write no core.
            // `cprm.limit == 1` is the recursion guard there and stays
            // silent here too.
            if limit != 1 {
                let _ = writeln!(
                    narf_console::Writer,
                    "coredump: pid={pid} core_pattern names a socket, which this kernel cannot serve; skipping core dump"
                );
            }
        }
    }
}

/// The file arm of `write_coredump`: create the core file, then stream the
/// ELF image into it.
#[allow(clippy::too_many_arguments)]
fn dump_to_file(
    task: u64,
    signum: u32,
    state: &UserState,
    fp: Option<&crate::syscall::UserFpBytes>,
    pid: u64,
    identity: crate::handlers::CoredumpIdentity,
    limit: u64,
    name: &str,
) {
    use core::fmt::Write;
    // `fs/coredump.c`: `cprm.limit = rlimit(RLIMIT_CORE)`, then
    // `if (cprm->limit < binfmt->min_coredump) return false;` — and
    // binfmt_elf sets `min_coredump = ELF_EXEC_PAGESIZE`. So a limit under
    // one page produces NO core file at all, which is the case that matters
    // here: NARF's default RLIMIT_CORE soft limit is already 0, deliberately
    // matching Linux, and nothing consulted it — so this kernel wrote a core
    // dump on every fatal signal where a stock Linux writes none.
    //
    // The check comes before the file is touched. Linux never opens the core
    // file in this case, and the unlink below would otherwise delete a core
    // from an earlier crash on its way to writing nothing.
    const ELF_MIN_COREDUMP: u64 = 4096;
    // `coredump_file`: `if (cprm->limit < binfmt->min_coredump) return false;`
    // An empty name has nothing to create.
    if limit < ELF_MIN_COREDUMP || name.is_empty() {
        // #2402: log the nonzero-but-too-small limit (the case an
        // operator set deliberately and then wonders about);
        // limit 0 is the stock default and stays silent, as on
        // Linux. An empty pattern name is always worth naming.
        if limit != 0 || name.is_empty() {
            let _ = writeln!(
                narf_console::Writer,
                "coredump: pid={pid} RLIMIT_CORE={limit} below minimum {ELF_MIN_COREDUMP} or empty core name; skipping core dump"
            );
        }
        return;
    }
    if dump_interrupted(task) {
        let _ = writeln!(
            narf_console::Writer,
            "coredump: pid={pid} dump interrupted before file creation; skipping core dump"
        );
        return;
    }

    // Resolve address space
    let as_ref = match narf_scheduler::address_space_of_live(narf_scheduler::TaskId(task)) {
        Some(a) => a,
        None => {
            let _ = writeln!(
                narf_console::Writer,
                "coredump: pid={pid} no live address space for crashing task; skipping core dump"
            );
            return;
        }
    };
    let regions = as_ref.regions_snapshot();
    let dont_dump = crate::mapped_file::dont_dump_ranges(as_ref.identity());
    let filters = crate::proc_task::proc_coredump_filter_of(pid);

    let mut path = resolve_from_pin(task, name);

    // Open/Create core file. Fallback (#2402): if the
    // cwd-relative parent cannot resolve on the live
    // rootfs (the hardware failure mode), retry at the
    // filesystem root with the same leaf name rather than
    // writing nothing.
    let (parent, leaf) = match resolve_parent_dir_async(&path) {
        Some(x) => x,
        None => {
            let leaf_name = String::from(path.rsplit('/').next().unwrap_or(name));
            let mut fallback = String::from("/");
            fallback.push_str(&leaf_name);
            match resolve_parent_dir_async(&fallback) {
                Some(x) => {
                    let _ = writeln!(
                        narf_console::Writer,
                        "coredump: pid={pid} parent {path} unresolvable; falling back to {fallback}"
                    );
                    path = fallback;
                    x
                }
                None => {
                    let _ = writeln!(
                        narf_console::Writer,
                        "coredump: pid={pid} cannot resolve core file parent directory; skipping core dump"
                    );
                    return;
                }
            }
        }
    };
    if dump_interrupted(task) {
        let _ = writeln!(
            narf_console::Writer,
            "coredump: pid={pid} dump interrupted after parent resolution; skipping core dump"
        );
        return;
    }

    // `may_lookup`, which comes ahead of any lookup in the directory.
    if !parent.admits_caller() {
        let _ = writeln!(
            narf_console::Writer,
            "coredump: pid={pid} may not create core file in target directory; skipping core dump"
        );
        return;
    }
    if crate::handlers::mnt_want_write(&path).is_err() {
        let _ = writeln!(
            narf_console::Writer,
            "coredump: pid={pid} {path} is on a read-only mount; skipping core dump"
        );
        return;
    }

    // `filename_unlinkat` and `filp_open(O_CREAT | O_EXCL, 0600)` run with
    // the crashing task's credentials: without write permission on the
    // directory there is no core, and nothing of anyone else's is removed
    // from it.
    let Ok(old_core) = crate::handlers::entry_owner(&*parent, &leaf) else {
        let _ = writeln!(
            narf_console::Writer,
            "coredump: pid={pid} cannot tell whether there is a core file; skipping core dump"
        );
        return;
    };
    if let Some((victim_uid, victim_gid, _)) = old_core {
        if crate::handlers::may_delete_in(&*parent, victim_uid, victim_gid, task).is_err()
            || crate::landlock::path_remove(task, &path, &*parent, false).is_err()
        {
            let _ = writeln!(
                narf_console::Writer,
                "coredump: pid={pid} may not replace existing core file; skipping core dump"
            );
            return;
        }
        // Clear an old core dump file.
        dump_unlink(&parent, &leaf);
        if dump_interrupted(task) {
            let _ = writeln!(
                narf_console::Writer,
                "coredump: pid={pid} dump interrupted after unlinking old core; skipping core dump"
            );
            return;
        }
    }
    // A Landlock domain of the crashing task has to allow both making the file
    // and writing to it.
    let kind = narf_filesystem::FileType::File;
    if crate::handlers::may_create_in(&*parent, task).is_err()
        || crate::landlock::path_make(task, &path, &*parent, kind).is_err()
        || crate::landlock::new_file_open(task, &path, &*parent).is_err()
    {
        let _ = writeln!(
            narf_console::Writer,
            "coredump: pid={pid} may not create core file in target directory; skipping core dump"
        );
        return;
    }
    let Some(file) = dump_create(&parent, &leaf, identity.fsuid, identity.fsgid) else {
        let _ = writeln!(
            narf_console::Writer,
            "coredump: pid={pid} core file creation failed; skipping core dump"
        );
        return;
    };

    let sink = DumpSink::File(file);
    match emit_dump(
        task, signum, state, fp, pid, &regions, &dont_dump, filters, &sink, limit,
    ) {
        Ok(()) => {
            // Success is named too (#2402): on hardware the
            // absence of any line was the whole bug report.
            let _ = writeln!(
                narf_console::Writer,
                "coredump: pid={pid} core written to {path}"
            );
        }
        Err(failure) => {
            // #2402: a non-metadata emit failure truncated the
            // core silently; name it too.
            let _ = writeln!(
                narf_console::Writer,
                "coredump: pid={pid} {} write failed: {:?}; core truncated",
                if failure.metadata {
                    "metadata"
                } else {
                    "core data"
                },
                failure.error
            );
        }
    }
}

/// The pipe arm of `write_coredump` (Linux `coredump_pipe`): spawn the
/// helper with the ELF core bytes on its stdin. Nothing is written to any
/// directory, and `RLIMIT_CORE` does not truncate the stream — for pipes
/// Linux sets `cprm.limit = RLIM_INFINITY`.
fn dump_to_pipe(
    task: u64,
    signum: u32,
    state: &UserState,
    fp: Option<&crate::syscall::UserFpBytes>,
    pid: u64,
    argv: Vec<String>,
    needs_pidfd: bool,
) {
    use core::fmt::Write;
    // `coredump_pipe`: `cprm.limit == 1` is the recursion guard — a helper
    // that crashes while dumping is skipped instead of recursing.
    if crate::handlers::coredump_limit(task) == 1 {
        return;
    }
    // A bare `|` names no program: there is nothing to run.
    if argv.is_empty() {
        let _ = writeln!(
            narf_console::Writer,
            "coredump: pid={pid} core_pattern names a helper but gives no program; skipping core dump"
        );
        return;
    }
    // `core_pipe_limit` caps concurrent pipe dumps (default 0 = unlimited).
    // The guard's drop decrements the count on every exit path.
    let Some(_pipe_guard) = PipeLimitGuard::acquire() else {
        let _ = writeln!(
            narf_console::Writer,
            "coredump: pid={pid} core_pipe_limit reached; skipping core dump"
        );
        return;
    };
    if dump_interrupted(task) {
        let _ = writeln!(
            narf_console::Writer,
            "coredump: pid={pid} pipe dump interrupted before helper spawn; skipping core dump"
        );
        return;
    }

    let as_ref = match narf_scheduler::address_space_of_live(narf_scheduler::TaskId(task)) {
        Some(a) => a,
        None => {
            let _ = writeln!(
                narf_console::Writer,
                "coredump: pid={pid} no live address space for pipe dump; skipping core dump"
            );
            return;
        }
    };
    let regions = as_ref.regions_snapshot();
    let dont_dump = crate::mapped_file::dont_dump_ranges(as_ref.identity());
    let filters = crate::proc_task::proc_coredump_filter_of(pid);

    let (rd, wr) = crate::pipe::pipe_pair();
    // `%F`: the crashing tgid's pidfd at fd 3 (`COREDUMP_PIDFD_NUMBER`).
    let pidfd = needs_pidfd.then(|| {
        let leader = crate::handlers::pid_to_task_raw(pid).unwrap_or(0);
        let state = crate::pidfd::mint_for(pid, leader, true);
        Arc::new(crate::pidfd::PidFdFile::new(state)) as Arc<dyn FileOps>
    });
    let argv_refs: Vec<&str> = argv.iter().map(String::as_str).collect();
    match crate::umh::spawn_helper_with_stdio(&argv_refs, &[], Some(rd as Arc<dyn FileOps>), pidfd)
    {
        Ok(()) => {}
        Err(errno) => {
            let _ = writeln!(
                narf_console::Writer,
                "coredump: pid={pid} core helper could not be started (errno {errno}); skipping core dump"
            );
            return;
        }
    }
    let sink = DumpSink::Pipe(wr.clone());
    let emit = emit_dump(
        task,
        signum,
        state,
        fp,
        pid,
        &regions,
        &dont_dump,
        filters,
        &sink,
        u64::MAX,
    );
    // Drop the sink's write end so the helper sees EOF on the last write
    // end's drop below.
    drop(sink);
    match emit {
        Ok(()) => {
            let _ = writeln!(
                narf_console::Writer,
                "coredump: pid={pid} core piped to helper"
            );
        }
        Err(failure) => {
            let _ = writeln!(
                narf_console::Writer,
                "coredump: pid={pid} pipe dump write failed: {:?}; dump truncated",
                failure.error
            );
        }
    }
    // `wait_for_dump_helpers`, only when `core_pipe_limit` is nonzero: the
    // helper has EOF now, so it finishes reading and closes its end.
    // `shutdown_write` delivers that EOF while this write end stays open
    // for the wait itself (Linux's `pipe->writers--`).
    if narf_filesystem::procfs::sys_kernel::core_pipe_limit() != 0 {
        wr.shutdown_write();
        let _ = poll_blocking(PipeReaderClosed::new(task, &wr));
    }
}

/// Build the ELF header + notes + segments for the crashing task and stream
/// them to `sink`, shared by the file and pipe arms. The file path clips to
/// `limit` (`__dump_emit` truncation); the pipe path passes `u64::MAX`.
/// `filters` is the task's `/proc/<pid>/coredump_filter`, which Linux
/// applies to pipe dumps as well as file dumps.
#[allow(clippy::too_many_arguments)]
fn emit_dump(
    task: u64,
    signum: u32,
    state: &UserState,
    fp: Option<&crate::syscall::UserFpBytes>,
    pid: u64,
    regions: &[narf_memory::address_space::Region],
    dont_dump: &[(u64, u64)],
    filters: u32,
    sink: &DumpSink,
    limit: u64,
) -> Result<(), EmitFailure> {
    if dump_interrupted(task) {
        return Err(EmitFailure {
            error: DumpWriteError::Killed,
            metadata: false,
        });
    }

    // Get register state
    #[cfg(target_arch = "x86_64")]
    let user_regs = {
        let fs_base = with_user_task_ctx(task, |uctx| {
            uctx.pending_fs_base
                .load(core::sync::atomic::Ordering::Acquire)
        })
        .unwrap_or(0);
        user_regs_struct {
            r15: state.r15,
            r14: state.r14,
            r13: state.r13,
            r12: state.r12,
            rbp: state.rbp,
            rbx: state.rbx,
            r11: state.r11,
            r10: state.r10,
            r9: state.r9,
            r8: state.r8,
            rax: state.rax,
            rcx: state.rcx,
            rdx: state.rdx,
            rsi: state.rsi,
            rdi: state.rdi,
            orig_rax: state.rax,
            rip: state.rip,
            cs: 0x2b,
            eflags: state.rflags,
            rsp: state.rsp,
            ss: 0x23,
            fs_base,
            gs_base: 0,
            ds: 0,
            es: 0,
            fs: 0,
            gs: 0,
        }
    };
    #[cfg(target_arch = "aarch64")]
    let user_regs = user_regs_struct {
        regs: state.x,
        sp: state.sp,
        pc: state.pc,
        pstate: state.spsr,
    };
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    let user_regs = user_regs_struct {
        regs: state.x,
        sp: state.sp,
        pc: state.pc,
        pstate: state.spsr,
    };

    let num_phdrs = 1 + regions.len();
    let mut ehdr = Elf64_Ehdr {
        e_ident: [0x7F, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        e_type: 4, // ET_CORE
        e_machine: 0,
        e_version: 1,
        e_entry: 0,
        e_phoff: 64,
        e_shoff: 0,
        e_flags: 0,
        e_ehsize: 64,
        e_phentsize: 56,
        e_phnum: num_phdrs as u16,
        e_shentsize: 0,
        e_shnum: 0,
        e_shstrndx: 0,
    };

    #[cfg(target_arch = "x86_64")]
    {
        ehdr.e_machine = 62; // EM_X86_64
    }
    #[cfg(target_arch = "aarch64")]
    {
        ehdr.e_machine = 183; // EM_AARCH64
    }

    let mut phdrs = Vec::new();
    // Process identity for NT_PRPSINFO, from the same /proc bookkeeping that
    // serves `comm` and `cmdline`.
    let mut prpsinfo = ElfPrpsinfo {
        pr_pid: pid as i32,
        ..ElfPrpsinfo::default()
    };
    if let Some(comm) = crate::handlers::proc_comm_of(pid) {
        let bytes = comm.as_bytes();
        let take = core::cmp::min(bytes.len(), prpsinfo.pr_fname.len() - 1);
        prpsinfo.pr_fname[..take].copy_from_slice(&bytes[..take]);
    }
    {
        // `cmdline` is NUL-separated; `pr_psargs` is the space-separated form.
        let argv = crate::handlers::proc_argv_of(pid);
        let mut at = 0usize;
        for (i, part) in argv
            .split(|b| *b == 0)
            .filter(|p| !p.is_empty())
            .enumerate()
        {
            if i > 0 && at < prpsinfo.pr_psargs.len() - 1 {
                prpsinfo.pr_psargs[at] = b' ';
                at += 1;
            }
            let room = prpsinfo.pr_psargs.len() - 1 - at;
            let take = core::cmp::min(part.len(), room);
            prpsinfo.pr_psargs[at..at + take].copy_from_slice(&part[..take]);
            at += take;
            if at >= prpsinfo.pr_psargs.len() - 1 {
                break;
            }
        }
    }
    let auxv = crate::handlers::proc_auxv_of(pid);
    let regsets = thread_regset_notes(task, fp);
    let note_buf = build_note_segment_with_regsets(&user_regs, signum, &prpsinfo, &auxv, &regsets);
    let note_size = note_buf.len() as u64;
    let (phoff, note_offset, data_offset) = metadata_offsets(num_phdrs, note_buf.len());
    ehdr.e_phoff = phoff;

    phdrs.push(Elf64_Phdr {
        p_type: 4, // PT_NOTE
        p_flags: 0,
        p_offset: note_offset,
        p_vaddr: 0,
        p_paddr: 0,
        p_filesz: note_size,
        p_memsz: note_size,
        p_align: 0,
    });

    let mut current_offset = data_offset;

    for r in regions {
        let mut flags = 0;
        if (r.perms.0 & narf_memory::address_space::RegionPerms::READ.0) != 0 {
            flags |= 4;
        }
        if (r.perms.0 & narf_memory::address_space::RegionPerms::WRITE.0) != 0 {
            flags |= 2;
        }
        if (r.perms.0 & narf_memory::address_space::RegionPerms::EXEC.0) != 0 {
            flags |= 1;
        }

        let filesz = vma_dump_size(r, filters, dont_dump);
        phdrs.push(Elf64_Phdr {
            p_type: 1, // PT_LOAD
            p_flags: flags,
            p_offset: current_offset,
            p_vaddr: r.base.as_u64(),
            p_paddr: 0,
            p_filesz: filesz,
            p_memsz: r.len,
            p_align: 4096,
        });
        current_offset = align_up(current_offset + filesz);
    }

    if let Err(error) = write_metadata(task, sink, limit, &ehdr, &phdrs, &note_buf) {
        return Err(EmitFailure {
            error,
            metadata: true,
        });
    }

    // Write segment data
    for (i, r) in regions.iter().enumerate() {
        let ph = &phdrs[i + 1];
        if ph.p_filesz == 0 {
            continue;
        }
        let mut offset = ph.p_offset;
        let mut bytes_left = ph.p_filesz;
        let mut page_idx = 0;

        while bytes_left > 0 {
            if offset >= limit {
                // `__dump_emit` truncation: reaching the limit is a
                // successful (if truncated) completion.
                return Ok(());
            }
            let chunk_len = core::cmp::min(bytes_left, 4096);
            let phys = r.phys.get(page_idx).copied().unwrap_or(PhysAddr::new(0));

            // Only System RAM is covered by the kernel direct map; any other
            // frame (device memory that slipped past `dump_len`) is written
            // as zeros instead of dereferenced.
            if phys != PhysAddr::new(0) && narf_memory::frame::is_system_ram(phys) {
                // SAFETY: phys is a System RAM frame, covered by the direct map.
                let ptr = phys.kernel_ptr::<u8>();
                // SAFETY: reading chunk_len <= 4096 from page is safe.
                let slice = unsafe { core::slice::from_raw_parts(ptr, chunk_len as usize) };
                if let Err(error) = write_at(task, sink, limit, offset, slice) {
                    return Err(EmitFailure {
                        error,
                        metadata: false,
                    });
                }
            } else {
                let zeros = [0u8; 4096];
                if let Err(error) =
                    write_at(task, sink, limit, offset, &zeros[..chunk_len as usize])
                {
                    return Err(EmitFailure {
                        error,
                        metadata: false,
                    });
                }
            }

            offset += chunk_len;
            bytes_left -= chunk_len;
            page_idx += 1;
        }
    }
    Ok(())
}

#[cfg(feature = "kernel-test")]
#[path = "coredump_tests.rs"]
mod tests;
