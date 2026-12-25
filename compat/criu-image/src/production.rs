// SPDX-License-Identifier: MIT OR Apache-2.0
//! CRIU slice-1 production executor backend (#4157).
//!
//! The plan gate ([`crate::restore`]), executor sequencing
//! ([`crate::executor`]), mapped-file execution
//! ([`crate::mapped_exec`]), socket execution
//! ([`crate::socket_exec`]) and the sigreturn frame builder
//! ([`crate::restorer`]) decide and sequence the restore.
//! This module is the production [`RestoreBackend`] that
//! actually resumes the process:
//!
//! - [`validate_payload`] re-checks everything decidable
//!   before a child exists: mm/core cross-validation (saved
//!   RIP/SP in VMAs, creds caller-own, XSAVE no wider than
//!   the CPU), mapped/socket plan consistency, stdio
//!   sources, signal actions, TLS/FPU state this backend
//!   cannot install (refused by name, never dropped).
//! - The Linux-ABI backend forks a child that runs no
//!   restored code until the final step: the parent drives
//!   it step-by-step over a control pipe in exact executor
//!   order (stdio, mapped-file open/map/populate phases,
//!   per-socket create, signals/task state, resume), each
//!   step acknowledged before the next is issued. Any
//!   failure unwinds in the child (unmap, close, unlink
//!   bound unix pathnames) and the executor kills and reaps
//!   the child — no partial tree is left running or bound.
//! - Resume maps a two-page restorer blob in the child
//!   (sigreturn frame + FPU state writable, trampoline +
//!   stub executable, never RWX), closes every fd the image
//!   does not restore, sets FS/GS base in the trampoline
//!   (after the last Rust code runs, so the restorer's own
//!   TLS is never disturbed), points `%rsp` at the frame
//!   and `rt_sigreturn`s into the checkpointed RIP with the
//!   checkpointed registers, signal mask and FPU state.
//!   If sigreturn refuses, execution falls into an
//!   `exit_group(127)` sequence after the stub, never into
//!   restored code at the wrong state.
//!
//! Disclosed slice-1 limits, all refused by name before the
//! fork rather than approximated: a restored VMA that
//! overlaps the restorer process's own mappings (the
//! restorer is a full process, not a position-independent
//! blob that can unmap itself; on NARF the restorer layout
//! is arranged around the image), vdso/vvar auxv entries
//! (no vdso remap seam yet), usable `set_thread_area` TLS
//! descriptors (FS/GS base are installed), scheduling
//! policy/priority/nice and timerslack (caller's stand),
//! and XSAVE components the caller did not supply CPU
//! offsets for. Cwd/umask/root are the caller's (filesystem
//! state is the tree slice); pid/pgid/sid are renumbered
//! per the plan's disclosure; creds are the caller's own
//! by construction — the fork inherits them and the image
//! is validated to claim nothing wider. Connected TCP,
//! GPU/device, io_uring and BPF fds refuse by name
//! upstream and have no operation here.
//!
//! Forking a process that then allocates and formats errors
//! requires the caller to not have other threads allocating
//! across the fork (the usual `fork` constraint); the
//! restorer is expected to call this from its main thread
//! with the restore as its only work.

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::mapped_files::{GhostFile, VmaBacking};
use crate::mm_core::{validate_mm_core, CallerCreds, CoreEntry, MmEntry, PROT_EXEC, PROT_WRITE};
use crate::pagemap::PopulationPlan;
use crate::restore::RestorePlan;
use crate::restore_seams::SeamOp;
use crate::restorer::{build_sigreturn_frame, RestorerInput};
use crate::Refusal;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod linux;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use linux::{
    dup_fd_at_least, host_caller_creds, host_caller_groups, host_supported_xstate_bv,
    host_xsave_components, ChildExit, ProductionBackend,
};

/// Where one stdio fd's open description comes from: a fd
/// already open in the restorer (a pipe, a regular file, a
/// tty), duplicated onto the recorded stdio number in the
/// child. The image records only the fd number and type;
/// which file/tty/pipe it was is the caller's to supply,
/// exactly as CRIU's `--inherit-fd` / external stdio does.
/// One source may feed several stdio fds (`2>&1` shape).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StdioSource {
    /// Recorded stdio fd (0, 1 or 2).
    pub fd: u32,
    /// Open fd in the restorer process to duplicate from.
    /// Must be >= 3 and disjoint from every restored and
    /// planner temp fd, so installing stdio can never
    /// clobber a restored description.
    pub source_fd: u32,
}

/// One XSAVE component's placement in the XSAVE area, as
/// the CPU reports it (CPUID leaf 0xD). The image stores
/// component words without offsets; placing them at guessed
/// offsets would install FPU state into the wrong
/// registers, so the caller supplies the host layout
/// (`host_xsave_components` on Linux) and a component
/// with no supplied placement refuses by name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XsaveComponent {
    /// `xstate_bv` bit index (2 = AVX YMMH, 3/4 = MPX,
    /// 5 = opmask, 6 = ZMM_Hi256, 7 = Hi16_ZMM, 9 = PKRU).
    pub bit: u32,
    /// Byte offset in the XSAVE area.
    pub offset: u32,
    /// Component size in bytes.
    pub size: u32,
}

/// Everything the production backend needs beyond the
/// [`RestorePlan`]: the decoded mm/core pair, the validated
/// population plan and pages image, ghost payloads, stdio
/// sources, and the caller/CPU facts validation checks the
/// image against. Constructing this does not restore
/// anything; [`validate_payload`] (run again inside the
/// backend's fork step) decides whether it may.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestorePayload {
    pub mm: MmEntry,
    pub core: CoreEntry,
    pub population: PopulationPlan,
    pub pages: Vec<u8>,
    pub ghosts: Vec<(u32, GhostFile)>,
    pub stdio_sources: Vec<StdioSource>,
    /// The restorer's own creds; the image must claim
    /// nothing wider (slice 1 is caller-own only).
    pub caller: CallerCreds,
    /// Supplementary groups the caller holds; image groups
    /// outside this set (and the caller's gid) refuse as
    /// cred escalation. Extra caller groups stand, like
    /// extra caller capabilities: disclosed caller-own
    /// restore, never wider than the caller.
    pub caller_groups: Vec<u32>,
    /// XCR0-valid XSAVE component mask of the CPU the task
    /// resumes on; wider image state refuses by name.
    pub supported_xstate_bv: u64,
    pub xsave_components: Vec<XsaveComponent>,
}

/// Why production restore failed: a named refusal decided
/// before (or without) touching a child, a named OS
/// operation in the restorer, or a step failure reported by
/// the child (which has already unwound; the executor then
/// kills and reaps it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProductionError {
    Refused(String),
    Os { op: &'static str, errno: i32 },
    Child { step: &'static str, message: String },
}

impl fmt::Display for ProductionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(what) => write!(f, "production restore refused: {what}"),
            Self::Os { op, errno } => write!(f, "production restore {op} failed: errno {errno}"),
            Self::Child { step, message } => {
                write!(f, "restore child step {step} failed: {message}")
            }
        }
    }
}

impl From<Refusal> for ProductionError {
    fn from(r: Refusal) -> Self {
        Self::Refused(alloc::format!("{r}"))
    }
}

fn refused<T>(what: String) -> Result<T, ProductionError> {
    Err(ProductionError::Refused(what))
}

/// `O_*` bits a stdio fd may carry in slice 1: access mode,
/// append, nonblock, cloexec, largefile (inert on x86_64).
/// Anything else (direct, async, sync, path, tmpfile, …)
/// is state this backend would silently drop, so it
/// refuses by name.
const STDIO_FLAGS_KNOWN: u32 = 0o3 // O_ACCMODE
    | 0o2000 // O_APPEND
    | 0o4000 // O_NONBLOCK
    | 0o100_000 // O_LARGEFILE
    | 0o2_000_000; // O_CLOEXEC

/// `SA_*` bits (x86_64) a recorded sigaction may carry.
const SA_KNOWN: u64 = 0x1 // SA_NOCLDSTOP
    | 0x2 // SA_NOCLDWAIT
    | 0x4 // SA_SIGINFO
    | 0x0400_0000 // SA_RESTORER
    | 0x0800_0000 // SA_ONSTACK
    | 0x1000_0000 // SA_RESTART
    | 0x4000_0000 // SA_NODEFER
    | 0x8000_0000; // SA_RESETHAND
const SA_RESTORER: u64 = 0x0400_0000;
/// `SIG_DFL` / `SIG_IGN` handler values.
const SIG_DFL: u64 = 0;
const SIG_IGN: u64 = 1;

/// The effective blocked-signal mask the frame installs:
/// the per-thread mask when recorded, else the task mask,
/// else none. Extended (beyond-64) masks refuse in
/// [`validate_payload`].
pub fn effective_blk_sigset(core: &CoreEntry) -> u64 {
    if let Some(mask) = core.thread_core.as_ref().and_then(|t| t.blk_sigset) {
        return mask;
    }
    core.task_core.as_ref().map_or(0, |t| t.blk_sigset)
}

/// Validate a plan+payload pair for production restore,
/// before any child is forked. Every refusal names the
/// state that cannot be restored honestly; a pair that
/// passes here can still fail in the child (a mapped file
/// replaced since the dump, a bind conflict), which the
/// executor's kill-on-failure then covers.
pub fn validate_payload(
    plan: &RestorePlan,
    payload: &RestorePayload,
) -> Result<(), ProductionError> {
    // mm/core cross-checks: RIP/SP/clear-tid/futex in VMAs,
    // creds caller-own, XSAVE width vs the resume CPU.
    validate_mm_core(
        &payload.mm,
        &payload.core,
        &payload.caller,
        payload.supported_xstate_bv,
    )?;
    // Mapped-file and socket execution prevalidation (seams,
    // population accounting, ghost payloads, socket shapes
    // and seam sequence), so those refusals also land
    // before the fork, not halfway through the child.
    crate::mapped_exec::MappedExecState::prepare::<i32>(
        plan,
        &payload.ghosts,
        &payload.population,
        &payload.pages,
    )
    .map_err(|e| ProductionError::Refused(alloc::format!("{e}")))?;
    crate::socket_exec::validate_socket_plan::<i32>(plan)
        .map_err(|e| ProductionError::Refused(alloc::format!("{e}")))?;

    // The mapped plan must be the mm image's VMAs, one for
    // one: a plan built from a different mm would map one
    // address space and resume regs into another.
    if plan.mapped_files.vmas.len() != payload.mm.vmas.len() {
        return refused(alloc::format!(
            "mapped plan has {} VMAs but mm image has {}; plan and payload disagree",
            plan.mapped_files.vmas.len(),
            payload.mm.vmas.len()
        ));
    }
    for (mapped, vma) in plan.mapped_files.vmas.iter().zip(&payload.mm.vmas) {
        if mapped.start != vma.start
            || mapped.end != vma.end
            || mapped.prot != vma.prot
            || mapped.flags != vma.flags
            || (mapped.backing == VmaBacking::KernelProvided) != vma.is_kernel_provided()
        {
            return refused(alloc::format!(
                "mapped VMA [{:#x}, {:#x}) disagrees with mm VMA [{:#x}, {:#x}); \
                 plan and payload disagree",
                mapped.start,
                mapped.end,
                vma.start,
                vma.end
            ));
        }
    }

    // Stdio sources: exactly the plan's stdio fds, sources
    // clear of restored and temp fds.
    let mut temp_fds: Vec<u32> = Vec::new();
    for op in &plan.seams {
        match op {
            SeamOp::CreateUnlinkedGhost { temp_fd, .. }
            | SeamOp::OpenMappedFile { temp_fd, .. }
            | SeamOp::CreateAnonShared { temp_fd, .. } => temp_fds.push(*temp_fd),
            _ => {}
        }
    }
    for entry in &plan.stdio {
        if entry.flags & !STDIO_FLAGS_KNOWN != 0 || entry.flags & 0o3 == 0o3 {
            return refused(alloc::format!(
                "stdio fd {} flags {:#o} outside the slice-1 set \
                 (access mode/append/nonblock/cloexec/largefile)",
                entry.fd,
                entry.flags
            ));
        }
        let sources: Vec<&StdioSource> = payload
            .stdio_sources
            .iter()
            .filter(|s| s.fd == entry.fd)
            .collect();
        if sources.len() != 1 {
            return refused(alloc::format!(
                "stdio fd {} has {} supplied sources; exactly one open \
                 description must be supplied per stdio fd",
                entry.fd,
                sources.len()
            ));
        }
    }
    for source in &payload.stdio_sources {
        if !plan.stdio.iter().any(|e| e.fd == source.fd) {
            return refused(alloc::format!(
                "stdio source supplied for fd {} which the plan does not restore",
                source.fd
            ));
        }
        if source.source_fd < 3
            || plan.stdio.iter().any(|e| e.fd == source.source_fd)
            || plan
                .sockets
                .sockets
                .iter()
                .any(|s| s.fd == source.source_fd)
            || temp_fds.contains(&source.source_fd)
        {
            return refused(alloc::format!(
                "stdio fd {} source fd {} collides with a restored or temp fd",
                source.fd,
                source.source_fd
            ));
        }
    }

    validate_task_state(payload)?;
    // Frame-build dry run with placeholder blob addresses:
    // selector/flags/address refusals land before the fork.
    let regs = &payload.core.thread_info.gpregs;
    build_sigreturn_frame(&RestorerInput {
        regs,
        blk_sigset: effective_blk_sigset(&payload.core),
        fpstate_addr: 0x1000,
        restorer_addr: 0x2000,
    })
    .map_err(|e| ProductionError::Refused(alloc::format!("sigreturn frame: {e}")))?;
    // FPU area construction is likewise decidable now.
    build_fpstate(&payload.core, &payload.xsave_components)?;
    Ok(())
}

fn validate_task_state(payload: &RestorePayload) -> Result<(), ProductionError> {
    let mm = &payload.mm;
    let core = &payload.core;
    let in_vma = |addr: u64, prot: u32| {
        mm.vmas
            .iter()
            .any(|v| !v.is_kernel_provided() && v.contains(addr) && v.prot & prot == prot)
    };
    let in_exec = |addr: u64| {
        mm.vmas
            .iter()
            .any(|v| v.contains(addr) && v.prot & PROT_EXEC != 0)
    };

    // vdso/vvar: kernel-provided VMAs are not mapped by the
    // executor, and the child's own vdso sits at a different
    // address, so an auxv pointing at the image vdso would
    // resume into unmapped (or wrong) pages. Refuse by name
    // until a vdso-remap seam exists.
    for (ty, value) in &mm.saved_auxv {
        // AT_SYSINFO = 32, AT_SYSINFO_EHDR = 33.
        if matches!(ty, 32 | 33) && *value != 0 {
            return refused(alloc::format!(
                "saved auxv carries vdso entry type {ty} at {value:#x}; \
                 vdso/vvar remap is not in this slice"
            ));
        }
    }
    if let Some(dumpable) = mm.dumpable {
        if !(0..=2).contains(&dumpable) {
            return refused(alloc::format!(
                "mm dumpable {dumpable} outside SUID_DUMP_DISABLE/USER/ROOT"
            ));
        }
    }
    // brk must land in a writable anon VMA (the heap) when
    // it has grown past start_brk; the child sets it with
    // brk(2) and verifies the result.
    if mm.brk > mm.start_brk && !in_vma(mm.brk - 1, PROT_WRITE) {
        return refused(alloc::format!(
            "mm brk {:#x} is not inside any writable VMA",
            mm.brk
        ));
    }
    for (name, start, end) in [
        ("arg", mm.arg_start, mm.arg_end),
        ("env", mm.env_start, mm.env_end),
    ] {
        if end > start && !in_vma(start, PROT_WRITE) {
            return refused(alloc::format!(
                "mm {name} range [{start:#x}, {end:#x}) is not inside any writable VMA"
            ));
        }
    }

    // FS/GS base must point into the restored address space
    // (or be null); the trampoline installs them unchecked
    // by the kernel beyond canonicality.
    let regs = &core.thread_info.gpregs;
    for (name, base) in [("fs_base", regs.fs_base), ("gs_base", regs.gs_base)] {
        if base != 0
            && !mm
                .vmas
                .iter()
                .any(|v| !v.is_kernel_provided() && v.contains(base))
        {
            return refused(alloc::format!(
                "{name} {base:#x} is not inside any restored VMA"
            ));
        }
    }
    // set_thread_area descriptors are not installed (FS/GS
    // base are); a usable descriptor is state we would drop.
    for tls in &core.thread_info.tls {
        if tls.usable && !tls.seg_not_present {
            return refused(alloc::format!(
                "TLS descriptor entry {} is usable; set_thread_area restore \
                 is not in this slice (FS/GS base are installed)",
                tls.entry_number
            ));
        }
    }

    if let Some(task) = &core.task_core {
        if task.personality != 0 {
            return refused(alloc::format!(
                "task personality {:#x} is not PER_LINUX; personality restore \
                 is not in this slice",
                task.personality
            ));
        }
        if task.blk_sigset_extended.is_some_and(|m| m != 0) {
            return refused(String::from(
                "task blk_sigset_extended carries signals beyond 64; \
                 slice 1 installs the 64-signal mask only",
            ));
        }
        if task.stop_signo.is_some_and(|s| s != 0) {
            return refused(alloc::format!(
                "task stop_signo {} recorded; restoring a stopped task \
                 is not in this slice",
                task.stop_signo.unwrap_or(0)
            ));
        }
        for (i, action) in task.sigactions.iter().enumerate() {
            let signo = i as u32 + 1;
            if action.flags & !SA_KNOWN != 0 {
                return refused(alloc::format!(
                    "sigaction for signal {signo} flags {:#x} outside the known SA_* set",
                    action.flags
                ));
            }
            if action.mask_extended.is_some_and(|m| m != 0) {
                return refused(alloc::format!(
                    "sigaction for signal {signo} mask_extended carries signals \
                     beyond 64; slice 1 installs the 64-signal mask only"
                ));
            }
            if matches!(signo, 9 | 19) && action.handler != SIG_DFL {
                return refused(alloc::format!(
                    "sigaction for signal {signo} handler {:#x}; SIGKILL/SIGSTOP \
                     cannot be caught or ignored",
                    action.handler
                ));
            }
            if action.handler != SIG_DFL && action.handler != SIG_IGN {
                if !in_exec(action.handler) {
                    return refused(alloc::format!(
                        "sigaction for signal {signo} handler {:#x} is not inside \
                         any executable VMA",
                        action.handler
                    ));
                }
                if action.flags & SA_RESTORER == 0 || !in_exec(action.restorer) {
                    return refused(alloc::format!(
                        "sigaction for signal {signo} has no SA_RESTORER restorer \
                         in an executable VMA (flags {:#x}, restorer {:#x}); \
                         x86_64 handler return needs one",
                        action.flags,
                        action.restorer
                    ));
                }
            }
        }
    }
    if let Some(thread) = &core.thread_core {
        if thread.personality.is_some_and(|p| p != 0) {
            return refused(String::from(
                "thread personality is not PER_LINUX; personality restore \
                 is not in this slice",
            ));
        }
        if thread.blk_sigset_extended.is_some_and(|m| m != 0) {
            return refused(String::from(
                "thread blk_sigset_extended carries signals beyond 64; \
                 slice 1 installs the 64-signal mask only",
            ));
        }
        if thread.sched_policy.is_some_and(|p| p != 0)
            || thread.sched_prio.is_some_and(|p| p != 0)
            || thread.sched_nice.is_some_and(|n| n != 0)
        {
            return refused(alloc::format!(
                "thread scheduling state (policy {:?}, prio {:?}, nice {:?}) \
                 is not the caller's default; scheduler restore is not in this slice",
                thread.sched_policy,
                thread.sched_prio,
                thread.sched_nice
            ));
        }
        if thread.timerslack_ns.is_some() {
            return refused(String::from(
                "thread timerslack_ns recorded; timerslack restore \
                 is not in this slice",
            ));
        }
        if thread.futex_rla == 0 && thread.futex_rla_len != 0 {
            return refused(alloc::format!(
                "futex robust-list length {} with a null head",
                thread.futex_rla_len
            ));
        }
        if thread.futex_rla != 0 && thread.futex_rla_len != 24 {
            return refused(alloc::format!(
                "futex robust-list length {} is not sizeof(struct robust_list_head) (24)",
                thread.futex_rla_len
            ));
        }
        if let Some((sp, size, flags)) = thread.sas {
            // SS_DISABLE = 2: a disabled altstack may carry a
            // stale sp/size; an enabled one must be writable
            // restored memory.
            if flags & 0x2 == 0 && (sp == 0 || size == 0 || !in_vma(sp, PROT_WRITE)) {
                return refused(alloc::format!(
                    "alternate signal stack [{sp:#x}, +{size}) flags {flags:#x} \
                     is not inside any writable VMA"
                ));
            }
            if flags & !0x3 != 0 {
                return refused(alloc::format!(
                    "alternate signal stack flags {flags:#x} outside SS_ONSTACK/SS_DISABLE"
                ));
            }
        }
        if let Some(creds) = &thread.creds {
            if creds.secbits != 0 {
                return refused(alloc::format!(
                    "creds secbits {:#x} recorded; securebits restore \
                     is not in this slice",
                    creds.secbits
                ));
            }
            if creds.no_new_privs.is_some_and(|v| v > 1) {
                return refused(alloc::format!(
                    "creds no_new_privs {} is not boolean",
                    creds.no_new_privs.unwrap_or(0)
                ));
            }
            for group in &creds.groups {
                if *group != payload.caller.gid && !payload.caller_groups.contains(group) {
                    return refused(alloc::format!(
                        "creds group {group} is not held by the caller; \
                         slice 1 restores caller-own state only"
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Build the FPU state area the sigreturn frame points at:
/// the legacy FXSAVE area from `fpregs`, plus — when the
/// image carries XSAVE state — the `_fpx_sw_bytes` magic
/// block and XSAVE header the kernel's sigreturn path
/// checks, with each present component's words copied to
/// the caller-supplied CPU offset. A component claimed in
/// `xstate_bv` with no words, words with no claim, or a
/// claim with no supplied placement all refuse by name:
/// installing partial FPU state would resume the task
/// computing with zeroed or misplaced registers.
pub fn build_fpstate(
    core: &CoreEntry,
    components: &[XsaveComponent],
) -> Result<Vec<u8>, ProductionError> {
    let fp = &core.thread_info.fpregs;
    for (name, value) in [
        ("cwd", fp.cwd),
        ("swd", fp.swd),
        ("twd", fp.twd),
        ("fop", fp.fop),
    ] {
        if value > u32::from(u16::MAX) {
            return refused(alloc::format!(
                "fpregs {name} {value:#x} does not fit the FXSAVE u16 field"
            ));
        }
    }
    // (bit, words as bytes) for every component the image
    // format can carry beyond the legacy area.
    let xsave = fp.xsave.as_ref();
    let bv = xsave.map_or(0, |x| x.xstate_bv);
    let mut claimed: Vec<(u32, Vec<u8>)> = Vec::new();
    if let Some(x) = xsave {
        let words32 =
            |words: &[u32]| -> Vec<u8> { words.iter().flat_map(|w| w.to_le_bytes()).collect() };
        let words64 =
            |words: &[u64]| -> Vec<u8> { words.iter().flat_map(|w| w.to_le_bytes()).collect() };
        for (bit, bytes) in [
            (2, words32(&x.ymmh_space)),
            (3, words64(&x.bndreg_state)),
            (4, words64(&x.bndcsr_state)),
            (5, words64(&x.opmask_reg)),
            (6, words64(&x.zmm_upper)),
            (7, words64(&x.hi16_zmm)),
            (9, words32(&x.pkru)),
        ] {
            if !bytes.is_empty() {
                claimed.push((bit, bytes));
            }
        }
    }
    for bit in 2..64u32 {
        let present = bv & (1u64 << bit) != 0;
        let words = claimed.iter().find(|(b, _)| *b == bit);
        match (present, words) {
            (true, None) => {
                return refused(alloc::format!(
                    "XSAVE xstate_bv {bv:#x} claims component bit {bit} \
                     but the image carries no words for it"
                ));
            }
            (false, Some(_)) => {
                return refused(alloc::format!(
                    "XSAVE image carries words for component bit {bit} \
                     that xstate_bv {bv:#x} does not claim"
                ));
            }
            _ => {}
        }
    }
    let mut size = 512usize;
    if xsave.is_some() {
        size = 576; // legacy + XSAVE header
        for (bit, bytes) in &claimed {
            let comp = components.iter().find(|c| c.bit == *bit).ok_or_else(|| {
                ProductionError::Refused(alloc::format!(
                    "XSAVE component bit {bit} has no supplied CPU placement; \
                     refusing to guess its offset"
                ))
            })?;
            if bytes.len() > comp.size as usize {
                return refused(alloc::format!(
                    "XSAVE component bit {bit} carries {} bytes but the CPU \
                     component is {} bytes",
                    bytes.len(),
                    comp.size
                ));
            }
            size = size.max(comp.offset as usize + comp.size as usize);
        }
        size = size.div_ceil(64) * 64;
    }
    let mut area = alloc::vec![0u8; size];
    let put_u16 = |area: &mut [u8], at: usize, v: u32| {
        area[at..at + 2].copy_from_slice(&(v as u16).to_le_bytes());
    };
    let put_u32 = |area: &mut [u8], at: usize, v: u32| {
        area[at..at + 4].copy_from_slice(&v.to_le_bytes());
    };
    let put_u64 = |area: &mut [u8], at: usize, v: u64| {
        area[at..at + 8].copy_from_slice(&v.to_le_bytes());
    };
    put_u16(&mut area, 0, fp.cwd);
    put_u16(&mut area, 2, fp.swd);
    put_u16(&mut area, 4, fp.twd);
    put_u16(&mut area, 6, fp.fop);
    put_u64(&mut area, 8, fp.rip);
    put_u64(&mut area, 16, fp.rdp);
    put_u32(&mut area, 24, fp.mxcsr);
    put_u32(&mut area, 28, fp.mxcsr_mask);
    for (i, word) in fp.st_space.iter().enumerate() {
        put_u32(&mut area, 32 + i * 4, *word);
    }
    for (i, word) in fp.xmm_space.iter().enumerate() {
        put_u32(&mut area, 160 + i * 4, *word);
    }
    if xsave.is_some() {
        // struct _fpx_sw_bytes at 464: magic1, extended_size,
        // xfeatures, xstate_size — the kernel sigreturn path
        // validates these before trusting the XSAVE header.
        put_u32(&mut area, 464, 0x4650_5853); // FP_XSTATE_MAGIC1
        put_u32(&mut area, 468, size as u32);
        put_u64(&mut area, 472, bv);
        put_u32(&mut area, 480, size as u32);
        // XSAVE header at 512: xstate_bv, xcomp_bv = 0
        // (uncompacted layout), reserved zero.
        put_u64(&mut area, 512, bv);
        for (bit, bytes) in &claimed {
            let comp = components.iter().find(|c| c.bit == *bit).unwrap();
            let at = comp.offset as usize;
            area[at..at + bytes.len()].copy_from_slice(bytes);
        }
    }
    Ok(area)
}

/// Build the restorer trampoline bytes: set FS/GS base
/// (when nonzero), write the one-byte resume acknowledgement,
/// close the control fds, switch `%rsp` to the sigreturn
/// frame and jump to the stub. Pure byte construction so
/// the encoding is testable without executing it; the
/// failure tail is `exit_group(127)`, reached when an
/// `arch_prctl` refuses — never restored code.
pub fn build_trampoline(
    fs_base: u64,
    gs_base: u64,
    ack_fd: u32,
    cmd_fd: u32,
    ack_byte_addr: u64,
    frame_addr: u64,
    stub_addr: u64,
) -> Vec<u8> {
    let mut code = Vec::new();
    let arch_prctl = |code: &mut Vec<u8>, which: u32, base: u64| {
        if base == 0 {
            return;
        }
        code.extend_from_slice(&[0xb8, 158, 0, 0, 0]); // mov eax, 158 (arch_prctl)
        code.push(0xbf); // mov edi, which
        code.extend_from_slice(&which.to_le_bytes());
        code.extend_from_slice(&[0x48, 0xbe]); // movabs rsi, base
        code.extend_from_slice(&base.to_le_bytes());
        code.extend_from_slice(&[0x0f, 0x05]); // syscall
        code.extend_from_slice(&[0x48, 0x85, 0xc0]); // test rax, rax
        code.extend_from_slice(&[0x75, 0x00]); // jne fail (patched below)
    };
    // ARCH_SET_GS = 0x1001, ARCH_SET_FS = 0x1002.
    arch_prctl(&mut code, 0x1001, gs_base);
    arch_prctl(&mut code, 0x1002, fs_base);
    let fail_jumps: Vec<usize> = code
        .windows(2)
        .enumerate()
        .filter(|(_, w)| *w == [0x75, 0x00])
        .map(|(i, _)| i)
        .collect();
    // write(ack_fd, ack_byte_addr, 1)
    code.extend_from_slice(&[0xb8, 1, 0, 0, 0]); // mov eax, 1 (write)
    code.push(0xbf);
    code.extend_from_slice(&ack_fd.to_le_bytes());
    code.extend_from_slice(&[0x48, 0xbe]);
    code.extend_from_slice(&ack_byte_addr.to_le_bytes());
    code.extend_from_slice(&[0xba, 1, 0, 0, 0]); // mov edx, 1
    code.extend_from_slice(&[0x0f, 0x05]);
    // close(cmd_fd), close(ack_fd)
    for fd in [cmd_fd, ack_fd] {
        code.extend_from_slice(&[0xb8, 3, 0, 0, 0]); // mov eax, 3 (close)
        code.push(0xbf);
        code.extend_from_slice(&fd.to_le_bytes());
        code.extend_from_slice(&[0x0f, 0x05]);
    }
    // movabs rsp, frame_addr + PRETCODE_LEN; movabs rax, stub; jmp rax
    code.extend_from_slice(&[0x48, 0xbc]);
    code.extend_from_slice(&(frame_addr + crate::restorer::PRETCODE_LEN as u64).to_le_bytes());
    code.extend_from_slice(&[0x48, 0xb8]);
    code.extend_from_slice(&stub_addr.to_le_bytes());
    code.extend_from_slice(&[0xff, 0xe0]);
    // fail: exit_group(127); int3
    let fail_at = code.len();
    for at in fail_jumps {
        let rel = fail_at as i64 - (at as i64 + 2);
        code[at + 1] = rel as i8 as u8;
    }
    code.extend_from_slice(&[0xb8, 231, 0, 0, 0]); // mov eax, 231 (exit_group)
    code.extend_from_slice(&[0xbf, 127, 0, 0, 0]); // mov edi, 127
    code.extend_from_slice(&[0x0f, 0x05, 0xcc]);
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trampoline_encodes_prctl_ack_and_frame_switch() {
        let code = build_trampoline(0x1001_0000, 0, 9, 8, 0x5000, 0x6000, 0x7000);
        // One arch_prctl (FS only), ack write, two closes,
        // rsp switch to frame+8, jump to stub, exit tail.
        assert!(code.windows(5).any(|w| w == [0xb8, 158, 0, 0, 0]));
        assert!(code.windows(8).any(|w| w == 0x1001_0000u64.to_le_bytes()));
        assert!(code.windows(8).any(|w| w == 0x6008u64.to_le_bytes()));
        assert!(code.windows(8).any(|w| w == 0x7000u64.to_le_bytes()));
        assert_eq!(&code[code.len() - 3..], &[0x0f, 0x05, 0xcc]);
        // The jne rel8 lands exactly on the exit_group tail.
        let jne = code
            .windows(2)
            .position(|w| {
                w == [
                    0x75,
                    code[code.windows(2).position(|w| w[0] == 0x75).unwrap() + 1],
                ]
            })
            .unwrap();
        let target = jne + 2 + usize::from(code[jne + 1]);
        assert_eq!(&code[target..target + 5], &[0xb8, 231, 0, 0, 0]);
    }
}
