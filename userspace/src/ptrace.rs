// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Ptrace syscall implementation.
//! Linux-compatible ptrace(2) interface.
//!
//! ## Errno model
//!
//! `kernel/ptrace.c::SYSCALL_DEFINE4(ptrace, ...)` decides which error
//! wins when several apply, and the order is not the obvious one:
//!
//! 1. `find_get_task_by_vpid(pid)` — no such pid in the CALLER's pid
//!    namespace is **ESRCH**.
//! 2. `ptrace_check_attach()` — "not traced by me" / "not stopped" is
//!    **ESRCH**, not EPERM. It runs for every request except TRACEME,
//!    ATTACH and SEIZE, and it runs *before* `arch_ptrace()`, so a
//!    stranger's pid reports ESRCH even when the request code is
//!    garbage and the pointers fault.
//! 3. Only then the per-request checks, where ptrace's own dialect is
//!    **EIO**, not EINVAL: an unrecognised request code, an unaligned
//!    or out-of-range PEEKUSER/POKEUSER offset, a tracee word that
//!    cannot be read or written, an invalid resume/detach signal.
//!    EFAULT is reserved for a fault on the *tracer's own* buffer —
//!    the `data` word, the iovec, the `user_regs_struct`.
//!
//! EPERM survives in exactly three places, all in `ptrace_attach` /
//! `ptrace_traceme`: attaching to a process that already has a tracer,
//! TRACEME when already traced, and attaching to yourself.

//!
//! ## Model
//!
//! Tracing is per thread, as on Linux: a thread has at most one tracer, which
//! is a thread too, and only that thread may make requests about it. The
//! registry is keyed by the tracee's thread id in the outer pid namespace and
//! names the tracer the same way. Whether a thread is traced, seized, in a
//! trap or listening lives in its job-control word ([`crate::jobctl`]), which
//! also holds the stops of its process. A thread traps in [`ptrace_stop`] and
//! sleeps there, on its own kernel stack, until its tracer resumes it.
//!
//! Linux references (v7.1-rc5, ecd997b0189a): kernel/ptrace.c
//! (`ptrace_attach`, `ptrace_traceme`, `ptrace_check_attach`,
//! `ptrace_freeze_traced`, `ptrace_resume`, `ptrace_request`, `__ptrace_unlink`,
//! `exit_ptrace`), kernel/signal.c (`ptrace_stop`, `ptrace_do_notify`,
//! `ptrace_notify`, `do_jobctl_trap`, `ptrace_signal`), include/linux/ptrace.h
//! (`ptrace_event`, `ptrace_init_task`), include/linux/ptrace.h and
//! kernel/entry/syscall-common.c (`ptrace_report_syscall`),
//! arch/x86/kernel/ptrace.c and arch/arm64/kernel/ptrace.c.

use crate::errno::to_ret as errno_ret;
use crate::errno::*;
use crate::exec_lock::{CredGuard, Interrupted};
use crate::handlers::{copy_from_user, copy_to_user, current_task_id, CapCred};
use crate::jobctl;
use crate::syscall::{SyscallReturn, TrapContext};
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};
use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::RemoteBuf;

// Ptrace requests
pub const PTRACE_TRACEME: u64 = 0;
pub const PTRACE_PEEKTEXT: u64 = 1;
pub const PTRACE_PEEKDATA: u64 = 2;
pub const PTRACE_PEEKUSER: u64 = 3;
pub const PTRACE_POKETEXT: u64 = 4;
pub const PTRACE_POKEDATA: u64 = 5;
pub const PTRACE_POKEUSER: u64 = 6;
pub const PTRACE_CONT: u64 = 7;
pub const PTRACE_KILL: u64 = 8;
pub const PTRACE_SINGLESTEP: u64 = 9;
/// x86: step to the next branch (`user_enable_block_step`, `DEBUGCTL.BTF`).
#[cfg(target_arch = "x86_64")]
pub const PTRACE_SINGLEBLOCK: u64 = 33;
pub const PTRACE_GETREGS: u64 = 12;
pub const PTRACE_SETREGS: u64 = 13;
pub const PTRACE_ATTACH: u64 = 16;
pub const PTRACE_DETACH: u64 = 17;
pub const PTRACE_SYSCALL: u64 = 24;
pub const PTRACE_SETOPTIONS: u64 = 0x4200;
/// x86's old number for PTRACE_SETOPTIONS.
#[cfg(target_arch = "x86_64")]
pub const PTRACE_OLDSETOPTIONS: u64 = 21;
pub const PTRACE_GETEVENTMSG: u64 = 0x4201;
pub const PTRACE_GETSIGINFO: u64 = 0x4202;
/// Replace the siginfo of the trap (`ptrace_setsiginfo`).
pub const PTRACE_SETSIGINFO: u64 = 0x4203;
/// Read queued siginfo without taking it (`ptrace_peek_siginfo`).
pub const PTRACE_PEEKSIGINFO: u64 = 0x4209;
pub const PTRACE_GETSIGMASK: u64 = 0x420a;
pub const PTRACE_SETSIGMASK: u64 = 0x420b;
/// The system call of a syscall or seccomp stop (`ptrace_get_syscall_info`).
pub const PTRACE_GET_SYSCALL_INFO: u64 = 0x420e;
/// Change the system call of a syscall or seccomp stop
/// (`ptrace_set_syscall_info`).
pub const PTRACE_SET_SYSCALL_INFO: u64 = 0x4212;
/// A seccomp filter's program (`seccomp_get_filter`).
pub const PTRACE_SECCOMP_GET_FILTER: u64 = 0x420c;
/// A seccomp filter's flags (`seccomp_get_metadata`).
pub const PTRACE_SECCOMP_GET_METADATA: u64 = 0x420d;
/// The rseq registration (`ptrace_get_rseq_configuration`).
pub const PTRACE_GET_RSEQ_CONFIGURATION: u64 = 0x420f;
/// Set syscall user dispatch (`syscall_user_dispatch_set_config`).
pub const PTRACE_SET_SYSCALL_USER_DISPATCH_CONFIG: u64 = 0x4210;
/// Read syscall user dispatch (`syscall_user_dispatch_get_config`).
pub const PTRACE_GET_SYSCALL_USER_DISPATCH_CONFIG: u64 = 0x4211;
/// Resume to the next system call, which is not made (`TIF_SYSCALL_EMU`).
pub const PTRACE_SYSEMU: u64 = 31;
/// PTRACE_SYSEMU, stepping one instruction too.
pub const PTRACE_SYSEMU_SINGLESTEP: u64 = 32;
/// PTRACE_PEEKSIGINFO of the process's pending set, not the thread's.
pub const PTRACE_PEEKSIGINFO_SHARED: u32 = 1;
/// The legacy FP region (`REGSET_FP` of the tracer's view).
pub const PTRACE_GETFPREGS: u64 = 14;
/// Write the legacy FP region.
pub const PTRACE_SETFPREGS: u64 = 15;
/// An i386 TLS descriptor (`do_get_thread_area`).
pub const PTRACE_GET_THREAD_AREA: u64 = 25;
/// Set an i386 TLS descriptor (`do_set_thread_area`).
pub const PTRACE_SET_THREAD_AREA: u64 = 26;
/// The FS and GS bases (`do_arch_prctl_64`).
pub const PTRACE_ARCH_PRCTL: u64 = 30;
/// arm64: the MTE tags of the tracee's memory (`mte_ptrace_copy_tags`).
pub const PTRACE_PEEKMTETAGS: u64 = 33;
/// arm64: write MTE tags.
pub const PTRACE_POKEMTETAGS: u64 = 34;
pub const PTRACE_GETREGSET: u64 = 0x4204;
pub const PTRACE_SETREGSET: u64 = 0x4205;
/// Attach without stopping the tracee, which then reports its group stops
/// as PTRACE_EVENT_STOP.
pub const PTRACE_SEIZE: u64 = 0x4206;
/// Trap a seized tracee wherever it is.
pub const PTRACE_INTERRUPT: u64 = 0x4207;
/// Leave a seized tracee in its group stop, but have it trap again when the
/// stop changes.
pub const PTRACE_LISTEN: u64 = 0x4208;

/// The event of the traps of a seized tracee that are not about a signal:
/// a group stop, its end, PTRACE_INTERRUPT.
pub const PTRACE_EVENT_STOP: u32 = 128;

/// `NT_PRSTATUS` regset id used with PTRACE_GETREGSET/SETREGSET; the
/// payload is a `user_regs_struct`.
pub const NT_PRSTATUS: u64 = 1;

/// x86 legacy floating-point regset used by Crashpad and other ptrace
/// consumers. The payload is the 512-byte FXSAVE-compatible prefix of XSAVE.
#[cfg(target_arch = "x86_64")]
pub const NT_PRFPREG: u64 = 2;

/// PTRACE_O_TRACESYSGOOD: OR 0x80 into the SIGTRAP stop signal at a
/// syscall-stop so the tracer can distinguish it from an ordinary
/// SIGTRAP.
pub const PTRACE_O_TRACESYSGOOD: u64 = 1;

/// PTRACE_O_TRACEEXEC: report a successful execve as a PTRACE_EVENT_EXEC stop
/// instead of the legacy SIGTRAP. The two are not interchangeable and they do
/// not even arrive at the same point — see [`ptrace_report_exec`].
pub const PTRACE_O_TRACEEXEC: u64 = 0x10;

/// `PTRACE_EVENT_EXEC`, as it appears in a wait status: the stop signal is
/// `SIGTRAP | (PTRACE_EVENT_EXEC << 8)`, so a tracer reads the event back as
/// `status >> 16`.
pub const PTRACE_EVENT_EXEC: u32 = 4;

/// Follow-the-children options and their events (`include/uapi/linux/ptrace.h`).
pub const PTRACE_O_TRACEFORK: u64 = 0x02;
pub const PTRACE_O_TRACEVFORK: u64 = 0x04;
pub const PTRACE_O_TRACECLONE: u64 = 0x08;
pub const PTRACE_O_TRACEVFORKDONE: u64 = 0x20;
pub const PTRACE_O_TRACEEXIT: u64 = 0x40;
pub const PTRACE_O_SUSPEND_SECCOMP: u64 = 1 << 21;

pub const PTRACE_EVENT_EXIT: u32 = 6;
pub const PTRACE_O_EXITKILL: u64 = 1 << 20;
pub const PTRACE_EVENT_FORK: u32 = 1;
pub const PTRACE_EVENT_VFORK: u32 = 2;
pub const PTRACE_EVENT_CLONE: u32 = 3;
pub const PTRACE_EVENT_VFORK_DONE: u32 = 5;

const CLONE_VFORK: u64 = 0x0000_4000;
const CLONE_PTRACE: u64 = 0x0000_2000;
const CLONE_UNTRACED: u64 = 0x0080_0000;
const SIGCHLD: u64 = 17;
const SIGSTOP: u32 = 19;

/// The set of PTRACE_SETOPTIONS bits Linux will accept, from
/// `include/uapi/linux/ptrace.h`:
///
/// ```text
/// #define PTRACE_O_MASK        (\
///    0x000000ff | PTRACE_O_EXITKILL | PTRACE_O_SUSPEND_SECCOMP)
/// ```
///
/// with PTRACE_O_EXITKILL = 1<<20 and PTRACE_O_SUSPEND_SECCOMP = 1<<21.
/// `kernel/ptrace.c::check_ptrace_options` rejects anything outside it
/// with EINVAL; see PTRACE_SETOPTIONS below for why silently storing
/// unknown bits is worse than rejecting them.
pub const PTRACE_O_MASK: u64 = 0x0000_00ff | (1 << 20) | (1 << 21);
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

/// Where a thread is when it traps, which decides what its registers show:
/// Linux's `pt_regs` at that point, where NARF's saved user state differs.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum At {
    /// Not in a system call: interrupted, or about to run its first
    /// instruction. `orig_ax` is -1.
    User,
    /// At the entry of system call `nr` (`ptrace_report_syscall_entry`): `ax`
    /// is -ENOSYS on x86_64.
    Entry(u64),
    /// At the seccomp stop of `nr`, which comes after the entry stop.
    Seccomp(u64),
    /// In system call `nr`, at an event: `ax` is still -ENOSYS on x86_64, as
    /// the result is stored only when the call returns.
    InCall(u64),
    /// System call `nr` has returned, and the context holds its result.
    Returned(u64),
    /// Execve, `nr`, has put the new program in place (`start_thread`): the
    /// context holds its registers. On x86_64 `orig_ax` stays the call and `ax`
    /// the -ENOSYS of its entry (`elf_common_init` leaves it for the return
    /// value); arm64's `start_thread_common` clears the registers and forgets
    /// the call.
    Exec(u64),
    /// System call `nr` was interrupted and its state rewound to run it again;
    /// x86_64 Linux has it past the instruction with `ax` = the restart errno,
    /// of the kind `crate::user_task::SYSCALL_RESTART_*`. AArch64 Linux has it
    /// rewound, as NARF does.
    Restart(u64, u32),
    /// The syscall-exit stop of `nr`, which was interrupted and waits to run
    /// again: on both arches Linux reports it before the signal work rewinds
    /// the call, so the tracer sees the restart errno in `ax` (`x0`) and the
    /// instruction pointer past the call.
    RestartExit(u64, u32),
}

/// What a trap's registers show where the saved user state does not.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct RegView {
    /// `orig_ax`: the system call, or -1. AArch64 has it in its own regset.
    orig: u64,
    /// `ax` (`x0`), if it is not the saved one.
    ret: Option<u64>,
    /// The saved instruction pointer is this far before the one shown.
    rewound: u64,
    /// The trap is at a system call: `PTRACE_GET_SYSCALL_INFO` reports it, and
    /// AArch64 shows the direction in `x7`.
    syscall: Option<SyscallStop>,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum SyscallStop {
    Entry,
    Exit,
    Seccomp,
}

/// `ERESTARTSYS` and its siblings, which a tracer sees in `ax` (`x0`) while a
/// system call waits to be restarted.
const ERESTARTSYS: u64 = 512;
const ERESTARTNOINTR: u64 = 513;
const ERESTARTNOHAND: u64 = 514;
const ERESTART_RESTARTBLOCK: u64 = 516;

/// `ax` from the entry of a system call until it returns. x86_64's entry stores
/// -ENOSYS there (`pushq $-ENOSYS`); AArch64 keeps the first argument in `x0`,
/// as in `orig_x0`.
#[cfg(target_arch = "x86_64")]
const IN_CALL_RET: Option<u64> = Some((ENOSYS as u64).wrapping_neg());
#[cfg(not(target_arch = "x86_64"))]
const IN_CALL_RET: Option<u64> = None;

/// Length of the system-call instruction that a restart runs again: `syscall`
/// and `int 0x80`, `svc #0`.
#[cfg(target_arch = "x86_64")]
const SYSCALL_INSN_LEN: u64 = 2;
#[cfg(not(target_arch = "x86_64"))]
const SYSCALL_INSN_LEN: u64 = 4;

/// The restart errno of a call `nr` that waits to run again, of the kind
/// `crate::user_task::SYSCALL_RESTART_*`, as `ax` holds it.
pub(crate) fn restart_errno(nr: u64, kind: u32) -> u64 {
    match kind {
        crate::user_task::SYSCALL_RESTART_NOINTR => ERESTARTNOINTR,
        crate::user_task::SYSCALL_RESTART_RESTARTBLOCK => ERESTART_RESTARTBLOCK,
        _ if crate::handlers::is_restartable_syscall(nr as u32) => ERESTARTSYS,
        _ => ERESTARTNOHAND,
    }
    .wrapping_neg()
}

impl RegView {
    const USER: RegView = RegView {
        orig: u64::MAX,
        ret: None,
        rewound: 0,
        syscall: None,
    };

    fn of(ctx: &dyn TrapContext, at: At) -> Self {
        let result = || ctx.pending_return().map(|ret| ret.user_rax());
        match at {
            At::User => RegView::USER,
            At::Entry(nr) => RegView {
                orig: nr,
                ret: IN_CALL_RET,
                syscall: Some(SyscallStop::Entry),
                ..RegView::default()
            },
            At::Seccomp(nr) => RegView {
                orig: nr,
                ret: IN_CALL_RET,
                syscall: Some(SyscallStop::Seccomp),
                ..RegView::default()
            },
            At::InCall(nr) => RegView {
                orig: nr,
                ret: IN_CALL_RET,
                ..RegView::default()
            },
            #[cfg(target_arch = "x86_64")]
            At::Exec(nr) => RegView {
                orig: nr,
                ret: IN_CALL_RET,
                ..RegView::default()
            },
            #[cfg(not(target_arch = "x86_64"))]
            At::Exec(_) => RegView::USER,
            At::Returned(nr) => RegView {
                orig: nr,
                ret: result(),
                syscall: Some(SyscallStop::Exit),
                ..RegView::default()
            },
            // arm64's `do_signal` rewinds the call before `get_signal`, and
            // forgets it: the tracer sees the state that runs it again.
            #[cfg(not(target_arch = "x86_64"))]
            At::Restart(..) => RegView::USER,
            #[cfg(target_arch = "x86_64")]
            At::Restart(nr, kind) => RegView {
                orig: nr,
                ret: Some(restart_errno(nr, kind)),
                rewound: SYSCALL_INSN_LEN,
                syscall: None,
            },
            At::RestartExit(nr, kind) => RegView {
                orig: nr,
                ret: Some(restart_errno(nr, kind)),
                rewound: SYSCALL_INSN_LEN,
                syscall: Some(SyscallStop::Exit),
            },
        }
    }
}

/// The ptrace state of one traced thread (`task_struct`'s ptrace fields).
#[derive(Debug, Default, Clone)]
pub struct Tracee {
    /// `parent`: the thread that traces it, by its outer thread id.
    pub tracer: u64,
    /// `ptracer_cred`: of whoever made the link, at that time. It is the
    /// tracer for an attach and the thread itself for PTRACE_TRACEME, so
    /// neither gains anything here from what the other one is or becomes.
    pub(crate) tracer_cred: CapCred,
    /// `ptrace`'s option bits (PTRACE_SETOPTIONS, or PTRACE_SEIZE's).
    pub options: u64,
    /// `SYSCALL_TRACE`: PTRACE_SYSCALL resumed it, so it traps at the entry and
    /// the exit of its system calls.
    pub trace_syscalls: bool,
    /// The system call it is in, from its entry until it returns: a tracer
    /// that resumes it at the entry with PTRACE_SYSCALL gets the exit.
    pub in_syscall: Option<u64>,
    /// `last_siginfo`: the siginfo of its trap, while it is in one.
    pub siginfo: Option<[u8; 128]>,
    /// `ptrace_message`: what PTRACE_GETEVENTMSG reads.
    pub message: u64,
    /// The registers of its trap, as the tracer left them.
    view: RegView,
    /// The same, as the trap showed them.
    at_stop: RegView,
    /// The tracer wrote the saved state: it goes back into the frame the
    /// thread returns through.
    written: bool,
    /// The thread state of its trap the saved state has not: segments
    /// (x86_64), the thread pointer (arm64).
    segs: Segs,
    /// The FP/SIMD state of its trap, where the trap frame holds it (arm64),
    /// and whether the tracer wrote it.
    #[cfg(not(target_arch = "x86_64"))]
    fp: Option<alloc::boxed::Box<[u8; crate::syscall::USER_FP_BYTES]>>,
    #[cfg(not(target_arch = "x86_64"))]
    fp_written: bool,
    /// `TIF_SINGLESTEP`: PTRACE_SINGLESTEP resumed it.
    stepping: bool,
    /// `SYSCALL_WORK_SYSCALL_EMU`: PTRACE_SYSEMU resumed it. Its system calls
    /// stop at their entry and are not made.
    sysemu: bool,
    /// `TIF_FORCED_TF`: the TF in its flags is the one PTRACE_SINGLESTEP set
    /// (x86_64).
    forced_tf: bool,
    /// Its debug state at the stop: virtual DR6, a changed breakpoint, block
    /// stepping (x86_64).
    #[cfg(target_arch = "x86_64")]
    debug: debugreg::TrapDebug,
    /// Its tracer changed its breakpoints or watchpoints (`NT_ARM_HW_BREAK`,
    /// `NT_ARM_HW_WATCH`), or whether it steps (arm64).
    #[cfg(not(target_arch = "x86_64"))]
    debug_written: bool,
}

impl Tracee {
    /// Whether the thread has something of its tracer's to take when it
    /// leaves its stop: registers, segment or FP/SIMD state, debug state.
    fn has_writes(&self) -> bool {
        #[cfg(not(target_arch = "x86_64"))]
        let other = self.fp_written || self.debug_written;
        #[cfg(target_arch = "x86_64")]
        let other = self.debug.pending();
        self.written || self.segs.written || other
    }
}

/// What a thread's segment registers and bases are at its trap, which are not
/// in its saved state: `thread_struct`'s `fsbase`, `gsbase`, `fsindex`,
/// `gsindex`, `ds`, `es`, `tls_array` and `pkru`. The thread reads them when
/// it traps and loads what a tracer wrote when it leaves the trap, as Linux
/// loads them when it switches to the task.
#[cfg(target_arch = "x86_64")]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Segs {
    pub(crate) fs_base: u64,
    pub(crate) gs_base: u64,
    pub(crate) ds: u16,
    pub(crate) es: u16,
    pub(crate) fs: u16,
    pub(crate) gs: u16,
    /// The i386 TLS descriptors, GDT entries 12..=14.
    pub(crate) tls: [u64; 3],
    /// PKRU, which the FP/SIMD image does not hold for certain.
    pub(crate) pkru: u32,
    /// The thread runs in compatibility mode: `cs` is `__USER32_CS`.
    pub(crate) compat: bool,
    /// A tracer changed them.
    pub(crate) written: bool,
}

#[cfg(target_arch = "x86_64")]
impl Segs {
    /// The running thread's, which trapped through `ctx`.
    fn current(ctx: &dyn TrapContext) -> Self {
        let (tls, sel) = narf_scheduler::stackful::current_user_segments();
        let pkru = if narf_arch::x86_64::pku::enabled() {
            // SAFETY: CPL0 with CR4.PKE set; the PKRU is the thread's own.
            unsafe { narf_arch::x86_64::pku::read() }
        } else {
            0
        };
        Segs {
            tls,
            pkru,
            // SAFETY: CPL0, in the thread's own system call or trap; the user
            // bases are its own.
            fs_base: unsafe { narf_arch::x86_64::user_mode::user_fs_base() },
            // SAFETY: as above, with the kernel GS base live.
            gs_base: unsafe { narf_arch::x86_64::user_mode::user_gs_base() },
            ds: sel.ds,
            es: sel.es,
            fs: sel.fs,
            gs: sel.gs,
            compat: ctx.in_compat_mode(),
            written: false,
        }
    }

    /// Load them into the running thread, which leaves its trap: the
    /// selectors first, then the bases, as `x86_fsgsbase_load` does.
    fn load(self) {
        narf_scheduler::stackful::set_current_user_segments(
            self.tls,
            narf_arch::x86_64::segments::UserSelectors {
                ds: self.ds,
                es: self.es,
                fs: self.fs,
                gs: self.gs,
            },
        );
        // SAFETY: CPL0 in the thread's own trap; the bases were checked to be
        // user addresses when they were written.
        unsafe { narf_scheduler::set_user_fs_base(self.fs_base) };
        narf_scheduler::stackful::set_current_user_fs_base(self.fs_base);
        if let Some(uctx) = crate::user_task::current_user_task() {
            // SAFETY: the running thread's own context; an atomic store.
            unsafe {
                (*uctx)
                    .pending_fs_base
                    .store(self.fs_base, Ordering::Release)
            };
        }
        // SAFETY: CPL0 with the kernel GS base live.
        unsafe { narf_arch::x86_64::user_mode::set_user_gs_base(self.gs_base) };
        narf_scheduler::stackful::set_current_user_gs_base(self.gs_base);
        if narf_arch::x86_64::pku::enabled() {
            narf_scheduler::stackful::set_current_user_pkru(self.pkru);
        }
    }

    /// `x86_fsgsbase_read_task`: the base a selector load gives, which only
    /// a TLS descriptor's is not 0 (NARF has no LDT).
    pub(crate) fn base_of(&self, selector: u16) -> u64 {
        use narf_arch::x86_64::segments::GDT_ENTRY_TLS_MIN;
        let idx = usize::from(selector >> 3);
        if selector & 4 != 0 || !(GDT_ENTRY_TLS_MIN..GDT_ENTRY_TLS_MIN + 3).contains(&idx) {
            return 0;
        }
        let desc = self.tls[idx - GDT_ENTRY_TLS_MIN];
        ((desc >> 16) & 0xff_ffff) | (((desc >> 56) & 0xff) << 24)
    }
}

#[cfg(target_arch = "x86_64")]
pub(crate) mod debugreg;
#[cfg(not(target_arch = "x86_64"))]
pub(crate) mod hwdebug;
pub(crate) mod regset;

/// The thread state of an arm64 trap that its saved state has not:
/// `thread.uw.tp_value` (TPIDR_EL0). The thread reads it when it traps and
/// loads what a tracer wrote when it leaves the trap.
#[cfg(not(target_arch = "x86_64"))]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Segs {
    pub(crate) tp_value: u64,
    /// A tracer changed it.
    pub(crate) written: bool,
}

#[cfg(not(target_arch = "x86_64"))]
impl Segs {
    /// The running thread's.
    fn current(_ctx: &dyn TrapContext) -> Self {
        let tp_value: u64;
        // SAFETY: TPIDR_EL0 is readable at EL1 without side effects; the
        // running thread's own.
        unsafe {
            core::arch::asm!(
                "mrs {v}, tpidr_el0",
                v = out(reg) tp_value,
                options(nomem, nostack, preserves_flags),
            );
        }
        Segs {
            tp_value,
            written: false,
        }
    }

    /// Load it into the running thread, which leaves its trap.
    fn load(self) {
        // SAFETY: TPIDR_EL0 is writable at EL1 and is the user thread
        // pointer only; the running thread's own.
        unsafe { narf_scheduler::set_user_tls_base(self.tp_value) };
        if narf_scheduler::stackful::user_own_stack_enabled() {
            narf_scheduler::stackful::set_current_user_tls_base(self.tp_value);
        }
    }
}

#[derive(Debug, Default)]
pub struct PtraceRegistry {
    /// Tracee thread id -> its state.
    pub tracees: BTreeMap<u64, Tracee>,
    /// Threads let go from a stop by PTRACE_DETACH or their tracer's exit,
    /// with what their tracer wrote that they still have to take: the
    /// registers it set are the thread's, tracer or no (Linux writes them to
    /// `pt_regs`).
    pub released: BTreeMap<u64, Tracee>,
}

/// The registry. Lock order: after `TASKLIST` and the reports of stops and
/// continues that wait for a parent (`PENDING_STOPCONT`), before the stop lock
/// of a process ([`crate::jobctl`]). Nothing is woken or told with it held.
pub static PTRACE_STATE: IrqSafeSpinLock<Option<PtraceRegistry>> = IrqSafeSpinLock::new(None);
/// Exact number of entries in `PtraceRegistry::tracees`. The syscall entry/
/// exit hooks consult this before task-id translation or taking the registry
/// lock, making ptrace-disabled syscall dispatch a single atomic read.
static PTRACE_TRACEES: AtomicUsize = AtomicUsize::new(0);

#[doc(hidden)]
pub(crate) fn __test_tracee_count() -> usize {
    PTRACE_TRACEES.load(Ordering::Acquire)
}

fn pid_to_tid(pid: u64) -> u64 {
    crate::handlers::linux_tid_to_task_raw(pid)
        .or_else(|| crate::handlers::pid_to_task_raw(pid))
        .unwrap_or(pid)
}

/// The thread id `task` goes by in wait and ptrace: the tid of a non-leader,
/// the pid of a leader (never the scheduler TaskId).
pub(crate) fn tid_to_pid(tid: u64) -> u64 {
    crate::handlers::task_to_linux_tid_raw(tid)
        .or_else(|| crate::handlers::task_to_pid_raw(tid))
        .unwrap_or(tid)
}

pub fn ptrace_init() {
    let mut state = PTRACE_STATE.lock();
    *state = Some(PtraceRegistry::default());
    PTRACE_TRACEES.store(0, Ordering::Release);
}

/// Is anybody traced? Without a lock, for paths that all tasks take.
pub(crate) fn any_tracees() -> bool {
    PTRACE_TRACEES.load(Ordering::Acquire) != 0
}

/// Run `f` on the row of tracee `key`.
fn with_row<R>(key: u64, f: impl FnOnce(&mut Tracee) -> R) -> Option<R> {
    if !any_tracees() {
        return None;
    }
    PTRACE_STATE.lock().as_mut()?.tracees.get_mut(&key).map(f)
}

fn row_of(key: u64) -> Option<Tracee> {
    with_row(key, |row| row.clone())
}

fn link(r: &mut PtraceRegistry, key: u64, row: Tracee) {
    r.released.remove(&key);
    if r.tracees.insert(key, row).is_none() {
        PTRACE_TRACEES.fetch_add(1, Ordering::Release);
    }
}

fn unlink(r: &mut PtraceRegistry, key: u64) -> Option<Tracee> {
    let row = r.tracees.remove(&key)?;
    PTRACE_TRACEES.fetch_sub(1, Ordering::Release);
    Some(row)
}

/// Unlink the stopped thread `key` its tracer lets go: it keeps what the
/// tracer wrote for when it leaves the stop.
fn release_from_stop(r: &mut PtraceRegistry, key: u64) -> Option<Tracee> {
    let row = unlink(r, key)?;
    if row.has_writes() {
        r.released.insert(key, row.clone());
    }
    Some(row)
}

/// `PT_SUSPEND_SECCOMP`: the task's tracer suspended its seccomp filters
/// (CRIU checkpointing a sandboxed process). `__secure_computing` returns 0
/// for such a task without running any filter.
pub fn seccomp_suspended(task: u64) -> bool {
    ptrace_options(tid_to_pid(task)) & PTRACE_O_SUSPEND_SECCOMP != 0
}

fn ptrace_options(key: u64) -> u64 {
    with_row(key, |row| row.options).unwrap_or(0)
}

/// The thread `from` of process `pid` execs and goes on as the group leader,
/// under the process's id. Its tracer and trap state go along, and so does its
/// place as a tracer of others. The old leader is gone without a report, as in
/// `de_thread`, whether it was traced or not.
pub(crate) fn exec_transfer(from: u64, pid: u64) {
    if from == pid || !any_tracees() {
        return;
    }
    let mut g = PTRACE_STATE.lock();
    let Some(r) = g.as_mut() else {
        return;
    };
    let _ = unlink(r, pid);
    if let Some(row) = unlink(r, from) {
        link(r, pid, row);
    }
    for row in r.tracees.values_mut().filter(|row| row.tracer == from) {
        row.tracer = pid;
    }
}

/// Retire `pid` as a tracee and as a tracer: its task is gone.
///
/// Thread ids are recycled, so leaving a dead tracee in the registry makes the
/// next owner of that id look traced already and turns PTRACE_TRACEME into
/// EPERM.
pub(crate) fn release_process(pid: u64) {
    if !any_tracees() {
        return;
    }
    if let Some(r) = PTRACE_STATE.lock().as_mut() {
        let _ = unlink(r, pid);
        r.released.remove(&pid);
    }
    detach_all(pid);
}

/// `exit_ptrace`: the thread `task` exits. Its tracees run on without a
/// tracer, or die if it asked for that with PTRACE_O_EXITKILL.
pub(crate) fn exit_ptrace(task: u64) {
    detach_all(tid_to_pid(task));
}

fn detach_all(tracer: u64) {
    let own = |(&key, row): (&u64, &Tracee)| (row.tracer == tracer).then_some(key);
    let keys = narf_lib::sync::snapshot_pre_reserved(
        || PTRACE_STATE.lock(),
        |state| {
            let tracees = state.iter().flat_map(|r| &r.tracees);
            tracees.filter_map(own).count()
        },
        |state, keys| {
            let tracees = state.iter().flat_map(|r| &r.tracees);
            keys.extend(tracees.filter_map(own));
        },
    );
    let mut tracees = Vec::with_capacity(keys.len());
    let mut wakes = Vec::with_capacity(keys.len());
    {
        let mut g = PTRACE_STATE.lock();
        let Some(r) = g.as_mut() else {
            return;
        };
        for key in keys {
            // Another tracer may have it by now.
            if r.tracees.get(&key).is_none_or(|row| row.tracer != tracer) {
                continue;
            }
            let Some(row) = release_from_stop(r, key) else {
                continue;
            };
            let task = pid_to_tid(key);
            wakes.push(jobctl::detach(task, None));
            tracees.push((task, row.options & PTRACE_O_EXITKILL != 0));
        }
    }
    for wake in wakes {
        wake.fire();
    }
    for (task, kill) in tracees {
        // `__ptrace_detach`: `if (unlikely(p->ptrace & PT_EXITKILL))
        // send_sig_info(SIGKILL, SEND_SIG_PRIV, p);`
        if kill {
            let _ = crate::handlers::raise_thread_signal(
                task,
                9,
                crate::handlers::GroupSigInfo::Kernel,
            );
        }
    }
}

/// The tracer of tracee `child_pid` (an outer thread id), by its outer
/// thread id.
pub fn get_task_tracer(child_pid: u64) -> Option<u64> {
    with_row(child_pid, |row| row.tracer)
}

/// The TASK id of the tracer of `task` (a task id), if it is traced —
/// `current->ptrace` plus the tracer.
pub(crate) fn tracer_task_of(task: u64) -> Option<u64> {
    get_task_tracer(tid_to_pid(task)).map(pid_to_tid)
}

/// `task->ptracer_cred` of `task` (a task id), if it is traced.
pub(crate) fn ptracer_cred_of(task: u64) -> Option<CapCred> {
    if !any_tracees() {
        return None;
    }
    with_row(tid_to_pid(task), |row| row.tracer_cred)
}

/// The threads (task ids, by the key the registry has them under) that a
/// thread `is_tracer` accepts traces: Linux's `ptraced` lists of a waiter.
pub(crate) fn tracees_of(is_tracer: impl Fn(u64) -> bool) -> Vec<u64> {
    if !any_tracees() {
        return Vec::new();
    }
    let rows = narf_lib::sync::snapshot_pre_reserved(
        || PTRACE_STATE.lock(),
        |state| state.as_ref().map_or(0, |r| r.tracees.len()),
        |state, rows: &mut Vec<(u64, u64)>| {
            let tracees = state.iter().flat_map(|r| &r.tracees);
            rows.extend(tracees.map(|(&key, row)| (key, row.tracer)));
        },
    );
    rows.into_iter()
        .filter(|&(_, tracer)| is_tracer(pid_to_tid(tracer)))
        .map(|(key, _)| key)
        .collect()
}

/// Wake the tracer of `task` from PTRACE_ATTACH, which waits for a stopped
/// tracee to trap (`JOBCTL_TRAPPING`).
pub(crate) fn wake_tracer_of(task: u64) {
    if let Some(tracer) = tracer_task_of(task) {
        crate::handlers::wake_signal(tracer);
        narf_scheduler::kick_task(tracer);
    }
}

/// Test-only: make `tracer` (a task id) the tracer of `tracee` (a task id),
/// or detach it with `None`, without a live PTRACE_ATTACH. Keeps
/// `PTRACE_TRACEES` exact, as every real attach/detach does.
#[doc(hidden)]
pub fn __test_set_tracer(tracee: u64, tracer: Option<u64>) {
    if tracer.is_some() && crate::task::task_get(tracee).is_none() {
        let pid = crate::handlers::task_to_pid_raw(tracee).unwrap_or(tracee);
        let _ = crate::task::Task::new_registered(tracee, pid);
    }
    let tracer_cred = tracer.map(CapCred::of).unwrap_or_default();
    let wakes = {
        let mut g = PTRACE_STATE.lock();
        let r = g.get_or_insert_with(PtraceRegistry::default);
        let key = tid_to_pid(tracee);
        let _ = unlink(r, key);
        match tracer {
            Some(t) => {
                let row = Tracee {
                    tracer: tid_to_pid(t),
                    tracer_cred,
                    view: RegView::USER,
                    ..Tracee::default()
                };
                link(r, key, row);
                jobctl::attach(tracee, false).1
            }
            None => jobctl::detach(tracee, None),
        }
    };
    wakes.fire();
}

/// Test-only: `tracee` is in a trap, or is not, as `ptrace_check_attach`
/// wants it. A task the registry does not know is made known first.
#[doc(hidden)]
pub fn __test_set_tracee_stopped(tracee: u64, stopped: bool) {
    if crate::task::task_get(tracee).is_none() {
        let pid = crate::handlers::task_to_pid_raw(tracee).unwrap_or(tracee);
        let _ = crate::task::Task::new_registered(tracee, pid);
    }
    if stopped {
        jobctl::__test_update(tracee, 0, jobctl::PTRACED | jobctl::TRACED);
    } else {
        jobctl::__test_update(tracee, jobctl::TRACED | jobctl::LISTENING, 0);
    }
}

/// Test-only: the siginfo of the trap that `tracee` (a task id) is in.
#[doc(hidden)]
pub fn __test_last_siginfo(tracee: u64) -> Option<[u8; 128]> {
    with_row(tid_to_pid(tracee), |row| row.siginfo).flatten()
}

/// Test-only: the tracer of `tracee` (a task id) resumed it with
/// PTRACE_SYSCALL.
#[doc(hidden)]
pub fn __test_trace_syscalls(tracee: u64) -> bool {
    with_row(tid_to_pid(tracee), |row| row.trace_syscalls).unwrap_or(false)
}

/// Is the tracee `child_pid` (an outer thread id) traced?
pub fn is_task_traced(child_pid: u64) -> bool {
    get_task_tracer(child_pid).is_some()
}

/// `current->ptrace` for the thread `task`: without a lock.
#[inline]
pub(crate) fn is_traced(task: u64) -> bool {
    any_tracees() && jobctl::flags(task) & jobctl::PTRACED != 0
}

/// `task_is_traced`: `task` is in a trap.
pub fn is_task_ptrace_stopped(task_id: u64) -> bool {
    jobctl::flags(task_id) & jobctl::TRACED != 0
}

/// `ptrace_check_attach`: the caller's thread traces `pid`, and, unless
/// `ignore_state`, `pid` is in a trap that is held there until
/// [`ptrace_unfreeze`] (`ptrace_freeze_traced`). A tracee that its tracer
/// lets listen is not in such a trap.
fn ptrace_check_attach(pid: u64, caller_pid: u64, ignore_state: bool) -> bool {
    if get_task_tracer(pid) != Some(caller_pid) {
        return false;
    }
    ignore_state || jobctl::freeze(pid_to_tid(pid))
}

/// `ptrace_unfreeze_traced`.
fn ptrace_unfreeze(pid: u64) {
    jobctl::unfreeze(pid_to_tid(pid));
}

/// Does `tracer_task` trace anything a wait for `want` would select?
///
/// `tracer_task` is a scheduler TaskId, which is what the wait path carries;
/// the registry is keyed and valued in the ptrace ABI's pid space, and the two
/// diverge the moment a task forks. Convert here rather than at the call site,
/// so a caller cannot get the space wrong.
///
/// Linux `do_wait` walks `tsk->ptraced` alongside `tsk->children`
/// (kernel/exit.c), which is the list this stands in for.
pub fn is_tracer_of_any(tracer_task: u64, want: i64) -> bool {
    let tracer = tid_to_pid(tracer_task);
    let g = PTRACE_STATE.lock();
    let Some(r) = g.as_ref() else {
        return false;
    };
    if want > 0 {
        r.tracees
            .get(&(want as u64))
            .is_some_and(|row| row.tracer == tracer)
    } else {
        r.tracees.values().any(|row| row.tracer == tracer)
    }
}

// ── Traps ───────────────────────────────────────────────────────────────

/// `si_code`s of SIGCHLD.
pub(crate) const CLD_TRAPPED: i32 = 4;
pub(crate) const CLD_STOPPED: i32 = 5;
const SIGTRAP: u32 = 5;
/// `PTRACE_EVENTMSG_SYSCALL_{ENTRY,EXIT}`: the message of a syscall stop.
const PTRACE_EVENTMSG_SYSCALL_ENTRY: u64 = 1;
const PTRACE_EVENTMSG_SYSCALL_EXIT: u64 = 2;

/// How a trap ended.
#[derive(Copy, Clone, Debug)]
pub(crate) struct Resumed {
    /// It did trap.
    pub(crate) trapped: bool,
    /// It is still in the trap: there is no stack to sleep on, as in the test
    /// harness.
    pub(crate) stays: bool,
    /// `exit_code`: the signal the tracer resumed the thread with, or 0.
    pub(crate) signum: u32,
    /// `last_siginfo` as the tracer left it.
    pub(crate) info: Option<[u8; 128]>,
    /// The registers of the trap, as the tracer left them.
    pub(crate) regs: TrapRegs,
}

/// Is the tracer of `task`, `tracer_task`, in another process than its real
/// parent (`ptrace_reparented`)? Then the parent is told about a group stop
/// on its own.
fn reparented(task: u64, tracer_task: u64) -> bool {
    let pid = crate::handlers::task_to_pid_raw(task).unwrap_or(task);
    crate::handlers::parent_of_get(pid)
        .is_none_or(|parent| !crate::handlers::same_thread_group(parent, tracer_task))
}

/// Keep the registers of the running thread `task` where its tracer reads
/// them.
fn save_user_state(ctx: &dyn TrapContext, task: u64) {
    crate::user_task::with_user_task_ctx(task, |uctx| {
        // SAFETY: the running thread's own context, which nobody else writes
        // while it runs; `state` is a whole `UserState`.
        unsafe { ctx.save_user_state(uctx.state.get() as *mut u8) }
    });
}

/// The registers of a trap the running thread `task` leaves, as its tracer
/// left them: what it wrote of the saved state goes into the frame the thread
/// returns through, and the segment state into the CPU. Returns the trap's
/// view, before and after the tracer.
fn take_trap_regs(ctx: &mut dyn TrapContext, task: u64, key: u64) -> TrapRegs {
    let take = |row: &mut Tracee| {
        let regs = TrapRegs {
            at_stop: row.at_stop,
            view: row.view,
            segs: row.segs,
        };
        let written = core::mem::take(&mut row.written);
        row.segs.written = false;
        let fp = take_trap_fp(row);
        #[cfg(target_arch = "x86_64")]
        let debug = core::mem::take(&mut row.debug);
        #[cfg(not(target_arch = "x86_64"))]
        let debug = (core::mem::take(&mut row.debug_written), row.stepping);
        row.view = RegView::USER;
        row.at_stop = RegView::USER;
        (regs, (written, fp, debug))
    };
    // A thread its tracer let go takes what the tracer wrote all the same.
    let taken = {
        let mut g = PTRACE_STATE.lock();
        g.as_mut().and_then(|r| match r.tracees.get_mut(&key) {
            Some(row) => Some(take(row)),
            None => r.released.remove(&key).map(|mut row| take(&mut row)),
        })
    };
    let Some((regs, (written, fp, debug))) = taken else {
        // `user_disable_single_step` of PTRACE_DETACH: no block stepping.
        #[cfg(target_arch = "x86_64")]
        if crate::user_task::current_user_task().is_some() {
            debugreg::leave(task, debugreg::TrapDebug::default());
        }
        return TrapRegs::default();
    };
    if written {
        crate::user_task::with_user_task_ctx(task, |uctx| {
            // SAFETY: the thread's own context; its tracer let it go, so
            // nothing writes the state any more.
            unsafe { ctx.load_user_state(uctx.state.get() as *const u8) }
        });
    }
    // At the return of a system call, `ax` is what it returns. A call that
    // waits to run again keeps its restart.
    if regs.at_stop.syscall == Some(SyscallStop::Exit) && regs.at_stop.rewound == 0 {
        if let Some(ret) = regs.changed_ret() {
            ctx.set_return(SyscallReturn::ok(ret));
        }
    }
    // Only a thread in user mode has its own: the test harness runs none.
    if regs.segs.written && crate::user_task::current_user_task().is_some() {
        regs.segs.load();
    }
    if let Some(fp) = fp {
        #[cfg(not(target_arch = "x86_64"))]
        let _ = ctx.set_user_fp_state(&fp);
        #[cfg(target_arch = "x86_64")]
        match fp {}
    }
    #[cfg(target_arch = "x86_64")]
    if crate::user_task::current_user_task().is_some() {
        debugreg::leave(task, debug);
    }
    #[cfg(not(target_arch = "x86_64"))]
    if crate::user_task::current_user_task().is_some() {
        hwdebug::leave(task, debug.0, debug.1);
    }
    #[cfg(not(target_arch = "x86_64"))]
    let _ = debug;
    regs
}

/// The FP/SIMD state a tracer wrote in a trap, which goes back into the
/// frame the thread returns through: arm64, where the frame holds it. On
/// x86_64 it is in the task's FPU area, which the tracer wrote in place.
#[cfg(not(target_arch = "x86_64"))]
fn take_trap_fp(
    row: &mut Tracee,
) -> Option<alloc::boxed::Box<[u8; crate::syscall::USER_FP_BYTES]>> {
    let fp = row.fp.take();
    core::mem::take(&mut row.fp_written).then_some(fp).flatten()
}

#[cfg(target_arch = "x86_64")]
fn take_trap_fp(_row: &mut Tracee) -> Option<core::convert::Infallible> {
    None
}

/// The registers of a trap, as it showed them and as its tracer left them.
#[derive(Copy, Clone, Debug, Default)]
pub(crate) struct TrapRegs {
    pub(crate) at_stop: RegView,
    pub(crate) view: RegView,
    pub(crate) segs: Segs,
}

impl TrapRegs {
    /// `ax` (`x0`) where the tracer changed it from what the trap showed.
    pub(crate) fn changed_ret(&self) -> Option<u64> {
        self.view.ret.filter(|_| self.view.ret != self.at_stop.ret)
    }

    /// The system call the thread is to make: `orig_ax`, or the system-call
    /// regset on AArch64, as the tracer left it.
    pub(crate) fn syscall_nr(&self) -> u64 {
        self.view.orig
    }
}

/// `ptrace_stop`: the running thread traps to its tracer, which sees `code`
/// (the stop signal of the wait status), `message` and `info`, and sleeps until
/// it is resumed. `why` is the SIGCHLD code its tracer gets: CLD_TRAPPED, or
/// CLD_STOPPED for a trap that is its part of a group stop. Returns what it was
/// resumed with. Without a tracer, or with SIGKILL pending, it does not trap
/// and returns `code`.
///
/// Runs on the thread's way back to user mode, or in a system call, where it
/// may sleep.
pub(crate) fn ptrace_stop(
    ctx: &mut dyn TrapContext,
    code: u32,
    why: i32,
    message: u64,
    info: Option<[u8; 128]>,
    at: At,
) -> Resumed {
    let task = current_task_id();
    let not_taken = Resumed {
        trapped: false,
        stays: false,
        signum: code,
        info,
        regs: TrapRegs::default(),
    };
    if !is_traced(task) {
        return not_taken;
    }
    let key = tid_to_pid(task);
    // The registers, before the tracer can see the trap and read them.
    save_user_state(ctx, task);
    let view = RegView::of(ctx, at);
    let segs = Segs::current(ctx);
    #[cfg(target_arch = "x86_64")]
    let debug = debugreg::TrapDebug::current();
    // The FP/SIMD state, where the trap frame holds it.
    #[cfg(not(target_arch = "x86_64"))]
    let fp = {
        let mut fp = alloc::boxed::Box::new([0u8; crate::syscall::USER_FP_BYTES]);
        ctx.user_fp_state(&mut fp).then_some(fp)
    };
    let event_stop = code >> 8 == PTRACE_EVENT_STOP;
    let entered = {
        let mut g = PTRACE_STATE.lock();
        let Some(row) = g.as_mut().and_then(|r| r.tracees.get_mut(&key)) else {
            return not_taken;
        };
        let Some((last, wakes)) = jobctl::enter_trap(task, code, why == CLD_STOPPED, event_stop)
        else {
            return not_taken;
        };
        row.siginfo = info;
        row.message = message;
        row.view = view;
        row.at_stop = view;
        row.written = false;
        row.segs = segs;
        #[cfg(not(target_arch = "x86_64"))]
        {
            row.fp = fp;
            row.fp_written = false;
        }
        #[cfg(target_arch = "x86_64")]
        {
            row.debug = debug;
        }
        (row.tracer, last, wakes)
    };
    let (tracer, last, wakes) = entered;
    wakes.fire();
    let tracer_task = pid_to_tid(tracer);
    crate::handlers::notify_cldstop(task, Some(tracer_task), why);
    if last {
        if reparented(task, tracer_task) {
            crate::handlers::notify_cldstop(task, None, CLD_STOPPED);
        } else {
            crate::handlers::record_group_stop(task);
        }
    }
    // A traced thread counts as frozen for its cgroup while it is in the trap, and
    // does not any more once its tracer lets it go (`ptrace_stop`).
    jobctl::enter_frozen(task);
    let slept = crate::user_task::stop_sleep(ctx, jobctl::TRACED);
    jobctl::leave_frozen(task, true);
    if !slept {
        #[cfg(feature = "kernel-test")]
        if let Some(signum) = __test_next_answer() {
            jobctl::resume(task, signum);
            return leave_trap(ctx, task, key);
        }
        // No stack to sleep on, as in the test harness: the trap stays for
        // the caller to look at.
        return Resumed {
            trapped: true,
            stays: true,
            signum: 0,
            info: None,
            regs: TrapRegs::default(),
        };
    }
    leave_trap(ctx, task, key)
}

/// The end of a trap the running thread `task` was let go from: the signal
/// and siginfo its tracer left it, and its registers as the tracer left them.
fn leave_trap(ctx: &mut dyn TrapContext, task: u64, key: u64) -> Resumed {
    let signum = jobctl::leave_trap(task);
    let regs = take_trap_regs(ctx, task, key);
    let info = with_row(key, |row| {
        row.message = 0;
        row.siginfo.take()
    })
    .flatten();
    Resumed {
        trapped: true,
        stays: false,
        signum,
        info,
        regs,
    }
}

/// The signal and the number of traps left of [`__test_answer_traps`].
#[cfg(feature = "kernel-test")]
static TEST_ANSWERS: IrqSafeSpinLock<(u32, usize)> = IrqSafeSpinLock::new((0, 0));

/// Test-only: the next `traps` traps that have no stack to sleep on end at
/// once, as if the tracer resumed the thread with `signum`.
#[cfg(feature = "kernel-test")]
pub(crate) fn __test_answer_traps(signum: u32, traps: usize) {
    *TEST_ANSWERS.lock() = (signum, traps);
}

#[cfg(feature = "kernel-test")]
fn __test_next_answer() -> Option<u32> {
    let mut answers = TEST_ANSWERS.lock();
    let (signum, left) = *answers;
    *answers = (signum, left.checked_sub(1)?);
    Some(signum)
}

/// Test-only: the running thread, whose trap stayed for want of a stack to
/// sleep on, goes on as it would after the sleep once its tracer let it go.
#[doc(hidden)]
pub(crate) fn __test_leave_trap(ctx: &mut dyn TrapContext) -> Resumed {
    let task = current_task_id();
    leave_trap(ctx, task, tid_to_pid(task))
}

/// `ptrace_do_notify` + `ptrace_notify`: a trap that is not for a signal, with
/// the siginfo `si_signo = signr`, `si_code = code` from the thread itself.
fn ptrace_notify(
    ctx: &mut dyn TrapContext,
    signr: u32,
    code: u32,
    why: i32,
    message: u64,
    at: At,
) -> Resumed {
    let task = current_task_id();
    let info = crate::handlers::ptrace_notify_siginfo(task, signr, code);
    ptrace_stop(ctx, code, why, message, Some(info), at)
}

/// `ptrace_event`: the tracer asked to hear of `event`.
fn ptrace_event(ctx: &mut dyn TrapContext, event: u32, message: u64, at: At) -> Resumed {
    let code = SIGTRAP | (event << 8);
    ptrace_notify(ctx, SIGTRAP, code, CLD_TRAPPED, message, at)
}

/// `do_jobctl_trap`: take the trap that the running thread has pending
/// ([`jobctl::TRAP_STOP`] or [`jobctl::TRAP_NOTIFY`]). A thread of PTRACE_SEIZE
/// reports it as PTRACE_EVENT_STOP; the other kind as a stop by the signal of
/// the group stop.
pub(crate) fn jobctl_trap(ctx: &mut dyn TrapContext, at: At) -> TrapEnd {
    let task = current_task_id();
    let Some((signr, seized)) = jobctl::pending_trap(task) else {
        return TrapEnd::NotTrapped;
    };
    let resumed = if seized {
        let code = signr | (PTRACE_EVENT_STOP << 8);
        ptrace_notify(ctx, signr, code, CLD_STOPPED, 0, at)
    } else {
        ptrace_stop(ctx, signr, CLD_STOPPED, 0, None, at)
    };
    match resumed {
        Resumed { stays: true, .. } => TrapEnd::Stays,
        Resumed { trapped: true, .. } => TrapEnd::Resumed,
        _ => TrapEnd::NotTrapped,
    }
}

/// How [`jobctl_trap`] went.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum TrapEnd {
    /// There was no trap to take: it was killed, or is not traced any more.
    NotTrapped,
    /// It trapped and was resumed.
    Resumed,
    /// It is still in the trap ([`Resumed::stays`]).
    Stays,
}

/// What a signal is after its signal-delivery stop.
#[derive(Copy, Clone, Debug)]
pub(crate) enum Delivery {
    /// Deliver this signal with this siginfo.
    Deliver(u32, [u8; 128]),
    /// The tracer cancelled it, or it went back to the pending set.
    Cancelled,
    /// The thread is still in the signal-delivery stop ([`Resumed::stays`]).
    Stays,
}

/// `ptrace_signal`: the traced running thread dequeued `signum` with `info` from
/// the pending set `src`, and its tracer decides what becomes of it. Not for
/// SIGKILL.
pub(crate) fn ptrace_signal(
    ctx: &mut dyn TrapContext,
    signum: u32,
    info: [u8; 128],
    src: u64,
    at: At,
) -> Delivery {
    let task = current_task_id();
    // `JOBCTL_STOP_DEQUEUED`: a tracer may hand a stop signal back.
    jobctl::dequeue_stop(task);
    let resumed = ptrace_stop(ctx, signum, CLD_TRAPPED, 0, Some(info), at);
    if resumed.stays {
        return Delivery::Stays;
    }
    let signr = resumed.signum;
    if signr == 0 {
        return Delivery::Cancelled;
    }
    let mut info = resumed.info.unwrap_or(info);
    if signr as i32 != i32::from_ne_bytes([info[0], info[1], info[2], info[3]]) {
        // Another signal than the one it stopped at: from the tracer.
        info = crate::handlers::ptrace_injected_siginfo(task, signr);
    }
    // A signal that is blocked now waits for its turn, and nothing but the
    // SIGKILL is taken once one is pending.
    if crate::handlers::signal_mask_of(task) & crate::handlers::sig_bit(signr) != 0
        || crate::handlers::task_fatal_signal_pending(task)
    {
        crate::handlers::requeue_signal(task, src, signr, &info);
        return Delivery::Cancelled;
    }
    Delivery::Deliver(signr, info)
}

/// `ptrace_report_syscall`: a system-call stop, after which a signal the
/// tracer resumed with is sent as by the kernel (`send_sig(signr, current, 1)`).
fn report_syscall(ctx: &mut dyn TrapContext, key: u64, message: u64, at: At) -> Resumed {
    let sysgood = ptrace_options(key) & PTRACE_O_TRACESYSGOOD != 0;
    let code = SIGTRAP | if sysgood { 0x80 } else { 0 };
    let resumed = ptrace_notify(ctx, SIGTRAP, code, CLD_TRAPPED, message, at);
    let signr = resumed.signum;
    if resumed.trapped && !resumed.stays && signr != 0 {
        let _ = crate::handlers::raise_thread_signal(
            current_task_id(),
            signr,
            crate::handlers::GroupSigInfo::Kernel,
        );
    }
    resumed
}

/// What the entry of a system call comes to once its tracer has seen it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Entry {
    /// Make system call `nr` (`orig_ax`, which the tracer may have changed),
    /// with the arguments the context holds now.
    Run(u64),
    /// Make none (`syscall_trace_enter` returned -1): what the call returns
    /// is in the context already, as the tracer left it.
    Skip,
}

/// `syscall_trace_enter`, its ptrace half: the running thread enters system
/// call `nr`. `reissued` says that the call parked and runs again, which is
/// not a new call. A thread stopped at the entry makes the call its tracer
/// left in `orig_ax` (on AArch64 the system-call regset), none if that is -1
/// or SIGKILL came during the stop.
#[inline]
pub fn syscall_entry(ctx: &mut dyn TrapContext, nr: u64, reissued: bool) -> Entry {
    if !any_tracees() {
        return Entry::Run(nr);
    }
    syscall_entry_traced(ctx, nr, reissued)
}

#[inline(never)]
fn syscall_entry_traced(ctx: &mut dyn TrapContext, nr: u64, reissued: bool) -> Entry {
    let task = current_task_id();
    if !is_traced(task) {
        return Entry::Run(nr);
    }
    let key = tid_to_pid(task);
    // A call that parked and runs again is the one its entry stop let run,
    // and has no second entry: Linux sleeps in it.
    // `work` as `syscall_trace_enter` reads it, before the stop.
    let report = with_row(key, |row| match row.in_syscall {
        Some(entered) if reissued => (false, false, entered),
        _ => {
            row.in_syscall = Some(nr);
            (row.trace_syscalls || row.sysemu, row.sysemu, nr)
        }
    });
    let (nr, emu) = match report {
        Some((true, emu, nr)) => (nr, emu),
        Some((false, _, nr)) => return Entry::Run(nr),
        None => return Entry::Run(nr),
    };
    let resumed = report_syscall(ctx, key, PTRACE_EVENTMSG_SYSCALL_ENTRY, At::Entry(nr));
    entry_after_stop(ctx, task, key, nr, emu, &resumed)
}

/// The rest of `syscall_trace_enter` once the entry stop of `nr` is over.
fn entry_after_stop(
    ctx: &mut dyn TrapContext,
    task: u64,
    key: u64,
    nr: u64,
    emu: bool,
    resumed: &Resumed,
) -> Entry {
    let left = resumed.trapped && !resumed.stays;
    let nr = if left { resumed.regs.syscall_nr() } else { nr };
    let _ = with_row(key, |row| row.in_syscall = Some(nr));
    // PTRACE_SYSEMU: the call is the tracer's to emulate.
    if crate::handlers::task_fatal_signal_pending(task) || nr == u64::MAX || emu {
        // `ax` as the stop showed it or the tracer left it: -ENOSYS unless
        // it wrote another. AArch64 returns x0 as it is.
        if let Some(ret) = resumed.regs.view.ret.filter(|_| left) {
            ctx.set_return(SyscallReturn::ok(ret));
        } else if !left || IN_CALL_RET.is_some() {
            ctx.set_return(SyscallReturn::not_implemented());
        }
        return Entry::Skip;
    }
    Entry::Run(nr)
}

/// Test-only: the debug state the stop of tracee `pid` holds.
#[cfg(target_arch = "x86_64")]
#[doc(hidden)]
pub(crate) fn __test_trap_debug(pid: u64) -> Option<debugreg::TrapDebug> {
    with_row(pid, |row| row.debug)
}

/// Test-only: whether tracee `pid` has stepping or breakpoints of its
/// tracer's to take when it leaves its stop, and whether it steps.
#[cfg(not(target_arch = "x86_64"))]
#[doc(hidden)]
pub(crate) fn __test_trap_debug(pid: u64) -> Option<(bool, bool)> {
    with_row(pid, |row| (row.debug_written, row.stepping))
}

/// Test-only: the running thread, whose entry stop of `nr` stayed for want of
/// a stack to sleep on, goes on with its system call as it would after the
/// sleep once its tracer let it go.
#[doc(hidden)]
pub(crate) fn __test_entry_after_trap(ctx: &mut dyn TrapContext, nr: u64) -> Entry {
    let task = current_task_id();
    let key = tid_to_pid(task);
    let emu = with_row(key, |row| row.sysemu).unwrap_or(false);
    let resumed = leave_trap(ctx, task, key);
    entry_after_stop(ctx, task, key, nr, emu, &resumed)
}

/// `syscall_exit_work`, its ptrace half: system call `_nr` of the running
/// thread returns, or with `restart`, of that kind, waits to be run again. The
/// stop shows the call as its entry left it (`orig_ax`, which a tracer may have
/// changed there). What the call returns is what the tracer left in `ax`
/// (`x0`).
#[inline]
pub fn syscall_exit(ctx: &mut dyn TrapContext, _nr: u64, restart: Option<u32>) {
    if !any_tracees() {
        return;
    }
    syscall_exit_traced(ctx, restart);
}

#[inline(never)]
fn syscall_exit_traced(ctx: &mut dyn TrapContext, restart: Option<u32>) {
    let task = current_task_id();
    if !is_traced(task) {
        return;
    }
    let key = tid_to_pid(task);
    // The call as its entry left it: the tracer may have changed it there.
    // `report_single_step`: a call that a step went over reports its exit as
    // the step's trap instead (x86_64 not under PTRACE_SYSEMU, whose step
    // traps after the next instruction).
    let report = with_row(key, |row| {
        let entered = row.in_syscall.take()?;
        let step = row.stepping && (cfg!(not(target_arch = "x86_64")) || !row.sysemu);
        Some((entered, step, row.trace_syscalls))
    });
    let Some(Some((nr, step, trace))) = report else {
        return;
    };
    if step {
        user_single_step_report(ctx, task);
        return;
    }
    if !trace {
        return;
    }
    let at = match restart {
        Some(kind) => At::RestartExit(nr, kind),
        None => At::Returned(nr),
    };
    let _ = report_syscall(ctx, key, PTRACE_EVENTMSG_SYSCALL_EXIT, at);
}

/// `user_single_step_report`: the trap of a step over a system call, which the
/// hardware does not give as the kernel clears the trap flag on entry. x86_64
/// sends SIGTRAP `TRAP_BRKPT` at the instruction after the call; arm64 the
/// generic SIGTRAP from the kernel (`SI_USER`, pid 0).
fn user_single_step_report(ctx: &dyn TrapContext, task: u64) {
    #[cfg(target_arch = "x86_64")]
    crate::handlers::force_sigtrap(task, TRAP_BRKPT, 0, ctx.rip());
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = ctx;
        crate::handlers::force_sigtrap(task, 0, 0, 0);
    }
}

/// `si_code` of a breakpoint's SIGTRAP.
#[cfg(target_arch = "x86_64")]
const TRAP_BRKPT: i32 = 1;

/// Report a successful `execve` to the tracer, in the order Linux reports it.
///
/// There are TWO reports here, not one, and which comes first depends on
/// `PTRACE_O_TRACEEXEC`. Measured on Linux 7.3 with a tracer stepping
/// `PTRACE_SYSCALL` across `execve("/bin/true")` (`fedora-ptrace-probe.py`,
/// case `execseq-*`), where `sys:N` is a syscall-stop for syscall N:
///
/// ```text
/// without TRACEEXEC:  sys:59, sys:59, sig:5,  <new image's syscalls>
/// with    TRACEEXEC:  sys:59, ev:4,   sys:59, <new image's syscalls>
/// ```
///
/// `ptrace_event(PTRACE_EVENT_EXEC)` stops inside `begin_new_exec`, while the
/// legacy `send_sig(SIGTRAP, current, 0)` of a tracee that PTRACE_SEIZE did
/// not attach merely queues a signal, which the exit to user mode delivers
/// after the system call's exit stop. NARF's exec does not go back through
/// that exit, so both happen here: the exit stop, then the delivery.
///
/// `old_tid` is the thread id the calling thread had before the exec, the
/// event message of PTRACE_EVENT_EXEC: a tracer that knew the thread under it
/// finds out there that it goes on under the process's id.
pub fn ptrace_report_exec(ctx: &mut dyn TrapContext, old_tid: u64) {
    if !any_tracees() {
        return;
    }
    let task = current_task_id();
    if !is_traced(task) {
        return;
    }
    let key = tid_to_pid(task);
    let Some(tracer) = get_task_tracer(key) else {
        return;
    };
    let nr = u64::from(crate::syscall::Syscall::Execve.raw());
    if ptrace_options(key) & PTRACE_O_TRACEEXEC != 0 {
        let message = crate::handlers::report_pid_to(pid_to_tid(tracer), old_tid);
        let _ = ptrace_event(ctx, PTRACE_EVENT_EXEC, message, At::Exec(nr));
    } else if jobctl::flags(task) & jobctl::SEIZED == 0 {
        crate::handlers::raise_signal_pending(task, SIGTRAP);
    }
    // The exec succeeded: the system call returns 0.
    ctx.set_return(SyscallReturn::ok(0));
    syscall_exit(ctx, nr, None);
    let _ = crate::handlers::default_signal_delivery_after_syscall(ctx, nr as u32);
}

/// `PTRACE_O_TRACESECCOMP` and its event (`PTRACE_EVENT_SECCOMP`).
pub const PTRACE_O_TRACESECCOMP: u64 = 0x80;
pub const PTRACE_EVENT_SECCOMP: u32 = 7;

/// `ptrace_event_enabled(task, PTRACE_EVENT_SECCOMP)`: traced, and the tracer
/// asked for seccomp events. A seccomp `RET_TRACE` with nobody listening is
/// `-ENOSYS`.
pub fn seccomp_event_enabled(task: u64) -> bool {
    ptrace_options(tid_to_pid(task)) & PTRACE_O_TRACESECCOMP != 0
}

/// `ptrace_event(PTRACE_EVENT_SECCOMP, data)` from `__seccomp_filter`'s
/// `RET_TRACE` arm: stop with `SIGTRAP | PTRACE_EVENT_SECCOMP << 8`, the
/// filter's data as the event message. Returns the syscall number to
/// recheck, or `None` when the syscall must be skipped because a fatal
/// signal arrived during the stop.
///
/// A tracer can rewrite the syscall by setting `orig_rax` while the tracee is
/// stopped. The resumed seccomp path rechecks that replacement once, just as
/// Linux's `__seccomp_filter(..., true)` does.
pub fn ptrace_report_seccomp(ctx: &mut dyn TrapContext, nr: u32, data: u64) -> Option<i64> {
    let resumed = ptrace_event(ctx, PTRACE_EVENT_SECCOMP, data, At::Seccomp(u64::from(nr)));
    if crate::handlers::current_task_fatal_signal_pending() {
        return None;
    }
    if !resumed.trapped || resumed.stays {
        return Some(i64::from(nr));
    }
    // `syscall_get_nr`: `orig_ax`, or the system-call regset on AArch64.
    let new_nr = resumed.regs.syscall_nr() as i64;
    if new_nr < 0 {
        // Skipped: it returns what the tracer left in `ax`.
        if let Some(ret) = resumed.regs.view.ret {
            ctx.set_return(SyscallReturn::ok(ret));
        }
    }
    Some(new_nr)
}

/// What `kernel_clone` decided for a new child of a traced task.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CloneTrace {
    /// `PTRACE_EVENT_{FORK,VFORK,CLONE}` to report to the tracer, or 0.
    event: u32,
}

impl CloneTrace {
    pub const NONE: CloneTrace = CloneTrace { event: 0 };
}

/// `kernel_clone` + `copy_process` + `ptrace_init_task`, run BEFORE the child
/// can execute: pick the event a traced parent reports, and auto-attach the
/// child to the parent's tracer when that event is enabled (or the caller
/// passed CLONE_PTRACE).
///
/// ```text
/// if (!(clone_flags & CLONE_UNTRACED)) {
///         if (clone_flags & CLONE_VFORK)          trace = PTRACE_EVENT_VFORK;
///         else if (args->exit_signal != SIGCHLD)  trace = PTRACE_EVENT_CLONE;
///         else                                    trace = PTRACE_EVENT_FORK;
///         if (likely(!ptrace_event_enabled(current, trace)))
///                 trace = 0;
/// }
/// ...
/// ptrace_init_task(p, (clone_flags & CLONE_PTRACE) || trace);
/// ```
///
/// An attached child shares its parent's tracer, options and kind of
/// attachment. A child of PTRACE_SEIZE traps with PTRACE_EVENT_STOP before
/// its first instruction; the other kind gets a SIGSTOP pending, without a
/// siginfo, and stops for it there.
pub fn attach_new_child(
    parent_task: u64,
    child_task: u64,
    clone_flags: u64,
    exit_signal: u64,
) -> CloneTrace {
    if !any_tracees() || !is_traced(parent_task) {
        return CloneTrace::NONE;
    }
    let Some(parent) = row_of(tid_to_pid(parent_task)) else {
        return CloneTrace::NONE;
    };
    let mut event = 0;
    if clone_flags & CLONE_UNTRACED == 0 {
        let (ev, opt) = if clone_flags & CLONE_VFORK != 0 {
            (PTRACE_EVENT_VFORK, PTRACE_O_TRACEVFORK)
        } else if exit_signal != SIGCHLD {
            (PTRACE_EVENT_CLONE, PTRACE_O_TRACECLONE)
        } else {
            (PTRACE_EVENT_FORK, PTRACE_O_TRACEFORK)
        };
        if parent.options & opt != 0 {
            event = ev;
        }
    }
    if clone_flags & CLONE_PTRACE == 0 && event == 0 {
        return CloneTrace::NONE;
    }
    let seized = jobctl::flags(parent_task) & jobctl::SEIZED != 0;
    {
        let mut g = PTRACE_STATE.lock();
        let Some(r) = g.as_mut() else {
            return CloneTrace::NONE;
        };
        let row = Tracee {
            tracer: parent.tracer,
            tracer_cred: parent.tracer_cred,
            options: parent.options,
            view: RegView::USER,
            ..Tracee::default()
        };
        link(r, tid_to_pid(child_task), row);
        jobctl::attach_new(child_task, seized);
    }
    if !seized {
        // `sigaddset(&child->pending.signal, SIGSTOP)`: no siginfo, which
        // `collect_signal` makes SI_USER from pid 0.
        crate::handlers::add_pending_signal(child_task, SIGSTOP);
    }
    CloneTrace { event }
}

/// `ptrace_event_pid(trace, pid)` after the child is running: stop the
/// parent with `SIGTRAP | event << 8`, the child's pid in the TRACER's pid
/// namespace as the event message. `ret` is the clone syscall's return value,
/// which the parent still returns once the tracer resumes it; `nr` the system
/// call.
pub fn report_clone_event(
    ctx: &mut dyn TrapContext,
    trace: CloneTrace,
    child_task: u64,
    ret: u64,
    nr: u64,
) {
    if trace.event == 0 {
        return;
    }
    report_child_event(ctx, trace.event, child_task, ret, nr);
}

/// `ptrace_event_pid(PTRACE_EVENT_VFORK_DONE, pid)`, after a vfork parent's
/// wait for its child ended, when the tracer asked for it.
pub fn report_vfork_done(ctx: &mut dyn TrapContext, child_task: u64, ret: u64, nr: u64) {
    if ptrace_options(tid_to_pid(current_task_id())) & PTRACE_O_TRACEVFORKDONE == 0 {
        return;
    }
    report_child_event(ctx, PTRACE_EVENT_VFORK_DONE, child_task, ret, nr);
}

fn report_child_event(ctx: &mut dyn TrapContext, event: u32, child_task: u64, ret: u64, nr: u64) {
    let Some(tracer) = tracer_task_of(current_task_id()) else {
        return;
    };
    let message = crate::handlers::report_pid_to(tracer, tid_to_pid(child_task));
    let _ = ptrace_event(ctx, event, message, At::InCall(nr));
    ctx.set_return(SyscallReturn::ok(ret));
}

/// `ptrace_event(PTRACE_EVENT_EXIT, code)` at the top of `do_exit`, before
/// any teardown: a tracee whose tracer set PTRACE_O_TRACEEXIT stops with
/// `SIGTRAP | PTRACE_EVENT_EXIT << 8`, its pending exit status (the wait
/// status it is about to leave) as the event message, while its registers
/// and memory are still there to inspect. Not when SIGKILL is pending:
/// `ptrace_stop` refuses to stop a task with a fatal signal queued.
pub fn ptrace_report_exit(ctx: &mut dyn TrapContext, wstatus: i32) {
    if ptrace_options(tid_to_pid(current_task_id())) & PTRACE_O_TRACEEXIT == 0 {
        return;
    }
    let _ = ptrace_event(ctx, PTRACE_EVENT_EXIT, wstatus as u32 as u64, At::User);
}

// ── Registers ───────────────────────────────────────────────────────────

/// `__USER_CS` and `__USER_DS`, which a 64-bit tracee shows in `cs` and `ss`
/// (gdb tells a 64-bit inferior by its `cs`).
#[cfg(target_arch = "x86_64")]
const USER_CS: u64 = 0x33;
#[cfg(target_arch = "x86_64")]
const USER_DS: u64 = 0x2b;

/// `TASK_SIZE_MAX` with 4-level paging: where user space ends, less a page.
#[cfg(target_arch = "x86_64")]
const TASK_SIZE_MAX: u64 = (1 << 47) - 4096;
/// `__USER32_CS`: a thread in compatibility mode shows it in `cs`.
#[cfg(target_arch = "x86_64")]
const USER32_CS: u64 = 0x23;
/// `X86_EFLAGS_TF`, which PTRACE_SINGLESTEP sets.
#[cfg(target_arch = "x86_64")]
const EFLAGS_TF: u64 = 1 << 8;
/// x86_64 `FLAG_MASK`: the flags a tracer may change (CF PF AF ZF SF TF DF OF
/// RF AC NT).
#[cfg(target_arch = "x86_64")]
const FLAG_MASK: u64 = 0x0005_4DD5;
/// `DBG_SPSR_SS`, which PTRACE_SINGLESTEP sets.
#[cfg(target_arch = "aarch64")]
const SPSR_SS: u64 = 1 << 21;

/// The registers of `pid`'s trap, as `user_regs_struct`, and whether it has
/// one: `getreg` for every word on x86_64, `gpr_get` on AArch64.
fn get_tracee_regs(pid: u64) -> Option<user_regs_struct> {
    let tid = pid_to_tid(pid);
    let (view, _forced_tf) = with_row(pid, |row| (row.view, row.forced_tf))?;
    #[cfg(target_arch = "x86_64")]
    let segs = with_row(pid, |row| row.segs)?;
    crate::user_task::with_user_task_ctx(tid, |uctx| {
        // SAFETY: the tracee is in a trap, so its saved state is stable.
        let state = unsafe { *uctx.state.get() };

        #[cfg(target_arch = "x86_64")]
        {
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
                rax: view.ret.unwrap_or(state.rax),
                rcx: state.rcx,
                rdx: state.rdx,
                rsi: state.rsi,
                rdi: state.rdi,
                orig_rax: view.orig,
                rip: state.rip.wrapping_add(view.rewound),
                cs: if segs.compat { USER32_CS } else { USER_CS },
                // `get_flags`: the TF that PTRACE_SINGLESTEP set is not shown.
                eflags: if _forced_tf {
                    state.rflags & !EFLAGS_TF
                } else {
                    state.rflags
                },
                rsp: state.rsp,
                ss: USER_DS,
                fs_base: segs.fs_base,
                gs_base: segs.gs_base,
                ds: u64::from(segs.ds),
                es: u64::from(segs.es),
                fs: u64::from(segs.fs),
                gs: u64::from(segs.gs),
            }
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            let mut regs = state.x;
            if let Some(ret) = view.ret {
                regs[0] = ret;
            }
            // `ptrace_report_syscall` on arm64: x7 says which end of the
            // system call the stop is at, 0 at the entry and 1 at the exit.
            match view.syscall {
                Some(SyscallStop::Entry) => regs[7] = 0,
                Some(SyscallStop::Exit) => regs[7] = 1,
                _ => {}
            }
            user_regs_struct {
                regs,
                sp: state.sp,
                pc: state.pc.wrapping_add(view.rewound),
                pstate: state.spsr,
            }
        }
    })
}

/// x86_64 `putreg`: check `value` for the word at byte `offset` of
/// `user_regs_struct` and put it in `regs`, a copy of the tracee's. EIO for a
/// selector that is not a user one, a null `cs` or `ss`, or a base past user
/// space; the flags take only what `FLAG_MASK` lets through.
#[cfg(target_arch = "x86_64")]
fn putreg(
    regs: &mut user_regs_struct,
    forced_tf: &mut bool,
    offset: usize,
    value: u64,
) -> Result<(), i64> {
    use core::mem::offset_of;
    let invalid_selector = |v: u64| v as u16 != 0 && (v as u16) & 3 != 3;
    match offset {
        o if o == offset_of!(user_regs_struct, cs) || o == offset_of!(user_regs_struct, ss) => {
            let value = u64::from(value as u16);
            if invalid_selector(value) || value == 0 {
                return Err(EIO);
            }
            let cur = if o == offset_of!(user_regs_struct, cs) {
                regs.cs
            } else {
                regs.ss
            };
            // NARF returns a thread to user mode in the mode it trapped in:
            // a tracer cannot move it to the other one.
            if value != cur {
                return Err(EIO);
            }
        }
        o if o == offset_of!(user_regs_struct, ds)
            || o == offset_of!(user_regs_struct, es)
            || o == offset_of!(user_regs_struct, fs)
            || o == offset_of!(user_regs_struct, gs) =>
        {
            let value = u64::from(value as u16);
            if invalid_selector(value) {
                return Err(EIO);
            }
            let slot = match o {
                o if o == offset_of!(user_regs_struct, ds) => &mut regs.ds,
                o if o == offset_of!(user_regs_struct, es) => &mut regs.es,
                o if o == offset_of!(user_regs_struct, fs) => &mut regs.fs,
                _ => &mut regs.gs,
            };
            *slot = value;
        }
        o if o == offset_of!(user_regs_struct, eflags) => {
            // `set_flags`: a TF the tracer sets is the thread's own from now
            // on; one PTRACE_SINGLESTEP set stays while it steps.
            let mut value = value;
            if value & EFLAGS_TF != 0 {
                *forced_tf = false;
            } else if *forced_tf {
                value |= EFLAGS_TF;
            }
            regs.eflags = (regs.eflags & !FLAG_MASK) | (value & FLAG_MASK);
        }
        o if o == offset_of!(user_regs_struct, fs_base)
            || o == offset_of!(user_regs_struct, gs_base) =>
        {
            if value >= TASK_SIZE_MAX {
                return Err(EIO);
            }
            if o == offset_of!(user_regs_struct, fs_base) {
                regs.fs_base = value;
            } else {
                regs.gs_base = value;
            }
        }
        o => bytes_of_mut(regs)[o..o + 8].copy_from_slice(&value.to_ne_bytes()),
    }
    Ok(())
}

/// Write `words` over the registers of `pid`'s trap from byte `pos` of
/// `user_regs_struct` on: `genregs_set`, one `putreg` per word, which stops at
/// the first that fails and keeps those before it. The rest of the regset is
/// the thread's as it is.
#[cfg(target_arch = "x86_64")]
fn put_tracee_regs(pid: u64, pos: usize, words: &[u64]) -> Result<(), i64> {
    let Some(mut regs) = get_tracee_regs(pid) else {
        return Err(ESRCH);
    };
    let Some(mut forced_tf) = with_row(pid, |row| row.forced_tf) else {
        return Err(ESRCH);
    };
    // `getreg` hid a forced TF; the state keeps it.
    if forced_tf {
        regs.eflags |= EFLAGS_TF;
    }
    let mut result = Ok(());
    for (i, word) in words.iter().enumerate() {
        result = putreg(&mut regs, &mut forced_tf, pos + i * 8, *word);
        if result.is_err() {
            break;
        }
    }
    if !commit_tracee_regs(pid, regs, forced_tf) {
        return Err(ESRCH);
    }
    result
}

/// Make `regs` the registers of `pid`'s trap: the saved state, the parts of
/// the view the state does not hold, and the segment state.
#[cfg(target_arch = "x86_64")]
fn commit_tracee_regs(pid: u64, regs: user_regs_struct, forced_tf: bool) -> bool {
    let tid = pid_to_tid(pid);
    let Some((mut view, mut segs)) = with_row(pid, |row| (row.view, row.segs)) else {
        return false;
    };
    let written = crate::user_task::with_user_task_ctx(tid, |uctx| {
        // SAFETY: the tracee is in a trap, so nothing else writes its state.
        let state = unsafe { &mut *uctx.state.get() };
        state.r15 = regs.r15;
        state.r14 = regs.r14;
        state.r13 = regs.r13;
        state.r12 = regs.r12;
        state.rbp = regs.rbp;
        state.rbx = regs.rbx;
        state.r11 = regs.r11;
        state.r10 = regs.r10;
        state.r9 = regs.r9;
        state.r8 = regs.r8;
        match view.ret {
            Some(_) => view.ret = Some(regs.rax),
            None => state.rax = regs.rax,
        }
        view.orig = regs.orig_rax;
        state.rcx = regs.rcx;
        state.rdx = regs.rdx;
        state.rsi = regs.rsi;
        state.rdi = regs.rdi;
        state.rip = regs.rip.wrapping_sub(view.rewound);
        state.rflags = regs.eflags;
        state.rsp = regs.rsp;
    })
    .is_some();
    if !written {
        return false;
    }
    let new_segs = Segs {
        fs_base: regs.fs_base,
        gs_base: regs.gs_base,
        ds: regs.ds as u16,
        es: regs.es as u16,
        fs: regs.fs as u16,
        gs: regs.gs as u16,
        ..segs
    };
    if new_segs != segs {
        segs = Segs {
            written: true,
            ..new_segs
        };
    }
    with_row(pid, |row| {
        row.view = view;
        row.segs = segs;
        row.forced_tf = forced_tf;
        row.written = true;
    })
    .is_some()
}

/// `gpr_set`: write `bytes` over the registers of `pid`'s trap from byte `pos`
/// of `user_pt_regs` on. EINVAL, and nothing written, for a `pstate` that is
/// not one of EL0 (`valid_native_regs`). A write of `x7` at a system-call stop
/// is lost, as the stop restores it (`report_syscall`).
#[cfg(not(target_arch = "x86_64"))]
fn put_tracee_regs(pid: u64, pos: usize, bytes: &[u8]) -> Result<(), i64> {
    /// `SPSR_EL1_AARCH64_RES0_BITS`.
    const RES0: u64 = 0xFFFF_FFFF_0000_0000 | (0b11 << 26) | (0b11 << 22) | (0xFF << 13) | (1 << 5);
    /// `PSR_MODE_MASK | PSR_MODE32_BIT | PSR_{D,A,I,F}_BIT`.
    const NOT_EL0: u64 = 0xF | 0x10 | 0x3C0;
    let Some(mut regs) = get_tracee_regs(pid) else {
        return Err(ESRCH);
    };
    let Some((mut view, step)) = with_row(pid, |row| (row.view, row.stepping)) else {
        return Err(ESRCH);
    };
    let end = core::cmp::min(pos + bytes.len(), core::mem::size_of::<user_regs_struct>());
    if pos < end {
        bytes_of_mut(&mut regs)[pos..end].copy_from_slice(&bytes[..end - pos]);
    }
    // `user_regs_reset_single_step`: SS follows PTRACE_SINGLESTEP.
    if step {
        regs.pstate |= SPSR_SS;
    } else {
        regs.pstate &= !SPSR_SS;
    }
    regs.pstate &= !RES0;
    if regs.pstate & NOT_EL0 != 0 {
        return Err(EINVAL);
    }
    let tid = pid_to_tid(pid);
    let written = crate::user_task::with_user_task_ctx(tid, |uctx| {
        // SAFETY: the tracee is in a trap, so nothing else writes its state.
        let state = unsafe { &mut *uctx.state.get() };
        let mut x = regs.regs;
        if matches!(view.syscall, Some(SyscallStop::Entry | SyscallStop::Exit)) {
            x[7] = state.x[7];
        }
        if view.ret.is_some() {
            view.ret = Some(x[0]);
            x[0] = state.x[0];
        }
        state.x = x;
        state.sp = regs.sp;
        state.pc = regs.pc.wrapping_sub(view.rewound);
        state.spsr = regs.pstate;
    })
    .is_some();
    if !written {
        return Err(ESRCH);
    }
    with_row(pid, |row| {
        row.view = view;
        row.written = true;
    });
    Ok(())
}

/// `ptrace_resume` of PTRACE_CONT, PTRACE_SYSCALL, PTRACE_SYSEMU and the
/// stepping requests.
fn ptrace_resume(pid: u64, task: u64, request: u64, data: u64) -> SyscallReturn {
    // `valid_signal(data)` first, so a bad signal leaves the tracee in its
    // trap.
    if data > 64 {
        return errno_ret(EIO);
    }
    #[cfg(target_arch = "x86_64")]
    let block = request == PTRACE_SINGLEBLOCK;
    #[cfg(not(target_arch = "x86_64"))]
    let block = false;
    let _ = with_row(pid, |row| {
        row.trace_syscalls = request == PTRACE_SYSCALL;
        row.sysemu = matches!(request, PTRACE_SYSEMU | PTRACE_SYSEMU_SINGLESTEP);
        // `user_enable_block_step`: TF traps on the next branch
        // (`DEBUGCTL.BTF`); every other request ends block stepping.
        #[cfg(target_arch = "x86_64")]
        {
            row.debug.blockstep = block;
        }
    });
    set_tracee_singlestep(
        pid,
        block || matches!(request, PTRACE_SINGLESTEP | PTRACE_SYSEMU_SINGLESTEP),
    );
    jobctl::resume(task, data as u32);
    ok(0)
}

/// `user_enable_single_step` / `user_disable_single_step`: the trap flag
/// (`TF`, `PSTATE.SS`) in the saved state. On x86_64 a TF the thread had set
/// itself stays when the stepping ends (`TIF_FORCED_TF`).
fn set_tracee_singlestep(pid: u64, on: bool) {
    let Some(forced) = with_row(pid, |row| row.forced_tf) else {
        return;
    };
    let mut forced_now = forced;
    let changed = crate::user_task::with_user_task_ctx(pid_to_tid(pid), |uctx| {
        // SAFETY: the tracee is in a trap, so nothing else writes its state.
        let state = unsafe { &mut *uctx.state.get() };
        #[cfg(target_arch = "x86_64")]
        let (flags, step) = (&mut state.rflags, EFLAGS_TF);
        #[cfg(not(target_arch = "x86_64"))]
        let (flags, step) = (&mut state.spsr, SPSR_SS);
        let before = *flags;
        if on {
            if cfg!(target_arch = "x86_64") && *flags & step == 0 {
                forced_now = true;
            }
            *flags |= step;
        } else if !cfg!(target_arch = "x86_64") || forced {
            forced_now = false;
            *flags &= !step;
        }
        before != *flags
    })
    .unwrap_or(false);
    with_row(pid, |row| {
        // `TIF_SINGLESTEP`, which on arm64 also arms `MDSCR_EL1.SS` while
        // the thread runs.
        #[cfg(not(target_arch = "x86_64"))]
        {
            row.debug_written |= row.stepping != on;
        }
        row.stepping = on;
        row.forced_tf = forced_now;
        row.written |= changed;
    });
}

fn bytes_of<T>(val: &T) -> &[u8] {
    // SAFETY: val is a valid reference; reinterpret its bytes read-only.
    unsafe { core::slice::from_raw_parts(val as *const T as *const u8, core::mem::size_of::<T>()) }
}

fn bytes_of_mut<T>(val: &mut T) -> &mut [u8] {
    // SAFETY: val is a valid mutable reference; reinterpret its bytes.
    unsafe { core::slice::from_raw_parts_mut(val as *mut T as *mut u8, core::mem::size_of::<T>()) }
}

fn ok(value: u64) -> SyscallReturn {
    SyscallReturn::ok(value)
}

/// Did the request fail? Its value is then `-errno`.
fn failed(ret: &SyscallReturn) -> bool {
    (-4095..0).contains(&(ret.user_rax() as i64))
}

/// `put_user` of one word to the tracer.
fn put_word(addr: u64, word: u64) -> SyscallReturn {
    // SAFETY: `addr` is the tracer's user pointer; copy_to_user
    // range-checks it and contains a fault.
    match unsafe { copy_to_user(addr, &word.to_ne_bytes()) } {
        Ok(_) => ok(0),
        Err(_) => errno_ret(EFAULT),
    }
}

// ── Requests ────────────────────────────────────────────────────────────

pub fn sys_ptrace(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    let request = args.arg0;
    // A `pid_t` in the CALLER's pid namespace.
    let user_pid = args.arg1 as i32;
    let addr = args.arg2;
    let data = args.arg3;
    let caller = current_task_id();

    if request == PTRACE_TRACEME {
        finish_attach(ctx, ptrace_traceme(caller));
        return;
    }
    // `find_get_task_by_vpid`: any thread, a non-leader's tid included, in
    // the caller's pid namespace — never a raw scheduler TaskId. A pid not
    // there is ESRCH before anything else.
    let Some(task) = crate::handlers::find_task_by_vpid(caller, user_pid) else {
        ctx.set_return(errno_ret(ESRCH));
        return;
    };
    if matches!(request, PTRACE_ATTACH | PTRACE_SEIZE) {
        finish_attach(ctx, ptrace_attach(caller, task, request, addr, data));
        return;
    }
    let pid = tid_to_pid(task);
    // `ptrace_check_attach()` runs before request-specific validation. It is
    // also what makes page-in of a sparse tracee VMA safe: only a tracee in a
    // trap can have its inactive page tables changed by the tracer.
    if !ptrace_check_attach(
        pid,
        tid_to_pid(caller),
        matches!(request, PTRACE_KILL | PTRACE_INTERRUPT),
    ) {
        ctx.set_return(errno_ret(ESRCH));
        return;
    }
    let ret = ptrace_request(caller, task, pid, request, addr, data);
    if failed(&ret) || request != PTRACE_DETACH {
        ptrace_unfreeze(pid);
    }
    ctx.set_return(ret);
}

/// The end of a request that waited for the [`CredGuard`] of the tracee: a
/// signal in the meantime is ERESTARTNOINTR.
fn finish_attach(ctx: &mut dyn TrapContext, result: Result<SyscallReturn, Interrupted>) {
    match result {
        Ok(ret) => ctx.set_return(ret),
        Err(Interrupted) => crate::handlers::restart_interrupted_syscall(
            ctx,
            crate::user_task::SYSCALL_RESTART_NOINTR,
        ),
    }
}

/// `ptrace_traceme`: the caller's real parent traces it from now on. Nothing
/// happens if it has none or that one exits, as when it has passed
/// `exit_ptrace` on Linux.
fn ptrace_traceme(caller: u64) -> Result<SyscallReturn, Interrupted> {
    // Another thread may be in an exec, which ends this one if it succeeds.
    let _guard = CredGuard::lock_interruptible(caller)?;
    let process = crate::handlers::task_to_pid_raw(caller).unwrap_or(caller);
    let parent = crate::handlers::parent_of_get(process);
    // `security_ptrace_traceme`, which comes before the check for a parent that
    // is on its way out.
    let refused = |parent| {
        !crate::handlers::may_be_traced_by(caller, parent)
            || !crate::landlock::may_trace(parent, caller)
    };
    if parent.is_some_and(refused) {
        return Ok(errno_ret(EPERM));
    }
    let tracer_cred = CapCred::of(caller);
    let wakes = {
        let mut g = PTRACE_STATE.lock();
        let Some(r) = g.as_mut() else {
            return Ok(errno_ret(ENOSYS));
        };
        let key = tid_to_pid(caller);
        // One tracer per thread.
        if r.tracees.contains_key(&key) {
            return Ok(errno_ret(EPERM));
        }
        let Some(parent) = parent.filter(|&p| !crate::handlers::task_is_exiting(p)) else {
            return Ok(ok(0));
        };
        let row = Tracee {
            tracer: tid_to_pid(parent),
            tracer_cred,
            view: RegView::USER,
            ..Tracee::default()
        };
        link(r, key, row);
        jobctl::attach(caller, false).1
    };
    wakes.fire();
    Ok(ok(0))
}

/// `check_ptrace_options`, for PTRACE_SETOPTIONS and PTRACE_SEIZE.
fn check_ptrace_options(caller: u64, data: u64) -> Result<(), i64> {
    if data & !PTRACE_O_MASK != 0 {
        return Err(EINVAL);
    }
    if data & PTRACE_O_SUSPEND_SECCOMP != 0 {
        // CAP_SYS_ADMIN, and a tracer that is neither under seccomp itself
        // nor suspended from it by its own tracer: otherwise a sandboxed task
        // could lift its children's filters.
        const CAP_SYS_ADMIN: u32 = 21;
        if !crate::handlers::capable(CAP_SYS_ADMIN)
            || crate::seccomp::mode_of(caller) != 0
            || seccomp_suspended(caller)
        {
            return Err(EPERM);
        }
    }
    Ok(())
}

/// `ptrace_attach`, for PTRACE_ATTACH and PTRACE_SEIZE.
fn ptrace_attach(
    caller: u64,
    task: u64,
    request: u64,
    addr: u64,
    flags: u64,
) -> Result<SyscallReturn, Interrupted> {
    let seize = request == PTRACE_SEIZE;
    let mut options = 0;
    if seize {
        if addr != 0 {
            return Ok(errno_ret(EIO));
        }
        // Not EINVAL as for PTRACE_SETOPTIONS: the two have always differed.
        if flags & !PTRACE_O_MASK != 0 {
            return Ok(errno_ret(EIO));
        }
        if let Err(e) = check_ptrace_options(caller, flags) {
            return Ok(errno_ret(e));
        }
        options = flags;
    }
    // `PF_KTHREAD`: a task without a user context.
    if crate::user_task::with_user_task_ctx(task, |_| ()).is_none() {
        return Ok(errno_ret(EPERM));
    }
    // Attaching to yourself is EPERM, not EINVAL; and a thread may not trace
    // its own leader or a sibling either.
    if crate::handlers::same_thread_group(task, caller) {
        return Ok(errno_ret(EPERM));
    }
    // "Protect exec's credential calculation against our interference": an exec
    // that asked who traces the thread gets no other tracer until the
    // credential it worked out is the one that the check below looks at.
    let guard = CredGuard::lock_interruptible(task)?;
    // `__ptrace_may_access(task, PTRACE_MODE_ATTACH_REALCREDS)`: without it any
    // task could attach to any other and PTRACE_POKEDATA into it.
    if !crate::handlers::ptrace_may_access(caller, task) {
        return Ok(errno_ret(EPERM));
    }
    let key = tid_to_pid(task);
    let tracer_cred = CapCred::of(caller);
    let (trapping, wakes) = {
        let mut g = PTRACE_STATE.lock();
        let Some(r) = g.as_mut() else {
            return Ok(errno_ret(ENOSYS));
        };
        // `exit_state`, and one tracer per thread.
        if crate::handlers::task_is_exiting(task) || r.tracees.contains_key(&key) {
            return Ok(errno_ret(EPERM));
        }
        let row = Tracee {
            tracer: tid_to_pid(caller),
            tracer_cred,
            options,
            view: RegView::USER,
            ..Tracee::default()
        };
        link(r, key, row);
        jobctl::attach(task, seize)
    };
    wakes.fire();
    // `ptrace_set_stopped`: PTRACE_SEIZE does not stop the tracee.
    if !seize {
        let _ = crate::handlers::raise_thread_signal(
            task,
            SIGSTOP,
            crate::handlers::GroupSigInfo::Kernel,
        );
    }
    drop(guard);
    // A tracee that was stopped traps now; the tracer's wait that follows
    // must find it in the trap, so it waits until it is (killably).
    if trapping {
        wait_trapped(caller, task);
    }
    Ok(ok(0))
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn wait_trapped(caller: u64, task: u64) {
    let _ = crate::user_task::own_stack_wait(
        true,
        || {
            jobctl::flags(task) & jobctl::TRAPPING == 0
                || crate::handlers::task_fatal_signal_pending(caller)
        },
        |waker| crate::handlers::register_signal_waker(caller, waker.clone()),
    );
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn wait_trapped(_caller: u64, _task: u64) {}

fn ptrace_request(
    caller: u64,
    task: u64,
    pid: u64,
    request: u64,
    addr: u64,
    data: u64,
) -> SyscallReturn {
    match request {
        PTRACE_DETACH => {
            // `ptrace_detach(child, unsigned int data)`: only the low 32 bits
            // name the signal the tracee resumes with, and an invalid one
            // leaves it attached.
            let signum = data as u32;
            if signum > 64 {
                return errno_ret(EIO);
            }
            // `ptrace_disable`: `user_disable_single_step`.
            set_tracee_singlestep(pid, false);
            let wakes = {
                let mut g = PTRACE_STATE.lock();
                let Some(r) = g.as_mut() else {
                    return errno_ret(ESRCH);
                };
                let _ = release_from_stop(r, pid);
                jobctl::detach(task, Some(signum))
            };
            wakes.fire();
            crate::handlers::forget_trap_report(caller, pid);
            ok(0)
        }
        PTRACE_PEEKTEXT | PTRACE_PEEKDATA => {
            // `generic_ptrace_peekdata`: the word goes to the TRACER's `*data`
            // and the syscall returns 0. An address the TRACEE has not mapped
            // is EIO (gdb's unwinder keys on it); only the write-back is
            // EFAULT. The bytes come from the tracee's region table through
            // `access_remote`, which sees a PROT_NONE page's data too.
            let mut word = [0u8; core::mem::size_of::<u64>()];
            let copied = crate::handlers::ptrace_access_vm(task, addr, RemoteBuf::Read(&mut word));
            if copied != word.len() {
                return errno_ret(EIO);
            }
            put_word(data, u64::from_ne_bytes(word))
        }
        PTRACE_POKETEXT | PTRACE_POKEDATA => {
            // `generic_ptrace_pokedata`: FOLL_FORCE lets a breakpoint land in
            // read-only text; the write breaks COW in the tracee only. A word
            // crossing into an unwritable page is written up to that page and
            // still reports EIO, as Linux's short copy does.
            let bytes = data.to_ne_bytes();
            let copied = crate::handlers::ptrace_access_vm(task, addr, RemoteBuf::Write(&bytes));
            if copied == bytes.len() {
                ok(0)
            } else {
                errno_ret(EIO)
            }
        }
        #[cfg(target_arch = "x86_64")]
        // `arch_ptrace` on x86_64; arm64 has GETREGSET only.
        #[cfg(target_arch = "x86_64")]
        PTRACE_GETREGS => {
            let Some(regs) = get_tracee_regs(pid) else {
                return errno_ret(ESRCH);
            };
            // SAFETY: data is a user pointer, range-checked by copy_to_user.
            match unsafe { copy_to_user(data, bytes_of(&regs)) } {
                Ok(_) => ok(0),
                Err(_) => errno_ret(EFAULT),
            }
        }
        #[cfg(target_arch = "x86_64")]
        PTRACE_SETREGS => {
            let mut regs = user_regs_struct::default();
            // SAFETY: data is a user pointer, range-checked by copy_from_user.
            if unsafe { copy_from_user(bytes_of_mut(&mut regs), data) }.is_err() {
                return errno_ret(EFAULT);
            }
            let words: Vec<u64> = bytes_of(&regs)
                .chunks_exact(8)
                .map(|w| u64::from_ne_bytes(w.try_into().unwrap_or([0; 8])))
                .collect();
            match put_tracee_regs(pid, 0, &words) {
                Ok(()) => ok(0),
                Err(e) => errno_ret(e),
            }
        }
        #[cfg(target_arch = "x86_64")]
        PTRACE_PEEKUSER => {
            // x86 `arch_ptrace`: an aligned offset into `struct user`: `regs`
            // through `getreg`, and 0 for the rest. The word goes to `*data`.
            if addr % 8 != 0 || addr >= SIZEOF_STRUCT_USER {
                return errno_ret(EIO);
            }
            let word = if (addr as usize) < core::mem::size_of::<user_regs_struct>() {
                let Some(regs) = get_tracee_regs(pid) else {
                    return errno_ret(ESRCH);
                };
                let at = addr as usize;
                u64::from_ne_bytes(bytes_of(&regs)[at..at + 8].try_into().unwrap_or([0; 8]))
            } else if (debugreg::USER_DEBUGREG..debugreg::USER_DEBUGREG + 64).contains(&addr) {
                // `ptrace_get_debugreg`.
                let dr6 = with_row(pid, |row| row.debug.dr6).unwrap_or(0);
                debugreg::peek(pid_to_tid(pid), (addr - debugreg::USER_DEBUGREG) / 8, dr6)
            } else {
                0
            };
            put_word(data, word)
        }
        #[cfg(target_arch = "x86_64")]
        PTRACE_POKEUSER => {
            // `regs` through `putreg`; the rest of `struct user` is EIO.
            if addr % 8 != 0 || addr >= SIZEOF_STRUCT_USER {
                return errno_ret(EIO);
            }
            let result = if (addr as usize) < core::mem::size_of::<user_regs_struct>() {
                put_tracee_regs(pid, addr as usize, &[data])
            } else if (debugreg::USER_DEBUGREG..debugreg::USER_DEBUGREG + 64).contains(&addr) {
                // `ptrace_set_debugreg`: DR6 is the stop's virtual DR6, the
                // others the thread's breakpoints.
                let n = (addr - debugreg::USER_DEBUGREG) / 8;
                let done = if n == 6 {
                    Ok(())
                } else {
                    debugreg::poke(pid_to_tid(pid), n, data)
                };
                // What changed, the thread loads when it leaves the stop.
                with_row(pid, |row| {
                    if n == 6 {
                        row.debug.dr6 = data ^ narf_arch::x86_64::debugreg::DR6_RESERVED;
                    }
                    row.debug.written |= done.is_ok() || n == 7;
                });
                done
            } else {
                Err(EIO)
            };
            match result {
                Ok(()) => ok(0),
                Err(e) => errno_ret(e),
            }
        }
        PTRACE_CONT
        | PTRACE_SINGLESTEP
        | PTRACE_SYSCALL
        | PTRACE_SYSEMU
        | PTRACE_SYSEMU_SINGLESTEP => ptrace_resume(pid, task, request, data),
        #[cfg(target_arch = "x86_64")]
        PTRACE_SINGLEBLOCK => ptrace_resume(pid, task, request, data),
        PTRACE_KILL => {
            // `send_sig_info(SIGKILL, SEND_SIG_NOINFO, child)`, trap or not.
            let _ = crate::handlers::raise_thread_signal(
                task,
                9,
                crate::handlers::GroupSigInfo::Sender(crate::handlers::SI_USER),
            );
            ok(0)
        }
        #[cfg(target_arch = "x86_64")]
        PTRACE_OLDSETOPTIONS => ptrace_setoptions(caller, pid, data),
        PTRACE_SETOPTIONS => ptrace_setoptions(caller, pid, data),
        PTRACE_GETEVENTMSG => put_word(data, with_row(pid, |row| row.message).unwrap_or(0)),
        PTRACE_GETSIGINFO => {
            // `ptrace_getsiginfo`: EINVAL when the trap has no siginfo (a
            // group stop of PTRACE_ATTACH).
            let Some(info) = with_row(pid, |row| row.siginfo).flatten() else {
                return errno_ret(EINVAL);
            };
            // SAFETY: data is the tracer's user pointer, range-checked.
            match unsafe { copy_to_user(data, &info) } {
                Ok(_) => ok(0),
                Err(_) => errno_ret(EFAULT),
            }
        }
        #[cfg(target_arch = "x86_64")]
        PTRACE_GETFPREGS => regset::get_fpregs(pid, data),
        #[cfg(target_arch = "x86_64")]
        PTRACE_SETFPREGS => regset::set_fpregs(pid, data),
        #[cfg(target_arch = "x86_64")]
        PTRACE_GET_THREAD_AREA => regset::get_thread_area(pid, addr, data),
        #[cfg(target_arch = "x86_64")]
        PTRACE_SET_THREAD_AREA => regset::set_thread_area(pid, addr, data),
        #[cfg(target_arch = "x86_64")]
        PTRACE_ARCH_PRCTL => regset::arch_prctl(pid, data, addr),
        #[cfg(not(target_arch = "x86_64"))]
        PTRACE_PEEKMTETAGS | PTRACE_POKEMTETAGS => regset::mte_tags(data),
        PTRACE_GETREGSET => ptrace_getregset(pid, addr, data),
        PTRACE_SETREGSET => ptrace_setregset(pid, addr, data),
        PTRACE_INTERRUPT => {
            // Only for PTRACE_SEIZE. At least one trap follows; one that is
            // already there is not disturbed, unless the tracer listens to it.
            if jobctl::flags(task) & jobctl::SEIZED == 0 {
                return errno_ret(EIO);
            }
            jobctl::interrupt(task);
            ok(0)
        }
        PTRACE_LISTEN => {
            // Only in a PTRACE_EVENT_STOP trap of PTRACE_SEIZE.
            let event_stop = with_row(pid, |row| {
                row.siginfo.is_some_and(|info| {
                    i32::from_ne_bytes([info[8], info[9], info[10], info[11]]) >> 8
                        == PTRACE_EVENT_STOP as i32
                })
            });
            if jobctl::flags(task) & jobctl::SEIZED == 0 || event_stop != Some(true) {
                return errno_ret(EIO);
            }
            jobctl::listen(task);
            ok(0)
        }
        PTRACE_SETSIGINFO => ptrace_setsiginfo(pid, data),
        PTRACE_PEEKSIGINFO => ptrace_peek_siginfo(caller, task, addr, data),
        PTRACE_GETSIGMASK => {
            if addr != SIGSET_SIZE {
                return errno_ret(EINVAL);
            }
            let mask = crate::handlers::ptrace_sigmask(task);
            // SAFETY: data is the tracer's user pointer, range-checked.
            match unsafe { copy_to_user(data, &mask.to_ne_bytes()) } {
                Ok(_) => ok(0),
                Err(_) => errno_ret(EFAULT),
            }
        }
        PTRACE_SETSIGMASK => {
            if addr != SIGSET_SIZE {
                return errno_ret(EINVAL);
            }
            let mut mask = [0u8; SIGSET_SIZE as usize];
            // SAFETY: data is the tracer's user pointer, range-checked.
            if unsafe { copy_from_user(&mut mask, data) }.is_err() {
                return errno_ret(EFAULT);
            }
            crate::handlers::ptrace_set_sigmask(task, u64::from_ne_bytes(mask));
            ok(0)
        }
        PTRACE_GET_SYSCALL_INFO => ptrace_get_syscall_info(pid, addr, data),
        PTRACE_SET_SYSCALL_INFO => ptrace_set_syscall_info(pid, addr, data),
        PTRACE_SECCOMP_GET_FILTER => crate::seccomp::get_filter(caller, task, addr, data),
        PTRACE_SECCOMP_GET_METADATA => crate::seccomp::get_metadata(caller, task, addr, data),
        // NARF has no rseq (`rseq(2)` is ENOSYS, as with CONFIG_RSEQ=n), and
        // such a kernel has no PTRACE_GET_RSEQ_CONFIGURATION either: EIO.
        PTRACE_GET_RSEQ_CONFIGURATION => errno_ret(EIO),
        PTRACE_SET_SYSCALL_USER_DISPATCH_CONFIG => {
            // `struct ptrace_sud_config` is all of `addr` bytes (`EINVAL`).
            if addr != crate::sud::SUD_CONFIG_SIZE || cfg!(not(target_arch = "x86_64")) {
                return errno_ret(EINVAL);
            }
            let mut cfg = [0u64; 4];
            // SAFETY: the tracer's user pointer, range-checked by the copy.
            if unsafe { copy_from_user(bytes_of_mut(&mut cfg), data) }.is_err() {
                return errno_ret(EFAULT);
            }
            match crate::sud::set(task, cfg[0], cfg[1], cfg[2], cfg[3]) {
                Ok(()) => ok(0),
                Err(e) => errno_ret(e),
            }
        }
        PTRACE_GET_SYSCALL_USER_DISPATCH_CONFIG => {
            if addr != crate::sud::SUD_CONFIG_SIZE || cfg!(not(target_arch = "x86_64")) {
                return errno_ret(EINVAL);
            }
            let cfg = crate::sud::config(task);
            // SAFETY: as above.
            if unsafe { copy_to_user(data, bytes_of(&cfg)) }.is_err() {
                return errno_ret(EFAULT);
            }
            ok(0)
        }
        _ => errno_ret(EIO),
    }
}

/// `ptrace_setoptions`: unknown options are EINVAL here, not EIO as for
/// PTRACE_SEIZE.
fn ptrace_setoptions(caller: u64, pid: u64, data: u64) -> SyscallReturn {
    if let Err(e) = check_ptrace_options(caller, data) {
        return errno_ret(e);
    }
    let _ = with_row(pid, |row| row.options = data);
    ok(0)
}

/// `sizeof(sigset_t)` of the kernel ABI, which PTRACE_GETSIGMASK and
/// PTRACE_SETSIGMASK take in `addr`.
const SIGSET_SIZE: u64 = 8;

/// `sizeof(struct kernel_siginfo)`: what the kernel keeps of a siginfo. The
/// rest of the 128 bytes reads back as 0.
const KERNEL_SIGINFO_SIZE: usize = 48;

/// `known_siginfo_layout`: the kernel knows which bytes of a siginfo this
/// signal and code use.
fn known_siginfo_layout(signo: i32, code: i32) -> bool {
    const SI_KERNEL: i32 = 0x80;
    const SI_DETHREAD: i32 = -7;
    const SI_ASYNCNL: i32 = -60;
    // `sig_sicodes`: how many codes SIGILL, SIGFPE, SIGSEGV, SIGBUS, SIGTRAP,
    // SIGCHLD and SIGSYS have. Any other signal has those of SIGPOLL.
    let limit = match signo {
        4 => 11,
        8 => 15,
        11 => 10,
        7 => 5,
        31 => 2,
        _ => 6,
    };
    match code {
        SI_KERNEL => true,
        1.. => code <= limit,
        _ => code >= SI_DETHREAD || code == SI_ASYNCNL,
    }
}

/// `copy_siginfo_from_user` and `ptrace_setsiginfo`: the tracee goes on with
/// this siginfo for the signal of its trap. A code the kernel does not know
/// may not use more than it keeps (`E2BIG`).
fn ptrace_setsiginfo(pid: u64, data: u64) -> SyscallReturn {
    let mut info = [0u8; 128];
    // SAFETY: data is the tracer's user pointer, range-checked.
    if unsafe { copy_from_user(&mut info[..KERNEL_SIGINFO_SIZE], data) }.is_err() {
        return errno_ret(EFAULT);
    }
    let signo = i32::from_ne_bytes([info[0], info[1], info[2], info[3]]);
    let code = i32::from_ne_bytes([info[8], info[9], info[10], info[11]]);
    if !known_siginfo_layout(signo, code) {
        let mut expansion = [0u8; 128 - KERNEL_SIGINFO_SIZE];
        let from = data.wrapping_add(KERNEL_SIGINFO_SIZE as u64);
        // SAFETY: as above.
        if unsafe { copy_from_user(&mut expansion, from) }.is_err() {
            return errno_ret(EFAULT);
        }
        if expansion.iter().any(|&byte| byte != 0) {
            return errno_ret(E2BIG);
        }
    }
    match with_row(pid, |row| row.siginfo.as_mut().map(|last| *last = info)) {
        Some(Some(())) => ok(0),
        _ => errno_ret(EINVAL),
    }
}

/// `ptrace_peek_siginfo`: copy the siginfo of up to `nr` signals queued for the
/// tracee, from the `off`th on and in the order they were queued, without
/// taking them. Returns how many it copied.
fn ptrace_peek_siginfo(caller: u64, task: u64, addr: u64, data: u64) -> SyscallReturn {
    // `struct ptrace_peeksiginfo_args { u64 off; u32 flags; s32 nr; }`.
    let mut args = [0u8; 16];
    // SAFETY: addr is the tracer's user pointer, range-checked.
    if unsafe { copy_from_user(&mut args, addr) }.is_err() {
        return errno_ret(EFAULT);
    }
    let off = u64::from_ne_bytes(args[0..8].try_into().unwrap_or([0; 8]));
    let flags = u32::from_ne_bytes(args[8..12].try_into().unwrap_or([0; 4]));
    let nr = i32::from_ne_bytes(args[12..16].try_into().unwrap_or([0; 4]));
    if flags & !PTRACE_PEEKSIGINFO_SHARED != 0 || nr < 0 {
        return errno_ret(EINVAL);
    }
    let key = if flags & PTRACE_PEEKSIGINFO_SHARED != 0 {
        crate::handlers::shared_pending_key(task)
    } else {
        task
    };
    let mut copied = 0u64;
    while copied < nr as u64 {
        let Some(info) = crate::handlers::peek_queued_siginfo(key, off.saturating_add(copied))
        else {
            break;
        };
        let to = data.wrapping_add(copied * info.len() as u64);
        // SAFETY: as above.
        if unsafe { copy_to_user(to, &info) }.is_err() {
            if copied == 0 {
                return errno_ret(EFAULT);
            }
            break;
        }
        copied += 1;
        if crate::handlers::is_signal_pending(caller) {
            break;
        }
    }
    ok(copied)
}

/// `PTRACE_SYSCALL_INFO_*`: what PTRACE_GET_SYSCALL_INFO describes.
const SYSCALL_INFO_NONE: u8 = 0;
const SYSCALL_INFO_ENTRY: u8 = 1;
const SYSCALL_INFO_EXIT: u8 = 2;
const SYSCALL_INFO_SECCOMP: u8 = 3;

/// `AUDIT_ARCH_I386`: `syscall_get_arch` of a system call by `int 0x80`.
#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH_I386: u32 = 0x4000_0003;

/// `syscall_get_arch`: `AUDIT_ARCH_X86_64` or `AUDIT_ARCH_AARCH64`.
#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xc000_003e;
#[cfg(not(target_arch = "x86_64"))]
const AUDIT_ARCH: u32 = 0xc000_00b7;

/// `ptrace_get_syscall_info`: the system call of the trap, whose siginfo and
/// message tell what kind of trap it is, into the tracer's `struct
/// ptrace_syscall_info` of `user_size` bytes. Returns the size of all of it.
fn ptrace_get_syscall_info(pid: u64, user_size: u64, data: u64) -> SyscallReturn {
    let Some(regs) = get_tracee_regs(pid) else {
        return errno_ret(ESRCH);
    };
    let (op, message, orig) = syscall_info_op(pid);
    // `instruction_pointer`, `user_stack_pointer`, the return value, and
    // `syscall_get_arguments` (arm64 has the first in `orig_x0`, which is `x0`
    // until the call returns).
    // An i386 thread's calls are `int 0x80`'s, with the arguments in ebx,
    // ecx, edx, esi, edi and ebp (`syscall_get_arguments` under TS_COMPAT).
    #[cfg(target_arch = "x86_64")]
    let compat = with_row(pid, |row| row.segs.compat).unwrap_or(false);
    #[cfg(target_arch = "x86_64")]
    let (arch, ip, sp, ret, args) = if compat {
        (
            AUDIT_ARCH_I386,
            regs.rip,
            regs.rsp,
            regs.rax,
            [regs.rbx, regs.rcx, regs.rdx, regs.rsi, regs.rdi, regs.rbp],
        )
    } else {
        (
            AUDIT_ARCH,
            regs.rip,
            regs.rsp,
            regs.rax,
            [regs.rdi, regs.rsi, regs.rdx, regs.r10, regs.r8, regs.r9],
        )
    };
    #[cfg(not(target_arch = "x86_64"))]
    let (arch, ip, sp, ret, args) = (
        AUDIT_ARCH,
        regs.pc,
        regs.sp,
        regs.regs[0],
        [
            regs.regs[0],
            regs.regs[1],
            regs.regs[2],
            regs.regs[3],
            regs.regs[4],
            regs.regs[5],
        ],
    );
    let mut info = [0u8; 88];
    info[0] = op;
    info[4..8].copy_from_slice(&arch.to_ne_bytes());
    info[8..16].copy_from_slice(&ip.to_ne_bytes());
    info[16..24].copy_from_slice(&sp.to_ne_bytes());
    let size = match op {
        SYSCALL_INFO_ENTRY | SYSCALL_INFO_SECCOMP => {
            // `syscall_get_nr` is an int.
            let nr = orig as i32 as i64 as u64;
            info[24..32].copy_from_slice(&nr.to_ne_bytes());
            for (i, arg) in args.iter().enumerate() {
                info[32 + 8 * i..40 + 8 * i].copy_from_slice(&arg.to_ne_bytes());
            }
            if op == SYSCALL_INFO_SECCOMP {
                // `ret_data`: the filter's data, the event message.
                info[80..84].copy_from_slice(&(message as u32).to_ne_bytes());
                84
            } else {
                80
            }
        }
        SYSCALL_INFO_EXIT => {
            // `syscall_get_error`: a value in the errno range is an error.
            info[24..32].copy_from_slice(&ret.to_ne_bytes());
            info[32] = u8::from(ret >= (-4095i64) as u64);
            33
        }
        _ => 24,
    };
    let write = size.min(usize::try_from(user_size).unwrap_or(usize::MAX));
    // SAFETY: data is the tracer's user pointer, range-checked.
    if write != 0 && unsafe { copy_to_user(data, &info[..write]) }.is_err() {
        return errno_ret(EFAULT);
    }
    ok(size as u64)
}

/// `ptrace_get_syscall_info_op`: which system-call stop the trap of `pid` is,
/// told by its siginfo and message; with the message and the call's number.
fn syscall_info_op(pid: u64) -> (u8, u64, u64) {
    let (code, message, orig) = with_row(pid, |row| {
        let code = row.siginfo.map_or(0, |info| {
            i32::from_ne_bytes([info[8], info[9], info[10], info[11]])
        });
        (code, row.message, row.view.orig)
    })
    .unwrap_or((0, 0, u64::MAX));
    let op = if code == (SIGTRAP | 0x80) as i32 {
        match message {
            PTRACE_EVENTMSG_SYSCALL_ENTRY => SYSCALL_INFO_ENTRY,
            PTRACE_EVENTMSG_SYSCALL_EXIT => SYSCALL_INFO_EXIT,
            _ => SYSCALL_INFO_NONE,
        }
    } else if code == (SIGTRAP | (PTRACE_EVENT_SECCOMP << 8)) as i32 {
        SYSCALL_INFO_SECCOMP
    } else {
        SYSCALL_INFO_NONE
    };
    (op, message, orig)
}

/// `ptrace_set_syscall_info`: the tracer changes the system call of a syscall
/// or seccomp stop from its `struct ptrace_syscall_info` of `user_size` bytes
/// at `data`, of the same op (`EINVAL`), with `flags` and `reserved` 0. At an
/// entry or seccomp stop the number, a sign-extended int (`ERANGE`), and
/// unless it is -1 the arguments; at an exit stop the return value.
fn ptrace_set_syscall_info(pid: u64, user_size: u64, data: u64) -> SyscallReturn {
    if user_size < 88 {
        return errno_ret(EINVAL);
    }
    let mut info = [0u8; 88];
    // SAFETY: the tracer's user pointer, range-checked by the copy.
    if unsafe { copy_from_user(&mut info, data) }.is_err() {
        return errno_ret(EFAULT);
    }
    let quad = |at: usize| {
        let mut b = [0u8; 8];
        b.copy_from_slice(&info[at..at + 8]);
        u64::from_ne_bytes(b)
    };
    if info[1] != 0 || info[2] != 0 || info[3] != 0 {
        return errno_ret(EINVAL);
    }
    let (op, _, _) = syscall_info_op(pid);
    if op != info[0] {
        return errno_ret(EINVAL);
    }
    let Some(mut regs) = get_tracee_regs(pid) else {
        return errno_ret(ESRCH);
    };
    match op {
        SYSCALL_INFO_ENTRY | SYSCALL_INFO_SECCOMP => {
            let nr = quad(24);
            if nr as i32 as i64 as u64 != nr {
                return errno_ret(ERANGE);
            }
            let args = [quad(32), quad(40), quad(48), quad(56), quad(64), quad(72)];
            #[cfg(target_arch = "x86_64")]
            {
                regs.orig_rax = nr;
                if nr != u64::MAX {
                    let compat = with_row(pid, |row| row.segs.compat).unwrap_or(false);
                    let slots = if compat {
                        [
                            &mut regs.rbx,
                            &mut regs.rcx,
                            &mut regs.rdx,
                            &mut regs.rsi,
                            &mut regs.rdi,
                            &mut regs.rbp,
                        ]
                    } else {
                        [
                            &mut regs.rdi,
                            &mut regs.rsi,
                            &mut regs.rdx,
                            &mut regs.r10,
                            &mut regs.r8,
                            &mut regs.r9,
                        ]
                    };
                    for (slot, arg) in slots.into_iter().zip(args) {
                        *slot = arg;
                    }
                }
            }
            #[cfg(not(target_arch = "x86_64"))]
            {
                // `syscall_set_nr` is `syscallno`, which the registers do not
                // hold.
                let _ = with_row(pid, |row| row.view.orig = nr);
                if nr != u64::MAX {
                    regs.regs[..6].copy_from_slice(&args);
                }
            }
        }
        SYSCALL_INFO_EXIT => {
            // `syscall_set_return_value`: the error or the value, both `ax`.
            #[cfg(target_arch = "x86_64")]
            {
                regs.rax = quad(24);
            }
            #[cfg(not(target_arch = "x86_64"))]
            {
                regs.regs[0] = quad(24);
            }
        }
        _ => return errno_ret(EINVAL),
    }
    if set_tracee_regs(pid, &regs) {
        ok(0)
    } else {
        errno_ret(ESRCH)
    }
}

/// Write back the whole `user_regs_struct` of `pid`, as read with
/// [`get_tracee_regs`] and changed.
fn set_tracee_regs(pid: u64, regs: &user_regs_struct) -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        let mut words = [0u64; 27];
        for (word, bytes) in words.iter_mut().zip(bytes_of(regs).chunks_exact(8)) {
            let mut b = [0u8; 8];
            b.copy_from_slice(bytes);
            *word = u64::from_ne_bytes(b);
        }
        put_tracee_regs(pid, 0, &words).is_ok()
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        put_tracee_regs(pid, 0, bytes_of(regs)).is_ok()
    }
}

/// `sizeof(struct user)` on x86_64.
#[cfg(target_arch = "x86_64")]
const SIZEOF_STRUCT_USER: u64 = 912;

/// `ptrace_regset` for PTRACE_GETREGSET. The iovec is read BEFORE the regset
/// id is looked at, so a faulting iovec beats an unknown regset: a tool that
/// probes regsets (CRIU) must tell EINVAL from EFAULT. Only the low 32 bits
/// of `addr` name the regset; the length used goes back to `iov_len`.
fn ptrace_getregset(pid: u64, addr: u64, data: u64) -> SyscallReturn {
    let mut iov = [0u64; 2];
    // SAFETY: `data` is a user pointer, range-checked by copy_from_user.
    if unsafe { copy_from_user(bytes_of_mut(&mut iov), data) }.is_err() {
        return errno_ret(EFAULT);
    }
    let bytes = match regset::get(pid, addr as u32, iov[1]) {
        Ok(b) => b,
        Err(e) => return errno_ret(e),
    };
    // SAFETY: iov[0] is a user pointer, range-checked by copy_to_user.
    if !bytes.is_empty() && unsafe { copy_to_user(iov[0], &bytes) }.is_err() {
        return errno_ret(EFAULT);
    }
    put_iov_len(data, bytes.len() as u64)
}

/// `__put_user(kiov.iov_len, &uiov->iov_len)`.
fn put_iov_len(iov: u64, len: u64) -> SyscallReturn {
    // SAFETY: the tracer's iovec, range-checked by the copy.
    match unsafe { copy_to_user(iov.wrapping_add(8), &len.to_ne_bytes()) } {
        Ok(_) => ok(0),
        Err(_) => errno_ret(EFAULT),
    }
}

/// `ptrace_regset` for PTRACE_SETREGSET: the regset's own `set`, with the
/// length cut to the regset; the length used goes back to `iov_len`.
fn ptrace_setregset(pid: u64, addr: u64, data: u64) -> SyscallReturn {
    let mut iov = [0u64; 2];
    // SAFETY: `data` is a user pointer, range-checked by copy_from_user.
    if unsafe { copy_from_user(bytes_of_mut(&mut iov), data) }.is_err() {
        return errno_ret(EFAULT);
    }
    match regset::set(pid, addr as u32, iov[1], iov[0]) {
        Ok(len) => put_iov_len(data, len),
        Err(e) => errno_ret(e),
    }
}
