// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! seccomp(2): strict mode and classic-BPF syscall filters
//! (`kernel/seccomp.c`).
//!
//! A task's seccomp state is a mode plus a singly linked chain of filters,
//! newest first. Each `SECCOMP_SET_MODE_FILTER` pushes a filter on top of the
//! chain; `fork`/`clone` share the chain (`Arc`), and `execve` keeps it.
//! Nothing ever removes a filter: seccomp is one-way.
//!
//! At every syscall entry ([`secure_computing`]) every filter in the chain
//! runs over a [`SeccompData`] built from the registers, and the action with
//! the lowest `SECCOMP_RET_ACTION_FULL` value (as a signed 32-bit number, so
//! `KILL_PROCESS` outranks everything) decides what happens:
//!
//! | action        | effect                                                    |
//! |---------------|-----------------------------------------------------------|
//! | KILL_PROCESS  | SIGSYS, core dump, the whole thread group dies            |
//! | KILL_THREAD   | the thread exits with SIGSYS (the group too if it is last)|
//! | TRAP          | syscall skipped, SIGSYS with `SYS_SECCOMP` and `si_errno` |
//! | ERRNO         | syscall skipped, returns `-data` (capped at MAX_ERRNO)    |
//! | USER_NOTIF    | queue `seccomp_notif`; listener `RECV`/`SEND`/`ADDFD`     |
//! | TRACE         | ptrace event stop if the tracer asked, else `-ENOSYS`     |
//! | LOG, ALLOW    | the syscall runs                                          |
//!
//! The filter validator is Linux's `bpf_check_classic` followed by
//! `seccomp_check_filter`, so a program Linux accepts is accepted here and one
//! Linux rejects with EINVAL is rejected with EINVAL.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};
use narf_lib::tcb_arena::TcbArc;

use narf_filesystem::{
    FileOps, FsError, FsFuture, IoctlContext, Mode, Stat, POLL_HUP, POLL_IN, POLL_OUT,
};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_map::TcbChunks;

use crate::errno::{to_ret as err, *};
use crate::handlers::{copy_from_user, copy_to_user, current_task_id};
use crate::syscall::{SyscallReturn, TrapContext};

// ── UAPI (`include/uapi/linux/seccomp.h`, `include/linux/seccomp.h`) ──

pub const SECCOMP_MODE_DISABLED: u8 = 0;
pub const SECCOMP_MODE_STRICT: u8 = 1;
pub const SECCOMP_MODE_FILTER: u8 = 2;
/// Internal: a task a `RET_KILL_*` has condemned (`SECCOMP_MODE_DEAD`).
const SECCOMP_MODE_DEAD: u8 = SECCOMP_MODE_FILTER + 1;

const SECCOMP_SET_MODE_STRICT: u32 = 0;
const SECCOMP_SET_MODE_FILTER: u32 = 1;
const SECCOMP_GET_ACTION_AVAIL: u32 = 2;
const SECCOMP_GET_NOTIF_SIZES: u32 = 3;

pub const SECCOMP_FILTER_FLAG_TSYNC: u32 = 1 << 0;
pub const SECCOMP_FILTER_FLAG_LOG: u32 = 1 << 1;
pub const SECCOMP_FILTER_FLAG_SPEC_ALLOW: u32 = 1 << 2;
pub const SECCOMP_FILTER_FLAG_NEW_LISTENER: u32 = 1 << 3;
pub const SECCOMP_FILTER_FLAG_TSYNC_ESRCH: u32 = 1 << 4;
pub const SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV: u32 = 1 << 5;
const SECCOMP_FILTER_FLAG_MASK: u32 = SECCOMP_FILTER_FLAG_TSYNC
    | SECCOMP_FILTER_FLAG_LOG
    | SECCOMP_FILTER_FLAG_SPEC_ALLOW
    | SECCOMP_FILTER_FLAG_NEW_LISTENER
    | SECCOMP_FILTER_FLAG_TSYNC_ESRCH
    | SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV;

pub const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
pub const SECCOMP_RET_KILL_THREAD: u32 = 0x0000_0000;
pub const SECCOMP_RET_TRAP: u32 = 0x0003_0000;
pub const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
pub const SECCOMP_RET_USER_NOTIF: u32 = 0x7fc0_0000;
pub const SECCOMP_RET_TRACE: u32 = 0x7ff0_0000;
pub const SECCOMP_RET_LOG: u32 = 0x7ffc_0000;
pub const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
const SECCOMP_RET_ACTION_FULL: u32 = 0xffff_0000;
const SECCOMP_RET_DATA: u32 = 0x0000_ffff;

/// `SECCOMP_USER_NOTIF_FLAG_CONTINUE`.
const SECCOMP_USER_NOTIF_FLAG_CONTINUE: u32 = 1;
/// `SECCOMP_IOCTL_NOTIF_RECV` / `SEND` / `ID_VALID` / `ADDFD`. These use
/// the common Linux `_IOC` layout on x86_64 and aarch64.
const SECCOMP_IOCTL_NOTIF_RECV: u32 = 0xc050_2100;
const SECCOMP_IOCTL_NOTIF_SEND: u32 = 0xc018_2101;
const SECCOMP_IOCTL_NOTIF_ID_VALID: u32 = 0x4008_2102;
const SECCOMP_IOCTL_NOTIF_ADDFD: u32 = 0x4018_2103;
/// `SECCOMP_ADDFD_FLAG_SETFD`: install at the `newfd` number, replacing
/// whatever descriptor the target holds there.
const SECCOMP_ADDFD_FLAG_SETFD: u32 = 1 << 0;
/// `SECCOMP_ADDFD_FLAG_SEND`: addfd plus the `NOTIF_SEND` response whose
/// value is the installed descriptor number, as one operation.
const SECCOMP_ADDFD_FLAG_SEND: u32 = 1 << 1;

/// `MAX_ERRNO` (`include/linux/err.h`).
const MAX_ERRNO: u32 = 4095;

/// `SYS_SECCOMP`, the SIGSYS `si_code` for a seccomp TRAP.
pub const SYS_SECCOMP: i32 = 1;

/// `AUDIT_ARCH_*` for `seccomp_data.arch` / `si_arch`.
#[cfg(target_arch = "aarch64")]
pub const AUDIT_ARCH_NATIVE: u32 = 0xC000_00B7; // AUDIT_ARCH_AARCH64
#[cfg(not(target_arch = "aarch64"))]
pub const AUDIT_ARCH_NATIVE: u32 = 0xC000_003E; // AUDIT_ARCH_X86_64
/// `AUDIT_ARCH_I386`: what an i386 system call (x86_64 `int 0x80`,
/// `TrapContext::in_ia32_syscall`) reports, with its `syscall_32.tbl`
/// number, exactly as Linux's compat entry does.
pub const AUDIT_ARCH_I386: u32 = 0x4000_0003;

/// `BPF_MAXINSNS`.
const BPF_MAXINSNS: usize = 4096;
/// `MAX_INSNS_PER_PATH`: 256 KiB of `sock_filter`s along any chain.
const MAX_INSNS_PER_PATH: usize = (1 << 18) / 8;
/// `BPF_MEMWORDS`.
const BPF_MEMWORDS: u32 = 16;
/// `sizeof(struct seccomp_data)`.
const SECCOMP_DATA_SIZE: u32 = 64;

/// The mode-1 syscalls (`mode1_syscalls[]`): read, write, exit, rt_sigreturn.
#[cfg(target_arch = "aarch64")]
const STRICT_ALLOWED: [u32; 4] = [63, 64, 93, 139];
#[cfg(not(target_arch = "aarch64"))]
const STRICT_ALLOWED: [u32; 4] = [0, 1, 60, 15];
/// The i386 mode-1 set (`mode1_syscalls_32[]`): read, write, exit, sigreturn.
const STRICT_ALLOWED_I386: [u32; 4] = [3, 4, 1, 119];

/// The `seccomp_data.arch` a call through `ctx` reports.
fn syscall_arch(ctx: &dyn TrapContext) -> u32 {
    if cfg!(target_arch = "x86_64") && ctx.in_ia32_syscall() {
        AUDIT_ARCH_I386
    } else {
        AUDIT_ARCH_NATIVE
    }
}

// ── classic BPF (`include/uapi/linux/filter.h`, `bpf_common.h`) ──

const BPF_LD: u16 = 0x00;
const BPF_LDX: u16 = 0x01;
const BPF_ST: u16 = 0x02;
const BPF_STX: u16 = 0x03;
const BPF_ALU: u16 = 0x04;
const BPF_JMP: u16 = 0x05;
const BPF_RET: u16 = 0x06;
const BPF_MISC: u16 = 0x07;

const BPF_W: u16 = 0x00;
const BPF_H: u16 = 0x08;
const BPF_B: u16 = 0x10;

const BPF_IMM: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_IND: u16 = 0x40;
const BPF_MEM: u16 = 0x60;
const BPF_LEN: u16 = 0x80;
const BPF_MSH: u16 = 0xa0;

const BPF_ADD: u16 = 0x00;
const BPF_SUB: u16 = 0x10;
const BPF_MUL: u16 = 0x20;
const BPF_DIV: u16 = 0x30;
const BPF_OR: u16 = 0x40;
const BPF_AND: u16 = 0x50;
const BPF_LSH: u16 = 0x60;
const BPF_RSH: u16 = 0x70;
const BPF_NEG: u16 = 0x80;
const BPF_MOD: u16 = 0x90;
const BPF_XOR: u16 = 0xa0;

const BPF_JA: u16 = 0x00;
const BPF_JEQ: u16 = 0x10;
const BPF_JGT: u16 = 0x20;
const BPF_JGE: u16 = 0x30;
const BPF_JSET: u16 = 0x40;

const BPF_K: u16 = 0x00;
const BPF_X: u16 = 0x08;
const BPF_A: u16 = 0x10;

const BPF_TAX: u16 = 0x00;
const BPF_TXA: u16 = 0x80;

/// `SKF_AD_OFF`: ancillary-data loads start here.
const SKF_AD_OFF: u32 = 0xffff_f000;
/// The ancillary offsets `bpf_anc_helper` knows (`SKF_AD_PROTOCOL` ..
/// `SKF_AD_RANDOM`, plus `SKF_AD_VLAN_TPID`): `SKF_AD_OFF + 0 ..= +60`, in
/// steps of 4. A load from any other ancillary offset is "unknown or
/// unsupported" and `bpf_check_classic` rejects it.
const SKF_AD_MAX: u32 = 64;

/// `struct sock_filter`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

impl SockFilter {
    fn from_bytes(b: &[u8]) -> Self {
        Self {
            code: u16::from_ne_bytes([b[0], b[1]]),
            jt: b[2],
            jf: b[3],
            k: u32::from_ne_bytes([b[4], b[5], b[6], b[7]]),
        }
    }
}

/// `struct seccomp_data`.
#[derive(Copy, Clone, Debug, Default)]
pub struct SeccompData {
    pub nr: i32,
    pub arch: u32,
    pub instruction_pointer: u64,
    pub args: [u64; 6],
}

impl SeccompData {
    /// The 32-bit word at byte offset `off` (validated aligned and in range
    /// by `seccomp_check_filter`), in native byte order as Linux leaves it.
    fn word(&self, off: u32) -> u32 {
        match off {
            0 => self.nr as u32,
            4 => self.arch,
            8 => self.instruction_pointer as u32,
            12 => (self.instruction_pointer >> 32) as u32,
            o => {
                let i = ((o - 16) / 8) as usize;
                let v = self.args[i];
                if (o - 16) % 8 == 0 {
                    v as u32
                } else {
                    (v >> 32) as u32
                }
            }
        }
    }
}

/// One attached filter. `prev` is the filter that was on top when this one
/// was attached (Linux `seccomp_filter.prev`).
pub struct SeccompFilter {
    prog: Vec<SockFilter>,
    /// The program as the task gave it, before `seccomp_check_filter`
    /// rewrote its loads (`prog->orig_prog`): what PTRACE_SECCOMP_GET_FILTER
    /// returns. Empty for a filter the kernel made itself.
    orig: Vec<SockFilter>,
    prev: Option<Arc<SeccompFilter>>,
    /// Linux `seccomp_filter.cache.allow_native`: bit `nr` set iff this
    /// filter AND every filter below it return `SECCOMP_RET_ALLOW` for `nr`
    /// on the native arch whatever the arguments and instruction pointer
    /// are. A set bit lets syscall entry skip the BPF for that syscall.
    allow_cache: [u64; SECCOMP_CACHE_WORDS],
    /// `SECCOMP_FILTER_FLAG_LOG`.
    log: bool,
    /// The single user-notification listener created with this filter, if
    /// any. Once the last descriptor of it is closed it answers `ENOSYS`.
    listener: Option<Arc<UserNotifListener>>,
}

impl core::fmt::Debug for SeccompFilter {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SeccompFilter")
            .field("len", &self.prog.len())
            .field("log", &self.log)
            .field("has_listener", &self.listener.is_some())
            .field("has_prev", &self.prev.is_some())
            .finish()
    }
}

impl Drop for SeccompFilter {
    /// Tell the listener, and unlink the chain iteratively. A chain may be
    /// thousands of filters long; the derived recursive drop would walk the
    /// kernel stack once per filter (Linux `__put_seccomp_filter` is a loop for
    /// the same reason).
    fn drop(&mut self) {
        // `seccomp_filter_release`: the last task that used the filter is gone.
        if let Some(listener) = &self.listener {
            listener.filter_unused();
        }
        let mut next = self.prev.take();
        // `into_inner` hands the filter to exactly one of the tasks that let
        // go of it at once, so nobody drops one that still has its parent.
        while let Some(mut owned) = next.and_then(Arc::into_inner) {
            next = owned.prev.take();
        }
    }
}

impl SeccompFilter {
    /// A filter attached on top of `prev`, with its action cache prepared.
    fn new(
        prog: Vec<SockFilter>,
        prev: Option<Arc<SeccompFilter>>,
        log: bool,
        listener: Option<Arc<UserNotifListener>>,
    ) -> Self {
        let allow_cache = cache_prepare(&prog, prev.as_deref());
        Self {
            prog,
            orig: Vec::new(),
            prev,
            allow_cache,
            log,
            listener,
        }
    }

    /// Does the chain from `self` down always allow `nr`?
    #[inline]
    fn cache_allows(&self, nr: u32) -> bool {
        let nr = nr as usize;
        nr < SECCOMP_CACHE_NR && self.allow_cache[nr / 64] & (1u64 << (nr % 64)) != 0
    }

    /// Filters on the chain starting at `self`.
    fn chain_len(self: &Arc<Self>) -> usize {
        let mut n = 0;
        let mut f = Some(self);
        while let Some(cur) = f {
            n += 1;
            f = cur.prev.as_ref();
        }
        n
    }
}

/// Is `ancestor` on `child`'s chain? `None` is everybody's ancestor
/// (`is_ancestor`).
fn is_ancestor(ancestor: Option<&Arc<SeccompFilter>>, child: Option<&Arc<SeccompFilter>>) -> bool {
    let Some(a) = ancestor else {
        return true;
    };
    let mut c = child;
    while let Some(f) = c {
        if Arc::ptr_eq(f, a) {
            return true;
        }
        c = f.prev.as_ref();
    }
    false
}

// ── Validation ──

/// `chk_code_allowed` — the opcodes classic BPF knows at all.
fn chk_code_allowed(code: u16) -> bool {
    matches!(
        code,
        c if c == BPF_ALU | BPF_ADD | BPF_K
            || c == BPF_ALU | BPF_ADD | BPF_X
            || c == BPF_ALU | BPF_SUB | BPF_K
            || c == BPF_ALU | BPF_SUB | BPF_X
            || c == BPF_ALU | BPF_MUL | BPF_K
            || c == BPF_ALU | BPF_MUL | BPF_X
            || c == BPF_ALU | BPF_DIV | BPF_K
            || c == BPF_ALU | BPF_DIV | BPF_X
            || c == BPF_ALU | BPF_MOD | BPF_K
            || c == BPF_ALU | BPF_MOD | BPF_X
            || c == BPF_ALU | BPF_AND | BPF_K
            || c == BPF_ALU | BPF_AND | BPF_X
            || c == BPF_ALU | BPF_OR | BPF_K
            || c == BPF_ALU | BPF_OR | BPF_X
            || c == BPF_ALU | BPF_XOR | BPF_K
            || c == BPF_ALU | BPF_XOR | BPF_X
            || c == BPF_ALU | BPF_LSH | BPF_K
            || c == BPF_ALU | BPF_LSH | BPF_X
            || c == BPF_ALU | BPF_RSH | BPF_K
            || c == BPF_ALU | BPF_RSH | BPF_X
            || c == BPF_ALU | BPF_NEG
            || c == BPF_LD | BPF_W | BPF_ABS
            || c == BPF_LD | BPF_H | BPF_ABS
            || c == BPF_LD | BPF_B | BPF_ABS
            || c == BPF_LD | BPF_W | BPF_LEN
            || c == BPF_LD | BPF_W | BPF_IND
            || c == BPF_LD | BPF_H | BPF_IND
            || c == BPF_LD | BPF_B | BPF_IND
            || c == BPF_LD | BPF_IMM
            || c == BPF_LD | BPF_MEM
            || c == BPF_LDX | BPF_W | BPF_LEN
            || c == BPF_LDX | BPF_B | BPF_MSH
            || c == BPF_LDX | BPF_IMM
            || c == BPF_LDX | BPF_MEM
            || c == BPF_ST
            || c == BPF_STX
            || c == BPF_MISC | BPF_TAX
            || c == BPF_MISC | BPF_TXA
            || c == BPF_RET | BPF_K
            || c == BPF_RET | BPF_A
            || c == BPF_JMP | BPF_JA
            || c == BPF_JMP | BPF_JEQ | BPF_K
            || c == BPF_JMP | BPF_JEQ | BPF_X
            || c == BPF_JMP | BPF_JGE | BPF_K
            || c == BPF_JMP | BPF_JGE | BPF_X
            || c == BPF_JMP | BPF_JGT | BPF_K
            || c == BPF_JMP | BPF_JGT | BPF_X
            || c == BPF_JMP | BPF_JSET | BPF_K
            || c == BPF_JMP | BPF_JSET | BPF_X
    )
}

fn is_cond_jump(code: u16) -> bool {
    code & 0x07 == BPF_JMP && code != (BPF_JMP | BPF_JA)
}

/// `check_load_and_stores`: no scratch cell may be read on any path before
/// it is written.
fn check_load_and_stores(prog: &[SockFilter]) -> bool {
    let flen = prog.len();
    let mut masks = alloc::vec![0xffffu16; flen];
    let mut memvalid: u16 = 0;
    for (pc, ins) in prog.iter().enumerate() {
        memvalid &= masks[pc];
        match ins.code {
            c if c == BPF_ST || c == BPF_STX => memvalid |= 1 << ins.k,
            c if c == BPF_LD | BPF_MEM || c == BPF_LDX | BPF_MEM => {
                if memvalid & (1 << ins.k) == 0 {
                    return false;
                }
            }
            c if c == BPF_JMP | BPF_JA => {
                masks[pc + 1 + ins.k as usize] &= memvalid;
                memvalid = !0;
            }
            c if is_cond_jump(c) => {
                masks[pc + 1 + ins.jt as usize] &= memvalid;
                masks[pc + 1 + ins.jf as usize] &= memvalid;
                memvalid = !0;
            }
            _ => {}
        }
    }
    true
}

/// `bpf_check_classic`.
fn bpf_check_classic(prog: &[SockFilter]) -> bool {
    let flen = prog.len();
    for (pc, ins) in prog.iter().enumerate() {
        if !chk_code_allowed(ins.code) {
            return false;
        }
        let c = ins.code;
        if c == BPF_ALU | BPF_DIV | BPF_K || c == BPF_ALU | BPF_MOD | BPF_K {
            if ins.k == 0 {
                return false;
            }
        } else if c == BPF_ALU | BPF_LSH | BPF_K || c == BPF_ALU | BPF_RSH | BPF_K {
            if ins.k >= 32 {
                return false;
            }
        } else if c == BPF_LD | BPF_MEM || c == BPF_LDX | BPF_MEM || c == BPF_ST || c == BPF_STX {
            if ins.k >= BPF_MEMWORDS {
                return false;
            }
        } else if c == BPF_JMP | BPF_JA {
            if ins.k as usize >= flen - pc - 1 {
                return false;
            }
        } else if is_cond_jump(c) {
            if pc + ins.jt as usize + 1 >= flen || pc + ins.jf as usize + 1 >= flen {
                return false;
            }
        } else if c == BPF_LD | BPF_W | BPF_ABS
            || c == BPF_LD | BPF_H | BPF_ABS
            || c == BPF_LD | BPF_B | BPF_ABS
        {
            // `bpf_anc_helper`: only the known ancillary offsets.
            let anc = ins.k >= SKF_AD_OFF && (ins.k - SKF_AD_OFF) < SKF_AD_MAX && ins.k % 4 == 0;
            if !anc && ins.k >= SKF_AD_OFF {
                return false;
            }
        }
    }
    match prog[flen - 1].code {
        c if c == BPF_RET | BPF_K || c == BPF_RET | BPF_A => check_load_and_stores(prog),
        _ => false,
    }
}

/// `seccomp_check_filter`: the seccomp subset, rewriting the two `LEN`
/// loads into immediates of `sizeof(struct seccomp_data)`.
fn seccomp_check_filter(prog: &mut [SockFilter]) -> bool {
    for ins in prog.iter_mut() {
        let c = ins.code;
        if c == BPF_LD | BPF_W | BPF_ABS {
            if ins.k >= SECCOMP_DATA_SIZE || ins.k & 3 != 0 {
                return false;
            }
            continue;
        }
        if c == BPF_LD | BPF_W | BPF_LEN {
            ins.code = BPF_LD | BPF_IMM;
            ins.k = SECCOMP_DATA_SIZE;
            continue;
        }
        if c == BPF_LDX | BPF_W | BPF_LEN {
            ins.code = BPF_LDX | BPF_IMM;
            ins.k = SECCOMP_DATA_SIZE;
            continue;
        }
        let allowed = c == BPF_RET | BPF_K
            || c == BPF_RET | BPF_A
            || c == BPF_ALU | BPF_ADD | BPF_K
            || c == BPF_ALU | BPF_ADD | BPF_X
            || c == BPF_ALU | BPF_SUB | BPF_K
            || c == BPF_ALU | BPF_SUB | BPF_X
            || c == BPF_ALU | BPF_MUL | BPF_K
            || c == BPF_ALU | BPF_MUL | BPF_X
            || c == BPF_ALU | BPF_DIV | BPF_K
            || c == BPF_ALU | BPF_DIV | BPF_X
            || c == BPF_ALU | BPF_AND | BPF_K
            || c == BPF_ALU | BPF_AND | BPF_X
            || c == BPF_ALU | BPF_OR | BPF_K
            || c == BPF_ALU | BPF_OR | BPF_X
            || c == BPF_ALU | BPF_XOR | BPF_K
            || c == BPF_ALU | BPF_XOR | BPF_X
            || c == BPF_ALU | BPF_LSH | BPF_K
            || c == BPF_ALU | BPF_LSH | BPF_X
            || c == BPF_ALU | BPF_RSH | BPF_K
            || c == BPF_ALU | BPF_RSH | BPF_X
            || c == BPF_ALU | BPF_NEG
            || c == BPF_LD | BPF_IMM
            || c == BPF_LDX | BPF_IMM
            || c == BPF_MISC | BPF_TAX
            || c == BPF_MISC | BPF_TXA
            || c == BPF_LD | BPF_MEM
            || c == BPF_LDX | BPF_MEM
            || c == BPF_ST
            || c == BPF_STX
            || c == BPF_JMP | BPF_JA
            || c == BPF_JMP | BPF_JEQ | BPF_K
            || c == BPF_JMP | BPF_JEQ | BPF_X
            || c == BPF_JMP | BPF_JGE | BPF_K
            || c == BPF_JMP | BPF_JGE | BPF_X
            || c == BPF_JMP | BPF_JGT | BPF_K
            || c == BPF_JMP | BPF_JGT | BPF_X
            || c == BPF_JMP | BPF_JSET | BPF_K
            || c == BPF_JMP | BPF_JSET | BPF_X;
        if !allowed {
            return false;
        }
    }
    true
}

/// Validate a user program exactly as `bpf_prepare_filter(fp,
/// seccomp_check_filter)` does: the generic classic-BPF checks first, then
/// the seccomp subset (which also rewrites the `LEN` loads).
pub fn validate(mut prog: Vec<SockFilter>) -> Option<Vec<SockFilter>> {
    if prog.is_empty() || prog.len() > BPF_MAXINSNS {
        return None;
    }
    if !bpf_check_classic(&prog) || !seccomp_check_filter(&mut prog) {
        return None;
    }
    Some(prog)
}

// ── Action cache ──
//
// Linux `seccomp_cache_prepare` (kernel/seccomp.c): at attach, every syscall
// number is run through an emulator that knows only `nr` and `arch`. When a
// filter reaches `RET ALLOW` touching nothing else, the result cannot depend
// on the arguments, and the syscall entry may skip the BPF. Anything that
// reads an argument or the instruction pointer, or any instruction the
// emulator does not model, makes the number uncacheable — arg-dependent
// filters therefore always run.

/// Syscall numbers the cache covers (Linux sizes it `NR_syscalls`). x86_64
/// and arm64 Linux numbers are all below 512; anything above always
/// evaluates.
const SECCOMP_CACHE_NR: usize = 512;
const SECCOMP_CACHE_WORDS: usize = SECCOMP_CACHE_NR / 64;

/// `seccomp_is_const_allow`: does `prog` return ALLOW for `nr` on the native
/// arch without consulting any other `seccomp_data` field?
fn is_const_allow(prog: &[SockFilter], nr: u32) -> bool {
    let mut a: u32 = 0;
    let mut pc = 0usize;
    while pc < prog.len() {
        let ins = prog[pc];
        let k = ins.k;
        pc += 1;
        match ins.code {
            c if c == BPF_LD | BPF_W | BPF_ABS => match k {
                0 => a = nr,
                4 => a = AUDIT_ARCH_NATIVE,
                // A non-constant load: the arguments or the IP.
                _ => return false,
            },
            c if c == BPF_RET | BPF_K => return k == SECCOMP_RET_ALLOW,
            c if c == BPF_JMP | BPF_JA => pc += k as usize,
            c if c == BPF_JMP | BPF_JEQ | BPF_K
                || c == BPF_JMP | BPF_JGE | BPF_K
                || c == BPF_JMP | BPF_JGT | BPF_K
                || c == BPF_JMP | BPF_JSET | BPF_K =>
            {
                let taken = match c & 0xf0 {
                    BPF_JEQ => a == k,
                    BPF_JGE => a >= k,
                    BPF_JGT => a > k,
                    _ => a & k != 0,
                };
                pc += if taken { ins.jt } else { ins.jf } as usize;
            }
            c if c == BPF_ALU | BPF_AND | BPF_K => a &= k,
            // Unmodelled: assume it depends on something unknown.
            _ => return false,
        }
    }
    // Validation guarantees a terminating RET; running off the end is a bug.
    false
}

/// `seccomp_cache_prepare_bitmap`: a number stays cached only if every
/// filter below (`prev`'s bitmap) already allows it and `prog` does too.
fn cache_prepare(prog: &[SockFilter], prev: Option<&SeccompFilter>) -> [u64; SECCOMP_CACHE_WORDS] {
    let mut bitmap = [0u64; SECCOMP_CACHE_WORDS];
    for nr in 0..SECCOMP_CACHE_NR {
        let below = prev.is_none_or(|p| p.cache_allows(nr as u32));
        if below && is_const_allow(prog, nr as u32) {
            bitmap[nr / 64] |= 1u64 << (nr % 64);
        }
    }
    bitmap
}

// ── Interpreter ──

/// Run one validated program. Semantics are the classic-BPF interpreter's
/// as Linux converts it to eBPF: 32-bit ALU, a runtime divide or modulo by
/// zero in `X` returns 0 from the program, shifts by `X` use its low five
/// bits (the x86 `shl`/`shr` the JIT emits).
pub fn run(prog: &[SockFilter], sd: &SeccompData) -> u32 {
    let mut a: u32 = 0;
    let mut x: u32 = 0;
    let mut mem = [0u32; BPF_MEMWORDS as usize];
    let mut pc = 0usize;
    // Validation guarantees every jump is forward and in range and the last
    // instruction returns, so this loop terminates within prog.len() steps.
    while pc < prog.len() {
        let ins = prog[pc];
        let k = ins.k;
        pc += 1;
        match ins.code {
            c if c == BPF_RET | BPF_K => return k,
            c if c == BPF_RET | BPF_A => return a,
            c if c == BPF_LD | BPF_W | BPF_ABS => a = sd.word(k),
            c if c == BPF_LD | BPF_IMM => a = k,
            c if c == BPF_LDX | BPF_IMM => x = k,
            c if c == BPF_LD | BPF_MEM => a = mem[k as usize],
            c if c == BPF_LDX | BPF_MEM => x = mem[k as usize],
            c if c == BPF_ST => mem[k as usize] = a,
            c if c == BPF_STX => mem[k as usize] = x,
            c if c == BPF_MISC | BPF_TAX => x = a,
            c if c == BPF_MISC | BPF_TXA => a = x,
            c if c == BPF_ALU | BPF_NEG => a = a.wrapping_neg(),
            c if c & 0x07 == BPF_ALU => {
                let src = if c & BPF_X != 0 { x } else { k };
                a = match c & 0xf0 {
                    BPF_ADD => a.wrapping_add(src),
                    BPF_SUB => a.wrapping_sub(src),
                    BPF_MUL => a.wrapping_mul(src),
                    BPF_DIV => {
                        if src == 0 {
                            return 0;
                        }
                        a / src
                    }
                    BPF_MOD => {
                        if src == 0 {
                            return 0;
                        }
                        a % src
                    }
                    BPF_AND => a & src,
                    BPF_OR => a | src,
                    BPF_XOR => a ^ src,
                    BPF_LSH => a.wrapping_shl(src & 31),
                    BPF_RSH => a.wrapping_shr(src & 31),
                    _ => return 0,
                };
            }
            c if c == BPF_JMP | BPF_JA => pc += k as usize,
            c if c & 0x07 == BPF_JMP => {
                let src = if c & BPF_X != 0 { x } else { k };
                let taken = match c & 0xf0 {
                    BPF_JEQ => a == src,
                    BPF_JGT => a > src,
                    BPF_JGE => a >= src,
                    BPF_JSET => a & src != 0,
                    _ => return 0,
                };
                pc += if taken { ins.jt } else { ins.jf } as usize;
            }
            _ => return 0,
        }
    }
    0
}

/// `ACTION_ONLY`: the action bits as a signed number, so the comparison puts
/// `KILL_PROCESS` (0x80000000) below everything.
fn action_only(ret: u32) -> i32 {
    (ret & SECCOMP_RET_ACTION_FULL) as i32
}

/// `seccomp_run_filters`: the lowest action across the chain wins; returns
/// the full return value, whether the matching filter asked to log, and the
/// winning filter's user-notification listener (if it has one).
fn run_filters(
    top: &Arc<SeccompFilter>,
    sd: &SeccompData,
) -> (u32, bool, Option<Arc<UserNotifListener>>) {
    let mut ret = SECCOMP_RET_ALLOW;
    let mut log = false;
    let mut listener = None;
    let mut f = Some(top);
    while let Some(cur) = f {
        let r = run(&cur.prog, sd);
        if action_only(r) < action_only(ret) {
            ret = r;
            log = cur.log;
            listener = cur.listener.clone();
        }
        f = cur.prev.as_ref();
    }
    (ret, log, listener)
}

fn chain_has_listener(top: Option<&Arc<SeccompFilter>>) -> bool {
    let mut filter = top;
    while let Some(current) = filter {
        if current.listener.as_ref().is_some_and(|l| !l.is_closed()) {
            return true;
        }
        filter = current.prev.as_ref();
    }
    false
}

/// One target syscall that has crossed a `RET_USER_NOTIF` filter.
#[derive(Clone)]
struct UserNotification {
    id: u64,
    task: u64,
    data: SeccompData,
    delivered: bool,
    response: Option<UserNotifResponse>,
}

#[derive(Copy, Clone)]
struct UserNotifResponse {
    value: i64,
    error: i32,
    flags: u32,
}

struct UserNotifState {
    next_id: u64,
    pending: TcbChunks<UserNotification>,
    /// `seccomp_notify_detach`: the last descriptor is closed, and nobody
    /// answers any more.
    closed: bool,
    /// `!refcount_read(&filter->users)`: no task has the filter any more.
    unused: bool,
}

impl UserNotifState {
    /// `seccomp_notify_poll`.
    fn poll_mask(&self) -> u32 {
        let mut mask = if self.unused { POLL_HUP } else { 0 };
        for notification in self.pending.iter().filter(|n| n.response.is_none()) {
            mask |= if notification.delivered {
                POLL_OUT
            } else {
                POLL_IN
            };
        }
        mask
    }
}

/// `seccomp_notify_detach`: what a call gets that nobody can answer.
const NO_LISTENER: UserNotifResponse = UserNotifResponse {
    value: 0,
    error: -(ENOSYS as i32),
    flags: 0,
};

/// What a filter and its listener descriptors (`UserNotifFile`) have in
/// common, Linux's `struct notification`. Public only because
/// [`Verdict::UserNotif`] is part of the seccomp evaluation surface; callers
/// receive it from the kernel path and cannot construct or mutate it directly.
pub struct UserNotifListener {
    state: IrqSafeSpinLock<UserNotifState>,
    readiness: narf_lib::readiness::Readiness,
}

impl core::fmt::Debug for UserNotifListener {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("UserNotifListener").finish_non_exhaustive()
    }
}

enum UserNotifWait {
    Queued,
    Waiting,
    Response(UserNotifResponse),
}

impl UserNotifListener {
    fn new() -> Self {
        Self {
            state: IrqSafeSpinLock::new(UserNotifState {
                // Zero is not a valid notification id. Saturation is harmless
                // in practice, but preserve non-zero ids even then.
                next_id: 1,
                pending: TcbChunks::new(),
                closed: false,
                unused: false,
            }),
            readiness: narf_lib::readiness::Readiness::new(0),
        }
    }

    /// Publish what a poll finds now, and wake those that wait for `event`.
    /// Under the lock, so that the last change is also the last one published.
    fn publish(&self, state: &UserNotifState, event: u32) {
        let mask = state.poll_mask();
        let clear = (POLL_IN | POLL_OUT | POLL_HUP) & !mask;
        self.readiness.set_event(mask, clear, mask & event);
    }

    /// `seccomp_notify_release` of the last descriptor: the calls that wait for
    /// an answer end with `ENOSYS`, and so do those that come later. They look
    /// again by themselves.
    fn close(&self) {
        let mut state = self.state.lock();
        state.closed = true;
        for notification in &mut state.pending {
            notification.response.get_or_insert(NO_LISTENER);
        }
        self.publish(&state, 0);
    }

    fn is_closed(&self) -> bool {
        self.state.lock().closed
    }

    /// Nothing will come any more: a poll hangs up.
    fn filter_unused(&self) {
        self.state.lock().unused = true;
        self.readiness.set_wake_all(POLL_HUP, 0);
    }

    /// Return an already supplied answer for this re-executed syscall, or
    /// append one notification exactly once. An interrupted syscall that is
    /// later replaced by a different one invalidates its old id instead of
    /// accidentally delivering the old listener reply to the new call. Without
    /// a listener the answer is `ENOSYS` at once.
    fn wait_or_queue(&self, task: u64, data: SeccompData) -> UserNotifWait {
        let mut state = self.state.lock();
        if let Some(pos) = state.pending.iter().position(|n| n.task == task) {
            if state.pending[pos].data.nr == data.nr
                && state.pending[pos].data.instruction_pointer == data.instruction_pointer
                && state.pending[pos].data.args == data.args
            {
                if let Some(response) = state.pending[pos].response.take() {
                    state.pending.remove(pos);
                    return UserNotifWait::Response(response);
                }
                return UserNotifWait::Waiting;
            }
            state.pending.remove(pos);
            self.publish(&state, 0);
        }
        if state.closed {
            return UserNotifWait::Response(NO_LISTENER);
        }
        let id = state.next_id;
        state.next_id = state.next_id.wrapping_add(1).max(1);
        state.pending.push(UserNotification {
            id,
            task,
            data,
            delivered: false,
            response: None,
        });
        self.publish(&state, POLL_IN);
        UserNotifWait::Queued
    }

    fn cancel_task(&self, task: u64) {
        let mut state = self.state.lock();
        state
            .pending
            .retain(|notification| notification.task != task);
        self.publish(&state, 0);
    }

    /// The next notification, for the task `receiver`, whose pid namespace the
    /// `pid` in it is of.
    fn receive(&self, receiver: u64) -> Result<(u64, [u8; 80]), FsError> {
        let notification = {
            let mut state = self.state.lock();
            // `recv_wait_event` does not wait for a filter that nobody uses.
            let none = if state.unused {
                FsError::NotFound
            } else {
                FsError::WouldBlock
            };
            let notification = state
                .pending
                .iter_mut()
                .find(|notification| !notification.delivered && notification.response.is_none())
                .ok_or(none)?;
            notification.delivered = true;
            let notification = notification.clone();
            self.publish(&state, POLL_OUT);
            notification
        };
        let id = notification.id;
        let mut out = [0u8; 80];
        out[0..8].copy_from_slice(&notification.id.to_ne_bytes());
        // `task_pid_vnr(knotif->task)`. Process leaders live in the process-id
        // map, whereas non-leader CLONE_THREAD tasks have their own Linux tid
        // entry. 0 is a task that the receiver's namespace does not have.
        let pid = crate::handlers::task_to_linux_tid_raw(notification.task)
            .or_else(|| crate::handlers::task_to_pid_raw(notification.task))
            .map_or(0, |id| crate::handlers::report_pid_to(receiver, id)) as u32;
        out[8..12].copy_from_slice(&pid.to_ne_bytes());
        out[16..20].copy_from_slice(&notification.data.nr.to_ne_bytes());
        out[20..24].copy_from_slice(&notification.data.arch.to_ne_bytes());
        out[24..32].copy_from_slice(&notification.data.instruction_pointer.to_ne_bytes());
        for (index, arg) in notification.data.args.iter().enumerate() {
            let offset = 32 + index * 8;
            out[offset..offset + 8].copy_from_slice(&arg.to_ne_bytes());
        }
        Ok((id, out))
    }

    fn undeliver(&self, id: u64) {
        let mut state = self.state.lock();
        if let Some(notification) = state
            .pending
            .iter_mut()
            .find(|notification| notification.id == id && notification.response.is_none())
        {
            notification.delivered = false;
        }
        self.publish(&state, POLL_IN);
    }

    fn send(&self, response: UserNotifResponse, id: u64) -> Result<(), FsError> {
        if response.error > 0 || response.flags & !SECCOMP_USER_NOTIF_FLAG_CONTINUE != 0 {
            return Err(FsError::InvalidData);
        }
        // CONTINUE has no accompanying return/error. Linux ignores these
        // fields, but refusing a contradictory response keeps an accidental
        // monitor bug from looking like a successfully emulated syscall.
        if response.flags & SECCOMP_USER_NOTIF_FLAG_CONTINUE != 0
            && (response.value != 0 || response.error != 0)
        {
            return Err(FsError::InvalidData);
        }
        let mut state = self.state.lock();
        let notification = state
            .pending
            .iter_mut()
            .find(|notification| notification.id == id && notification.delivered)
            .ok_or(FsError::NotFound)?;
        if notification.response.is_some() {
            return Err(FsError::NotFound);
        }
        notification.response = Some(response);
        self.publish(&state, 0);
        Ok(())
    }

    /// `SECCOMP_IOCTL_NOTIF_ADDFD` (`seccomp_do_addfd`): install the
    /// supervisor's `srcfd` into the notified task's descriptor table,
    /// sharing the open file description exactly as an `SCM_RIGHTS`
    /// delivery does. This is how a supervisor emulates an fd-returning
    /// syscall (`openat`, `socket`) for a sandboxed target — without it
    /// the ioctl answered `-ENOTTY`/`-EINVAL` and the emulation could
    /// only fail the call. Returns the descriptor number installed in
    /// the target.
    fn addfd(
        &self,
        supervisor: u64,
        id: u64,
        flags: u32,
        srcfd: u32,
        newfd: u32,
        newfd_flags: u32,
    ) -> Result<u32, FsError> {
        if flags & !(SECCOMP_ADDFD_FLAG_SETFD | SECCOMP_ADDFD_FLAG_SEND) != 0
            || newfd_flags & !crate::fd::O_CLOEXEC != 0
            || (flags & SECCOMP_ADDFD_FLAG_SETFD == 0 && newfd != 0)
        {
            return Err(FsError::InvalidData);
        }
        // The notification must still be live and unanswered; a stale id
        // is -ENOENT, as `ID_VALID` reports it. Checked before anything
        // is installed, so a refused addfd leaves both tables untouched.
        let target = {
            let state = self.state.lock();
            state
                .pending
                .iter()
                .find(|notification| {
                    notification.id == id
                        && notification.response.is_none()
                        // The SEND half answers through `send`, which
                        // requires the notification to have been received.
                        && (flags & SECCOMP_ADDFD_FLAG_SEND == 0 || notification.delivered)
                })
                .map(|notification| notification.task)
                .ok_or(FsError::NotFound)?
        };
        let Some((ops, description, status_flags)) =
            crate::fd::with_table(supervisor, |t| t.export_description(srcfd)).flatten()
        else {
            return Err(FsError::BadFd);
        };
        let descriptor_flags = if newfd_flags & crate::fd::O_CLOEXEC != 0 {
            crate::fd::FD_CLOEXEC
        } else {
            0
        };
        let installed = if flags & SECCOMP_ADDFD_FLAG_SETFD != 0 {
            match crate::fd::with_table_alloc(target, |t| {
                t.open_transferred_at(newfd, ops, description, status_flags, descriptor_flags)
            }) {
                Some(Some(replaced)) => {
                    // The replaced descriptor is closed, as `do_dup2`
                    // closes the file its target slot held.
                    crate::fd::close_files(target, Vec::from_iter(replaced));
                    newfd
                }
                // A named descriptor at/above the target's RLIMIT_NOFILE
                // (or reserved) is -EBADF, not -EMFILE: the supervisor
                // named the number.
                Some(None) => return Err(FsError::BadFd),
                None => return Err(FsError::NotFound),
            }
        } else {
            match crate::fd::with_table_alloc(target, |t| {
                t.open_transferred(ops, Some(description), status_flags, descriptor_flags)
            })
            .flatten()
            {
                Some(fd) => fd,
                None => return Err(FsError::TooManyOpenFiles),
            }
        };
        if flags & SECCOMP_ADDFD_FLAG_SEND != 0 {
            // Install first, then answer: the target must never observe
            // the response value before the descriptor exists. (Linux
            // makes the pair atomic against a second supervisor thread
            // racing a SEND on the same id; here that race answers
            // -ENOENT after the install, which only a supervisor racing
            // itself can arrange.)
            self.send(
                UserNotifResponse {
                    value: i64::from(installed),
                    error: 0,
                    flags: 0,
                },
                id,
            )?;
        }
        Ok(installed)
    }
}

/// The open file of a listener, which its duplicates, and the descriptors that
/// it is passed on as, share (`seccomp_notify_ops`).
struct UserNotifFile(Arc<UserNotifListener>);

impl Drop for UserNotifFile {
    fn drop(&mut self) {
        self.0.close();
    }
}

impl FileOps for UserNotifFile {
    fn ino(&self) -> u64 {
        narf_filesystem::inode_id::anon_inode().ino
    }
    fn anon_name(&self) -> Option<&'static str> {
        Some("seccomp notify")
    }

    fn inode_attrs(&self) -> narf_filesystem::InodeAttrs {
        narf_filesystem::inode_id::anon_inode().attrs()
    }

    fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async { Err(FsError::Unsupported) })
    }

    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async { Err(FsError::Unsupported) })
    }

    fn stat(&self) -> Stat {
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode {
                file_type: narf_filesystem::FileType::Special,
                perms: 0o600,
            },
            mtime_cycles: 0,
        }
    }

    fn poll_readiness(&self) -> u32 {
        self.0.state.lock().poll_mask()
    }

    fn with_readiness(&self, f: &mut dyn FnMut(&narf_lib::readiness::Readiness)) -> bool {
        f(&self.0.readiness);
        true
    }

    /// Explicit FRAME declaration: seccomp notification state is shared FRAME core (task/signal path). Retained
    /// allocations are shared-heap and FRAME-reachable from
    /// every scope; see `ioctl_domain` module docs.
    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::FRAME
    }
    fn ioctl_user<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        context: &'a dyn IoctlContext,
    ) -> FsFuture<'a, u64> {
        Box::pin(async move {
            match cmd {
                SECCOMP_IOCTL_NOTIF_RECV => {
                    // "Verify that we're not given garbage to keep struct
                    // extensible."
                    let mut given = [0u8; 80];
                    context.read(arg, &mut given)?;
                    if given.iter().any(|&byte| byte != 0) {
                        return Err(FsError::InvalidData);
                    }
                    match self.0.receive(current_task_id()) {
                        Ok((id, notification)) => {
                            if let Err(error) = context.write(arg, &notification) {
                                self.0.undeliver(id);
                                return Err(error);
                            }
                            Ok(0)
                        }
                        Err(FsError::WouldBlock) => {
                            // `NOTIF_RECV` is a blocking ioctl, whatever
                            // O_NONBLOCK says. Ask the generic ioctl path to
                            // rewind and retry, just like Linux's interruptible
                            // wait queue; the listener's readiness wakes
                            // poll/epoll observers immediately as well.
                            let _ = context.restart_after(1_000_000);
                            Err(FsError::WouldBlock)
                        }
                        Err(error) => Err(error),
                    }
                }
                SECCOMP_IOCTL_NOTIF_SEND => {
                    let mut input = [0u8; 24];
                    context.read(arg, &mut input)?;
                    let id = u64::from_ne_bytes(input[0..8].try_into().unwrap_or([0; 8]));
                    let value = i64::from_ne_bytes(input[8..16].try_into().unwrap_or([0; 8]));
                    let error = i32::from_ne_bytes(input[16..20].try_into().unwrap_or([0; 4]));
                    let flags = u32::from_ne_bytes(input[20..24].try_into().unwrap_or([0; 4]));
                    self.0.send(
                        UserNotifResponse {
                            value,
                            error,
                            flags,
                        },
                        id,
                    )?;
                    Ok(0)
                }
                SECCOMP_IOCTL_NOTIF_ID_VALID => {
                    let mut input = [0u8; 8];
                    context.read(arg, &mut input)?;
                    let id = u64::from_ne_bytes(input);
                    let valid = self.0.state.lock().pending.iter().any(|notification| {
                        notification.id == id && notification.response.is_none()
                    });
                    if valid {
                        Ok(0)
                    } else {
                        Err(FsError::NotFound)
                    }
                }
                SECCOMP_IOCTL_NOTIF_ADDFD => {
                    // `struct seccomp_notif_addfd`: id, flags, srcfd,
                    // newfd, newfd_flags — five fields, 24 bytes.
                    let mut input = [0u8; 24];
                    context.read(arg, &mut input)?;
                    let field = |offset: usize| {
                        u32::from_ne_bytes(input[offset..offset + 4].try_into().unwrap_or([0; 4]))
                    };
                    let id = u64::from_ne_bytes(input[0..8].try_into().unwrap_or([0; 8]));
                    let installed = self.0.addfd(
                        current_task_id(),
                        id,
                        field(8),
                        field(12),
                        field(16),
                        field(20),
                    )?;
                    Ok(u64::from(installed))
                }
                _ => Err(FsError::Unsupported),
            }
        })
    }
}

// ── Per-task state ──

#[derive(Clone, Default)]
struct TaskSeccomp {
    mode: u8,
    filter: Option<Arc<SeccompFilter>>,
}

const SHARDS: usize = 64;

#[repr(align(64))]
struct Shard(IrqSafeSpinLock<BTreeMap<u64, TaskSeccomp>>);

static TABLE: [Shard; SHARDS] = [const { Shard(IrqSafeSpinLock::new(BTreeMap::new())) }; SHARDS];

/// Number of tasks with a non-disabled mode. Zero keeps the syscall-entry
/// hook to a single atomic load on a system that never used seccomp.
static ACTIVE_TASKS: AtomicUsize = AtomicUsize::new(0);

/// Serialises every filter attach (with TSYNC's whole-group update) and the
/// fork-time copy against each other, standing in for Linux's `siglock`. TSYNC
/// takes the [`crate::exec_lock::CredGuard`] first. The syscall-entry reader
/// takes only its shard lock.
static MUTATION: IrqSafeSpinLock<()> = IrqSafeSpinLock::new(());

fn shard(task: u64) -> &'static IrqSafeSpinLock<BTreeMap<u64, TaskSeccomp>> {
    &TABLE[task as usize % SHARDS].0
}

fn get(task: u64) -> TaskSeccomp {
    shard(task).lock().get(&task).cloned().unwrap_or_default()
}

fn set(task: u64, st: TaskSeccomp) {
    let mut g = shard(task).lock();
    let now = st.mode;
    let old = if now == SECCOMP_MODE_DISABLED {
        g.remove(&task)
    } else {
        g.insert(task, st)
    };
    // `old` may be the last to hold its filters, so it goes after the lock.
    drop(g);
    let was = old.map_or(SECCOMP_MODE_DISABLED, |s| s.mode);
    // `set_task_syscall_work(SECCOMP)`, after the state it summarises is
    // visible: an entry that reads ACTIVE then finds the filter. Disabling
    // (only at release) forgets the summary instead of claiming NONE, so a
    // racing entry recomputes it from the table.
    let work = if now == SECCOMP_MODE_DISABLED {
        SECCOMP_WORK_UNKNOWN
    } else {
        SECCOMP_WORK_ACTIVE
    };
    let _ = crate::task::with_task_ref(task, |t| t.seccomp_work.store(work, Ordering::Release));
    match (was == SECCOMP_MODE_DISABLED, now == SECCOMP_MODE_DISABLED) {
        (true, false) => {
            ACTIVE_TASKS.fetch_add(1, Ordering::Release);
        }
        (false, true) => {
            ACTIVE_TASKS.fetch_sub(1, Ordering::Release);
        }
        _ => {}
    }
}

/// `get_nth_filter`: filter `off` of `task`'s chain, counted from the oldest.
/// `EINVAL` if the task is not in filter mode, `ENOENT` past the newest.
fn nth_filter(task: u64, off: u64) -> Result<Arc<SeccompFilter>, i64> {
    let st = get(task);
    let top = match (st.mode, st.filter) {
        (SECCOMP_MODE_FILTER, Some(top)) => top,
        _ => return Err(EINVAL),
    };
    let count = top.chain_len() as u64;
    if off >= count {
        return Err(ENOENT);
    }
    let mut filter = top;
    for _ in 0..count - off - 1 {
        let Some(prev) = filter.prev.clone() else {
            return Err(ENOENT);
        };
        filter = prev;
    }
    Ok(filter)
}

/// The checks of `seccomp_get_filter` and `seccomp_get_metadata` on the
/// tracer `tracer`: `CAP_SYS_ADMIN`, and no seccomp of its own, which could
/// otherwise learn its way past its filters (`EACCES`).
fn may_read_filters(tracer: u64) -> bool {
    const CAP_SYS_ADMIN: u32 = 21;
    crate::handlers::capable(CAP_SYS_ADMIN) && mode_of(tracer) == SECCOMP_MODE_DISABLED
}

/// PTRACE_SECCOMP_GET_FILTER (`seccomp_get_filter`): the program of filter
/// `off` of `task` as it was given, copied to `data` unless that is null.
/// Returns its length in instructions.
pub fn get_filter(tracer: u64, task: u64, off: u64, data: u64) -> SyscallReturn {
    if !may_read_filters(tracer) {
        return err(EACCES);
    }
    let filter = match nth_filter(task, off) {
        Ok(f) => f,
        Err(e) => return err(e),
    };
    if filter.orig.is_empty() {
        return err(EMEDIUMTYPE);
    }
    if data != 0 {
        let mut bytes = Vec::with_capacity(filter.orig.len() * 8);
        for ins in &filter.orig {
            bytes.extend_from_slice(&ins.code.to_ne_bytes());
            bytes.push(ins.jt);
            bytes.push(ins.jf);
            bytes.extend_from_slice(&ins.k.to_ne_bytes());
        }
        // SAFETY: the tracer's user pointer, range-checked by the copy.
        if unsafe { crate::handlers::copy_to_user(data, &bytes) }.is_err() {
            return err(EFAULT);
        }
    }
    SyscallReturn::ok(filter.orig.len() as u64)
}

/// PTRACE_SECCOMP_GET_METADATA (`seccomp_get_metadata`): `struct
/// seccomp_metadata { filter_off; flags }` of the filter whose `filter_off`
/// the tracer put at `data`, in at most `size` bytes, no fewer than the
/// offset's 8 (`EINVAL`). Returns the bytes written.
pub fn get_metadata(tracer: u64, task: u64, size: u64, data: u64) -> SyscallReturn {
    if !may_read_filters(tracer) {
        return err(EACCES);
    }
    let size = size.min(16) as usize;
    if size < 8 {
        return err(EINVAL);
    }
    let mut off = [0u8; 8];
    // SAFETY: as above.
    if unsafe { crate::handlers::copy_from_user(&mut off, data) }.is_err() {
        return err(EFAULT);
    }
    let off = u64::from_ne_bytes(off);
    let filter = match nth_filter(task, off) {
        Ok(f) => f,
        Err(e) => return err(e),
    };
    let flags = if filter.log {
        u64::from(SECCOMP_FILTER_FLAG_LOG)
    } else {
        0
    };
    let mut md = [0u8; 16];
    md[..8].copy_from_slice(&off.to_ne_bytes());
    md[8..].copy_from_slice(&flags.to_ne_bytes());
    // SAFETY: as above.
    if unsafe { crate::handlers::copy_to_user(data, &md[..size]) }.is_err() {
        return err(EFAULT);
    }
    SyscallReturn::ok(size as u64)
}

/// `PR_GET_SECCOMP` / `/proc/<pid>/status` `Seccomp:` — `seccomp.mode`
/// verbatim, so a task a `RET_KILL` condemned reads `SECCOMP_MODE_DEAD` (3)
/// while it dies, as on Linux.
pub fn mode_of(task: u64) -> u8 {
    if ACTIVE_TASKS.load(Ordering::Acquire) == 0 {
        return SECCOMP_MODE_DISABLED;
    }
    get(task).mode
}

/// `/proc/<pid>/status` `Seccomp_filters:` — `atomic_read(&filter_count)`.
pub fn filter_count_of(task: u64) -> usize {
    if ACTIVE_TASKS.load(Ordering::Acquire) == 0 {
        return 0;
    }
    get(task)
        .filter
        .as_ref()
        .map_or(0, SeccompFilter::chain_len)
}

/// `copy_seccomp` (kernel/fork.c): a child of any `clone` shares its
/// parent's filter chain and mode. A new thread is in its thread group by now,
/// so an attach with TSYNC either finds it there or is found here. The lock is
/// what tells, also when no task had a filter yet.
pub fn fork(parent: u64, child: u64) {
    let _m = MUTATION.lock();
    let st = get(parent);
    if st.mode == SECCOMP_MODE_DISABLED {
        return;
    }
    set(child, st);
    // "Explicitly enable no_new_privs here in case it got set": "the seccomp
    // state and nnp must be in sync".
    if crate::handlers::task_no_new_privs(parent) {
        crate::handlers::task_set_no_new_privs(child);
    }
}

/// Task teardown (`seccomp_filter_release`).
pub fn release_task(task: u64) {
    if ACTIVE_TASKS.load(Ordering::Acquire) == 0 {
        return;
    }
    if let Some(top) = get(task).filter {
        let mut filter = Some(&top);
        while let Some(current) = filter {
            if let Some(listener) = current.listener.as_ref() {
                listener.cancel_task(task);
            }
            filter = current.prev.as_ref();
        }
    }
    set(task, TaskSeccomp::default());
}

#[doc(hidden)]
pub fn __test_reset_task(task: u64) {
    release_task(task);
}

// ── Syscall-entry enforcement ──

/// What [`evaluate`] decided for one syscall.
#[derive(Clone, Debug)]
pub enum Verdict {
    /// Run the syscall.
    Allow,
    /// Skip it and return this value (already a negated errno).
    Return(i64),
    /// Skip it and raise SIGSYS (`SYS_SECCOMP`, `si_errno = data`).
    Trap(u16),
    /// Kill the whole thread group with SIGSYS and a core dump.
    KillProcess(u16),
    /// Kill only this thread with SIGSYS (others remain).
    KillThread,
    /// Strict mode: a syscall outside the four; the thread dies of SIGKILL.
    StrictKill,
    /// RET_TRACE with a tracer that asked for PTRACE_EVENT_SECCOMP.
    TraceEvent(u16),
    /// RET_USER_NOTIF with the listener from the filter that won action
    /// precedence. The listener queues its ABI record before the tracee
    /// parks and retries the syscall entry.
    UserNotif(Arc<UserNotifListener>),
}

/// The decision for native syscall `nr` of `task`, without acting on it.
pub fn evaluate(task: u64, nr: u32, ip: u64, args: [u64; 6]) -> Verdict {
    evaluate_arch(task, nr, AUDIT_ARCH_NATIVE, ip, args)
}

/// [`evaluate`] for a call of `arch` (`AUDIT_ARCH_NATIVE`, or
/// `AUDIT_ARCH_I386` for an x86_64 `int 0x80` call, whose `nr` is an
/// i386 number). The constant-action cache describes native numbers only,
/// so an i386 call always runs the filters (Linux keeps a separate compat
/// bitmap; NARF has none yet), and strict mode admits the i386 set.
pub fn evaluate_arch(task: u64, nr: u32, arch: u32, ip: u64, args: [u64; 6]) -> Verdict {
    let native = arch == AUDIT_ARCH_NATIVE;
    let st = {
        let map = shard(task).lock();
        let Some(st) = map.get(&task) else {
            return Verdict::Allow;
        };
        // `seccomp_cache_check_allow`: decided without running BPF, and
        // without bouncing the shared filter's reference count.
        if native
            && st.mode == SECCOMP_MODE_FILTER
            && st.filter.as_ref().is_some_and(|f| f.cache_allows(nr))
        {
            return Verdict::Allow;
        }
        st.clone()
    };
    match st.mode {
        SECCOMP_MODE_DISABLED => Verdict::Allow,
        SECCOMP_MODE_STRICT => {
            let allowed: &[u32] = if native {
                &STRICT_ALLOWED
            } else {
                &STRICT_ALLOWED_I386
            };
            if allowed.contains(&nr) {
                Verdict::Allow
            } else {
                Verdict::StrictKill
            }
        }
        SECCOMP_MODE_FILTER => {
            let Some(top) = st.filter else {
                // "Ensure unexpected behavior doesn't result in failing open."
                return Verdict::KillProcess(0);
            };
            let sd = SeccompData {
                nr: nr as i32,
                arch,
                instruction_pointer: ip,
                args,
            };
            let (ret, _log, listener) = run_filters(&top, &sd);
            let data = (ret & SECCOMP_RET_DATA) as u16;
            match ret & SECCOMP_RET_ACTION_FULL {
                SECCOMP_RET_ERRNO => Verdict::Return(-(i64::from(u32::from(data).min(MAX_ERRNO)))),
                SECCOMP_RET_TRAP => Verdict::Trap(data),
                SECCOMP_RET_TRACE => {
                    if crate::ptrace::seccomp_event_enabled(task) {
                        Verdict::TraceEvent(data)
                    } else {
                        Verdict::Return(-ENOSYS)
                    }
                }
                // A user-notification action may come from a filter installed
                // without NEW_LISTENER. Linux answers ENOSYS in that case.
                SECCOMP_RET_USER_NOTIF => listener
                    .map(Verdict::UserNotif)
                    .unwrap_or(Verdict::Return(-ENOSYS)),
                SECCOMP_RET_LOG | SECCOMP_RET_ALLOW => Verdict::Allow,
                SECCOMP_RET_KILL_THREAD => {
                    let pid = crate::handlers::task_to_pid_raw(task).unwrap_or(task);
                    if crate::handlers::thread_group_live_count(pid) <= 1 {
                        Verdict::KillProcess(data)
                    } else {
                        Verdict::KillThread
                    }
                }
                _ => Verdict::KillProcess(data),
            }
        }
        // Surviving a RET_KILL is meant to be impossible; die again.
        _ => Verdict::StrictKill,
    }
}

/// True when the calling task is under seccomp (one atomic load when no task
/// in the system is).
#[inline]
pub fn active() -> bool {
    ACTIVE_TASKS.load(Ordering::Acquire) != 0 && get(current_task_id()).mode != 0
}

/// `__secure_computing`, run at syscall entry after the ptrace entry stop.
/// Returns the syscall number that must be dispatched. `None` means the
/// filter (or its ptrace stop) consumed the call; its return value or signal
/// frame has then been installed on `ctx`.
#[inline]
pub fn secure_computing(ctx: &mut dyn TrapContext, nr: u32) -> Option<u32> {
    if ACTIVE_TASKS.load(Ordering::Acquire) == 0 {
        return Some(nr);
    }
    // `SYSCALL_WORK_SECCOMP` clear: this task has no filter and no strict
    // mode, so the entry never touches the seccomp table.
    if current_seccomp_work() == Some(SECCOMP_WORK_NONE) {
        return Some(nr);
    }
    secure_computing_slow(ctx, nr)
}

/// `SYSCALL_WORK_SECCOMP` states (see `Task::seccomp_work`).
pub(crate) const SECCOMP_WORK_UNKNOWN: u8 = 0;
pub(crate) const SECCOMP_WORK_NONE: u8 = 1;
pub(crate) const SECCOMP_WORK_ACTIVE: u8 = 2;

/// The current task's summary, or `None` when no `Task` is published for
/// it (kernel-test fixtures), which always takes the table path.
#[inline]
fn current_seccomp_work() -> Option<u8> {
    let ptr = narf_scheduler::stackful::current_user_context().cast::<crate::task::Task>();
    if ptr.is_null() {
        return None;
    }
    // SAFETY: `publish_current_task` installs `Arc::as_ptr(task)` and the
    // in-flight `UserTaskFuture` retains that Arc for this whole syscall.
    let task = unsafe { &*ptr };
    // A skip must never be granted to the wrong task: confirm the published
    // owner is the task the scheduler is running.
    (task.tid == current_task_id()).then(|| task.seccomp_work.load(Ordering::Acquire))
}

/// Resolve an UNKNOWN summary for `task` after reading its table row.
/// `set` stores ACTIVE after publishing a filter, so the compare-exchange
/// can only install NONE when no publish raced past the read: a filter that
/// lands concurrently either fails the exchange or overwrites NONE.
fn note_seccomp_work(task: u64, mode: u8) {
    let work = if mode == SECCOMP_MODE_DISABLED {
        SECCOMP_WORK_NONE
    } else {
        SECCOMP_WORK_ACTIVE
    };
    let _ = crate::task::with_task_ref(task, |t| {
        let _ = t.seccomp_work.compare_exchange(
            SECCOMP_WORK_UNKNOWN,
            work,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    });
}

#[cfg(feature = "kernel-test")]
pub(crate) fn __test_seccomp_work(task: u64) -> Option<u8> {
    crate::task::with_task_ref(task, |t| t.seccomp_work.load(Ordering::Acquire))
}

/// The call `nr` that nothing in the filter chain stopped, or `None` with
/// `-ENOSYS` for a native number of this kernel's own range.
///
/// A filter is written against the numbers Linux gives calls on the
/// architecture it tests for. For a task with one, the private range is
/// therefore what it is on Linux: numbers without a system call, so that a
/// call has the one number the filter judges it by. The filter still sees the
/// number first, and an action it has for unknown calls takes effect.
fn let_through(ctx: &mut dyn TrapContext, task: u64, nr: u32, arch: u32) -> Option<u32> {
    if crate::syscall::is_private_number(nr)
        && arch == AUDIT_ARCH_NATIVE
        && mode_of(task) == SECCOMP_MODE_FILTER
    {
        ctx.set_return(SyscallReturn::not_implemented());
        return None;
    }
    Some(nr)
}

#[inline(never)]
fn secure_computing_slow(ctx: &mut dyn TrapContext, nr: u32) -> Option<u32> {
    let task = current_task_id();
    if crate::task::with_task_ref(task, |t| {
        t.seccomp_work.load(Ordering::Acquire) == SECCOMP_WORK_UNKNOWN
    }) == Some(true)
    {
        // Read the row only after observing UNKNOWN (see note_seccomp_work).
        let mode = shard(task)
            .lock()
            .get(&task)
            .map_or(SECCOMP_MODE_DISABLED, |s| s.mode);
        note_seccomp_work(task, mode);
        if mode == SECCOMP_MODE_DISABLED {
            return Some(nr);
        }
    }
    // `if (IS_ENABLED(CONFIG_CHECKPOINT_RESTORE) && unlikely(current->ptrace &
    // PT_SUSPEND_SECCOMP)) return 0;`
    if crate::ptrace::seccomp_suspended(task) {
        return Some(nr);
    }
    let a = *ctx.args();
    let args = [a.arg0, a.arg1, a.arg2, a.arg3, a.arg4, a.arg5];
    let arch = syscall_arch(ctx);
    match evaluate_arch(task, nr, arch, ctx.rip(), args) {
        Verdict::Allow => let_through(ctx, task, nr, arch),
        Verdict::Return(v) => {
            ctx.set_return(SyscallReturn::ok(v as u64));
            None
        }
        Verdict::Trap(data) => {
            // `syscall_rollback`: the handler sees the original registers,
            // the syscall number in the return register included.
            ctx.set_return(SyscallReturn::ok(u64::from(nr)));
            crate::handlers::force_sigsys_seccomp(ctx, task, nr, arch, data, false);
            None
        }
        Verdict::KillProcess(data) => {
            mark_dead(task);
            ctx.set_return(SyscallReturn::ok(u64::from(nr)));
            crate::handlers::force_sigsys_seccomp(ctx, task, nr, arch, data, true);
            None
        }
        Verdict::KillThread => {
            mark_dead(task);
            // `do_exit(SIGSYS)`: this thread only, killed-by-signal status.
            crate::handlers::exit_current_thread(ctx, 31);
            None
        }
        Verdict::StrictKill => {
            mark_dead(task);
            // `do_exit(SIGKILL)`.
            crate::handlers::exit_current_thread(ctx, 9);
            None
        }
        Verdict::TraceEvent(data) => {
            match crate::ptrace::ptrace_report_seccomp(ctx, nr, u64::from(data)) {
                // The tracer let it through (or replaced the number with
                // another allowed one): recheck, as `__seccomp_filter(.., true)`.
                Some(new_nr) if new_nr >= 0 => {
                    let new_nr = new_nr as u32;
                    let a = *ctx.args();
                    let args = [a.arg0, a.arg1, a.arg2, a.arg3, a.arg4, a.arg5];
                    match evaluate_arch(task, new_nr, arch, ctx.rip(), args) {
                        Verdict::Allow | Verdict::TraceEvent(_) => {
                            let_through(ctx, task, new_nr, arch)
                        }
                        _ => {
                            // A recheck that is not ALLOW skips without a
                            // second action, like `__seccomp_filter`
                            // returning -1 from the recursive call.
                            None
                        }
                    }
                }
                // Skipped by the tracer (nr set to -1) or a fatal signal.
                _ => None,
            }
        }
        Verdict::UserNotif(listener) => match listener.wait_or_queue(
            task,
            SeccompData {
                nr: nr as i32,
                arch,
                instruction_pointer: ctx.rip(),
                args,
            },
        ) {
            UserNotifWait::Response(response)
                if response.flags & SECCOMP_USER_NOTIF_FLAG_CONTINUE != 0 =>
            {
                let_through(ctx, task, nr, arch)
            }
            UserNotifWait::Response(response) => {
                let value = if response.error == 0 {
                    response.value
                } else {
                    i64::from(response.error)
                };
                ctx.set_return(SyscallReturn::ok(value as u64));
                None
            }
            UserNotifWait::Queued | UserNotifWait::Waiting => {
                // The target is not permitted to dispatch until the monitor
                // answers. Re-execution preserves its original registers;
                // each retry finds the same request or consumes its reply.
                if crate::handlers::has_interrupting_signal(task) {
                    listener.cancel_task(task);
                    ctx.set_return(SyscallReturn::ok((-EINTR) as u64));
                } else if !crate::handlers::park_reexecute_on_io(ctx) {
                    // Kernel-test/early contexts have no user-task executor to
                    // park. Surface the same unavailable-monitor result rather
                    // than busy-spinning in Ring 0.
                    listener.cancel_task(task);
                    ctx.set_return(SyscallReturn::ok((-ENOSYS) as u64));
                }
                None
            }
        },
    }
}

fn mark_dead(task: u64) {
    let mut st = get(task);
    st.mode = SECCOMP_MODE_DEAD;
    set(task, st);
}

// ── seccomp(2) / prctl(PR_SET_SECCOMP) ──

/// `seccomp_set_mode_strict`.
fn set_mode_strict() -> SyscallReturn {
    let task = current_task_id();
    let _m = MUTATION.lock();
    let mut st = get(task);
    if st.mode != SECCOMP_MODE_DISABLED && st.mode != SECCOMP_MODE_STRICT {
        return err(EINVAL);
    }
    st.mode = SECCOMP_MODE_STRICT;
    set(task, st);
    // seccomp_assign_mode(current, SECCOMP_MODE_STRICT, 0): strict mode has
    // no flags, so it always asks for the speculation mitigations.
    crate::speculation::seccomp_mitigate(task);
    SyscallReturn::ok(0)
}

/// `seccomp_prepare_user_filter` + `seccomp_prepare_filter` +
/// `bpf_prog_create_from_user`, in their errno order.
fn prepare_user_filter(task: u64, uargs: u64) -> Result<(Vec<SockFilter>, Vec<SockFilter>), i64> {
    // struct sock_fprog { unsigned short len; struct sock_filter *filter; }
    let mut fprog = [0u8; 16];
    // SAFETY: copy_from_user range-checks and fault-contains the user source.
    if unsafe { copy_from_user(&mut fprog, uargs) }.is_err() {
        return Err(EFAULT);
    }
    let len = u16::from_ne_bytes([fprog[0], fprog[1]]) as usize;
    let filter = u64::from_ne_bytes(fprog[8..16].try_into().unwrap_or([0; 8]));
    if len == 0 || len > BPF_MAXINSNS {
        return Err(EINVAL);
    }
    // CAP_SYS_ADMIN in the task's user namespace, or no_new_privs.
    const CAP_SYS_ADMIN: u32 = 21;
    if !crate::handlers::task_no_new_privs(task)
        && !crate::handlers::capable_in_own_ns(CAP_SYS_ADMIN)
    {
        return Err(EACCES);
    }
    // bpf_check_basics_ok: a NULL program is EINVAL.
    if filter == 0 {
        return Err(EINVAL);
    }
    let mut raw = alloc::vec![0u8; len * 8];
    // SAFETY: as above.
    if unsafe { copy_from_user(&mut raw, filter) }.is_err() {
        return Err(EFAULT);
    }
    let prog: Vec<SockFilter> = raw.chunks_exact(8).map(SockFilter::from_bytes).collect();
    let orig = prog.clone();
    validate(prog).map(|prog| (prog, orig)).ok_or(EINVAL)
}

/// `seccomp_set_mode_filter`.
fn set_mode_filter(flags: u32, uargs: u64) -> SyscallReturn {
    let task = current_task_id();
    if flags & !SECCOMP_FILTER_FLAG_MASK != 0 {
        return err(EINVAL);
    }
    if flags & SECCOMP_FILTER_FLAG_TSYNC != 0
        && flags & SECCOMP_FILTER_FLAG_NEW_LISTENER != 0
        && flags & SECCOMP_FILTER_FLAG_TSYNC_ESRCH == 0
    {
        return err(EINVAL);
    }
    if flags & SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV != 0
        && flags & SECCOMP_FILTER_FLAG_NEW_LISTENER == 0
    {
        return err(EINVAL);
    }
    let (prog, orig) = match prepare_user_filter(task, uargs) {
        Ok(p) => p,
        Err(e) => return err(e),
    };
    // "Make sure we cannot change seccomp or nnp state via TSYNC while another
    // thread is in the middle of calling exec." Killed, the thread does not see
    // the EINVAL.
    let _guard = if flags & SECCOMP_FILTER_FLAG_TSYNC != 0 {
        match crate::exec_lock::CredGuard::lock_killable(task) {
            Ok(guard) => Some(guard),
            Err(crate::exec_lock::Interrupted) => return err(EINVAL),
        }
    } else {
        None
    };
    let _m = MUTATION.lock();
    let st = get(task);
    // seccomp_may_assign_mode.
    if st.mode != SECCOMP_MODE_DISABLED && st.mode != SECCOMP_MODE_FILTER {
        return err(EINVAL);
    }
    // seccomp_attach_filter: the path length, 4 instructions of penalty per
    // filter already on the chain.
    let mut total = prog.len();
    let mut w = st.filter.as_ref();
    while let Some(f) = w {
        total += f.prog.len() + 4;
        w = f.prev.as_ref();
    }
    if total > MAX_INSNS_PER_PATH {
        return err(ENOMEM);
    }
    // `has_duplicate_listener`: one listener on a chain, as long as a
    // descriptor of it is open somewhere.
    if flags & SECCOMP_FILTER_FLAG_NEW_LISTENER != 0 && chain_has_listener(st.filter.as_ref()) {
        return err(EBUSY);
    }
    let pid = crate::handlers::task_to_pid_raw(task).unwrap_or(task);
    let siblings: Vec<u64> = if flags & SECCOMP_FILTER_FLAG_TSYNC != 0 {
        crate::handlers::thread_group_members(pid)
            .into_iter()
            .filter(|&t| t != task && !crate::handlers::task_is_exiting(t))
            .collect()
    } else {
        Vec::new()
    };
    // seccomp_can_sync_threads: every other live thread is unfiltered or
    // already runs an ancestor of the caller's chain.
    for &t in &siblings {
        let ts = get(t);
        let ok = ts.mode == SECCOMP_MODE_DISABLED
            || (ts.mode == SECCOMP_MODE_FILTER
                && is_ancestor(ts.filter.as_ref(), st.filter.as_ref()));
        if !ok {
            if flags & SECCOMP_FILTER_FLAG_TSYNC_ESRCH != 0 {
                return err(ESRCH);
            }
            let tid = crate::handlers::task_to_linux_tid_raw(t).unwrap_or(t);
            return SyscallReturn::ok(crate::handlers::report_pid_to(task, tid));
        }
    }
    let listener =
        (flags & SECCOMP_FILTER_FLAG_NEW_LISTENER != 0).then(|| Arc::new(UserNotifListener::new()));
    let mut filter = SeccompFilter::new(
        prog,
        st.filter.clone(),
        flags & SECCOMP_FILTER_FLAG_LOG != 0,
        listener.clone(),
    );
    filter.orig = orig;
    let filter = Arc::new(filter);
    // Reserve the descriptor before publishing the filter: an EMFILE must not
    // leave a task permanently subject to RET_USER_NOTIF with no monitor able
    // to receive the request.  `fd::install` honours RLIMIT_NOFILE.
    let listener_fd = if let Some(listener) = listener.as_ref() {
        let ops: TcbArc<dyn FileOps> = TcbArc::new(UserNotifFile(listener.clone()));
        match crate::fd::install(
            task,
            crate::fd::FdEntry {
                ops,
                offset: 0,
                flags: 0,
                status_flags: crate::fd::O_RDWR,
            },
        ) {
            Some(fd) => Some(fd),
            None => return err(EMFILE),
        }
    } else {
        None
    };
    set(
        task,
        TaskSeccomp {
            mode: SECCOMP_MODE_FILTER,
            filter: Some(filter.clone()),
        },
    );
    // seccomp_assign_mode: "assume default seccomp processes want spec flaw
    // mitigation", unless the filter was installed with SPEC_ALLOW.
    let mitigate = flags & SECCOMP_FILTER_FLAG_SPEC_ALLOW == 0;
    if mitigate {
        crate::speculation::seccomp_mitigate(task);
    }
    // seccomp_sync_threads.
    let nnp = crate::handlers::task_no_new_privs(task);
    for &t in &siblings {
        if nnp {
            crate::handlers::task_set_no_new_privs(t);
        }
        // Only a thread this call moves into seccomp is assigned the mode.
        let entering = get(t).mode == SECCOMP_MODE_DISABLED;
        set(
            t,
            TaskSeccomp {
                mode: SECCOMP_MODE_FILTER,
                filter: Some(filter.clone()),
            },
        );
        if entering && mitigate {
            crate::speculation::seccomp_mitigate(t);
        }
    }
    SyscallReturn::ok(listener_fd.unwrap_or(0) as u64)
}

/// `seccomp_get_action_avail`.
fn get_action_avail(uargs: u64) -> SyscallReturn {
    let mut b = [0u8; 4];
    // SAFETY: copy_from_user range-checks and fault-contains the source.
    if unsafe { copy_from_user(&mut b, uargs) }.is_err() {
        return err(EFAULT);
    }
    match u32::from_ne_bytes(b) {
        SECCOMP_RET_KILL_PROCESS
        | SECCOMP_RET_KILL_THREAD
        | SECCOMP_RET_TRAP
        | SECCOMP_RET_ERRNO
        | SECCOMP_RET_USER_NOTIF
        | SECCOMP_RET_TRACE
        | SECCOMP_RET_LOG
        | SECCOMP_RET_ALLOW => SyscallReturn::ok(0),
        _ => err(EOPNOTSUPP),
    }
}

/// `seccomp_get_notif_sizes`: `struct seccomp_notif_sizes { __u16
/// seccomp_notif, seccomp_notif_resp, seccomp_data; }`.
fn get_notif_sizes(uargs: u64) -> SyscallReturn {
    let mut b = [0u8; 6];
    // sizeof struct seccomp_notif, seccomp_notif_resp, seccomp_data.
    b[0..2].copy_from_slice(&80u16.to_ne_bytes());
    b[2..4].copy_from_slice(&24u16.to_ne_bytes());
    b[4..6].copy_from_slice(&64u16.to_ne_bytes());

    // SAFETY: copy_to_user range-checks and fault-contains the destination.
    if unsafe { copy_to_user(uargs, &b) }.is_err() {
        return err(EFAULT);
    }
    SyscallReturn::ok(0)
}

/// `do_seccomp` — shared by `seccomp(2)` and `prctl(PR_SET_SECCOMP)`.
pub fn do_seccomp(op: u32, flags: u32, uargs: u64) -> SyscallReturn {
    match op {
        SECCOMP_SET_MODE_STRICT => {
            if flags != 0 || uargs != 0 {
                return err(EINVAL);
            }
            set_mode_strict()
        }
        SECCOMP_SET_MODE_FILTER => set_mode_filter(flags, uargs),
        SECCOMP_GET_ACTION_AVAIL => {
            if flags != 0 {
                return err(EINVAL);
            }
            get_action_avail(uargs)
        }
        SECCOMP_GET_NOTIF_SIZES => {
            if flags != 0 {
                return err(EINVAL);
            }
            get_notif_sizes(uargs)
        }
        _ => err(EINVAL),
    }
}

/// `prctl_set_seccomp`.
pub fn prctl_set_seccomp(mode: u64, filter: u64) -> SyscallReturn {
    match mode {
        1 => do_seccomp(SECCOMP_SET_MODE_STRICT, 0, 0),
        2 => do_seccomp(SECCOMP_SET_MODE_FILTER, 0, filter),
        _ => err(EINVAL),
    }
}

// ── Tests ──

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    const fn stmt(code: u16, k: u32) -> SockFilter {
        SockFilter {
            code,
            jt: 0,
            jf: 0,
            k,
        }
    }
    const fn jump(code: u16, k: u32, jt: u8, jf: u8) -> SockFilter {
        SockFilter { code, jt, jf, k }
    }

    fn sd(nr: i32) -> SeccompData {
        SeccompData {
            nr,
            arch: AUDIT_ARCH_NATIVE,
            instruction_pointer: 0x1234_5678_9abc,
            args: [1, 2, 3, 0xdead_beef_0000_0007, 5, 6],
        }
    }

    /// The validator accepts what Linux accepts and refuses what it refuses.
    fn smoke_seccomp_validator_matches_linux() -> TestResult {
        let ok = |p: &[SockFilter]| validate(p.to_vec()).is_some();
        let ret_allow = stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
        if !ok(&[ret_allow]) {
            return TestResult::Fail("RET ALLOW refused");
        }
        if ok(&[]) {
            return TestResult::Fail("empty program accepted");
        }
        if ok(&[stmt(BPF_LD | BPF_W | BPF_ABS, 0)]) {
            return TestResult::Fail("program not ending in RET accepted");
        }
        // Misaligned and out-of-range seccomp_data loads.
        if ok(&[stmt(BPF_LD | BPF_W | BPF_ABS, 2), ret_allow]) {
            return TestResult::Fail("misaligned load accepted");
        }
        if ok(&[stmt(BPF_LD | BPF_W | BPF_ABS, 64), ret_allow]) {
            return TestResult::Fail("load past seccomp_data accepted");
        }
        // Half-word / byte / indirect loads are classic BPF but not seccomp.
        if ok(&[stmt(BPF_LD | BPF_H | BPF_ABS, 0), ret_allow]) {
            return TestResult::Fail("BPF_H load accepted");
        }
        if ok(&[stmt(BPF_LD | BPF_W | BPF_IND, 0), ret_allow]) {
            return TestResult::Fail("BPF_IND load accepted");
        }
        // BPF_MOD passes bpf_check_classic but not seccomp_check_filter.
        if ok(&[stmt(BPF_ALU | BPF_MOD | BPF_K, 3), ret_allow]) {
            return TestResult::Fail("BPF_MOD accepted");
        }
        // Division by a zero constant, an oversized shift, a jump past the end.
        if ok(&[stmt(BPF_ALU | BPF_DIV | BPF_K, 0), ret_allow]) {
            return TestResult::Fail("DIV by constant 0 accepted");
        }
        if ok(&[stmt(BPF_ALU | BPF_LSH | BPF_K, 32), ret_allow]) {
            return TestResult::Fail("LSH by 32 accepted");
        }
        if ok(&[jump(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0), ret_allow]) {
            return TestResult::Fail("jump past the end accepted");
        }
        if ok(&[stmt(BPF_JMP | BPF_JA, 1), ret_allow]) {
            return TestResult::Fail("JA past the end accepted");
        }
        // Reading a scratch cell nobody wrote.
        if ok(&[stmt(BPF_LD | BPF_MEM, 0), ret_allow]) {
            return TestResult::Fail("read of an unwritten scratch cell accepted");
        }
        if !ok(&[stmt(BPF_ST, 0), stmt(BPF_LD | BPF_MEM, 0), ret_allow]) {
            return TestResult::Fail("store-then-load refused");
        }
        if ok(&[stmt(BPF_ST, 16), ret_allow]) {
            return TestResult::Fail("scratch cell 16 accepted");
        }
        // LEN becomes an immediate 64.
        match validate(alloc::vec![
            stmt(BPF_LD | BPF_W | BPF_LEN, 0),
            stmt(BPF_RET | BPF_A, 0)
        ]) {
            Some(p) if run(&p, &sd(0)) == 64 => {}
            _ => return TestResult::Fail("BPF_LEN did not load sizeof(seccomp_data)"),
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace/seccomp", smoke_seccomp_validator_matches_linux);

    /// The interpreter reads seccomp_data the way Linux lays it out, and
    /// runtime division by zero ends the program with 0 (KILL_THREAD).
    fn smoke_seccomp_interpreter_semantics() -> TestResult {
        // nr == 39 ? ERRNO(7) : ALLOW
        let p = validate(alloc::vec![
            stmt(BPF_LD | BPF_W | BPF_ABS, 0),
            jump(BPF_JMP | BPF_JEQ | BPF_K, 39, 0, 1),
            stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | 7),
            stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        ])
        .unwrap_or_default();
        if run(&p, &sd(39)) != SECCOMP_RET_ERRNO | 7 || run(&p, &sd(40)) != SECCOMP_RET_ALLOW {
            return TestResult::Fail("nr match");
        }
        // args[3] high word, instruction pointer halves, arch.
        let load = |off: u32| {
            let p = validate(alloc::vec![
                stmt(BPF_LD | BPF_W | BPF_ABS, off),
                stmt(BPF_RET | BPF_A, 0)
            ])
            .unwrap_or_default();
            run(&p, &sd(1))
        };
        if load(4) != AUDIT_ARCH_NATIVE
            || load(8) != 0x5678_9abc
            || load(12) != 0x1234
            || load(16 + 3 * 8) != 7
            || load(16 + 3 * 8 + 4) != 0xdead_beef
        {
            return TestResult::Fail("seccomp_data field offsets");
        }
        // A / X with 0.
        let p = validate(alloc::vec![
            stmt(BPF_LD | BPF_IMM, 10),
            stmt(BPF_LDX | BPF_IMM, 0),
            stmt(BPF_ALU | BPF_DIV | BPF_X, 0),
            stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        ])
        .unwrap_or_default();
        if run(&p, &sd(0)) != 0 {
            return TestResult::Fail("runtime divide by zero did not return 0");
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace/seccomp", smoke_seccomp_interpreter_semantics);

    /// Across a chain the lowest action wins, KILL_PROCESS below everything.
    fn smoke_seccomp_chain_precedence() -> TestResult {
        let f = |ret: u32, prev: Option<Arc<SeccompFilter>>| {
            Arc::new(SeccompFilter::new(
                alloc::vec![stmt(BPF_RET | BPF_K, ret)],
                prev,
                false,
                None,
            ))
        };
        let a = f(SECCOMP_RET_ALLOW, None);
        let b = f(SECCOMP_RET_ERRNO | 1, Some(a.clone()));
        let c = f(SECCOMP_RET_TRAP | 2, Some(b.clone()));
        if run_filters(&c, &sd(0)).0 != SECCOMP_RET_TRAP | 2 {
            return TestResult::Fail("TRAP did not outrank ERRNO");
        }
        let d = f(SECCOMP_RET_KILL_PROCESS, Some(c.clone()));
        if run_filters(&d, &sd(0)).0 != SECCOMP_RET_KILL_PROCESS {
            return TestResult::Fail("KILL_PROCESS did not outrank everything");
        }
        if !is_ancestor(Some(&a), Some(&d)) || is_ancestor(Some(&d), Some(&a)) {
            return TestResult::Fail("is_ancestor");
        }
        if d.chain_len() != 4 {
            return TestResult::Fail("chain length");
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace/seccomp", smoke_seccomp_chain_precedence);

    /// The action cache (Linux `seccomp_cache_prepare`) marks a syscall
    /// allowed only when every filter on the chain returns ALLOW for it
    /// without reading an argument or the IP; every other number — denied,
    /// arg-dependent, IP-dependent, LOG, or decided by an instruction the
    /// emulator does not model — still runs the BPF and still denies.
    fn smoke_seccomp_action_cache_edges() -> TestResult {
        const GETPID: u32 = 39;
        const WRITE: u32 = 1;
        const READ: u32 = 0;
        const UNAME: u32 = 63;
        const OPENAT: u32 = 257;
        let errno = |e: u32| stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | e);
        let allow = stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
        let load_nr = stmt(BPF_LD | BPF_W | BPF_ABS, 0);
        // Filter 1, the shape systemd and libseccomp emit: check the arch,
        // deny getpid outright, make write depend on its first argument
        // (fd == 2 is refused), make read depend on the IP, log uname, and
        // allow everything else.
        let prog = alloc::vec![
            stmt(BPF_LD | BPF_W | BPF_ABS, 4),
            jump(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_NATIVE, 1, 0),
            stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
            load_nr,
            jump(BPF_JMP | BPF_JEQ | BPF_K, GETPID, 0, 1),
            errno(1),
            jump(BPF_JMP | BPF_JEQ | BPF_K, WRITE, 0, 3),
            stmt(BPF_LD | BPF_W | BPF_ABS, 16), // args[0] low word
            jump(BPF_JMP | BPF_JEQ | BPF_K, 2, 0, 1),
            errno(13),
            load_nr,
            jump(BPF_JMP | BPF_JEQ | BPF_K, READ, 0, 4),
            stmt(BPF_LD | BPF_W | BPF_ABS, 8), // instruction_pointer
            jump(BPF_JMP | BPF_JGT | BPF_K, 0x1000, 1, 0),
            errno(1),
            allow,
            jump(BPF_JMP | BPF_JEQ | BPF_K, UNAME, 0, 1),
            stmt(BPF_RET | BPF_K, SECCOMP_RET_LOG),
            allow,
        ];
        let Some(prog) = validate(prog) else {
            return TestResult::Fail("cache fixture failed validation");
        };
        let f1 = Arc::new(SeccompFilter::new(prog, None, false, None));
        if f1.cache_allows(GETPID) {
            return TestResult::Fail("a denied syscall was cached as allowed");
        }
        if f1.cache_allows(WRITE) {
            return TestResult::Fail("an argument-dependent syscall was cached as allowed");
        }
        if f1.cache_allows(READ) {
            return TestResult::Fail("an IP-dependent syscall was cached as allowed");
        }
        if f1.cache_allows(UNAME) {
            return TestResult::Fail("RET_LOG was cached as RET_ALLOW");
        }
        if !f1.cache_allows(OPENAT) {
            return TestResult::Fail("an unconditionally allowed syscall was not cached");
        }
        if f1.cache_allows(SECCOMP_CACHE_NR as u32) {
            return TestResult::Fail("a number past the bitmap was cached");
        }
        // An instruction the emulator does not model makes it uncacheable
        // even though this program does allow.
        let opaque = validate(alloc::vec![
            load_nr,
            stmt(BPF_ALU | BPF_ADD | BPF_K, 0),
            allow,
        ])
        .expect("opaque fixture validates");
        if Arc::new(SeccompFilter::new(opaque, None, false, None)).cache_allows(OPENAT) {
            return TestResult::Fail("an unmodelled ALU op was trusted by the cache");
        }
        // Filter 2 on top denies openat: the chain's cache drops it, and
        // keeps nothing filter 1 did not allow.
        let deny_openat = validate(alloc::vec![
            load_nr,
            jump(BPF_JMP | BPF_JEQ | BPF_K, OPENAT, 0, 1),
            errno(1),
            allow,
        ])
        .expect("deny-openat fixture validates");
        let f2 = Arc::new(SeccompFilter::new(
            deny_openat,
            Some(f1.clone()),
            false,
            None,
        ));
        if f2.cache_allows(OPENAT) || f2.cache_allows(GETPID) || f2.cache_allows(WRITE) {
            return TestResult::Fail("the chain cache allowed what a filter in it denies");
        }
        if !f2.cache_allows(UNAME + 1) {
            return TestResult::Fail("the chain cache lost a number both filters allow");
        }

        // End to end through evaluate(): cached and uncached numbers decide
        // exactly as the interpreter does.
        const TASK: u64 = 0x5ECC_0000;
        let _m = MUTATION.lock();
        set(
            TASK,
            TaskSeccomp {
                mode: SECCOMP_MODE_FILTER,
                filter: Some(f2),
            },
        );
        drop(_m);
        let verdict = |nr: u32, ip: u64, a0: u64| evaluate(TASK, nr, ip, [a0, 0, 0, 0, 0, 0]);
        let result = (|| {
            if !matches!(verdict(GETPID, 0x2000, 0), Verdict::Return(-1)) {
                return Err("getpid was not denied");
            }
            if !matches!(verdict(WRITE, 0x2000, 2), Verdict::Return(-13)) {
                return Err("write(2, ..) was not denied by its argument check");
            }
            if !matches!(verdict(WRITE, 0x2000, 1), Verdict::Allow) {
                return Err("write(1, ..) was denied");
            }
            if !matches!(verdict(READ, 0x10, 0), Verdict::Return(-1)) {
                return Err("read at a low IP was not denied by its IP check");
            }
            if !matches!(verdict(READ, 0x2000, 0), Verdict::Allow) {
                return Err("read at a high IP was denied");
            }
            if !matches!(verdict(OPENAT, 0x2000, 0), Verdict::Return(-1)) {
                return Err("openat was not denied by the top filter");
            }
            if !matches!(verdict(UNAME + 1, 0x2000, 0), Verdict::Allow) {
                return Err("a cached allow did not allow");
            }
            Ok(())
        })();
        release_task(TASK);
        match result {
            Ok(()) => TestResult::Pass,
            Err(e) => TestResult::Fail(e),
        }
    }
    kernel_test_in!("userspace/seccomp", smoke_seccomp_action_cache_edges);

    /// `SYSCALL_WORK_SECCOMP`: a registered task starts UNKNOWN, a filter
    /// install publishes ACTIVE, and the entry's NONE resolution can never
    /// overwrite an ACTIVE a filter install published.
    fn smoke_seccomp_task_work_summary() -> TestResult {
        const TID: u64 = 0x5ECC_1000;
        let task = crate::task::Task::new_registered(TID, TID);
        let result = (|| {
            if __test_seccomp_work(TID) != Some(SECCOMP_WORK_UNKNOWN) {
                return Err("a new task did not start UNKNOWN");
            }
            // The entry path resolves an unfiltered task to NONE.
            note_seccomp_work(TID, SECCOMP_MODE_DISABLED);
            if __test_seccomp_work(TID) != Some(SECCOMP_WORK_NONE) {
                return Err("an unfiltered task was not resolved to NONE");
            }
            let prog = validate(alloc::vec![stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)])
                .expect("allow-all validates");
            let filter = Arc::new(SeccompFilter::new(prog, None, false, None));
            {
                let _m = MUTATION.lock();
                set(
                    TID,
                    TaskSeccomp {
                        mode: SECCOMP_MODE_FILTER,
                        filter: Some(filter),
                    },
                );
            }
            if __test_seccomp_work(TID) != Some(SECCOMP_WORK_ACTIVE) {
                return Err("installing a filter did not publish ACTIVE");
            }
            // A stale entry-side resolution racing the install loses.
            note_seccomp_work(TID, SECCOMP_MODE_DISABLED);
            if __test_seccomp_work(TID) != Some(SECCOMP_WORK_ACTIVE) {
                return Err("a stale NONE overwrote ACTIVE");
            }
            Ok(())
        })();
        release_task(TID);
        drop(task);
        crate::task::release_task(TID);
        // After the task is gone its summary is unreachable: a late install
        // or resolution (a racing TSYNC, an exit/reap race) is a no-op, and
        // task ids are never reused, so no later task inherits it.
        note_seccomp_work(TID, SECCOMP_MODE_FILTER);
        if result.is_ok() && __test_seccomp_work(TID).is_some() {
            return TestResult::Fail("a released task's summary stayed reachable");
        }
        match result {
            Ok(()) => TestResult::Pass,
            Err(e) => TestResult::Fail(e),
        }
    }
    kernel_test_in!("userspace/seccomp", smoke_seccomp_task_work_summary);

    /// Listener IDs remain valid until SEND, RECV describes the exact
    /// seccomp_data payload, and CONTINUE is distinguishable from an emulated
    /// result before syscall dispatch re-enters the filter chain.
    fn smoke_seccomp_user_notification_queue() -> TestResult {
        let listener = UserNotifListener::new();
        let request = sd(110);
        if !matches!(listener.wait_or_queue(41, request), UserNotifWait::Queued) {
            return TestResult::Fail("first notification was not queued");
        }
        let (id, wire) = match listener.receive(0) {
            Ok(notification) => notification,
            Err(_) => return TestResult::Fail("listener did not receive queued notification"),
        };
        if id == 0
            || u64::from_ne_bytes(wire[0..8].try_into().unwrap_or([0; 8])) != id
            || i32::from_ne_bytes(wire[16..20].try_into().unwrap_or([0; 4])) != request.nr
            || u64::from_ne_bytes(wire[24..32].try_into().unwrap_or([0; 8]))
                != request.instruction_pointer
            || u64::from_ne_bytes(wire[56..64].try_into().unwrap_or([0; 8])) != request.args[3]
        {
            return TestResult::Fail("seccomp_notif wire layout");
        }
        if listener
            .send(
                UserNotifResponse {
                    value: 1234,
                    error: 0,
                    flags: 0,
                },
                id,
            )
            .is_err()
        {
            return TestResult::Fail("listener rejected response");
        }
        if listener
            .send(
                UserNotifResponse {
                    value: 0,
                    error: 0,
                    flags: 0,
                },
                id,
            )
            .is_ok()
        {
            return TestResult::Fail("listener accepted duplicate response");
        }
        match listener.wait_or_queue(41, request) {
            UserNotifWait::Response(response)
                if response.value == 1234 && response.error == 0 && response.flags == 0 => {}
            _ => return TestResult::Fail("listener did not deliver response once"),
        }
        if !matches!(listener.wait_or_queue(42, request), UserNotifWait::Queued) {
            return TestResult::Fail("continue notification was not queued");
        }
        let (id, _) = match listener.receive(0) {
            Ok(notification) => notification,
            Err(_) => return TestResult::Fail("continue notification was not received"),
        };
        if listener
            .send(
                UserNotifResponse {
                    value: 0,
                    error: 0,
                    flags: SECCOMP_USER_NOTIF_FLAG_CONTINUE,
                },
                id,
            )
            .is_err()
        {
            return TestResult::Fail("listener rejected CONTINUE");
        }
        match listener.wait_or_queue(42, request) {
            UserNotifWait::Response(response)
                if response.flags == SECCOMP_USER_NOTIF_FLAG_CONTINUE => {}
            _ => return TestResult::Fail("listener did not retain CONTINUE"),
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace/seccomp", smoke_seccomp_user_notification_queue);

    /// When the last descriptor of a listener is closed, the calls that wait
    /// and those that come later end with `ENOSYS`. An answer that was given
    /// before stays, and the chain may have a listener again.
    fn smoke_seccomp_user_notification_ends_with_the_listener() -> TestResult {
        let listener = Arc::new(UserNotifListener::new());
        let file = UserNotifFile(listener.clone());
        let ret_allow = alloc::vec![stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)];
        let filter = Arc::new(SeccompFilter::new(
            ret_allow,
            None,
            false,
            Some(listener.clone()),
        ));
        let request = sd(110);
        for task in [41, 42, 43] {
            if !matches!(listener.wait_or_queue(task, request), UserNotifWait::Queued) {
                return TestResult::Fail("a notification was not queued");
            }
        }
        let answered = listener.receive(0).map(|(id, _)| id);
        let received = listener.receive(0).map(|(id, _)| id);
        let (Ok(answered), Ok(received)) = (answered, received) else {
            return TestResult::Fail("a notification was not received");
        };
        let answer = UserNotifResponse {
            value: 7,
            error: 0,
            flags: 0,
        };
        if listener.send(answer, answered).is_err() || !chain_has_listener(Some(&filter)) {
            return TestResult::Fail("the listener is not in use");
        }
        drop(file);
        let ended = |task: u64| match listener.wait_or_queue(task, request) {
            UserNotifWait::Response(response) => (response.value, i64::from(response.error)),
            _ => (0, 0),
        };
        if ended(41) != (7, 0) {
            return TestResult::Fail("an answer was lost with the listener");
        }
        if [42, 43, 44].map(ended) != [(0, -ENOSYS); 3] {
            return TestResult::Fail("a call waits for a listener that is closed");
        }
        if listener.send(answer, received) != Err(FsError::NotFound) {
            return TestResult::Fail("an ended call was answered");
        }
        if chain_has_listener(Some(&filter)) {
            return TestResult::Fail("a closed listener keeps the chain busy");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "userspace/seccomp",
        smoke_seccomp_user_notification_ends_with_the_listener
    );

    /// `seccomp_notify_poll`: in while a call waits to be received, out while
    /// one waits to be answered, and a hangup when no task has the filter any
    /// more. Then a receive does not wait either.
    fn smoke_seccomp_user_notification_poll() -> TestResult {
        let listener = Arc::new(UserNotifListener::new());
        let file = UserNotifFile(listener.clone());
        let ret_allow = alloc::vec![stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)];
        let filter = Arc::new(SeccompFilter::new(
            ret_allow.clone(),
            None,
            false,
            Some(listener.clone()),
        ));
        let above = SeccompFilter::new(ret_allow, Some(filter), false, None);
        let polls =
            |want: u32| file.poll_readiness() == want && file.readiness_mask() == Some(want);
        if !polls(0) || listener.receive(0).err() != Some(FsError::WouldBlock) {
            return TestResult::Fail("a new listener has something");
        }
        let _ = listener.wait_or_queue(41, sd(110));
        if !polls(POLL_IN) {
            return TestResult::Fail("a waiting call does not poll in");
        }
        let Ok((id, _)) = listener.receive(0) else {
            return TestResult::Fail("the notification was not received");
        };
        if !polls(POLL_OUT) {
            return TestResult::Fail("a received call does not poll out");
        }
        let answer = UserNotifResponse {
            value: 0,
            error: 0,
            flags: 0,
        };
        if listener.send(answer, id).is_err() || !polls(0) {
            return TestResult::Fail("an answered call still polls");
        }
        drop(above);
        if !polls(POLL_HUP) || listener.receive(0).err() != Some(FsError::NotFound) {
            return TestResult::Fail("no hangup without a task that has the filter");
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace/seccomp", smoke_seccomp_user_notification_poll);

    /// `task_pid_vnr`: a notification names the task as the pid namespace of
    /// whoever receives it does, or 0.
    #[cfg(feature = "container")]
    fn smoke_seccomp_user_notification_pid_is_the_receivers() -> TestResult {
        const OUTSIDE: u64 = 0x5ECC_3000;
        const OUTSIDE_PID: u64 = 0x5ECC_3001;
        const INSIDE: u64 = 0x5ECC_3002;
        crate::pid_ns::__test_reset();
        let Ok(plan) = crate::pid_ns::prepare_clone(OUTSIDE, &[], true, None) else {
            return TestResult::Fail("no new pid namespace");
        };
        let inside_pid = plan.outer();
        for (task, pid) in [(OUTSIDE, OUTSIDE_PID), (INSIDE, inside_pid)] {
            crate::task::release_task(task);
            let _ = crate::task::Task::new_registered(task, pid);
            crate::handlers::register_pid_task_mapping(pid, task);
        }
        plan.install(INSIDE);
        let listener = UserNotifListener::new();
        let pid_for = |receiver: u64, task: u64| {
            let _ = listener.wait_or_queue(task, sd(110));
            let wire = listener.receive(receiver).map(|(_, wire)| wire);
            listener.cancel_task(task);
            wire.ok()
                .and_then(|wire| wire[8..12].try_into().ok())
                .map(u32::from_ne_bytes)
        };
        let seen = [
            pid_for(INSIDE, INSIDE),
            pid_for(INSIDE, OUTSIDE),
            pid_for(OUTSIDE, INSIDE),
            pid_for(OUTSIDE, OUTSIDE),
        ];
        for (task, pid) in [(INSIDE, inside_pid), (OUTSIDE, OUTSIDE_PID)] {
            crate::task::mark_zombie(task);
            crate::handlers::release_reaped_task(pid);
        }
        crate::release_pid(crate::ProcessId(inside_pid));
        crate::pid_ns::__test_reset();
        if seen != [1, 0, inside_pid as u32, OUTSIDE_PID as u32].map(Some) {
            return TestResult::Fail("a notification has a pid of another namespace");
        }
        TestResult::Pass
    }
    #[cfg(feature = "container")]
    kernel_test_in!(
        "userspace/seccomp",
        smoke_seccomp_user_notification_pid_is_the_receivers
    );

    /// What a thread shares with its creator it has also if the creator got it
    /// while no other task had a filter, and no_new_privs comes with it.
    fn smoke_seccomp_fork_keeps_filter_and_no_new_privs() -> TestResult {
        const PARENT: u64 = 0x5ECC_4000;
        const CHILD: u64 = 0x5ECC_4001;
        const OTHER: u64 = 0x5ECC_4002;
        crate::handlers::__test_prctl_reset();
        fork(PARENT, OTHER);
        let filter = Arc::new(SeccompFilter::new(
            alloc::vec![stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)],
            None,
            false,
            None,
        ));
        set(
            PARENT,
            TaskSeccomp {
                mode: SECCOMP_MODE_FILTER,
                filter: Some(filter.clone()),
            },
        );
        crate::handlers::task_set_no_new_privs(PARENT);
        fork(PARENT, CHILD);
        let child = get(CHILD);
        let same = child.mode == SECCOMP_MODE_FILTER
            && child.filter.is_some_and(|f| Arc::ptr_eq(&f, &filter))
            && crate::handlers::task_no_new_privs(CHILD);
        let none = mode_of(OTHER) == SECCOMP_MODE_DISABLED;
        for task in [PARENT, CHILD] {
            release_task(task);
        }
        crate::handlers::__test_prctl_reset();
        if !same {
            return TestResult::Fail("a child has not what its parent has");
        }
        if !none {
            return TestResult::Fail("a child has a filter that its parent has not");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "userspace/seccomp",
        smoke_seccomp_fork_keeps_filter_and_no_new_privs
    );

    /// `SECCOMP_IOCTL_NOTIF_ADDFD`: the supervisor's descriptor lands in
    /// the notified task's table (lowest free, or the exact `SETFD`
    /// number replacing what was there), `SEND` answers with that number,
    /// and the refusal arms are Linux's: stale id `-ENOENT`, bad `srcfd`
    /// `-EBADF`, unknown flags / a `newfd` without `SETFD` `-EINVAL`.
    fn smoke_seccomp_user_notification_addfd() -> TestResult {
        const SUPERVISOR: u64 = 0x5ECC_2000;
        const TARGET: u64 = 0x5ECC_2001;
        let listener = UserNotifListener::new();
        // The file the supervisor emulates openat(2) with: any FileOps;
        // a second listener is the nearest inert one.
        let ops: TcbArc<dyn FileOps> =
            TcbArc::new(UserNotifFile(Arc::new(UserNotifListener::new())));
        let Some(srcfd) = crate::fd::install(
            SUPERVISOR,
            crate::fd::FdEntry {
                ops,
                offset: 0,
                flags: 0,
                status_flags: crate::fd::O_RDWR,
            },
        ) else {
            return TestResult::Fail("supervisor srcfd was not installed");
        };
        let request = sd(257);
        if !matches!(
            listener.wait_or_queue(TARGET, request),
            UserNotifWait::Queued
        ) {
            return TestResult::Fail("notification was not queued");
        }
        let Ok((id, _)) = listener.receive(0) else {
            return TestResult::Fail("notification was not received");
        };
        // Refusals first, while the id is live: none may install anything.
        if listener.addfd(SUPERVISOR, id + 999, 0, srcfd, 0, 0) != Err(FsError::NotFound) {
            return TestResult::Fail("addfd with a stale id was not -ENOENT");
        }
        if listener.addfd(SUPERVISOR, id, 0, 0x7fff, 0, 0) != Err(FsError::BadFd) {
            return TestResult::Fail("addfd with a bad srcfd was not -EBADF");
        }
        if listener.addfd(SUPERVISOR, id, 0x8000, srcfd, 0, 0) != Err(FsError::InvalidData)
            || listener.addfd(SUPERVISOR, id, 0, srcfd, 9, 0) != Err(FsError::InvalidData)
            || listener.addfd(SUPERVISOR, id, 0, srcfd, 0, 0x1) != Err(FsError::InvalidData)
        {
            return TestResult::Fail("addfd flag validation was not -EINVAL");
        }
        // Plain addfd: lowest free descriptor in the target (stdio 0..=2
        // are seeded, so this is >= 3), cloexec as asked.
        let Ok(installed) = listener.addfd(SUPERVISOR, id, 0, srcfd, 0, crate::fd::O_CLOEXEC)
        else {
            return TestResult::Fail("plain addfd failed");
        };
        let in_target =
            crate::fd::with_table(TARGET, |t| t.get(installed).map(|entry| entry.flags)).flatten();
        if in_target != Some(crate::fd::FD_CLOEXEC) {
            return TestResult::Fail("addfd descriptor is not in the target table cloexec");
        }
        // SETFD onto that same number replaces it; SEND answers with it.
        let Ok(replaced) = listener.addfd(
            SUPERVISOR,
            id,
            SECCOMP_ADDFD_FLAG_SETFD | SECCOMP_ADDFD_FLAG_SEND,
            srcfd,
            installed,
            0,
        ) else {
            return TestResult::Fail("SETFD|SEND addfd failed");
        };
        if replaced != installed {
            return TestResult::Fail("SETFD addfd installed at the wrong number");
        }
        match listener.wait_or_queue(TARGET, request) {
            UserNotifWait::Response(response)
                if response.value == i64::from(installed) && response.error == 0 => {}
            _ => return TestResult::Fail("SEND addfd did not answer with the descriptor"),
        }
        // Cleanup: the tables are keyed by these ids for the boot.
        let _ = crate::fd::with_table(SUPERVISOR, |t| t.close(srcfd));
        let _ = crate::fd::with_table(TARGET, |t| t.close(installed));
        TestResult::Pass
    }
    kernel_test_in!("userspace/seccomp", smoke_seccomp_user_notification_addfd);

    /// Under a filter a number of the private range is no system call:
    /// `-ENOSYS`, also when the filter allows what it does not name. The
    /// filter's own answer comes first, Linux numbers are not touched, and a
    /// task without a filter keeps the range.
    fn smoke_seccomp_filter_refuses_private_numbers() -> TestResult {
        struct Ctx {
            args: crate::syscall::SyscallArgs,
            ret: Option<SyscallReturn>,
        }
        impl TrapContext for Ctx {
            fn args(&self) -> &crate::syscall::SyscallArgs {
                &self.args
            }
            fn set_return(&mut self, ret: SyscallReturn) {
                self.ret = Some(ret);
            }
            fn user_rsp(&self) -> u64 {
                0
            }
            fn rip(&self) -> u64 {
                0x40_0000
            }
            fn set_rip(&mut self, _rip: u64) {}
            fn redirect_to_kernel(&mut self, _rip: u64, _rsp: u64) -> bool {
                false
            }
        }
        /// `sigaction` of the user runtime, on every architecture.
        const PRIVATE: u32 = 0x4060;
        const DENIED: u32 = 0x4061;
        let install = |state: TaskSeccomp| {
            let _m = MUTATION.lock();
            set(current_task_id(), state);
        };
        let run = |nr: u32| {
            let mut ctx = Ctx {
                args: crate::syscall::SyscallArgs::default(),
                ret: None,
            };
            let dispatched = secure_computing(&mut ctx, nr);
            (dispatched, ctx.ret)
        };
        let read = crate::syscall::Syscall::Read.raw();

        if run(PRIVATE) != (Some(PRIVATE), None) {
            return TestResult::Fail("a task without a filter was refused a private number");
        }
        // `if (nr == DENIED) return ERRNO(EPERM); return ALLOW;`
        let prog = validate(alloc::vec![
            stmt(BPF_LD | BPF_W | BPF_ABS, 0),
            jump(BPF_JMP | BPF_JEQ | BPF_K, DENIED, 0, 1),
            stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | 1),
            stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        ])
        .expect("deny-list fixture validates");
        install(TaskSeccomp {
            mode: SECCOMP_MODE_FILTER,
            filter: Some(Arc::new(SeccompFilter::new(prog, None, false, None))),
        });
        let private = run(PRIVATE);
        let denied = run(DENIED);
        let linux = run(read);
        install(TaskSeccomp::default());

        if private != (None, Some(SyscallReturn::not_implemented())) {
            return TestResult::Fail("a private number under a filter was not ENOSYS");
        }
        if denied != (None, Some(SyscallReturn::ok((-1i64) as u64))) {
            return TestResult::Fail("the filter's own answer did not come first");
        }
        if linux != (Some(read), None) {
            return TestResult::Fail("a Linux number the filter allows was refused");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "userspace/seccomp",
        smoke_seccomp_filter_refuses_private_numbers
    );

    /// An i386 call (x86_64 `int 0x80`, `TrapContext::in_ia32_syscall`)
    /// reaches the filter as Linux's compat entry presents it: with
    /// `AUDIT_ARCH_I386` and its i386 number, never through the native
    /// constant-action cache. The usual sandbox prologue — refuse any arch
    /// but x86_64 — must therefore refuse it. Without that, a filtered
    /// 64-bit task escapes its filter through `int 0x80`: i386 11 is
    /// `execve`, native 11 is a cached `munmap`.
    #[cfg(target_arch = "x86_64")]
    fn smoke_seccomp_ia32_call_reports_i386_arch() -> TestResult {
        struct Ia32Ctx {
            args: crate::syscall::SyscallArgs,
            ret: Option<SyscallReturn>,
        }
        impl TrapContext for Ia32Ctx {
            fn args(&self) -> &crate::syscall::SyscallArgs {
                &self.args
            }
            fn set_return(&mut self, ret: SyscallReturn) {
                self.ret = Some(ret);
            }
            fn user_rsp(&self) -> u64 {
                0
            }
            fn rip(&self) -> u64 {
                0x0804_8000
            }
            fn set_rip(&mut self, _rip: u64) {}
            fn redirect_to_kernel(&mut self, _rip: u64, _rsp: u64) -> bool {
                false
            }
            fn in_ia32_syscall(&self) -> bool {
                true
            }
        }
        // `if (arch != AUDIT_ARCH_X86_64) return ERRNO(EPERM); return ALLOW;`
        let prog = validate(alloc::vec![
            stmt(BPF_LD | BPF_W | BPF_ABS, 4),
            jump(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_NATIVE, 1, 0),
            stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | 1),
            stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        ])
        .expect("arch-check fixture validates");
        let filter = Arc::new(SeccompFilter::new(prog, None, false, None));
        // For a native call the arch is a constant, so every number caches.
        if !filter.cache_allows(11) {
            return TestResult::Fail("the arch-check filter did not cache native 11");
        }
        let task = current_task_id();
        {
            let _m = MUTATION.lock();
            set(
                task,
                TaskSeccomp {
                    mode: SECCOMP_MODE_FILTER,
                    filter: Some(filter),
                },
            );
        }
        let mut ctx = Ia32Ctx {
            args: crate::syscall::SyscallArgs::default(),
            ret: None,
        };
        let dispatched = secure_computing(&mut ctx, 11);
        {
            let _m = MUTATION.lock();
            set(task, TaskSeccomp::default());
        }
        if dispatched.is_some() {
            return TestResult::Fail("an i386 call passed a filter refusing all but x86_64");
        }
        if ctx.ret != Some(SyscallReturn::ok((-1i64) as u64)) {
            return TestResult::Fail("the refused i386 call did not answer the filter's EPERM");
        }
        TestResult::Pass
    }
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!(
        "userspace/seccomp-ia32",
        smoke_seccomp_ia32_call_reports_i386_arch
    );
}
