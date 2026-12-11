// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
//! Syscall user dispatch: `prctl(PR_SET_SYSCALL_USER_DISPATCH)` and its
//! ptrace view (`PTRACE_{GET,SET}_SYSCALL_USER_DISPATCH_CONFIG`).
//!
//! Follows Linux v7.1 `kernel/entry/syscall_user_dispatch.c`. A thread with
//! dispatch on has every system call made from outside its allowed range of
//! instruction pointers, while the byte at its selector says BLOCK, turned
//! into a SIGSYS (`SYS_USER_DISPATCH`) instead of made: the call is rolled
//! back (its number in `ax`), and neither seccomp nor ptrace sees it, at the
//! entry or the exit. The setting is per thread, and neither a new thread nor
//! an exec keeps it (`clear_syscall_work_syscall_user_dispatch`).
//!
//! Linux has it only with `CONFIG_GENERIC_ENTRY`, which arm64 does not use:
//! there the prctl and both ptrace requests are `EINVAL`, as here.

use crate::errno::to_ret as errno_ret;
use crate::errno::*;
use crate::syscall::{SyscallReturn, TrapContext};
use alloc::collections::BTreeMap;
use core::sync::atomic::{AtomicUsize, Ordering};
use narf_lib::sync::IrqSafeSpinLock;

/// `PR_SET_SYSCALL_USER_DISPATCH`.
pub const PR_SET_SYSCALL_USER_DISPATCH: u64 = 59;
/// Dispatch off.
pub const PR_SYS_DISPATCH_OFF: u64 = 0;
/// Dispatch every call made from outside `[offset, offset + len)`
/// (`PR_SYS_DISPATCH_ON`).
pub const PR_SYS_DISPATCH_EXCLUSIVE_ON: u64 = 1;
/// Dispatch every call made from inside `[offset, offset + len)`.
pub const PR_SYS_DISPATCH_INCLUSIVE_ON: u64 = 2;
/// Selector byte: make the call.
pub const SYSCALL_DISPATCH_FILTER_ALLOW: u8 = 0;
/// Selector byte: dispatch the call.
pub const SYSCALL_DISPATCH_FILTER_BLOCK: u8 = 1;
/// `si_code` of the SIGSYS of a dispatched call.
pub const SYS_USER_DISPATCH: i32 = 2;
/// `sizeof(struct ptrace_sud_config)`: mode, offset, len, selector.
pub const SUD_CONFIG_SIZE: u64 = 32;

/// `struct syscall_user_dispatch` of a thread with dispatch on.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Dispatch {
    /// User address of the selector byte, or 0 for none (always dispatch).
    pub selector: u64,
    /// Start of the allowed range; for INCLUSIVE_ON, its end (the range is
    /// inverted, as Linux stores it).
    pub offset: u64,
    /// Length of the allowed range, which wraps for INCLUSIVE_ON.
    pub len: u64,
    /// The current call was dispatched: its exit has no ptrace work.
    on_dispatch: bool,
}

static TABLE: IrqSafeSpinLock<BTreeMap<u64, Dispatch>> = IrqSafeSpinLock::new(BTreeMap::new());
/// Threads with dispatch on: zero keeps the syscall entry to one load.
static ACTIVE: AtomicUsize = AtomicUsize::new(0);

fn get(task: u64) -> Option<Dispatch> {
    if ACTIVE.load(Ordering::Acquire) == 0 {
        return None;
    }
    TABLE.lock().get(&task).copied()
}

fn put(task: u64, sd: Option<Dispatch>) {
    let mut table = TABLE.lock();
    let had = match sd {
        Some(sd) => table.insert(task, sd).is_some(),
        None => table.remove(&task).is_some(),
    };
    match (had, sd.is_some()) {
        (false, true) => {
            ACTIVE.fetch_add(1, Ordering::AcqRel);
        }
        (true, false) => {
            ACTIVE.fetch_sub(1, Ordering::AcqRel);
        }
        _ => {}
    }
}

/// The thread `task` is gone, or execs: dispatch is off.
pub fn release_task(task: u64) {
    if ACTIVE.load(Ordering::Acquire) != 0 {
        put(task, None);
    }
}

/// `task_set_syscall_user_dispatch` for `task`: errno or the new state.
pub fn set(task: u64, mode: u64, offset: u64, len: u64, selector: u64) -> Result<(), i64> {
    if cfg!(not(target_arch = "x86_64")) {
        return Err(EINVAL);
    }
    let (offset, len) = match mode {
        PR_SYS_DISPATCH_OFF => {
            if offset != 0 || len != 0 || selector != 0 {
                return Err(EINVAL);
            }
            put(task, None);
            return Ok(());
        }
        PR_SYS_DISPATCH_EXCLUSIVE_ON => {
            if offset != 0 && offset.wrapping_add(len) <= offset {
                return Err(EINVAL);
            }
            (offset, len)
        }
        PR_SYS_DISPATCH_INCLUSIVE_ON => {
            if len == 0 || offset.wrapping_add(len) <= offset {
                return Err(EINVAL);
            }
            // The check at entry wraps: invert the range.
            (offset.wrapping_add(len), len.wrapping_neg())
        }
        _ => return Err(EINVAL),
    };
    // `access_ok` of the (untagged) selector byte.
    const TASK_SIZE_MAX: u64 = (1 << 47) - 4096;
    if selector != 0 && selector >= TASK_SIZE_MAX {
        return Err(EFAULT);
    }
    put(
        task,
        Some(Dispatch {
            selector,
            offset,
            len,
            on_dispatch: false,
        }),
    );
    Ok(())
}

/// `prctl(PR_SET_SYSCALL_USER_DISPATCH, mode, offset, len, selector)` of the
/// running thread.
pub fn prctl(task: u64, mode: u64, offset: u64, len: u64, selector: u64) -> SyscallReturn {
    match set(task, mode, offset, len, selector) {
        Ok(()) => SyscallReturn::ok(0),
        Err(e) => errno_ret(e),
    }
}

/// `syscall_user_dispatch_get_config`: `struct ptrace_sud_config` of `task`.
pub fn config(task: u64) -> [u64; 4] {
    match get(task) {
        Some(sd) => [PR_SYS_DISPATCH_EXCLUSIVE_ON, sd.offset, sd.len, sd.selector],
        None => [PR_SYS_DISPATCH_OFF, 0, 0, 0],
    }
}

/// `syscall_user_dispatch`, first in `syscall_trace_enter`: true if the
/// running thread's system call `nr`, made from `ctx`'s instruction pointer,
/// is dispatched (or the thread dies of a bad selector) and is not to be made.
/// The context then holds the rolled-back call and a SIGSYS is queued.
#[inline]
pub fn dispatch(ctx: &mut dyn TrapContext, nr: u64, arch: u32) -> bool {
    if ACTIVE.load(Ordering::Acquire) == 0 {
        return false;
    }
    dispatch_slow(ctx, nr, arch)
}

#[inline(never)]
fn dispatch_slow(ctx: &mut dyn TrapContext, nr: u64, arch: u32) -> bool {
    const SIGSEGV: u32 = 11;
    const SIGSYS: u32 = 31;
    let task = crate::handlers::current_task_id();
    let Some(sd) = get(task) else {
        return false;
    };
    let ip = ctx.rip();
    if ip.wrapping_sub(sd.offset) < sd.len {
        return false;
    }
    if sd.selector != 0 {
        let mut state = [0u8; 1];
        // SAFETY: the running thread's own user memory, range-checked by the
        // copy.
        if unsafe { crate::handlers::copy_from_user(&mut state, sd.selector) }.is_err() {
            crate::handlers::force_sig_raw(task, SIGSEGV, &kernel_info(SIGSEGV, 0x80), true);
            return true;
        }
        match state[0] {
            SYSCALL_DISPATCH_FILTER_ALLOW => return false,
            SYSCALL_DISPATCH_FILTER_BLOCK => {}
            _ => {
                crate::handlers::force_sig_raw(task, SIGSYS, &kernel_info(SIGSYS, 0x80), true);
                return true;
            }
        }
    }
    if let Some(row) = TABLE.lock().get_mut(&task) {
        row.on_dispatch = true;
    }
    // `syscall_rollback`: `ax` = `orig_ax`.
    ctx.set_return(SyscallReturn::ok(nr));
    // `trigger_sigsys`.
    let mut info = [0u8; 48];
    info[0..4].copy_from_slice(&(SIGSYS as i32).to_ne_bytes());
    info[8..12].copy_from_slice(&SYS_USER_DISPATCH.to_ne_bytes());
    info[16..24].copy_from_slice(&ip.to_ne_bytes());
    info[24..28].copy_from_slice(&(nr as i32).to_ne_bytes());
    info[28..32].copy_from_slice(&arch.to_ne_bytes());
    crate::handlers::force_sig_raw(task, SIGSYS, &info, false);
    true
}

/// A siginfo of the kernel's own (`SI_KERNEL`, or what `code` says).
fn kernel_info(signum: u32, code: i32) -> [u8; 48] {
    let mut info = [0u8; 48];
    info[0..4].copy_from_slice(&(signum as i32).to_ne_bytes());
    info[8..12].copy_from_slice(&code.to_ne_bytes());
    info
}

/// At the exit of the running thread's system call: whether it was
/// dispatched, which ends the mark. Its exit then has no ptrace work.
#[inline]
pub fn take_on_dispatch() -> bool {
    if ACTIVE.load(Ordering::Acquire) == 0 {
        return false;
    }
    let task = crate::handlers::current_task_id();
    TABLE
        .lock()
        .get_mut(&task)
        .is_some_and(|row| core::mem::take(&mut row.on_dispatch))
}
