// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// `rt_sigaction(sig, act, oact, sigsetsize)` over Linux's kernel
/// `struct sigaction`: handler, `sa_flags`, restorer, `sa_mask`. Honoured flags:
/// SA_SIGINFO, SA_RESTART, SA_ONSTACK, SA_NODEFER, SA_RESETHAND, and for SIGCHLD
/// SA_NOCLDSTOP and SA_NOCLDWAIT.
pub(crate) fn sys_rt_sigaction(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    let signum = args.arg0 as usize;
    let act_ptr = args.arg1;
    let oact_ptr = args.arg2;
    let sigsetsize = args.arg3 as usize;

    // Error order follows `SYSCALL_DEFINE4(rt_sigaction)` + `do_sigaction`
    // (kernel/signal.c, Linux 7.0):
    //   1. `sigsetsize != sizeof(sigset_t)` → -EINVAL, and `do_sigaction`'s
    //      `!valid_signal(sig) || sig < 1` → -EINVAL (signal 0 is invalid),
    //   2. if `act`: copy it in (-EFAULT) — the NEW action is read FIRST,
    //   3. `do_sigaction`'s `act && sig_kernel_only(sig)` → -EINVAL
    //      (SIGKILL/SIGSTOP actions can't be changed); snapshot the prior
    //      action and install the new one under one lock,
    //   4. if `oact`: copy the prior action out (-EFAULT) — written LAST and
    //      only when no earlier step errored.
    // An i386 call (174, `compat_sys_rt_sigaction`) carries a
    // `struct compat_sigaction { compat_uptr_t sa_handler; compat_ulong_t
    // sa_flags; compat_uptr_t sa_restorer; compat_sigset_t sa_mask; }` — 20
    // bytes — and `sizeof(compat_sigset_t)` is 8, as `sigset_t` is here.
    let compat = ctx.in_ia32_syscall();
    let act_size = if compat { 20 } else { 32 };
    if signum == 0 || signum >= NSIG || sigsetsize != 8 {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    // Linux: SIGKILL and SIGSTOP cannot be caught, ignored, or have
    // their action changed at all when `act` is non-NULL.
    if act_ptr != 0 && (signum == 9 || signum == 19) {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }

    // (2) Read the NEW action FIRST (Linux reads `act` before touching
    // `oact`, so a faulting `act` is -EFAULT even when `oact` is valid).
    let new_action: Option<SigAction> = if act_ptr != 0 {
        let mut buf = [0u8; 32]; // sa_handler(8) + sa_flags(8) + sa_restorer(8) + sa_mask(8)
                                 // SAFETY: `act_ptr` is the user sigaction pointer (non-zero, checked);
                                 // copy_from_user range-validates it and SMAP-brackets the read of
                                 // the ABI's struct size.
        if unsafe { copy_from_user(&mut buf[..act_size], act_ptr) }.is_err() {
            ctx.set_return(errno_ret(EFAULT));
            return;
        }
        let quad = |i: usize| u64::from_ne_bytes(buf[i..i + 8].try_into().unwrap());
        let (handler, flags, restorer, mask) = if compat {
            let word = |i: usize| u64::from(u32::from_ne_bytes(buf[i..i + 4].try_into().unwrap()));
            // `compat_sigset_t` is two words, the low signals first.
            (word(0), word(4) as u32, word(8), quad(12))
        } else {
            (quad(0), quad(8) as u32, quad(16), quad(24))
        };
        Some(SigAction {
            handler,
            restorer,
            flags: flags & UAPI_SA_FLAGS,
            mask: mask & !UNBLOCKABLE_MASK,
        })
    } else {
        None
    };

    let task = current_task_id();
    let h = match sighand_of(task) {
        Some(h) => h,
        None => {
            // No handler table for the task — a NARF-internal condition, not a
            // Linux-reachable path; EINVAL is the least-wrong answer.
            ctx.set_return(errno_ret(EINVAL));
            return;
        }
    };

    // (3) Snapshot the prior action and install the new one atomically under a
    // single lock — Linux holds `sighand->siglock` across the whole read+write
    // in `do_sigaction`, so oldact reflects the pre-change state with no window
    // for a concurrent installer to interleave.
    let prior = {
        let mut guard = h.lock();
        let p = guard[signum];
        if let Some(installed) = new_action {
            guard[signum] = installed;
        }
        p
    };
    if let Some(installed) = new_action {
        note_disposition_change(task, signum as u32, prior, installed);
    }

    // (4) Write the prior action out LAST. Linux `struct sigaction`:
    // sa_handler(8) sa_flags(8) sa_restorer(8) sa_mask(8).
    if oact_ptr != 0 {
        let mut out = [0u8; 32];
        if compat {
            // `ptr_to_compat`: an i386 task's handler and restorer are
            // 32-bit addresses.
            out[0..4].copy_from_slice(&(prior.handler as u32).to_ne_bytes());
            out[4..8].copy_from_slice(&prior.flags.to_ne_bytes());
            out[8..12].copy_from_slice(&(prior.restorer as u32).to_ne_bytes());
            out[12..20].copy_from_slice(&prior.mask.to_ne_bytes());
        } else {
            out[0..8].copy_from_slice(&prior.handler.to_ne_bytes());
            out[8..16].copy_from_slice(&u64::from(prior.flags).to_ne_bytes());
            out[16..24].copy_from_slice(&prior.restorer.to_ne_bytes());
            out[24..32].copy_from_slice(&prior.mask.to_ne_bytes());
        }
        // SAFETY: `oact_ptr` is the user oldact pointer (non-zero, checked);
        // copy_to_user range-validates it and SMAP-brackets the write of the
        // ABI's struct size.
        if unsafe { copy_to_user(oact_ptr, &out[..act_size]) }.is_err() {
            ctx.set_return(errno_ret(EFAULT));
            return;
        }
    }
    ctx.set_return(SyscallReturn::ok(0));
}
