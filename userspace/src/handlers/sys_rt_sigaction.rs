// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// `sigaction(signum, handler, old_out_ptr, flags)` —
/// NARF-shaped sigaction surface (a Linux `rt_sigaction` is a
/// 4-arg `(sig, act, oact, sigsetsize)` over a `struct sigaction`;
/// we flatten the struct into registers for fewer copies).
///
/// arg0 = signum,
/// arg1 = handler vaddr (0 = clear),
/// arg2 = old_out_ptr (optional, may be 0; receives prior handler
///        vaddr — 8 bytes — for Linux's `oldact->sa_handler`),
/// arg3 = `sa_flags` (SA_*). Honoured: SA_SIGINFO, SA_RESTART,
///        SA_ONSTACK, SA_NODEFER, SA_RESETHAND, and SA_NOCLDSTOP for SIGCHLD.
///        Unknown bits stored
///        but no action taken.
///
/// Older 3-arg callers (arg3 = 0) get flags = 0 as before — the
/// new arg slot is back-compatible.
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
    // `Some(inner)` = act provided; `inner` = None clears, Some installs.
    let new_action: Option<Option<SigAction>> = if act_ptr != 0 {
        let mut buf = [0u8; 32]; // sa_handler(8) + sa_flags(8) + sa_restorer(8) + sa_mask(8)
        // SAFETY: `act_ptr` is the user sigaction pointer (non-zero, checked);
        // copy_from_user range-validates it and SMAP-brackets the read of
        // the ABI's struct size.
        if unsafe { copy_from_user(&mut buf[..act_size], act_ptr) }.is_err() {
            ctx.set_return(errno_ret(EFAULT));
            return;
        }
        let (handler, flags, restorer) = if compat {
            let word = |i: usize| u64::from(u32::from_ne_bytes(buf[i..i + 4].try_into().unwrap()));
            (word(0), word(4) as u32, word(8))
        } else {
            (
                u64::from_ne_bytes(buf[0..8].try_into().unwrap()),
                u64::from_ne_bytes(buf[8..16].try_into().unwrap()) as u32,
                u64::from_ne_bytes(buf[16..24].try_into().unwrap()),
            )
        };
        Some(if handler == 0 {
            None
        } else {
            Some(SigAction {
                handler,
                restorer,
                flags,
            })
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
    // `do_sigaction`: a disposition that now ignores the signal discards every
    // pending instance of it, in the shared set and in every thread.
    if let Some(installed) = new_action {
        let ignored = match installed {
            Some(a) => a.handler == 1,
            None => default_signal_action(signum as u32) == DefaultAction::Ignore,
        };
        if ignored {
            flush_group_pending_signal(current_task_id(), signum as u32);
        }
    }

    // (4) Write the prior action out LAST. Linux `struct sigaction`:
    // sa_handler(8) sa_flags(8) sa_restorer(8) sa_mask(8). sa_mask isn't
    // modelled per-action; report empty.
    if oact_ptr != 0 {
        let mut out = [0u8; 32];
        if let Some(a) = prior {
            if compat {
                // `ptr_to_compat`: an i386 task's handler and restorer are
                // 32-bit addresses.
                out[0..4].copy_from_slice(&(a.handler as u32).to_ne_bytes());
                out[4..8].copy_from_slice(&a.flags.to_ne_bytes());
                out[8..12].copy_from_slice(&(a.restorer as u32).to_ne_bytes());
            } else {
                out[0..8].copy_from_slice(&a.handler.to_ne_bytes());
                out[8..16].copy_from_slice(&u64::from(a.flags).to_ne_bytes());
                out[16..24].copy_from_slice(&a.restorer.to_ne_bytes());
            }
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
