// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// `clock_getres(clock_id, *timespec)` — report the resolution of a
/// supported clock. NARF's clocks are all derived from the cycle counter
/// via the calibrated mult/shift scale, so we report `{0, 1}`. `timespec`
/// may be NULL (the call then just validates the clock id).
///
/// `SYSCALL_DEFINE2(clock_getres)`:
///
///   const struct k_clock *kc = clockid_to_kclock(which_clock);
///   if (!kc) return -EINVAL;
///
/// so an id this kernel cannot serve is -EINVAL. This used to be
/// `invalid_op()`, whose `value` is 0 — the register the Linux ABI returns
/// — so the call reported success and left the caller's `struct timespec`
/// holding whatever was on its stack. A caller sizing a sleep or a poll
/// timeout off that resolution reads an uninitialised number as ns.
///
/// The accepted set was also shorter than `sys_clock_gettime`'s, so
/// `clock_getres(CLOCK_PROCESS_CPUTIME_ID)` refused — by fabricating
/// success — a clock `clock_gettime` answers. Both now consult
/// [`clock_id_supported`], and `smoke_abi_time_getres_matches_gettime_ids`
/// walks the id space asserting the two agree, so the lists cannot drift
/// apart again without a test failing.
pub(crate) fn sys_clock_getres(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    if let Some(result) = super::phc::getres(args.arg0 as i32, args.arg1) {
        ctx.set_return(SyscallReturn::ok(result as u64));
        return;
    }
    let id = args.arg0;
    let buf = args.arg1;
    // A POSIX CPU clock: `posix_cpu_clock_getres` → `validate_clock_permissions`
    // → `pid_for_clock(clock, false)` (-EINVAL; kernel/time/posix-cpu-timers.c
    // :102), then the resolution; the copy-out (-EFAULT) comes last.
    let cpu_clock = id as i32;
    if is_cpu_clock(cpu_clock) {
        if cpu_clock_target(current_task_id(), cpu_clock, false).is_none() {
            ctx.set_return(errno_ret(EINVAL));
            return;
        }
        if buf != 0 {
            let mut kbuf = [0u8; 16];
            kbuf[8..16].copy_from_slice(&(cpu_clock_res_ns(cpu_clock) as i64).to_ne_bytes());
            // SAFETY: copy_to_user range-validates and fault-brackets the
            // caller's timespec.
            if unsafe { copy_to_user(buf, &kbuf) }.is_err() {
                ctx.set_return(errno_ret(EFAULT));
                return;
            }
        }
        ctx.set_return(SyscallReturn::ok(0));
        return;
    }
    if !clock_id_supported(clock_to_read(id)) {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    if buf != 0 {
        let mut kbuf = [0u8; 16];
        // tv_sec = 0, tv_nsec = 1 (1 ns resolution).
        //
        // Linux reports a tick for the two CPU-time clocks
        // (`posix_cpu_clock_getres`: `tp->tv_nsec = (NSEC_PER_SEC + HZ - 1)
        // / HZ`). NARF's answer is genuinely finer: its CPU time is
        // accounted from the TSC at every user/kernel transition and the
        // open span is included on read, so two reads inside one tick do
        // differ. 1 ns describes this kernel; a tick would describe Linux's.
        kbuf[8..16].copy_from_slice(&1i64.to_ne_bytes());
        // SAFETY: `buf` is the user `timespec*` (non-zero); copy_to_user
        // range-validates the 16-byte write.
        if unsafe { copy_to_user(buf, &kbuf) }.is_err() {
            // Faulting timespec buffer → EFAULT.
            ctx.set_return(errno_ret(EFAULT));
            return;
        }
    }
    ctx.set_return(SyscallReturn::ok(0));
}
