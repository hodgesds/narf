// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// `sys_clock_settime(clock_id, *timespec)` — set CLOCK_REALTIME
/// by computing the wall-offset from the requested (sec, nsec) and
/// the current monotonic.
///
/// Error order follows `SYSCALL_DEFINE2(clock_settime)` (kernel/time/
/// posix-timers.c, Linux 7.0):
///   - an invalid or non-settable clock (`!kc || !kc->clock_set`) → -EINVAL,
///     checked BEFORE the timespec is read (so a bad clock beats a bad ptr),
///   - a NULL/faulting `tp` (`get_timespec64`) → -EFAULT,
///   - `timespec64_valid_settod` (`tv_sec < 0` or `tv_nsec` outside
///     `[0, NSEC_PER_SEC)`) → -EINVAL.
///
/// NARF only implements CLOCK_REALTIME as settable; every other clockid
/// (valid-but-unsettable like CLOCK_MONOTONIC, or entirely unknown) is the
/// same -EINVAL Linux returns.
///
/// `clock_settime(CLOCK_REALTIME)` routes through `posix_clock_realtime_set`
/// into `do_sys_settimeofday64`, so it inherits that function's ordering:
/// the CAP_SYS_TIME check in `security_settime64` runs LAST, after the
/// clock-id EINVAL, the copy EFAULT, and the timespec-validity EINVAL.
pub(crate) fn sys_clock_settime(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    // `clockid_t` is an `int`.
    let id = u64::from(args.arg0 as u32);
    let ts = args.arg1;
    if let Some(result) = super::phc::settime(id as i32, ts) {
        ctx.set_return(SyscallReturn::ok(result as u64));
        return;
    }
    // POSIX CPU clocks DO have a `clock_set`: after the timespec copy
    // (-EFAULT), `posix_cpu_clock_set` validates the target with
    // `pid_for_clock(clock, false)` (-EINVAL) and otherwise refuses with
    // -EPERM — a CPU clock can never be set (posix-cpu-timers.c:180-188).
    let cpu_clock = id as i32;
    if is_cpu_clock(cpu_clock) {
        let mut kbuf = [0u8; 16];
        // SAFETY: copy_from_user range-validates and fault-brackets the read.
        if ts == 0 || unsafe { copy_from_user(&mut kbuf, ts) }.is_err() {
            ctx.set_return(errno_ret(EFAULT));
            return;
        }
        let errno = if cpu_clock_target(current_task_id(), cpu_clock, false).is_some() {
            EPERM
        } else {
            EINVAL
        };
        ctx.set_return(errno_ret(errno));
        return;
    }
    // (1) Clock-id validation FIRST (Linux clockid_to_kclock / clock_set).
    if id != CLOCK_REALTIME {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    // (2) NULL/faulting timespec → -EFAULT.
    if ts == 0 {
        ctx.set_return(errno_ret(EFAULT));
        return;
    }
    // Read the timespec (two i64s) from user space under the SMAP bracket.
    let mut kbuf = [0u8; 16];
    // SAFETY: `ts` is the user timespec pointer (non-zero, checked above);
    // copy_from_user range-validates it and SMAP-brackets the 16-byte read.
    if unsafe { copy_from_user(&mut kbuf, ts) }.is_err() {
        ctx.set_return(errno_ret(EFAULT));
        return;
    }
    // (3) Value validation → -EINVAL.
    let sec = i64::from_ne_bytes(kbuf[..8].try_into().unwrap());
    let nsec = i64::from_ne_bytes(kbuf[8..].try_into().unwrap());
    if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    // (4) `security_settime64` — after every argument check, as in
    // do_sys_settimeofday64.
    if !capable(CAP_SYS_TIME) {
        ctx.set_return(errno_ret(EPERM));
        return;
    }
    let target_ns = (sec as i128) * 1_000_000_000 + (nsec as i128);
    // Wall time is the NTP-steered clock plus the offset.
    let mono_ns = narf_scheduler::narf_time::monotonic_ns() as i128;
    let offset_ns = (target_ns - mono_ns) as i64;
    narf_scheduler::narf_time::set_wall_offset_uncapped(offset_ns);
    // Republish the offset to the vDSO vvar so __vdso_clock_gettime
    // (CLOCK_REALTIME) tracks the new wall time without a syscall.
    crate::vdso::update_wall_offset(offset_ns);
    ctx.set_return(SyscallReturn::ok(0));
}
