// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance — time group.
use crate::abi_test_support::*;

// Clock ids used across the time syscalls (mirrors the kernel-side
// constants in handlers.rs / posix_timer.rs).
const CLOCK_REALTIME: u64 = 0;
const CLOCK_MONOTONIC: u64 = 1;
const CLOCK_PROCESS_CPUTIME_ID: u64 = 2;
const CLOCK_THREAD_CPUTIME_ID: u64 = 3;
const CLOCK_REALTIME_COARSE: u64 = 5;
const CLOCK_MONOTONIC_COARSE: u64 = 6;
const CLOCK_TAI: u64 = 11;

/// SIGALRM — `timer_create`'s default signo when `sigevent` is NULL.
const SIGALRM_SIGNO: i32 = 14;

/// A canonical-but-unmapped user address: non-null, so it passes any
/// null check and only fails when actually accessed. Distinguishes the
/// EFAULT arms from the EINVAL ones.
const BAD_PTR: u64 = 0x0001_0000_0000_0000;

// ── sysinfo(buf) ──────────────────────────────────────────────────────
// buf==0 → ok(-EFAULT); a valid 112-byte buffer → ok(0).

fn smoke_abi_time_sysinfo_pos() -> TestResult {
    with_setup(|| {
        let mut buf = [0u8; 128];
        match call(Syscall::Sysinfo.raw(), a0(buf.as_mut_ptr() as u64)) {
            Some(0) => Ok(()),
            _ => Err("sysinfo with a valid buffer should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_time_sysinfo_pos);

fn smoke_abi_time_sysinfo_neg() -> TestResult {
    with_setup(|| {
        // NULL buffer → EFAULT (-14).
        match call(Syscall::Sysinfo.raw(), a0(0)) {
            Some(v) if v == EFAULT => Ok(()),
            _ => Err("sysinfo(NULL) should return -EFAULT"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_time_sysinfo_neg);

// ── adjtimex(timex) / clock_adjtime(clockid, timex) ──────────────────
//
// `struct __kernel_timex` as the 26 LP64 words the ABI lays it out as.
// The three `int` members (`modes`, `status`, `tai`) each own a whole word
// with the pad behind them, so a whole-word store is safe and a read of the
// low half is the field.
const TX_WORDS: usize = 26;
const TX_MODES: usize = 0;
const TX_OFFSET: usize = 1;
const TX_FREQ: usize = 2;
const TX_MAXERROR: usize = 3;
const TX_ESTERROR: usize = 4;
const TX_STATUS: usize = 5;
const TX_CONSTANT: usize = 6;
const TX_PRECISION: usize = 7;
const TX_TOLERANCE: usize = 8;
const TX_TIME_SEC: usize = 9;
const TX_TIME_USEC: usize = 10;
const TX_TICK: usize = 11;
const TX_TAI: usize = 20;

// `timex.modes` bits (`include/uapi/linux/timex.h`).
const ADJ_FREQUENCY: u64 = 0x0002;
const ADJ_STATUS: u64 = 0x0010;
const ADJ_SETOFFSET: u64 = 0x0100;
const ADJ_TICK: u64 = 0x4000;
const ADJ_ADJTIME: u64 = 0x8000;

// `timex.status` bits and the clock states the call returns.
const STA_PLL: i64 = 0x0001;
const STA_UNSYNC: i64 = 0x0040;
const TIME_OK: i64 = 0;
const TIME_ERROR: i64 = 5;

/// Linux's boot defaults (`kernel/time/ntp.c`'s `tk_ntp_data[]`), which an
/// undisciplined NARF clock keeps: 100 Hz tick, `NTP_PHASE_LIMIT` error
/// estimates, `MAXFREQ_SCALED / PPM_SCALE` tolerance.
const DEFAULT_TICK_USEC: i64 = 10_000;
const NTP_PHASE_LIMIT: i64 = 16_000_000;
const FREQ_TOLERANCE: i64 = 32_768_000;

fn timex_status(tx: &[u64; TX_WORDS]) -> i64 {
    i64::from(tx[TX_STATUS] as u32 as i32)
}

/// A read-only query (`modes == 0`) needs no privilege and reports the
/// undisciplined clock Linux reports before anything syncs it: `STA_UNSYNC`
/// in `status`, which `is_error_status()` turns into TIME_ERROR. Every
/// read-only field is filled in — the old handler wrote back only `freq`,
/// `status` and `tick` and left the rest of the caller's buffer untouched.
fn smoke_abi_time_adjtimex_query_reports_undisciplined() -> TestResult {
    with_setup(|| {
        let mut tx = [0u64; TX_WORDS];
        // Poison the fields the kernel owns: a handler that does not write
        // them back would hand these values to the caller as clock state.
        tx[TX_MAXERROR] = 0xdead;
        tx[TX_ESTERROR] = 0xdead;
        tx[TX_PRECISION] = 0xdead;
        tx[TX_TOLERANCE] = 0xdead;
        tx[TX_TAI] = 0xdead;
        match call(Syscall::Adjtimex.raw(), a0(tx.as_mut_ptr() as u64)) {
            Some(v) if v == TIME_ERROR => {}
            Some(v) if v == TIME_OK => {
                return Err("an undisciplined clock reported TIME_OK, not TIME_ERROR")
            }
            _ => return Err("adjtimex query should return the clock state"),
        }
        if timex_status(&tx) & STA_UNSYNC == 0 {
            return Err("adjtimex should report STA_UNSYNC on an undisciplined clock");
        }
        if tx[TX_TICK] as i64 != DEFAULT_TICK_USEC {
            return Err("adjtimex should report the 100 Hz USER_TICK_USEC tick");
        }
        if tx[TX_PRECISION] as i64 != 1 || tx[TX_TOLERANCE] as i64 != FREQ_TOLERANCE {
            return Err("adjtimex left precision/tolerance unwritten");
        }
        if tx[TX_MAXERROR] as i64 != NTP_PHASE_LIMIT || tx[TX_ESTERROR] as i64 != NTP_PHASE_LIMIT {
            return Err("adjtimex left maxerror/esterror unwritten");
        }
        if tx[TX_TAI] as u32 != 0 || tx[TX_OFFSET] as i64 != 0 || tx[TX_FREQ] as i64 != 0 {
            return Err("adjtimex left tai/offset/freq unwritten");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_time_adjtimex_query_reports_undisciplined
);

/// The struct is copied in whole, so a NULL or faulting pointer is -EFAULT
/// before anything else happens.
fn smoke_abi_time_adjtimex_neg() -> TestResult {
    with_setup(|| {
        match call(Syscall::Adjtimex.raw(), a0(0)) {
            Some(v) if v == EFAULT => {}
            _ => return Err("adjtimex(NULL) should return -EFAULT"),
        }
        match call(Syscall::Adjtimex.raw(), a0(BAD_PTR)) {
            Some(v) if v == EFAULT => Ok(()),
            _ => Err("adjtimex(unmapped) should return -EFAULT"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_time_adjtimex_neg);

/// `ADJ_STATUS` takes the writable status bits from the request and
/// `ADJ_TICK` replaces the tick, and both read back. Clearing `STA_UNSYNC`
/// is what makes the call answer TIME_OK, exactly as it does once a time
/// daemon takes over on Linux.
fn smoke_abi_time_adjtimex_status_and_tick_roundtrip() -> TestResult {
    with_setup(|| {
        let mut tx = [0u64; TX_WORDS];
        tx[TX_MODES] = ADJ_STATUS | ADJ_TICK;
        tx[TX_STATUS] = STA_PLL as u64;
        tx[TX_TICK] = 10_500;
        let verdict = match call(Syscall::Adjtimex.raw(), a0(tx.as_mut_ptr() as u64)) {
            Some(v) if v == TIME_OK => {
                if timex_status(&tx) != STA_PLL {
                    Err("ADJ_STATUS should install exactly the writable bits requested")
                } else if tx[TX_TICK] as i64 != 10_500 {
                    Err("ADJ_TICK should install and report the new tick")
                } else {
                    Ok(())
                }
            }
            Some(v) if v == TIME_ERROR => Err("clearing STA_UNSYNC should answer TIME_OK"),
            _ => Err("adjtimex(ADJ_STATUS|ADJ_TICK) should return the clock state"),
        };
        // Put the kernel's NTP state back: turning the PLL off resets the
        // discipline to the boot default (`process_adj_status`).
        let mut restore = [0u64; TX_WORDS];
        restore[TX_MODES] = ADJ_STATUS | ADJ_TICK;
        restore[TX_STATUS] = STA_UNSYNC as u64;
        restore[TX_TICK] = DEFAULT_TICK_USEC as u64;
        match call(Syscall::Adjtimex.raw(), a0(restore.as_mut_ptr() as u64)) {
            Some(v) if v == TIME_ERROR => verdict,
            _ => Err("restoring STA_UNSYNC should answer TIME_ERROR again"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_time_adjtimex_status_and_tick_roundtrip
);

/// `timekeeping_validate_timex` refuses a request before any of it is
/// applied: a tick more than 10% off nominal, a `freq` whose scaling would
/// overflow, and `ADJ_ADJTIME` without its `ADJ_OFFSET_SINGLESHOT` spelling.
fn smoke_abi_time_adjtimex_rejects_invalid_requests() -> TestResult {
    with_setup(|| {
        let mut tx = [0u64; TX_WORDS];
        tx[TX_MODES] = ADJ_TICK;
        tx[TX_TICK] = 5_000;
        match call(Syscall::Adjtimex.raw(), a0(tx.as_mut_ptr() as u64)) {
            Some(v) if v == EINVAL => {}
            _ => return Err("a tick 50% off nominal should be -EINVAL"),
        }
        let mut tx = [0u64; TX_WORDS];
        tx[TX_MODES] = ADJ_FREQUENCY;
        tx[TX_FREQ] = i64::MAX as u64;
        match call(Syscall::Adjtimex.raw(), a0(tx.as_mut_ptr() as u64)) {
            Some(v) if v == EINVAL => {}
            _ => return Err("a freq that overflows PPM_SCALE should be -EINVAL"),
        }
        let mut tx = [0u64; TX_WORDS];
        tx[TX_MODES] = ADJ_ADJTIME;
        match call(Syscall::Adjtimex.raw(), a0(tx.as_mut_ptr() as u64)) {
            Some(v) if v == EINVAL => {}
            _ => return Err("ADJ_ADJTIME without ADJ_OFFSET_SINGLESHOT should be -EINVAL"),
        }
        // None of the refusals may have reached the state.
        let mut tx = [0u64; TX_WORDS];
        match call(Syscall::Adjtimex.raw(), a0(tx.as_mut_ptr() as u64)) {
            Some(_) if tx[TX_TICK] as i64 == DEFAULT_TICK_USEC => Ok(()),
            _ => Err("a refused request changed the tick anyway"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_time_adjtimex_rejects_invalid_requests
);

/// `ADJ_FREQUENCY` round-trips through `time_freq`'s `PPM_SCALE` scaling,
/// and a request past `MAXFREQ_SCALED` clamps to the reported tolerance
/// rather than being refused.
fn smoke_abi_time_adjtimex_freq_roundtrip() -> TestResult {
    with_setup(|| {
        let mut tx = [0u64; TX_WORDS];
        tx[TX_MODES] = ADJ_FREQUENCY;
        tx[TX_FREQ] = 6_553_600; // 100 ppm in timex's 2^16-scaled ppm
        let verdict = match call(Syscall::Adjtimex.raw(), a0(tx.as_mut_ptr() as u64)) {
            Some(_) if tx[TX_FREQ] as i64 == 6_553_600 => Ok(()),
            Some(_) => Err("ADJ_FREQUENCY did not round-trip through PPM_SCALE"),
            _ => Err("adjtimex(ADJ_FREQUENCY) should return the clock state"),
        };
        let mut tx = [0u64; TX_WORDS];
        tx[TX_MODES] = ADJ_FREQUENCY;
        tx[TX_FREQ] = (FREQ_TOLERANCE as u64) * 2_000; // well past MAXFREQ
        let clamped = match call(Syscall::Adjtimex.raw(), a0(tx.as_mut_ptr() as u64)) {
            Some(_) if tx[TX_FREQ] as i64 == FREQ_TOLERANCE => Ok(()),
            Some(_) => Err("a freq past MAXFREQ_SCALED should clamp to the tolerance"),
            _ => Err("adjtimex(ADJ_FREQUENCY) should return the clock state"),
        };
        // Back to zero so the next test sees the boot default.
        let mut tx = [0u64; TX_WORDS];
        tx[TX_MODES] = ADJ_FREQUENCY;
        let _ = call(Syscall::Adjtimex.raw(), a0(tx.as_mut_ptr() as u64));
        verdict.and(clamped)
    })
}
kernel_test_in!("syscall_abi", smoke_abi_time_adjtimex_freq_roundtrip);

/// `ADJ_SETOFFSET` is the one mode that reaches the timekeeper: it steps
/// CLOCK_REALTIME by `timex.time`, and `timex.time` reads back as the time
/// the request saw, not the stepped one.
fn smoke_abi_time_adjtimex_setoffset_steps_the_clock() -> TestResult {
    with_setup(|| {
        let mut before = [0i64; 2];
        match call(
            Syscall::ClockGetTime.raw(),
            a1(CLOCK_REALTIME, before.as_mut_ptr() as u64),
        ) {
            Some(0) => {}
            _ => return Err("clock_gettime(CLOCK_REALTIME) should succeed"),
        }
        let mut tx = [0u64; TX_WORDS];
        tx[TX_MODES] = ADJ_SETOFFSET;
        tx[TX_TIME_SEC] = 100;
        let reported = match call(Syscall::Adjtimex.raw(), a0(tx.as_mut_ptr() as u64)) {
            Some(v) if v >= 0 => tx[TX_TIME_SEC] as i64,
            _ => return Err("adjtimex(ADJ_SETOFFSET) should return the clock state"),
        };
        let mut after = [0i64; 2];
        let _ = call(
            Syscall::ClockGetTime.raw(),
            a1(CLOCK_REALTIME, after.as_mut_ptr() as u64),
        );
        // Step it back before judging, so a failure does not leave the wall
        // clock 100 seconds ahead for every later test.
        let mut undo = [0u64; TX_WORDS];
        undo[TX_MODES] = ADJ_SETOFFSET;
        undo[TX_TIME_SEC] = (-100i64) as u64;
        let _ = call(Syscall::Adjtimex.raw(), a0(undo.as_mut_ptr() as u64));

        if after[0] - before[0] < 99 {
            return Err("ADJ_SETOFFSET did not step CLOCK_REALTIME");
        }
        if reported > before[0] + 1 {
            return Err("timex.time should report the pre-step realtime sample");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_time_adjtimex_setoffset_steps_the_clock
);

/// `ADJ_TAI` takes its value from `timex.constant` — not a field of its own —
/// and reports it in `timex.tai`, while `constant` itself reads back as the
/// PLL time constant. `ADJ_SETOFFSET`'s sub-second field is a magnitude: a
/// negative or out-of-range `time.tv_usec` is -EINVAL.
fn smoke_abi_time_adjtimex_tai_and_setoffset_validation() -> TestResult {
    with_setup(|| {
        const ADJ_TAI: u64 = 0x0080;
        let mut tx = [0u64; TX_WORDS];
        tx[TX_MODES] = ADJ_TAI;
        tx[TX_CONSTANT] = 37; // the 2026 UTC-TAI offset
        let verdict = match call(Syscall::Adjtimex.raw(), a0(tx.as_mut_ptr() as u64)) {
            Some(v) if v >= 0 => {
                if tx[TX_TAI] as u32 as i32 != 37 {
                    Err("ADJ_TAI should report the installed TAI offset in timex.tai")
                } else if tx[TX_CONSTANT] as i64 != 2 {
                    Err("timex.constant should read back the PLL time constant")
                } else {
                    Ok(())
                }
            }
            _ => Err("adjtimex(ADJ_TAI) should return the clock state"),
        };
        // Back to the boot default.
        let mut restore = [0u64; TX_WORDS];
        restore[TX_MODES] = ADJ_TAI;
        let _ = call(Syscall::Adjtimex.raw(), a0(restore.as_mut_ptr() as u64));

        let mut tx = [0u64; TX_WORDS];
        tx[TX_MODES] = ADJ_SETOFFSET;
        tx[TX_TIME_USEC] = 1_000_000;
        match call(Syscall::Adjtimex.raw(), a0(tx.as_mut_ptr() as u64)) {
            Some(v) if v == EINVAL => {}
            _ => return Err("ADJ_SETOFFSET with tv_usec >= USEC_PER_SEC should be -EINVAL"),
        }
        let mut tx = [0u64; TX_WORDS];
        tx[TX_MODES] = ADJ_SETOFFSET;
        tx[TX_TIME_USEC] = (-1i64) as u64;
        match call(Syscall::Adjtimex.raw(), a0(tx.as_mut_ptr() as u64)) {
            Some(v) if v == EINVAL => verdict,
            _ => Err("ADJ_SETOFFSET with a negative tv_usec should be -EINVAL"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_time_adjtimex_tai_and_setoffset_validation
);

/// CLOCK_REALTIME is the one clock with a `.clock_adj`.
fn smoke_abi_time_clock_adjtime_pos() -> TestResult {
    with_setup(|| {
        let mut tx = [0u64; TX_WORDS];
        match call(
            Syscall::ClockAdjtime.raw(),
            a1(CLOCK_REALTIME, tx.as_mut_ptr() as u64),
        ) {
            Some(v) if v == TIME_ERROR && tx[TX_TICK] as i64 == DEFAULT_TICK_USEC => Ok(()),
            Some(v) if v == TIME_OK => Err("an undisciplined clock reported TIME_OK"),
            _ => Err("clock_adjtime(CLOCK_REALTIME) should return the clock state"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_time_clock_adjtime_pos);

/// A clock that exists but has no discipline interface is -EOPNOTSUPP; only
/// an id that names no clock is -EINVAL. Both come after the struct copy, so
/// a faulting pointer beats either.
fn smoke_abi_time_clock_adjtime_neg() -> TestResult {
    with_setup(|| {
        let mut tx = [0u64; TX_WORDS];
        for (clockid, want, what) in [
            (CLOCK_MONOTONIC, EOPNOTSUPP, "CLOCK_MONOTONIC"),
            (CLOCK_MONOTONIC_COARSE, EOPNOTSUPP, "CLOCK_MONOTONIC_COARSE"),
            (CLOCK_TAI, EOPNOTSUPP, "CLOCK_TAI"),
            (CLOCK_PROCESS_CPUTIME_ID, EOPNOTSUPP, "a CPU-time clock"),
            // Index 10 is a hole in `posix_clocks[]`; 99 is past its end.
            (10, EINVAL, "the posix_clocks[] hole"),
            (99, EINVAL, "an unknown clockid"),
        ] {
            match call(
                Syscall::ClockAdjtime.raw(),
                a1(clockid, tx.as_mut_ptr() as u64),
            ) {
                Some(v) if v == want => {}
                _ => {
                    let _ = what;
                    return Err(
                        "clock_adjtime answered the wrong errno for a clock it cannot adjust",
                    );
                }
            }
        }
        // `copy_from_user` runs before the clock lookup.
        match call(Syscall::ClockAdjtime.raw(), a1(99, BAD_PTR)) {
            Some(v) if v == EFAULT => Ok(()),
            _ => Err("clock_adjtime should fault on the struct before judging the clockid"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_time_clock_adjtime_neg);

// ── times(tms) ────────────────────────────────────────────────────────
// A valid tms buffer → ok(ticks>=0). times(NULL) also succeeds (skips the
// struct write and returns the tick count) — matching Linux's times(NULL).

fn smoke_abi_time_times_pos() -> TestResult {
    with_setup(|| {
        let mut tms = [0u8; 32];
        match call(Syscall::Times.raw(), a0(tms.as_mut_ptr() as u64)) {
            Some(v) if v >= 0 => Ok(()),
            _ => Err("times(buf) should return a non-negative tick count"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_time_times_pos);

fn smoke_abi_time_times_null_ok() -> TestResult {
    with_setup(|| {
        // out_ptr==0 skips the copy and still returns the tick count.
        match call(Syscall::Times.raw(), a0(0)) {
            Some(v) if v >= 0 => Ok(()),
            _ => Err("times(NULL) should still return a tick count"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_time_times_null_ok);

fn smoke_abi_time_times_efault() -> TestResult {
    with_setup(|| {
        // A non-NULL but faulting tbuf → -EFAULT (copy_to_user of struct tms),
        // matching Linux SYSCALL_DEFINE1(times).
        if call(Syscall::Times.raw(), a0(u64::MAX)) != Some(EFAULT) {
            return Err("times(faulting buf) should return -EFAULT");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_time_times_efault);

// ── getrusage(who, rusage) ────────────────────────────────────────────
// out!=0 → ok(0); out==0 → ok(-1).

fn smoke_abi_time_getrusage_pos() -> TestResult {
    with_setup(|| {
        let mut ru = [0u8; 144];
        match call(Syscall::Getrusage.raw(), a1(0, ru.as_mut_ptr() as u64)) {
            Some(0) => Ok(()),
            _ => Err("getrusage(RUSAGE_SELF, buf) should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_time_getrusage_pos);

fn smoke_abi_time_getrusage_neg() -> TestResult {
    with_setup(|| {
        // An unknown `who` (not SELF/CHILDREN/THREAD) → -EINVAL, checked
        // before `ru` is touched, so it beats even a NULL ru.
        if call(Syscall::Getrusage.raw(), a1(99, 0)) != Some(EINVAL) {
            return Err("getrusage(bad who, _) should return -EINVAL");
        }
        // A valid `who` but a NULL/faulting ru → -EFAULT.
        if call(Syscall::Getrusage.raw(), a1(0, 0)) != Some(EFAULT) {
            return Err("getrusage(RUSAGE_SELF, NULL) should return -EFAULT");
        }
        if call(Syscall::Getrusage.raw(), a1(0, u64::MAX)) != Some(EFAULT) {
            return Err("getrusage(RUSAGE_SELF, faulting) should return -EFAULT");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_time_getrusage_neg);

fn smoke_abi_time_getrusage_who_is_int() -> TestResult {
    with_setup(|| {
        // `who` is a C int (SYSCALL_DEFINE2(getrusage, int, who, ...)): only
        // the low 32 bits count. A caller passing RUSAGE_CHILDREN (-1) through
        // a 32-bit register leaves the upper half zero (0x0000_0000_ffff_ffff);
        // fish's `time` builtin did, and unwrapped the EINVAL NARF returned.
        let mut ru = [0u8; 144];
        for (who, what) in [
            (
                0x0000_0000_ffff_ffffu64,
                "getrusage(RUSAGE_CHILDREN as u32) should return 0",
            ),
            (
                0x1234_5678_0000_0001u64,
                "getrusage(RUSAGE_THREAD, high bits set) should return 0",
            ),
            (
                0xffff_ffff_0000_0000u64,
                "getrusage(RUSAGE_SELF, high bits set) should return 0",
            ),
        ] {
            if call(Syscall::Getrusage.raw(), a1(who, ru.as_mut_ptr() as u64)) != Some(0) {
                return Err(what);
            }
        }
        // Low 32 bits = 99: still an unknown `who`.
        if call(
            Syscall::Getrusage.raw(),
            a1(0xffff_ffff_0000_0063, ru.as_mut_ptr() as u64),
        ) != Some(EINVAL)
        {
            return Err("getrusage(who low bits 99) should return -EINVAL");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_time_getrusage_who_is_int);

// Regression: getrusage(RUSAGE_SELF) / times() must report the task's
// REAL accumulated CPU time, not wall-clock uptime. NARF used to return
// monotonic_ns() (uptime since boot) for every process, which inflated
// e.g. stress-ng's per-stressor usr-time ~17x. We assert the delta:
// accounting a known CPU slice moves ru_utime / tms.utime by ~that
// amount (uptime would instead drift by only the microseconds between
// the two reads). Delta-based so it's robust to any prior accumulation.
fn smoke_abi_time_cpu_accounting() -> TestResult {
    with_setup(|| {
        let read_ru_utime_ns = |who: i64| -> Option<u64> {
            let mut ru = [0u8; 144];
            match call(
                Syscall::Getrusage.raw(),
                a1(who as u64, ru.as_mut_ptr() as u64),
            ) {
                Some(0) => {
                    let sec = i64::from_ne_bytes(ru[0..8].try_into().unwrap());
                    let usec = i64::from_ne_bytes(ru[8..16].try_into().unwrap());
                    Some((sec as u64) * 1_000_000_000 + (usec as u64) * 1_000)
                }
                _ => None,
            }
        };
        // RUSAGE_SELF reflects accounted CPU time.
        let self_before = read_ru_utime_ns(0).ok_or("getrusage(RUSAGE_SELF) failed")?;
        if !crate::handlers::__test_account_cpu_ns(FAKE_TASK, 300_000_000) {
            return Err("CPU-accounting fixture task is not registered");
        }
        let self_after = read_ru_utime_ns(0).ok_or("getrusage(RUSAGE_SELF) failed")?;
        if self_after.saturating_sub(self_before) < 250_000_000 {
            return Err("getrusage(RUSAGE_SELF).ru_utime must track accounted CPU, not uptime");
        }
        // times() tms.utime (field 0, ticks at 100 Hz) reflects the same.
        let mut tms = [0u8; 32];
        if call(Syscall::Times.raw(), a0(tms.as_mut_ptr() as u64))
            .filter(|v| *v >= 0)
            .is_none()
        {
            return Err("times(buf) failed");
        }
        let utime_ticks = i64::from_ne_bytes(tms[0..8].try_into().unwrap());
        if utime_ticks < 25 {
            // 300 ms ⇒ ≥ ~30 ticks; absolute lower bound tolerant of rounding.
            return Err("times().tms_utime must reflect accounted CPU time");
        }
        // RUSAGE_CHILDREN fold: charge a (distinct) child's accumulated CPU
        // time to the parent's children bucket. `99_001` stands in for a
        // reaped child; account_reaped_child returns its total and folds it.
        let child_before = read_ru_utime_ns(-1).ok_or("getrusage(RUSAGE_CHILDREN) failed")?;
        let child = crate::task::Task::new_registered(99_001, 99_001);
        let charged = crate::handlers::__test_account_cpu_ns(99_001, 400_000_000)
            && crate::handlers::__test_account_kernel_ns(99_001, 50_000_000);
        let folded = crate::handlers::account_reaped_child(FAKE_TASK, 99_001);
        crate::task::release_task(99_001);
        drop(child);
        let folded = folded.usage.times;
        if !charged || folded.utime_ns < 350_000_000 || folded.stime_ns != 50_000_000 {
            return Err("account_reaped_child should return the child's accumulated CPU time");
        }
        let child_after = read_ru_utime_ns(-1).ok_or("getrusage(RUSAGE_CHILDREN) failed")?;
        if child_after.saturating_sub(child_before) < 350_000_000 {
            return Err("getrusage(RUSAGE_CHILDREN) must reflect reaped-child CPU time");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_time_cpu_accounting);

/// What `struct rusage` holds after the two CPU times.
#[derive(Debug, PartialEq, Eq)]
struct RusageTail {
    maxrss_kib: u64,
    /// `minflt`, `majflt`.
    faults: (u64, u64),
    /// `inblock`, `oublock`.
    blocks: (u64, u64),
    switches: (u64, u64),
    /// The fields that Linux leaves zero.
    unused: [u64; 7],
}

fn read_rusage_tail(who: i64) -> Result<RusageTail, &'static str> {
    let mut words = [u64::MAX; 18];
    if call(
        Syscall::Getrusage.raw(),
        a1(who as u64, words.as_mut_ptr() as u64),
    ) != Some(0)
    {
        return Err("getrusage failed");
    }
    let w = &words;
    Ok(RusageTail {
        maxrss_kib: w[4],
        faults: (w[8], w[9]),
        blocks: (w[11], w[12]),
        switches: (w[16], w[17]),
        unused: [w[5], w[6], w[7], w[10], w[13], w[14], w[15]],
    })
}

/// `getrusage` counts faults, block I/O and peak memory of the thread, of the
/// process and of the children that were waited for. What a child used goes to
/// its parent once, not to a tracer that saw the exit first.
fn smoke_abi_time_rusage_counters() -> TestResult {
    const SIBLING: u64 = 99_011;
    const CHILD: u64 = 99_012;
    // More than any address space of the test has, so that these decide.
    const PEAK_PAGES: u64 = 1 << 30;
    with_setup(|| {
        let leader = crate::task::task_get(FAKE_TASK).ok_or("missing fixture task")?;
        let sibling = crate::task::Task::new_registered(SIBLING, FAKE_TASK);
        let child = crate::task::Task::new_registered(CHILD, CHILD);
        let result = (|| {
            let before = [1, 0, -1].map(read_rusage_tail);
            let [Ok(thread), Ok(process), Ok(children)] = before else {
                return Err("getrusage failed");
            };
            let transfer = |task: u64, read: u64, written: u64| {
                set_task(task);
                narf_block::stats::account_read(read);
                narf_block::stats::account_write(written);
                set_task(FAKE_TASK);
            };
            // As the trap handler and the block layer do.
            crate::task::count_current_faults(false, 5);
            crate::task::count_current_faults(true, 2);
            transfer(FAKE_TASK, 8192, 4096);
            sibling.cputime.count_faults(false, 100);
            transfer(SIBLING, 1024, 512);
            leader.process_cputime.leave_address_space(PEAK_PAGES);
            let plus = |a: (u64, u64), b: (u64, u64)| (a.0 + b.0, a.1 + b.1);
            let want = RusageTail {
                maxrss_kib: PEAK_PAGES * 4,
                faults: plus(thread.faults, (5, 2)),
                blocks: plus(thread.blocks, (16, 8)),
                switches: thread.switches,
                unused: [0; 7],
            };
            if read_rusage_tail(1)? != want {
                return Err("RUSAGE_THREAD is not what the calling thread did");
            }
            let want = RusageTail {
                maxrss_kib: PEAK_PAGES * 4,
                faults: plus(process.faults, (105, 2)),
                blocks: plus(process.blocks, (18, 9)),
                switches: process.switches,
                unused: [0; 7],
            };
            if read_rusage_tail(0)? != want {
                return Err("RUSAGE_SELF is not what the threads of the process did");
            }
            if read_rusage_tail(-1)? != children {
                return Err("RUSAGE_CHILDREN changed without a child");
            }
            // A thread that has gone still counts.
            crate::task::release_task(SIBLING);
            if read_rusage_tail(0)? != want {
                return Err("RUSAGE_SELF forgot a thread that ended");
            }
            child.cputime.count_faults(false, 7);
            child.cputime.count_faults(true, 3);
            transfer(CHILD, 512, 2048);
            child.process_cputime.leave_address_space(PEAK_PAGES + 1);
            // What the child's own children did is part of it.
            child.process_cputime.add_children((
                crate::proc_cpu_time::Usage {
                    voluntary_switches: 11,
                    involuntary_switches: 13,
                    ..Default::default()
                },
                PEAK_PAGES + 2,
            ));
            crate::handlers::__test_mark_handed_back(CHILD);
            let seen = crate::handlers::account_reaped_child(FAKE_TASK, CHILD);
            if seen.peak_pages != PEAK_PAGES + 2 || seen.usage.minor_faults != 7 {
                return Err("a tracer is not told what the process used");
            }
            if read_rusage_tail(-1)? != children {
                return Err("a tracer's wait added a child that its parent still waits for");
            }
            if !crate::handlers::take_handed_back(CHILD) {
                return Err("the traced child was not handed back");
            }
            crate::handlers::account_reaped_child(FAKE_TASK, CHILD);
            let want = RusageTail {
                maxrss_kib: (PEAK_PAGES + 2) * 4,
                faults: plus(children.faults, (7, 3)),
                blocks: plus(children.blocks, (1, 4)),
                switches: plus(children.switches, (11, 13)),
                unused: [0; 7],
            };
            if read_rusage_tail(-1)? != want {
                return Err("RUSAGE_CHILDREN is not what the child and its children did");
            }
            Ok(())
        })();
        crate::handlers::take_handed_back(CHILD);
        crate::task::release_task(SIBLING);
        crate::task::release_task(CHILD);
        result
    })
}
kernel_test_in!("syscall_abi", smoke_abi_time_rusage_counters);

// ── sleep(ns) — NARF-native raw-nanosecond sleep ──────────────────────
// ns==0 returns immediately with 0. A non-zero ns busy-waits, so the
// only deterministic case is the zero-length sleep; there is no error path.

fn smoke_abi_time_sleep_pos() -> TestResult {
    with_setup(|| match call(Syscall::Sleep.raw(), a0(0)) {
        Some(0) => Ok(()),
        _ => Err("sleep(0) should return 0 immediately"),
    })
}
kernel_test_in!("syscall_abi", smoke_abi_time_sleep_pos);

// ── clock_gettime(clockid, timespec) ──────────────────────────────────
// Valid clock + aligned buffer → ok(0). NULL/misaligned buffer → invalid_op
// (a non-Ok NARF status; `call` returns None).

fn smoke_abi_time_clock_gettime_pos() -> TestResult {
    with_setup(|| {
        // 16-byte timespec; the array is 8-aligned so arg1 & 0x7 == 0.
        let mut ts = [0u64; 2];
        match call(
            Syscall::ClockGetTime.raw(),
            a1(CLOCK_MONOTONIC, ts.as_mut_ptr() as u64),
        ) {
            Some(0) => Ok(()),
            _ => Err("clock_gettime(MONOTONIC, buf) should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_time_clock_gettime_pos);

fn smoke_abi_time_clock_gettime_cpu_and_coarse_clocks() -> TestResult {
    with_setup(|| {
        for id in [
            CLOCK_PROCESS_CPUTIME_ID,
            CLOCK_THREAD_CPUTIME_ID,
            CLOCK_REALTIME_COARSE,
            CLOCK_MONOTONIC_COARSE,
        ] {
            let mut ts = [0u64; 2];
            if call(Syscall::ClockGetTime.raw(), a1(id, ts.as_mut_ptr() as u64)) != Some(0) {
                return Err("clock_gettime compatibility clock failed");
            }
            if ts[1] >= 1_000_000_000 {
                return Err("clock_gettime returned invalid tv_nsec");
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_time_clock_gettime_cpu_and_coarse_clocks
);

fn smoke_abi_time_clock_gettime_neg() -> TestResult {
    with_setup(|| {
        // LINUX ABI: a NULL/faulting timespec pointer → -EFAULT (previously
        // folded to a non-Ok InvalidOp status). Linux never checks alignment.
        let r = call(Syscall::ClockGetTime.raw(), a1(CLOCK_MONOTONIC, 0));
        if r == Some(EFAULT) {
            Ok(())
        } else {
            Err("clock_gettime(_, NULL) must return -EFAULT")
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_time_clock_gettime_neg);

// ── clock_getres(clockid, timespec) ───────────────────────────────────
// Valid clock (buffer may be NULL) → ok(0). Unknown clockid → invalid_op.

fn smoke_abi_time_clock_getres_pos() -> TestResult {
    with_setup(|| {
        let mut ts = [0u64; 2];
        match call(
            Syscall::ClockGetres.raw(),
            a1(CLOCK_REALTIME, ts.as_mut_ptr() as u64),
        ) {
            Some(0) => Ok(()),
            _ => Err("clock_getres(REALTIME, buf) should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_time_clock_getres_pos);

fn smoke_abi_time_clock_getres_neg() -> TestResult {
    with_setup(|| {
        // `SYSCALL_DEFINE2(clock_getres)`: `if (!kc) return -EINVAL;`.
        //
        // This case asserted `INVALID_OP` and carried a LINUX-GAP marker for
        // the divergence. The gap was not cosmetic: `invalid_op()` leaves
        // `value` — the register the Linux ABI returns — at 0, so userspace
        // read success. `call_raw` is kept so the value register is in reach,
        // since inspecting only the status is what hid this.
        let r = call_raw(Syscall::ClockGetres.raw(), a1(99, 0));
        match r.value as i64 {
            v if v == EINVAL => Ok(()),
            0 => Err("clock_getres on an unknown clockid reported success"),
            _ => Err("clock_getres on an unknown clockid must return -EINVAL"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_time_clock_getres_neg);

// ── clock_settime(clockid, timespec) ──────────────────────────────────
// REALTIME + a sane timespec → ok(0). NULL ts → ok(-1).

fn smoke_abi_time_clock_settime_pos() -> TestResult {
    with_setup(|| {
        // {tv_sec: 1_700_000_000, tv_nsec: 0}.
        let ts: [i64; 2] = [1_700_000_000, 0];
        match call(
            Syscall::ClockSetTime.raw(),
            a1(CLOCK_REALTIME, ts.as_ptr() as u64),
        ) {
            Some(0) => Ok(()),
            _ => Err("clock_settime(REALTIME, valid ts) should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_time_clock_settime_pos);

fn smoke_abi_time_clock_settime_neg() -> TestResult {
    with_setup(|| {
        // A non-settable clock is -EINVAL, and it is checked BEFORE the
        // timespec, so a bad clock beats even a NULL ptr (Linux
        // clockid_to_kclock/clock_set precede get_timespec64).
        if call(Syscall::ClockSetTime.raw(), a1(CLOCK_MONOTONIC, 0)) != Some(EINVAL) {
            return Err("clock_settime(CLOCK_MONOTONIC, _) should return -EINVAL");
        }
        // Settable clock but a NULL/faulting timespec → -EFAULT.
        if call(Syscall::ClockSetTime.raw(), a1(CLOCK_REALTIME, 0)) != Some(EFAULT) {
            return Err("clock_settime(REALTIME, NULL) should return -EFAULT");
        }
        if call(Syscall::ClockSetTime.raw(), a1(CLOCK_REALTIME, u64::MAX)) != Some(EFAULT) {
            return Err("clock_settime(REALTIME, faulting ts) should return -EFAULT");
        }
        // Out-of-range tv_nsec → -EINVAL.
        let bad: [i64; 2] = [1, 1_000_000_000];
        if call(
            Syscall::ClockSetTime.raw(),
            a1(CLOCK_REALTIME, bad.as_ptr() as u64),
        ) != Some(EINVAL)
        {
            return Err("clock_settime with tv_nsec >= 1e9 should return -EINVAL");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_time_clock_settime_neg);

// ── clock_nanosleep(clockid, flags, req, rem) ─────────────────────────
// A zero-length relative request returns immediately with 0 (no block).
// An unknown clockid → ok(-1).

fn smoke_abi_time_clock_nanosleep_pos() -> TestResult {
    with_setup(|| {
        // req = {0,0}: relative delta 0 → immediate return.
        let req: [i64; 2] = [0, 0];
        match call(
            Syscall::ClockNanosleep.raw(),
            a3(CLOCK_MONOTONIC, 0, req.as_ptr() as u64, 0),
        ) {
            Some(0) => Ok(()),
            _ => Err("clock_nanosleep with a zero request should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_time_clock_nanosleep_pos);

fn smoke_abi_time_clock_nanosleep_neg() -> TestResult {
    with_setup(|| {
        let req: [i64; 2] = [0, 0];
        // `clockid_to_kclock(which_clock)` returning NULL is -EINVAL.
        match call(
            Syscall::ClockNanosleep.raw(),
            a3(99, 0, req.as_ptr() as u64, 0),
        ) {
            Some(-22) => Ok(()),
            Some(-1) => Err("clock_nanosleep(bad clockid) still returns the -1/EPERM sentinel"),
            _ => Err("clock_nanosleep on an unknown clockid should be -EINVAL"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_time_clock_nanosleep_neg);

// ── nanosleep(req, rem) — musl parses a `timespec*` in arg0 ────────────
// req={0,0} → immediate 0. NULL req → ok(-1).

fn smoke_abi_time_nanosleep_pos() -> TestResult {
    with_setup(|| {
        let req: [i64; 2] = [0, 0];
        match call(Syscall::Nanosleep.raw(), a1(req.as_ptr() as u64, 0)) {
            Some(0) => Ok(()),
            _ => Err("nanosleep({0,0}) should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_time_nanosleep_pos);

fn smoke_abi_time_nanosleep_neg() -> TestResult {
    with_setup(|| {
        // `get_timespec64(&t, rqtp)` on a NULL rqtp is -EFAULT.
        match call(Syscall::Nanosleep.raw(), a1(0, 0)) {
            Some(-14) => Ok(()),
            Some(-1) => Err("nanosleep(NULL) still returns the -1/EPERM sentinel"),
            _ => Err("nanosleep(NULL, _) should be -EFAULT"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_time_nanosleep_neg);

// ═════════════════════════════════════════════════════════════════════
// POSIX interval timers — `kernel/time/posix-timers.c`, `itimer.c`
// ═════════════════════════════════════════════════════════════════════
//
// Every handler in `posix_timer.rs` used to answer a bare `-1`, which a
// libc stub turns into errno 1 = EPERM. These smokes pin the errnos
// Linux actually returns AND the order the checks run in, because Linux
// fixes which error wins when several apply — a faulting `sigevent`
// beats a bad clockid in `timer_create`, but a stale timerid beats a
// faulting output buffer in `timer_gettime`.
//
// Clock ids `timer_create` classifies (`posix_clocks[]`). 4/5/6 are in
// the table but carry no `.timer_create` → EOPNOTSUPP; 10 is a hole in
// the table and >= 12 is past its end → EINVAL.
const CLOCK_MONOTONIC_RAW: u64 = 4;
const CLOCK_BOOTTIME: u64 = 7;
const CLOCK_REALTIME_ALARM: u64 = 8;
const CLOCK_TABLE_HOLE: u64 = 10;

// `sigev_notify` values. THREAD_ID is a modifier ORed onto SIGEV_SIGNAL,
// which is how glibc implements SIGEV_THREAD.
const SIGEV_SIGNAL: i32 = 0;
const SIGEV_NONE: i32 = 1;
const SIGEV_THREAD_ID: i32 = 4;
/// glibc's SIGRTMIN. `timer_create` must accept it: glibc's SIGEV_THREAD
/// timers ask for exactly this signo.
const SIGRTMIN: i32 = 34;

/// A pointer that is non-NULL and guaranteed to fail `validate_user_range`
/// (the range end overflows), so the handler must report EFAULT.
const FAULTING: u64 = u64::MAX;

/// Build the 16 bytes of `struct sigevent` the handler reads:
/// `sigev_value` (8 B) then `sigev_signo` (4 B) then `sigev_notify` (4 B).
/// A `sigevent_t` as the ABI defines it — SIGEV_MAX_SIZE, 64 bytes.
///
/// `SYSCALL_DEFINE3(timer_create)` does `copy_from_user(&event,
/// timer_event_spec, sizeof (event))` and faults on ANY of those bytes, so a
/// 16-byte fixture is not a valid argument: it happened to work only while
/// the handler read the leading 16.
fn sigevent(signo: i32, notify: i32) -> [u8; 64] {
    sigevent_tid(signo, notify, 0)
}

/// A `sigevent_t` with `_sigev_un._tid` set — the union's first member, at
/// offset 16, which the `SIGEV_*|SIGEV_THREAD_ID` forms name.
fn sigevent_tid(signo: i32, notify: i32, tid: i32) -> [u8; 64] {
    let mut b = [0u8; 64];
    b[8..12].copy_from_slice(&signo.to_le_bytes());
    b[12..16].copy_from_slice(&notify.to_le_bytes());
    b[16..20].copy_from_slice(&tid.to_le_bytes());
    b
}

// ── timer_create(clockid, sigevent, timerid) ──────────────────────────

/// Positive paths, so a later tightening of the error arms cannot
/// silently turn a working `timer_create` into a failure: every clock
/// NARF can actually arm, the NULL-sigevent default (SIGEV_SIGNAL +
/// SIGALRM), and the sigevent shapes glibc/musl really emit.
fn smoke_abi_time_timer_create_pos() -> TestResult {
    with_setup(|| {
        let mut id = [0u64; 1];
        let out = id.as_mut_ptr() as u64;
        for clk in [
            CLOCK_REALTIME,
            CLOCK_MONOTONIC,
            CLOCK_BOOTTIME,
            CLOCK_TAI,
            CLOCK_PROCESS_CPUTIME_ID,
            CLOCK_THREAD_CPUTIME_ID,
        ] {
            if call(Syscall::TimerCreate.raw(), a2(clk, 0, out)) != Some(0) {
                return Err("timer_create(<armable clock>, NULL, out) should return 0");
            }
        }
        // `clockid_t` is `int`: only the low 32 bits reach the kernel, so
        // garbage in the upper half still names CLOCK_MONOTONIC.
        if call(
            Syscall::TimerCreate.raw(),
            a2((1u64 << 32) | CLOCK_MONOTONIC, 0, out),
        ) != Some(0)
        {
            return Err("timer_create must truncate clockid to 32 bits");
        }
        // Explicit sigevents. SIGRTMIN matters: glibc's SIGEV_THREAD
        // rewrites to SIGEV_SIGNAL|SIGEV_THREAD_ID with signo=SIGRTMIN,
        // and the old `signum >= 32` cap rejected every one of them.
        // The THREAD_ID form needs a real thread to name. `good_sigevent`
        // resolves `sigev_notify_thread_id` with `find_vpid()` and requires
        // `same_thread_group`, so the caller's own tid is the one value
        // guaranteed to satisfy it.
        let self_tid = match call(Syscall::Gettid.raw(), a0(0)) {
            Some(t) if t > 0 => t as i32,
            _ => return Err("gettid should report a live tid"),
        };
        for ev in [
            sigevent(SIGALRM_SIGNO, SIGEV_SIGNAL),
            sigevent(SIGRTMIN, SIGEV_SIGNAL),
            sigevent_tid(SIGRTMIN, SIGEV_SIGNAL | SIGEV_THREAD_ID, self_tid),
            sigevent(0, SIGEV_NONE),
        ] {
            if call(
                Syscall::TimerCreate.raw(),
                a2(CLOCK_MONOTONIC, ev.as_ptr() as u64, out),
            ) != Some(0)
            {
                return Err("timer_create with a valid sigevent should return 0");
            }
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_time_timer_create_pos);

/// `good_sigevent()` resolves `SIGEV_THREAD_ID` and rejects a bad thread.
///
/// ```text
/// case SIGEV_SIGNAL | SIGEV_THREAD_ID:
///         pid = find_vpid(event->sigev_notify_thread_id);
///         rtn = pid_task(pid, PIDTYPE_PID);
///         if (!rtn || !same_thread_group(rtn, current))
///                 return NULL;          /* -> -EINVAL */
///         fallthrough;
/// case SIGEV_SIGNAL:
///         if (event->sigev_signo <= 0 || ... > SIGRTMAX)
///                 return NULL;
/// ```
///
/// The thread lookup comes FIRST and falls through into the signo bound, so
/// a sigevent that is wrong in both ways reports the thread failure. Both are
/// EINVAL, so the ordering is not observable through the errno — but the
/// arms are pinned here anyway, because the code has to check them in this
/// order to match, and a future split of the two errnos would expose it.
///
/// `find_vpid(0)` is `idr_find(&ns->idr, 0)`, and a pid namespace's idr
/// starts at 1 — so tid 0 names nothing and is EINVAL, not "unspecified".
fn smoke_abi_time_timer_create_thread_id() -> TestResult {
    with_setup(|| {
        let mut id = [0u64; 1];
        let out = id.as_mut_ptr() as u64;
        const SIGEV_SIGNAL_THREAD_ID: i32 = SIGEV_SIGNAL | SIGEV_THREAD_ID;

        let self_tid = match call(Syscall::Gettid.raw(), a0(0)) {
            Some(t) if t > 0 => t as i32,
            _ => return Err("gettid should report a live tid"),
        };
        // Names this thread: accepted.
        let ok = sigevent_tid(SIGRTMIN, SIGEV_SIGNAL_THREAD_ID, self_tid);
        if call(
            Syscall::TimerCreate.raw(),
            a2(CLOCK_MONOTONIC, ok.as_ptr() as u64, out),
        ) != Some(0)
        {
            return Err("SIGEV_THREAD_ID naming the caller's own thread should be accepted");
        }

        // Names nothing: EINVAL. Zero is the case a caller falls into by
        // leaving the field unset, which used to be silently accepted.
        for bad_tid in [0i32, -1, 0x7fff_0000] {
            let ev = sigevent_tid(SIGRTMIN, SIGEV_SIGNAL_THREAD_ID, bad_tid);
            if call(
                Syscall::TimerCreate.raw(),
                a2(CLOCK_MONOTONIC, ev.as_ptr() as u64, out),
            ) != Some(EINVAL)
            {
                return Err("SIGEV_THREAD_ID naming no live thread should be EINVAL");
            }
        }

        // Thread lookup precedes the signo bound: a sigevent wrong in both
        // ways still takes the thread arm.
        let both = sigevent_tid(0, SIGEV_SIGNAL_THREAD_ID, 0);
        if call(
            Syscall::TimerCreate.raw(),
            a2(CLOCK_MONOTONIC, both.as_ptr() as u64, out),
        ) != Some(EINVAL)
        {
            return Err("a doubly-invalid THREAD_ID sigevent should be EINVAL");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_time_timer_create_thread_id);

/// The sigevent copy is `sizeof(sigevent_t)` — 64 bytes, not 16.
///
/// `SYSCALL_DEFINE3(timer_create)` faults on any of the 64, so a pointer that
/// is readable for 16 bytes and unmapped beyond is -EFAULT. Reading only the
/// leading 16 accepted it, and also put `sigev_notify_thread_id` out of
/// reach.
fn smoke_abi_time_timer_create_sigevent_is_64_bytes() -> TestResult {
    with_setup(|| {
        let mut id = [0u64; 1];
        let out = id.as_mut_ptr() as u64;
        // A whole sigevent that IS mapped: accepted, so the size itself is
        // not what makes the next case fail.
        let good = sigevent(SIGRTMIN, SIGEV_SIGNAL);
        if call(
            Syscall::TimerCreate.raw(),
            a2(CLOCK_MONOTONIC, good.as_ptr() as u64, out),
        ) != Some(0)
        {
            return Err("a fully mapped 64-byte sigevent should be accepted");
        }
        // Readable for its first bytes, faulting before 64 are up. BAD_PTR is
        // canonical and user-half, so `access_ok` passes and the copy faults.
        if call(
            Syscall::TimerCreate.raw(),
            a2(CLOCK_MONOTONIC, BAD_PTR, out),
        ) != Some(EFAULT)
        {
            return Err("a faulting sigevent pointer should be EFAULT");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_time_timer_create_sigevent_is_64_bytes
);

/// `do_timer_create`: `if (!kc) return -EINVAL;` for a clockid that is not
/// in `posix_clocks[]` at all.
fn smoke_abi_time_timer_create_unknown_clock_einval() -> TestResult {
    with_setup(|| {
        let mut id = [0u64; 1];
        let out = id.as_mut_ptr() as u64;
        for clk in [99, CLOCK_TABLE_HOLE, 12] {
            if call(Syscall::TimerCreate.raw(), a2(clk, 0, out)) != Some(EINVAL) {
                return Err("timer_create on a clockid outside posix_clocks[] should be -EINVAL");
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_time_timer_create_unknown_clock_einval
);

/// `do_timer_create`: `if (!kc->timer_create) return -EOPNOTSUPP;`.
/// CLOCK_MONOTONIC_RAW and the _COARSE clocks are real clocks with no
/// timer support — NARF used to *accept* MONOTONIC_RAW and hand back a
/// timer Linux would have refused. A clock named by a file descriptor has none
/// either (`clock_posix_dynamic`).
fn smoke_abi_time_timer_create_no_timer_clock_eopnotsupp() -> TestResult {
    with_setup(|| {
        let mut id = [0u64; 1];
        let out = id.as_mut_ptr() as u64;
        for clk in [
            CLOCK_MONOTONIC_RAW,
            CLOCK_REALTIME_COARSE,
            CLOCK_MONOTONIC_COARSE,
            (!3i64 << 3 | 3) as u64, // FD_TO_CLOCKID(3)
        ] {
            if call(Syscall::TimerCreate.raw(), a2(clk, 0, out)) != Some(EOPNOTSUPP) {
                return Err("timer_create on a clock with no timer support should be -EOPNOTSUPP");
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_time_timer_create_no_timer_clock_eopnotsupp
);

/// ORDER: `sys_timer_create` copies the sigevent in the syscall wrapper,
/// *before* `do_timer_create` looks at the clockid. So a faulting
/// sigevent wins over a bad clock (EFAULT, not EINVAL) — while the
/// output pointer is not touched until the very end and loses to both.
fn smoke_abi_time_timer_create_order() -> TestResult {
    with_setup(|| {
        let mut id = [0u64; 1];
        let out = id.as_mut_ptr() as u64;
        // Faulting sigevent + unknown clock → the sigevent copy wins.
        if call(Syscall::TimerCreate.raw(), a2(99, FAULTING, out)) != Some(EFAULT) {
            return Err("timer_create(bad clock, faulting evp, _) should be -EFAULT");
        }
        // Bad clock + NULL out → the clock check wins.
        if call(Syscall::TimerCreate.raw(), a2(99, 0, 0)) != Some(EINVAL) {
            return Err("timer_create(bad clock, NULL, NULL) should be -EINVAL");
        }
        // Bad sigevent + NULL out → the sigevent check wins.
        let ev = sigevent(0, SIGEV_SIGNAL);
        if call(
            Syscall::TimerCreate.raw(),
            a2(CLOCK_MONOTONIC, ev.as_ptr() as u64, 0),
        ) != Some(EINVAL)
        {
            return Err("timer_create(_, bad sigevent, NULL) should be -EINVAL");
        }
        // Everything else valid → the output copy is what fails.
        for bad_out in [0, FAULTING] {
            if call(Syscall::TimerCreate.raw(), a2(CLOCK_MONOTONIC, 0, bad_out)) != Some(EFAULT) {
                return Err("timer_create(_, _, unwritable out) should be -EFAULT");
            }
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_time_timer_create_order);

/// `good_sigevent()`: `sigev_signo <= 0 || sigev_signo > SIGRTMAX(64)`
/// and any `sigev_notify` outside its switch → -EINVAL.
fn smoke_abi_time_timer_create_bad_sigevent_einval() -> TestResult {
    with_setup(|| {
        let mut id = [0u64; 1];
        let out = id.as_mut_ptr() as u64;
        let bad = [
            sigevent(0, SIGEV_SIGNAL),  // signo == 0
            sigevent(-1, SIGEV_SIGNAL), // signo < 0
            sigevent(65, SIGEV_SIGNAL), // signo > SIGRTMAX
            sigevent(SIGRTMIN, 3),      // notify not in the switch
            sigevent(SIGRTMIN, 5),      // SIGEV_NONE|THREAD_ID: not a case
            sigevent(SIGRTMIN, 6),      // SIGEV_THREAD|THREAD_ID: not a case
            sigevent(SIGRTMIN, 99),     // garbage
        ];
        for ev in bad {
            if call(
                Syscall::TimerCreate.raw(),
                a2(CLOCK_MONOTONIC, ev.as_ptr() as u64, out),
            ) != Some(EINVAL)
            {
                return Err("timer_create with a rejected sigevent should be -EINVAL");
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_time_timer_create_bad_sigevent_einval
);

// Helper: create a POSIX timer and return its id, or Err.
fn make_timer() -> Result<u64, &'static str> {
    let mut id = [0u64; 1];
    match call(
        Syscall::TimerCreate.raw(),
        a2(CLOCK_MONOTONIC, 0, id.as_mut_ptr() as u64),
    ) {
        Some(0) => Ok(id[0]),
        _ => Err("timer_create setup failed"),
    }
}

// Helper: a timerid that named a real timer and no longer does.
fn stale_timer() -> Result<u64, &'static str> {
    let id = make_timer()?;
    match call(Syscall::TimerDelete.raw(), a0(id)) {
        Some(0) => Ok(id),
        _ => Err("timer_delete setup failed"),
    }
}

// ── timer_settime(timerid, flags, new, old) ───────────────────────────

fn smoke_abi_time_timer_settime_pos() -> TestResult {
    with_setup(|| {
        let id = make_timer()?;
        // itimerspec = { interval{0,0}, value{1,0} } (16 i64-bytes each).
        let new: [i64; 4] = [0, 0, 1, 0];
        let mut old = [0i64; 4];
        if call(
            Syscall::TimerSettime.raw(),
            a3(id, 0, new.as_ptr() as u64, 0),
        ) != Some(0)
        {
            return Err("timer_settime on a live timer should return 0");
        }
        // With an old-value buffer, and with TIMER_ABSTIME set.
        if call(
            Syscall::TimerSettime.raw(),
            a3(id, 0, new.as_ptr() as u64, old.as_mut_ptr() as u64),
        ) != Some(0)
        {
            return Err("timer_settime with an old-value buffer should return 0");
        }
        if call(
            Syscall::TimerSettime.raw(),
            a3(id, 1, new.as_ptr() as u64, 0),
        ) != Some(0)
        {
            return Err("timer_settime(TIMER_ABSTIME) should return 0");
        }
        // Linux never validates `flags`: `common_timer_set` only tests
        // TIMER_ABSTIME and ignores every other bit. Unknown bits must
        // NOT start failing.
        if call(
            Syscall::TimerSettime.raw(),
            a3(id, 0xF0, new.as_ptr() as u64, 0),
        ) != Some(0)
        {
            return Err("timer_settime must ignore unknown flag bits, like Linux");
        }
        // Disarm.
        let off: [i64; 4] = [0, 0, 0, 0];
        if call(
            Syscall::TimerSettime.raw(),
            a3(id, 0, off.as_ptr() as u64, 0),
        ) != Some(0)
        {
            return Err("timer_settime disarm should return 0");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_time_timer_settime_pos);

/// `sys_timer_settime`: `if (!new_setting) return -EINVAL;` — Linux
/// rejects the missing argument *before* trying to read it, so this is
/// EINVAL and NOT EFAULT. That distinction is the whole point: EFAULT
/// sends a caller inspecting its memory map for a pointer it never
/// passed.
fn smoke_abi_time_timer_settime_null_new_einval() -> TestResult {
    with_setup(|| {
        let id = make_timer()?;
        if call(Syscall::TimerSettime.raw(), a3(id, 0, 0, 0)) != Some(EINVAL) {
            return Err("timer_settime(_, _, NULL, _) should be -EINVAL, not -EFAULT");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_time_timer_settime_null_new_einval);

/// ORDER + errnos for the remaining arms: the `new` copy (EFAULT) runs
/// before the timer lookup (EINVAL), and `timespec64_valid` (EINVAL)
/// runs before it too.
fn smoke_abi_time_timer_settime_neg() -> TestResult {
    with_setup(|| {
        let live = make_timer()?;
        let stale = stale_timer()?;
        let new: [i64; 4] = [0, 0, 1, 0];
        // Faulting `new` beats a stale timerid.
        if call(Syscall::TimerSettime.raw(), a3(stale, 0, FAULTING, 0)) != Some(EFAULT) {
            return Err("timer_settime(stale, _, faulting new, _) should be -EFAULT");
        }
        // `timespec64_valid`: tv_nsec must be < NSEC_PER_SEC, tv_sec >= 0.
        for bad in [
            [0i64, 1_000_000_000, 1, 0], // it_interval.tv_nsec too large
            [0, 0, 1, -1],               // it_value.tv_nsec negative
            [0, 0, -1, 0],               // it_value.tv_sec negative
        ] {
            if call(
                Syscall::TimerSettime.raw(),
                a3(live, 0, bad.as_ptr() as u64, 0),
            ) != Some(EINVAL)
            {
                return Err("timer_settime with an invalid timespec should be -EINVAL");
            }
        }
        // A timerid that no longer names a timer.
        if call(
            Syscall::TimerSettime.raw(),
            a3(stale, 0, new.as_ptr() as u64, 0),
        ) != Some(EINVAL)
        {
            return Err("timer_settime on a deleted timer should be -EINVAL");
        }
        // `lock_timer`: `if ((unsigned long long)timer_id > INT_MAX) return NULL;`
        if call(
            Syscall::TimerSettime.raw(),
            a3(0x8000_0000, 0, new.as_ptr() as u64, 0),
        ) != Some(EINVAL)
        {
            return Err("timer_settime with a timerid > INT_MAX should be -EINVAL");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_time_timer_settime_neg);

/// `sys_timer_settime` reports a failed `put_itimerspec64` as EFAULT
/// *after* the timer has been armed — the arm is not rolled back. The old
/// handler swallowed the error and returned 0, which left the caller
/// reading its own uninitialised buffer as the previous setting.
fn smoke_abi_time_timer_settime_faulting_old_efault() -> TestResult {
    with_setup(|| {
        let id = make_timer()?;
        let new: [i64; 4] = [0, 0, 100, 0];
        if call(
            Syscall::TimerSettime.raw(),
            a3(id, 0, new.as_ptr() as u64, FAULTING),
        ) != Some(EFAULT)
        {
            return Err("timer_settime with a faulting old-value buffer should be -EFAULT");
        }
        // ... and the timer really is armed despite the EFAULT.
        let mut cur = [0i64; 4];
        if call(Syscall::TimerGettime.raw(), a1(id, cur.as_mut_ptr() as u64)) != Some(0) {
            return Err("timer_gettime after the EFAULT should still work");
        }
        if cur[2] == 0 && cur[3] == 0 {
            return Err("timer_settime must arm the timer even when the old-value copy faults");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_time_timer_settime_faulting_old_efault
);

// ── timer_gettime(timerid, cur) ───────────────────────────────────────

fn smoke_abi_time_timer_gettime_pos() -> TestResult {
    with_setup(|| {
        let id = make_timer()?;
        let mut cur = [0i64; 4];
        match call(Syscall::TimerGettime.raw(), a1(id, cur.as_mut_ptr() as u64)) {
            Some(0) => Ok(()),
            _ => Err("timer_gettime on a live timer should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_time_timer_gettime_pos);

/// `sys_timer_gettime` runs `do_timer_gettime` (EINVAL on a lookup miss)
/// FIRST and only copies out on success — so a stale timerid beats an
/// unwritable buffer, the opposite of `timer_create`'s ordering.
fn smoke_abi_time_timer_gettime_neg() -> TestResult {
    with_setup(|| {
        let live = make_timer()?;
        let stale = stale_timer()?;
        // Never created, deleted, and past INT_MAX — all -EINVAL.
        for id in [0xdead, stale, 0x8000_0000] {
            if call(Syscall::TimerGettime.raw(), a1(id, 0)) != Some(EINVAL) {
                return Err("timer_gettime on an unknown id should be -EINVAL, even with NULL out");
            }
        }
        // A live timer with an unwritable buffer is the EFAULT case.
        for out in [0, FAULTING] {
            if call(Syscall::TimerGettime.raw(), a1(live, out)) != Some(EFAULT) {
                return Err("timer_gettime(live, unwritable out) should be -EFAULT");
            }
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_time_timer_gettime_neg);

// ── timer_delete(timerid) ─────────────────────────────────────────────

fn smoke_abi_time_timer_delete_pos() -> TestResult {
    with_setup(|| {
        let id = make_timer()?;
        match call(Syscall::TimerDelete.raw(), a0(id)) {
            Some(0) => Ok(()),
            _ => Err("timer_delete on a live timer should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_time_timer_delete_pos);

/// `sys_timer_delete`'s only failure is `scoped_timer_get_or_fail` =
/// -EINVAL. Reaching it by racing a sibling's delete is normal, and as
/// EPERM the caller could not tell "already gone" from "the sandbox took
/// my timers".
fn smoke_abi_time_timer_delete_neg() -> TestResult {
    with_setup(|| {
        let id = make_timer()?;
        if call(Syscall::TimerDelete.raw(), a0(id)) != Some(0) {
            return Err("timer_delete setup failed");
        }
        // Double delete, never-created, and past INT_MAX.
        for bad in [id, 0xdead, 0x8000_0000] {
            if call(Syscall::TimerDelete.raw(), a0(bad)) != Some(EINVAL) {
                return Err("timer_delete on an unknown id should be -EINVAL");
            }
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_time_timer_delete_neg);

// ── setitimer(which, new, old) ────────────────────────────────────────

/// Positive paths, including the two Linux accepts that NARF used to
/// reject: a NULL `value` (the documented "misfeature" that means
/// disarm) and a `which` whose upper 32 register bits are garbage.
fn smoke_abi_time_setitimer_pos() -> TestResult {
    with_setup(|| {
        // ITIMER_REAL (0); itimerval = { interval{0,0}, value{0,0} } (disarm).
        let new: [i64; 4] = [0, 0, 0, 0];
        let mut old = [0i64; 4];
        for which in [0, 1, 2] {
            if call(Syscall::Setitimer.raw(), a2(which, new.as_ptr() as u64, 0)) != Some(0) {
                return Err("setitimer(<valid which>, valid, NULL) should return 0");
            }
        }
        if call(
            Syscall::Setitimer.raw(),
            a2(0, new.as_ptr() as u64, old.as_mut_ptr() as u64),
        ) != Some(0)
        {
            return Err("setitimer with an old-value buffer should return 0");
        }
        // `int which`: the upper half of the register is not part of it.
        if call(
            Syscall::Setitimer.raw(),
            a2(1u64 << 32, new.as_ptr() as u64, 0),
        ) != Some(0)
        {
            return Err("setitimer must truncate `which` to 32 bits");
        }
        // `if (value) {...} else { memset(&set_buffer, 0, ...); }` — a NULL
        // new value is ACCEPTED and disarms. Rejecting it left the
        // caller's timer armed while it believed it had cleared it.
        if call(Syscall::Setitimer.raw(), a2(0, 0, old.as_mut_ptr() as u64)) != Some(0) {
            return Err("setitimer(_, NULL, old) is accepted by Linux and must return 0");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_time_setitimer_pos);

/// Run `body` with a 1 µs ITIMER_PROF armed for the harness task and its CPU
/// clock already past it. A first expiry comes a tick (1 ms) later than asked.
fn with_expired_itimer_prof(body: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
    with_setup(|| {
        let period: [i64; 4] = [0, 1, 0, 1];
        if call(Syscall::Setitimer.raw(), a2(2, period.as_ptr() as u64, 0)) != Some(0) {
            return Err("setitimer(ITIMER_PROF) should return 0");
        }
        if crate::task::__test_add_cpu_ns(FAKE_TASK, 2_000_000, 0) {
            body()
        } else {
            Err("the harness task has no CPU-time account")
        }
    })
}

fn sigprof_pending() -> bool {
    crate::handlers::signal_pending_of(FAKE_TASK) & crate::handlers::sig_bit(27) != 0
}

/// Only the tick samples the CPU-clock itimers (`run_posix_cpu_timers`).
/// Sampled on the way out of a syscall, a period shorter than the handler's
/// own work was due again at its `rt_sigreturn`, so the handler ran back to
/// back and the interrupted program never did.
#[cfg(target_arch = "x86_64")]
fn smoke_abi_time_itimer_prof_not_sampled_at_syscall_exit() -> TestResult {
    const HANDLER: u64 = 0xDEAD_BEEF;
    with_expired_itimer_prof(|| {
        crate::handlers::__test_set_sigaction_flags(
            FAKE_TASK,
            27,
            HANDLER,
            crate::handlers::SA_RESTART | crate::handlers::SA_NODEFER,
        );
        let mut user_stack = [0u8; 2048];
        let mut state = narf_scheduler::UserState {
            rax: Syscall::Yield.raw() as u64,
            rip: 0x4000,
            rflags: 0x202,
            rsp: user_stack.as_mut_ptr() as u64 + user_stack.len() as u64,
            valid: 1,
            ..Default::default()
        };
        let mut syscall = || {
            crate::kernel_syscall_entry_plain_with_state(
                Syscall::Yield.raw(),
                &SyscallArgs::default(),
                &mut state as *mut _ as *mut u8,
            );
            state.rip
        };
        if syscall() != 0x4000 || sigprof_pending() {
            return Err("a syscall exit raised SIGPROF without a tick");
        }
        crate::handlers::timer_tick_raise_due_signals();
        if !sigprof_pending() {
            return Err("the tick did not raise SIGPROF for an expired ITIMER_PROF");
        }
        if syscall() != HANDLER {
            return Err("the tick's SIGPROF was not delivered at the next syscall exit");
        }
        Ok(())
    })
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "syscall_abi",
    smoke_abi_time_itimer_prof_not_sampled_at_syscall_exit
);

/// A tick that interrupts the kernel samples the CPU-clock itimers too, as
/// `update_process_times` does: for a task that stays in syscalls there may be
/// no other.
fn smoke_abi_time_itimer_prof_sampled_by_kernel_mode_tick() -> TestResult {
    with_expired_itimer_prof(|| {
        let masked = !narf_arch::interrupts_enabled();
        // SAFETY: process context of the kernel-test harness, which holds no
        // lock here. The kernel tests run before this CPU's tick is started;
        // stopped, and masked again, below.
        unsafe {
            #[cfg(target_arch = "x86_64")]
            narf_interrupts::x86_64::start_timer(narf_interrupts::VECTOR_TIMER, 10_000);
            #[cfg(target_arch = "aarch64")]
            narf_interrupts::aarch64::start_timer(20_000);
            narf_arch::enable_interrupts();
        }
        let deadline = narf_scheduler::narf_time::monotonic_ns() + 2_000_000_000;
        while !sigprof_pending() && narf_scheduler::narf_time::monotonic_ns() < deadline {
            core::hint::spin_loop();
        }
        // SAFETY: stops what was started above and restores the harness's
        // masked state.
        unsafe {
            narf_arch::disable_interrupts();
            #[cfg(target_arch = "x86_64")]
            narf_interrupts::x86_64::stop_timer();
            #[cfg(target_arch = "aarch64")]
            narf_interrupts::aarch64::stop_timer();
            if !masked {
                narf_arch::enable_interrupts();
            }
        }
        if sigprof_pending() {
            Ok(())
        } else {
            Err("two seconds of ticks in kernel mode raised no SIGPROF")
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_time_itimer_prof_sampled_by_kernel_mode_tick
);

/// `do_setitimer`'s `switch (which) { ... default: return -EINVAL; }`,
/// and `get_itimerval`'s EFAULT/EINVAL — which run FIRST, so a faulting
/// value beats a bad `which`.
fn smoke_abi_time_setitimer_neg() -> TestResult {
    with_setup(|| {
        let new: [i64; 4] = [0, 0, 0, 0];
        // which=5 is past ITIMER_PROF(2).
        if call(Syscall::Setitimer.raw(), a2(5, new.as_ptr() as u64, 0)) != Some(EINVAL) {
            return Err("setitimer on an invalid `which` should be -EINVAL");
        }
        // Negative `which` sign-extends to a huge u64 but is still just
        // an out-of-range int.
        if call(
            Syscall::Setitimer.raw(),
            a2(u64::MAX, new.as_ptr() as u64, 0),
        ) != Some(EINVAL)
        {
            return Err("setitimer(-1, _, _) should be -EINVAL");
        }
        // ORDER: the value is parsed before `which` is looked at.
        if call(Syscall::Setitimer.raw(), a2(5, FAULTING, 0)) != Some(EFAULT) {
            return Err("setitimer(bad which, faulting value, _) should be -EFAULT");
        }
        // `timeval_valid`: tv_usec must be < USEC_PER_SEC, tv_sec >= 0.
        for bad in [
            [0i64, 1_000_000, 0, 0], // it_interval.tv_usec too large
            [0, 0, 0, -1],           // it_value.tv_usec negative
            [0, 0, -1, 0],           // it_value.tv_sec negative
        ] {
            if call(Syscall::Setitimer.raw(), a2(0, bad.as_ptr() as u64, 0)) != Some(EINVAL) {
                return Err("setitimer with an invalid timeval should be -EINVAL");
            }
        }
        // `if (put_itimerval(ovalue, &get_buffer)) return -EFAULT;` — the
        // new value is still installed, only the report is lost.
        if call(
            Syscall::Setitimer.raw(),
            a2(0, new.as_ptr() as u64, FAULTING),
        ) != Some(EFAULT)
        {
            return Err("setitimer with a faulting old-value buffer should be -EFAULT");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_time_setitimer_neg);

// ── getitimer(which, cur) ─────────────────────────────────────────────

fn smoke_abi_time_getitimer_pos() -> TestResult {
    with_setup(|| {
        let mut cur = [0i64; 4];
        let out = cur.as_mut_ptr() as u64;
        for which in [0, 1, 2] {
            if call(Syscall::Getitimer.raw(), a1(which, out)) != Some(0) {
                return Err("getitimer(<valid which>, buf) should return 0");
            }
        }
        // `int which` — truncate, do not read the whole register.
        if call(Syscall::Getitimer.raw(), a1(1u64 << 32, out)) != Some(0) {
            return Err("getitimer must truncate `which` to 32 bits");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_time_getitimer_pos);

/// `sys_getitimer` runs `do_getitimer` (EINVAL) before `put_itimerval`
/// (EFAULT), so a bad `which` wins over an unwritable buffer.
fn smoke_abi_time_getitimer_neg() -> TestResult {
    with_setup(|| {
        // Bad `which` + NULL out → the `which` check wins.
        if call(Syscall::Getitimer.raw(), a1(99, 0)) != Some(EINVAL) {
            return Err("getitimer(bad which, NULL) should be -EINVAL");
        }
        if call(Syscall::Getitimer.raw(), a1(u64::MAX, 0)) != Some(EINVAL) {
            return Err("getitimer(-1, NULL) should be -EINVAL");
        }
        // Valid `which` + unwritable buffer → EFAULT.
        for out in [0, FAULTING] {
            if call(Syscall::Getitimer.raw(), a1(0, out)) != Some(EFAULT) {
                return Err("getitimer(ITIMER_REAL, unwritable out) should be -EFAULT");
            }
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_time_getitimer_neg);

// ── alarm(seconds) ────────────────────────────────────────────────────
// alarm(0) cancels any pending alarm and returns the previous remaining
// seconds (0 when none was armed). There is no error path.

fn smoke_abi_time_alarm_pos() -> TestResult {
    with_setup(|| {
        // No prior alarm armed → previous remaining is 0.
        match call(Syscall::Alarm.raw(), a0(0)) {
            Some(0) => Ok(()),
            _ => Err("alarm(0) with no prior alarm should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_time_alarm_pos);

fn smoke_abi_time_alarm_replace() -> TestResult {
    with_setup(|| {
        // Arm a long alarm, then alarm(0): the cancel must report the
        // previous alarm's remaining whole seconds (>= 1 for a 100s arm)
        // and disarm it.
        if call(Syscall::Alarm.raw(), a0(100)).is_none() {
            return Err("alarm(100) should succeed");
        }
        match call(Syscall::Alarm.raw(), a0(0)) {
            Some(v) if v >= 1 => Ok(()),
            _ => Err("alarm(0) after alarm(100) should return the remaining seconds"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_time_alarm_replace);

/// `SYSCALL_DEFINE1(alarm, unsigned int, seconds)` — the argument is 32
/// bits. Reading the whole register turned `alarm(1 << 32)` into a
/// ~136-year timer where Linux truncates to 0 and CANCELS the alarm; a
/// watchdog handed a computed 64-bit value would simply never fire.
fn smoke_abi_time_alarm_truncates_to_u32() -> TestResult {
    with_setup(|| {
        if call(Syscall::Alarm.raw(), a0(100)).is_none() {
            return Err("alarm(100) should succeed");
        }
        // 1<<32 truncates to 0 seconds → this is a cancel, and it reports
        // the ~100 s still on the previous alarm.
        match call(Syscall::Alarm.raw(), a0(1u64 << 32)) {
            Some(v) if v >= 1 => {}
            _ => return Err("alarm(1<<32) should behave as alarm(0) and report the remainder"),
        }
        // Truly cancelled: nothing left to report.
        match call(Syscall::Alarm.raw(), a0(0)) {
            Some(0) => Ok(()),
            _ => Err("alarm(1<<32) must have disarmed the alarm"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_time_alarm_truncates_to_u32);

// ── timerfd_create(clockid, flags) ────────────────────────────────────
// Returns a fresh fd (>= 0). The fd table is always present in the
// harness, so there is no easily-reachable error path; both tests are
// positive (plain + O_CLOEXEC).

fn smoke_abi_time_timerfd_create_pos() -> TestResult {
    with_setup(
        || match call(Syscall::TimerfdCreate.raw(), a1(CLOCK_MONOTONIC, 0)) {
            Some(fd) if fd >= 0 => Ok(()),
            _ => Err("timerfd_create should return a non-negative fd"),
        },
    )
}
kernel_test_in!("syscall_abi", smoke_abi_time_timerfd_create_pos);

fn smoke_abi_time_timerfd_create_cloexec() -> TestResult {
    with_setup(|| {
        // TFD_CLOEXEC = 0x80000.
        match call(Syscall::TimerfdCreate.raw(), a1(CLOCK_MONOTONIC, 0x80000)) {
            Some(fd) if fd >= 0 => Ok(()),
            _ => Err("timerfd_create(CLOEXEC) should return a non-negative fd"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_time_timerfd_create_cloexec);

fn smoke_abi_time_timerfd_create_neg() -> TestResult {
    with_setup(|| {
        const CLOCK_REALTIME: u64 = 0;
        const CLOCK_MONOTONIC: u64 = 1;
        const CLOCK_BOOTTIME: u64 = 7;
        const TFD_CLOEXEC: u64 = 0x80000;
        const TFD_NONBLOCK: u64 = 0o4000;

        // 1. Invalid clockids return -EINVAL.
        for bad_clock in [
            CLOCK_PROCESS_CPUTIME_ID,
            CLOCK_THREAD_CPUTIME_ID,
            CLOCK_MONOTONIC_RAW,
            CLOCK_REALTIME_COARSE,
            CLOCK_MONOTONIC_COARSE,
            11, // CLOCK_TAI
            (-1i64) as u64,
            999,
        ] {
            if call(Syscall::TimerfdCreate.raw(), a1(bad_clock, 0)) != Some(EINVAL) {
                return Err("timerfd_create with invalid clockid must return -EINVAL");
            }
        }

        // 2. Invalid flags return -EINVAL.
        for bad_flags in [1, 2, 0x10, 0x1000, !(TFD_CLOEXEC | TFD_NONBLOCK)] {
            if call(Syscall::TimerfdCreate.raw(), a1(CLOCK_MONOTONIC, bad_flags)) != Some(EINVAL) {
                return Err("timerfd_create with invalid flags must return -EINVAL");
            }
        }

        // 3. Valid clocks (REALTIME, MONOTONIC, BOOTTIME) succeed.
        for good_clock in [CLOCK_REALTIME, CLOCK_MONOTONIC, CLOCK_BOOTTIME] {
            let fd = match call(Syscall::TimerfdCreate.raw(), a1(good_clock, 0)) {
                Some(fd) if fd >= 0 => fd,
                _ => return Err("timerfd_create with valid clock must succeed"),
            };
            let _ = call(Syscall::Close.raw(), a0(fd as u64));
        }

        // The alarm clocks are in `abi_alarm_clock_tests`.
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_time_timerfd_create_neg);

// Helper: open a timerfd and return its fd, or Err.
fn make_timerfd() -> Result<u64, &'static str> {
    match call(Syscall::TimerfdCreate.raw(), a1(CLOCK_MONOTONIC, 0)) {
        Some(fd) if fd >= 0 => Ok(fd as u64),
        _ => Err("timerfd_create setup failed"),
    }
}

// ── timerfd_settime(fd, flags, new, old) ──────────────────────────────
// A real timerfd + valid itimerspec → ok(0). NULL new → ok(-1).

fn smoke_abi_time_timerfd_settime_pos() -> TestResult {
    with_setup(|| {
        let fd = make_timerfd()?;
        // itimerspec = { interval{0,0}, value{1,0} }.
        let new: [i64; 4] = [0, 0, 1, 0];
        match call(
            Syscall::TimerfdSettime.raw(),
            a3(fd, 0, new.as_ptr() as u64, 0),
        ) {
            Some(0) => Ok(()),
            _ => Err("timerfd_settime on a real fd should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_time_timerfd_settime_pos);

// The `timerfd_settime` error ladder — fs/timerfd.c. The SYSCALL wrapper
// reads `utmr` FIRST, so -EFAULT beats every other error; only then does
// do_timerfd_settime validate flags/value, and only then the descriptor:
//
//   get_itimerspec64(&new, utmr)                    -> -EFAULT
//   (flags & ~TFD_SETTIME_FLAGS) || !valid(new)     -> -EINVAL
//   fd_empty(f)                                     -> -EBADF
//   f_op != &timerfd_fops                           -> -EINVAL
//   otmr && put_itimerspec64(&old, otmr)            -> -EFAULT

fn smoke_abi_time_timerfd_settime_neg() -> TestResult {
    with_setup(|| {
        let fd = make_timerfd()?;
        // NULL `utmr` faults in get_itimerspec64 — Linux has no null check
        // here, the copy simply fails. -1 reached the caller as EPERM.
        match call(Syscall::TimerfdSettime.raw(), a3(fd, 0, 0, 0)) {
            Some(-14) => Ok(()),
            Some(-1) => Err("timerfd_settime(NULL new) still returns the -1/EPERM sentinel"),
            _ => Err("timerfd_settime(_, _, NULL, _) should return -EFAULT"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_time_timerfd_settime_neg);

fn smoke_abi_time_timerfd_settime_efault_beats_ebadf() -> TestResult {
    with_setup(|| {
        // `get_itimerspec64` runs in the SYSCALL wrapper, before
        // do_timerfd_settime ever sees `ufd`. So a bad pointer AND a bad
        // descriptor together is -EFAULT, not -EBADF.
        match call(Syscall::TimerfdSettime.raw(), a3(4242, 0, 0, 0)) {
            Some(-14) => Ok(()),
            Some(-9) => Err("timerfd_settime checked the fd before reading utmr (wrong order)"),
            _ => Err("timerfd_settime(bad fd, NULL new) should return -EFAULT"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_time_timerfd_settime_efault_beats_ebadf
);

fn smoke_abi_time_timerfd_settime_bad_flags_einval() -> TestResult {
    with_setup(|| {
        // `if ((flags & ~TFD_SETTIME_FLAGS) || ...) return -EINVAL;` with
        // TFD_SETTIME_FLAGS = TFD_TIMER_ABSTIME|TFD_TIMER_CANCEL_ON_SET.
        // The old handler read bit 0 and DISCARDED the rest, so an
        // unsupported flag armed a timer while the caller believed it had
        // semantics it never got — an accepted-and-ignored argument, which
        // is worse than a wrong errno because nothing reports it.
        let fd = make_timerfd()?;
        let new: [i64; 4] = [0, 0, 1, 0];
        match call(
            Syscall::TimerfdSettime.raw(),
            a3(fd, 0x4, new.as_ptr() as u64, 0),
        ) {
            Some(-22) => Ok(()),
            Some(0) => Err("timerfd_settime accepted and ignored an unsupported flag"),
            _ => Err("timerfd_settime with an unknown flag should return -EINVAL"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_time_timerfd_settime_bad_flags_einval
);

fn smoke_abi_time_timerfd_settime_abstime_accepted() -> TestResult {
    with_setup(|| {
        // Both defined flags must still be accepted: TFD_TIMER_ABSTIME (1)
        // and TFD_TIMER_CANCEL_ON_SET (2). Pins that the new mask rejects
        // only what Linux rejects.
        let new: [i64; 4] = [0, 0, 1, 0];
        for flags in [0u64, 1, 2, 3] {
            let fd = make_timerfd()?;
            match call(
                Syscall::TimerfdSettime.raw(),
                a3(fd, flags, new.as_ptr() as u64, 0),
            ) {
                Some(0) => {}
                _ => return Err("timerfd_settime rejected a flag combination Linux accepts"),
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_time_timerfd_settime_abstime_accepted
);

fn smoke_abi_time_timerfd_settime_bad_itimerspec_einval() -> TestResult {
    with_setup(|| {
        // `!itimerspec64_valid(new)` -> -EINVAL. `timespec64_valid`
        // (include/linux/time64.h) rejects tv_sec < 0 and, via a cast to
        // unsigned long, ANY tv_nsec outside [0, NSEC_PER_SEC).
        //
        // This was unvalidated, and the consequence was not merely a missing
        // errno: a negative tv_sec went through
        // `(value_sec as u64).saturating_mul(1_000_000_000)`, reinterpreting
        // the sign bit as an enormous positive delay — a timer that silently
        // never fires instead of an error at the call site.
        let cases: [([i64; 4], &str); 4] = [
            ([0, 0, -1, 0], "negative value tv_sec"),
            ([0, 0, 0, 1_000_000_000], "value tv_nsec >= NSEC_PER_SEC"),
            ([0, 0, 0, -1], "negative value tv_nsec"),
            ([-1, 0, 1, 0], "negative interval tv_sec"),
        ];
        for (new, what) in cases {
            let fd = make_timerfd()?;
            match call(
                Syscall::TimerfdSettime.raw(),
                a3(fd, 0, new.as_ptr() as u64, 0),
            ) {
                Some(-22) => {}
                Some(0) => {
                    let _ = what;
                    return Err("timerfd_settime armed a timer from an invalid itimerspec");
                }
                _ => return Err("timerfd_settime with an invalid itimerspec should be -EINVAL"),
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_time_timerfd_settime_bad_itimerspec_einval
);

fn smoke_abi_time_timerfd_settime_bad_fd_ebadf() -> TestResult {
    with_setup(|| {
        // Past the EFAULT and EINVAL guards: `if (fd_empty(f)) return -EBADF;`
        let new: [i64; 4] = [0, 0, 1, 0];
        match call(
            Syscall::TimerfdSettime.raw(),
            a3(4242, 0, new.as_ptr() as u64, 0),
        ) {
            Some(-9) => Ok(()),
            Some(-1) => Err("timerfd_settime(bad fd) still returns the -1/EPERM sentinel"),
            _ => Err("timerfd_settime on an unopened fd should return -EBADF"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_time_timerfd_settime_bad_fd_ebadf);

fn smoke_abi_time_timerfd_settime_not_a_timerfd_einval() -> TestResult {
    with_setup(|| {
        // `if (fd_file(f)->f_op != &timerfd_fops) return -EINVAL;` — a live
        // descriptor of the wrong type is EINVAL, distinct from the EBADF a
        // never-opened one gets. Collapsing both into one -1 hid a plain
        // programming error behind a permissions failure.
        let ok = match call(Syscall::Eventfd.raw(), a1(0, 0)) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("eventfd2 setup failed"),
        };
        let new: [i64; 4] = [0, 0, 1, 0];
        match call(
            Syscall::TimerfdSettime.raw(),
            a3(ok, 0, new.as_ptr() as u64, 0),
        ) {
            Some(-22) => Ok(()),
            Some(-9) => Err("timerfd_settime reported EBADF for a live non-timerfd descriptor"),
            _ => Err("timerfd_settime on a non-timerfd should return -EINVAL"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_time_timerfd_settime_not_a_timerfd_einval
);

fn smoke_abi_time_timerfd_settime_old_fault_still_arms() -> TestResult {
    with_setup(|| {
        // `old` is snapshotted inside do_timerfd_settime BEFORE the re-arm,
        // but the `otmr` copy-out happens in the SYSCALL wrapper AFTER
        // do_timerfd_settime returns — so a faulting `otmr` reports -EFAULT
        // with the new timer ALREADY ARMED. Writing `otmr` before arming
        // would make that EFAULT mean "nothing changed", and a caller that
        // fixed its pointer and retried would re-arm an already-running
        // timer.
        let fd = make_timerfd()?;
        let new: [i64; 4] = [0, 0, 500, 0];
        match call(
            Syscall::TimerfdSettime.raw(),
            a3(fd, 0, new.as_ptr() as u64, BAD_PTR),
        ) {
            Some(-14) => {}
            _ => return Err("timerfd_settime with an unmapped otmr should return -EFAULT"),
        }
        // The timer must nevertheless be armed: gettime reports a non-zero
        // remaining value.
        let mut cur = [0i64; 4];
        match call(
            Syscall::TimerfdGettime.raw(),
            a1(fd, cur.as_mut_ptr() as u64),
        ) {
            Some(0) if cur[2] != 0 || cur[3] != 0 => Ok(()),
            Some(0) => Err("timerfd_settime rolled back the arm when otmr faulted"),
            _ => Err("timerfd_gettime failed after a faulting otmr"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_time_timerfd_settime_old_fault_still_arms
);

// ── timerfd_gettime(fd, curr) ─────────────────────────────────────────
// A real timerfd + valid out → ok(0). A bad fd → ok(-1).

fn smoke_abi_time_timerfd_gettime_pos() -> TestResult {
    with_setup(|| {
        let fd = make_timerfd()?;
        let mut cur = [0i64; 4];
        match call(
            Syscall::TimerfdGettime.raw(),
            a1(fd, cur.as_mut_ptr() as u64),
        ) {
            Some(0) => Ok(()),
            _ => Err("timerfd_gettime on a real fd should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_time_timerfd_gettime_pos);

// The `timerfd_gettime` ladder — fs/timerfd.c. Note there is NO null check
// on `otmr`: the descriptor is validated first, and a bad output pointer
// simply fails in put_itimerspec64.
//
//   fd_empty(f)                             -> -EBADF
//   f_op != &timerfd_fops                   -> -EINVAL
//   put_itimerspec64(&kotmr, otmr)          -> -EFAULT

fn smoke_abi_time_timerfd_gettime_neg() -> TestResult {
    with_setup(|| {
        let mut cur = [0i64; 4];
        // fd 4242 was never opened: `if (fd_empty(f)) return -EBADF;`
        match call(
            Syscall::TimerfdGettime.raw(),
            a1(4242, cur.as_mut_ptr() as u64),
        ) {
            Some(-9) => Ok(()),
            Some(-1) => Err("timerfd_gettime(bad fd) still returns the -1/EPERM sentinel"),
            _ => Err("timerfd_gettime on a bad fd should return -EBADF"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_time_timerfd_gettime_neg);

fn smoke_abi_time_timerfd_gettime_not_a_timerfd_einval() -> TestResult {
    with_setup(|| {
        // A live descriptor of the wrong type: -EINVAL, not -EBADF.
        let ok = match call(Syscall::Eventfd.raw(), a1(0, 0)) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("eventfd2 setup failed"),
        };
        let mut cur = [0i64; 4];
        match call(
            Syscall::TimerfdGettime.raw(),
            a1(ok, cur.as_mut_ptr() as u64),
        ) {
            Some(-22) => Ok(()),
            Some(-9) => Err("timerfd_gettime reported EBADF for a live non-timerfd descriptor"),
            _ => Err("timerfd_gettime on a non-timerfd should return -EINVAL"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_time_timerfd_gettime_not_a_timerfd_einval
);

fn smoke_abi_time_timerfd_gettime_null_out_efault() -> TestResult {
    with_setup(|| {
        // Linux never null-checks `otmr` — it reaches put_itimerspec64 and
        // faults, which is -EFAULT. The old handler checked `out_ptr == 0`
        // first and returned -1 (EPERM).
        let fd = make_timerfd()?;
        match call(Syscall::TimerfdGettime.raw(), a1(fd, 0)) {
            Some(-14) => Ok(()),
            Some(-1) => Err("timerfd_gettime(NULL out) still returns the -1/EPERM sentinel"),
            _ => Err("timerfd_gettime with a NULL out pointer should return -EFAULT"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_time_timerfd_gettime_null_out_efault
);

fn smoke_abi_time_timerfd_gettime_ebadf_beats_efault() -> TestResult {
    with_setup(|| {
        // Ordering: the descriptor is validated BEFORE the output pointer is
        // touched, so a bad fd and a null out together is -EBADF. The old
        // handler checked the pointer first and got this backwards.
        match call(Syscall::TimerfdGettime.raw(), a1(4242, 0)) {
            Some(-9) => Ok(()),
            Some(-14) => Err("timerfd_gettime checked the out pointer before the fd (wrong order)"),
            _ => Err("timerfd_gettime(bad fd, NULL out) should return -EBADF"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_time_timerfd_gettime_ebadf_beats_efault
);

// ── gettimeofday(timeval, timezone) ───────────────────────────────────
// Valid timeval* → ok(0) with a normalized, non-regressing timeval.
// timezone* is ignored (NARF follows Linux).

fn smoke_abi_time_gettimeofday_pos() -> TestResult {
    with_setup(|| {
        let mut tv = [0i64; 2];
        match call(Syscall::Gettimeofday.raw(), a1(tv.as_mut_ptr() as u64, 0)) {
            Some(0) => {
                // An unseeded wall clock may legitimately still be in epoch
                // second zero when fast aarch64 CI reaches this test.
                let tv_sec = tv[0];
                let tv_usec = tv[1];
                if tv_sec < 0 {
                    return Err("gettimeofday tv_sec should be non-negative");
                }
                if !(0..1_000_000).contains(&tv_usec) {
                    return Err("gettimeofday tv_usec must be in [0, 1_000_000)");
                }
                let first = (tv_sec, tv_usec);
                match call(Syscall::Gettimeofday.raw(), a1(tv.as_mut_ptr() as u64, 0)) {
                    Some(0) if (tv[0], tv[1]) >= first => {}
                    Some(0) => return Err("gettimeofday moved backwards"),
                    _ => return Err("second gettimeofday call failed"),
                }
                Ok(())
            }
            _ => Err("gettimeofday with a valid buffer should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_time_gettimeofday_pos);

fn smoke_abi_time_gettimeofday_null() -> TestResult {
    with_setup(|| {
        // NULL timeval* is allowed; just return 0.
        match call(Syscall::Gettimeofday.raw(), a1(0, 0)) {
            Some(0) => Ok(()),
            _ => Err("gettimeofday(NULL, NULL) should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_time_gettimeofday_null);

fn smoke_abi_time_gettimeofday_efault() -> TestResult {
    with_setup(|| {
        // A non-NULL but faulting tv → -EFAULT (put_user), matching Linux.
        // (NULL is the allowed no-op above; only a bad non-NULL ptr faults.)
        if call(Syscall::Gettimeofday.raw(), a1(u64::MAX, 0)) != Some(EFAULT) {
            return Err("gettimeofday(faulting tv) should return -EFAULT");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_time_gettimeofday_efault);

// ── settimeofday(timeval, timezone) ───────────────────────────────────
// Valid timeval* → ok(0). NULL timeval* → ok(0) (no-op).

fn smoke_abi_time_settimeofday_pos() -> TestResult {
    with_setup(|| {
        // First read the current time.
        let mut tv_get = [0i64; 2];
        call(
            Syscall::Gettimeofday.raw(),
            a1(tv_get.as_mut_ptr() as u64, 0),
        )
        .ok_or("gettimeofday failed")?;
        // Set the same time back.
        let tv_set = tv_get;
        match call(Syscall::Settimeofday.raw(), a1(tv_set.as_ptr() as u64, 0)) {
            Some(0) => Ok(()),
            _ => Err("settimeofday with a valid buffer should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_time_settimeofday_pos);

fn smoke_abi_time_settimeofday_null() -> TestResult {
    with_setup(|| {
        // NULL timeval* → no-op, return 0.
        match call(Syscall::Settimeofday.raw(), a1(0, 0)) {
            Some(0) => Ok(()),
            _ => Err("settimeofday(NULL, NULL) should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_time_settimeofday_null);

fn smoke_abi_time_settimeofday_neg() -> TestResult {
    with_setup(|| {
        // A non-NULL but faulting tv → -EFAULT (copy_from_user).
        if call(Syscall::Settimeofday.raw(), a1(u64::MAX, 0)) != Some(EFAULT) {
            return Err("settimeofday(faulting tv) should return -EFAULT");
        }
        // tv_usec out of range ([0, 1e6)) → -EINVAL (timeval_valid).
        let bad: [i64; 2] = [1, 1_000_000];
        if call(Syscall::Settimeofday.raw(), a1(bad.as_ptr() as u64, 0)) != Some(EINVAL) {
            return Err("settimeofday with tv_usec >= 1e6 should return -EINVAL");
        }
        // tv_sec < 0 → -EINVAL.
        let neg: [i64; 2] = [-1, 0];
        if call(Syscall::Settimeofday.raw(), a1(neg.as_ptr() as u64, 0)) != Some(EINVAL) {
            return Err("settimeofday with tv_sec < 0 should return -EINVAL");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_time_settimeofday_neg);

// ── time(time_t*) ────────────────────────────────────────────────────────
// Returns seconds; if arg0 non-null, also stores there.

#[cfg(target_arch = "x86_64")]
fn smoke_abi_time_time_pos() -> TestResult {
    with_setup(|| {
        let mut time_buf = [0i64; 1];
        let ret =
            call(Syscall::Time.raw(), a0(time_buf.as_mut_ptr() as u64)).ok_or("time() failed")?;
        // Return value should match what was stored.
        if ret as i64 != time_buf[0] {
            return Err("time() return value should match stored value");
        }
        // Seconds should be non-zero and reasonable (after 1970).
        if ret == 0 {
            return Err("time() should return non-zero seconds since epoch");
        }
        Ok(())
    })
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("syscall_abi", smoke_abi_time_time_pos);

#[cfg(target_arch = "x86_64")]
fn smoke_abi_time_time_null() -> TestResult {
    with_setup(|| {
        // NULL pointer is allowed; just return seconds.
        let ret = call(Syscall::Time.raw(), a0(0)).ok_or("time(NULL) failed")?;
        if ret == 0 {
            return Err("time(NULL) should return non-zero seconds");
        }
        Ok(())
    })
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("syscall_abi", smoke_abi_time_time_null);

#[cfg(target_arch = "x86_64")]
fn smoke_abi_time_time_bad_ptr_efault() -> TestResult {
    with_setup(|| match call(Syscall::Time.raw(), a0(BAD_PTR)) {
        Some(v) if v == EFAULT => Ok(()),
        _ => Err("time(BAD_PTR) must return -EFAULT"),
    })
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("syscall_abi", smoke_abi_time_time_bad_ptr_efault);

// ── ioprio_set / ioprio_get ──────────────────────────────────────────────
// ioprio_set stores a value; ioprio_get retrieves it or returns the default.

fn smoke_abi_time_ioprio_roundtrip() -> TestResult {
    with_setup(|| {
        // 0x1234 is IOPRIO_CLASS_NONE (0x1234 >> 13 == 0) with level 4:
        // `case IOPRIO_CLASS_NONE: if (level) return -EINVAL;`. This case
        // used to store it and read it back.
        if call(Syscall::IoprioSet.raw(), a2(1, 0, 0x1234)) != Some(-22) {
            return Err("ioprio_set(IOPRIO_CLASS_NONE, level 4) must be -EINVAL");
        }
        // IOPRIO_CLASS_BE (2) level 3 → 0x4003, a value Linux accepts.
        const BE_3: u64 = (2 << 13) | 3;
        if call(Syscall::IoprioSet.raw(), a2(1, 0, BE_3)) != Some(0) {
            return Err("ioprio_set(BE, 3) failed");
        }
        let val = call(Syscall::IoprioGet.raw(), a1(1, 0)).ok_or("ioprio_get failed")?;
        if val != BE_3 as i64 {
            return Err("ioprio_get should return the set value");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_time_ioprio_roundtrip);

fn smoke_abi_time_ioprio_default() -> TestResult {
    with_setup(|| {
        // A task with no stored ioprio reports Linux's default —
        // (IOPRIO_CLASS_BE = 2) << 13 | 4 = 0x4004. `who == 0` is the
        // caller, which exists.
        let val = call(Syscall::IoprioGet.raw(), a1(1, 0)).ok_or("ioprio_get failed")?;
        let default = (2i64 << 13) | 4;
        if val != default {
            return Err("ioprio_get on an unset task should return default (0x4004)");
        }
        // A pid naming NO task is -ESRCH, not the default: `ret` starts at
        // -ESRCH and only a visited task overwrites it. This probe used to
        // read 9999 and get the default back, because the table was keyed
        // by the raw (which, who) tuple and simply missed.
        match call(Syscall::IoprioGet.raw(), a1(1, 9999)) {
            Some(-3) => Ok(()),
            Some(v) if v == default => {
                Err("ioprio_get reported a default for a pid that names no task")
            }
            _ => Err("ioprio_get on a non-existent pid should be -ESRCH"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_time_ioprio_default);

// ── clock id validation: the fabricated-success class ──────────────────
//
// `clockid_to_kclock()` returning NULL is -EINVAL in both
// `SYSCALL_DEFINE2(clock_gettime)` and `SYSCALL_DEFINE2(clock_getres)`.
// NARF answered `invalid_op()`, which leaves `value` at 0 — success on the
// Linux ABI — while skipping the write of the caller's timespec entirely.

/// An unsupported clock must not report success over an untouched buffer.
///
/// The buffer is prefilled with a recognisable sentinel: the failure this
/// pins is not "the errno is wrong" but "the caller was told to read a
/// timespec that was never written", so the case has to prove the bytes did
/// not change. CLOCK_REALTIME_ALARM is the realistic instance: a real clock,
/// which Linux serves only where an RTC can wake the machine, as the one of
/// this case cannot. 99 covers the plainly-unknown id.
fn smoke_abi_time_gettime_unknown_clock_is_einval() -> TestResult {
    const SENTINEL: u64 = 0xDEAD_BEEF_F00D_1234;
    with_setup(|| {
        for id in [CLOCK_REALTIME_ALARM, 99, CLOCK_TABLE_HOLE] {
            let mut ts = [SENTINEL; 2];
            let args = a1(id, ts.as_mut_ptr() as u64);
            let r = crate::abi_alarm_clock_tests::with_rtc(false, || {
                call_raw(Syscall::ClockGetTime.raw(), args)
            });
            match r.value as i64 {
                v if v == EINVAL => {}
                0 => return Err("clock_gettime on an unsupported clock reported success"),
                _ => return Err("clock_gettime on an unsupported clock must be -EINVAL"),
            }
            if ts[0] != SENTINEL || ts[1] != SENTINEL {
                return Err("clock_gettime wrote a timespec for a clock it rejected");
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_time_gettime_unknown_clock_is_einval
);

/// Precedence: the clock id is validated before the timespec pointer.
///
/// Linux looks the clock up first (`clockid_to_kclock`) and only reaches its
/// sole -EFAULT source (`put_timespec64`) afterwards, so a bad clock with a
/// NULL pointer is -EINVAL. NARF checked the pointer first and answered
/// -EFAULT, which sends a caller looking at its buffer instead of its clock.
fn smoke_abi_time_gettime_bad_clock_beats_null_buf() -> TestResult {
    with_setup(|| match call(Syscall::ClockGetTime.raw(), a1(99, 0)) {
        Some(v) if v == EINVAL => Ok(()),
        Some(v) if v == EFAULT => {
            Err("clock_gettime blamed the NULL buffer for an unsupported clock")
        }
        _ => Err("clock_gettime(bad_clock, NULL) must return -EINVAL"),
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_time_gettime_bad_clock_beats_null_buf
);

/// The two syscalls must accept exactly the same set of clock ids.
///
/// They did not: `clock_getres` carried its own shorter list and rejected
/// CLOCK_PROCESS_CPUTIME_ID, CLOCK_THREAD_CPUTIME_ID, CLOCK_REALTIME_COARSE
/// and CLOCK_MONOTONIC_COARSE — all of which `clock_gettime` serves — by
/// fabricating success and leaving the resolution unwritten. Both now go
/// through `clock_id_supported`.
///
/// This walks the id space rather than listing the agreed ids, so the two
/// cannot drift apart again without failing here: a clock added to one and
/// not the other shows up as a disagreement whatever its number.
fn smoke_abi_time_getres_matches_gettime_ids() -> TestResult {
    with_setup(|| {
        for id in 0u64..16 {
            let mut ts = [0u64; 2];
            let gettime =
                call_raw(Syscall::ClockGetTime.raw(), a1(id, ts.as_mut_ptr() as u64)).value as i64;
            let mut res = [0u64; 2];
            let getres =
                call_raw(Syscall::ClockGetres.raw(), a1(id, res.as_mut_ptr() as u64)).value as i64;
            match (gettime, getres) {
                (0, 0) => {
                    // A clock both serve: getres must have written a
                    // resolution, not merely returned 0.
                    if res[0] != 0 || res[1] == 0 {
                        return Err("clock_getres returned 0 without writing a resolution");
                    }
                }
                (g, r) if g == EINVAL && r == EINVAL => {}
                (0, _) => {
                    return Err("clock_getres rejects a clock that clock_gettime serves");
                }
                (_, 0) => {
                    return Err("clock_getres accepts a clock that clock_gettime rejects");
                }
                _ => return Err("clock_gettime and clock_getres disagree on a clock id"),
            }
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_time_getres_matches_gettime_ids);

/// Positive pin for the widened set: the four clocks `clock_getres` used to
/// refuse now return 0 *and* fill the timespec with {0, 1}.
fn smoke_abi_time_getres_serves_cpu_and_coarse_clocks() -> TestResult {
    with_setup(|| {
        for id in [
            CLOCK_PROCESS_CPUTIME_ID,
            CLOCK_THREAD_CPUTIME_ID,
            CLOCK_REALTIME_COARSE,
            CLOCK_MONOTONIC_COARSE,
        ] {
            let mut res = [0xFFu64; 2];
            if call(Syscall::ClockGetres.raw(), a1(id, res.as_mut_ptr() as u64)) != Some(0) {
                return Err("clock_getres must serve every clock clock_gettime serves");
            }
            if res != [0, 1] {
                return Err("clock_getres did not write {0, 1} for a supported clock");
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_time_getres_serves_cpu_and_coarse_clocks
);

// ── timer_getoverrun(timerid) ─────────────────────────────────────────
//
// POSIX collapses a burst of missed expiries into ONE signal plus a count.
// `timer_getoverrun(2)` is the only way to recover that count, so a handler
// that must do work per expiry cannot be written without it.

/// The count reported is the one the delivered signal stood in for.
///
/// Driven through `__test_run_pump_at`, not by waiting: overrun accounting
/// is `(now - next_fire) / interval`, so a case that armed a timer and slept
/// would be asserting on however many intervals happened to elapse. The
/// deadline is absolute and the pump instant is stated, which fixes the
/// expected count by arithmetic.
fn smoke_abi_time_timer_getoverrun_reports_delivered_count() -> TestResult {
    const TIMER_ABSTIME: u64 = 1;
    const NS: u64 = 1_000_000_000;
    // Absolute deadline and interval, both in whole seconds so the
    // itimerspec below carries no nanosecond remainder.
    const DEADLINE_S: i64 = 1_000;
    const INTERVAL_S: i64 = 10;
    // `make_timer` passes no sigevent, which means SIGALRM.
    const SIGALRM: u32 = 14;
    with_setup(|| {
        let id = make_timer()?;
        // itimerspec = { interval{10,0}, value{1000,0} }, TIMER_ABSTIME.
        let new: [i64; 4] = [INTERVAL_S, 0, DEADLINE_S, 0];
        if call(
            Syscall::TimerSettime.raw(),
            a3(id, TIMER_ABSTIME, new.as_ptr() as u64, 0),
        ) != Some(0)
        {
            return Err("arming the timer at an absolute deadline should succeed");
        }
        // Nothing has expired yet.
        if call(Syscall::TimerGetoverrun.raw(), a0(id)) != Some(0) {
            return Err("timer_getoverrun before any expiry must report 0");
        }
        // Two and a half intervals past the deadline: three expiries are due,
        // and the one signal queued for them stands in for the other two.
        let now =
            (DEADLINE_S as u64) * NS + 2 * (INTERVAL_S as u64) * NS + (INTERVAL_S as u64) * NS / 2;
        crate::posix_timer::__test_run_pump_at(now);
        // The signal is only pending: the count is fixed when it is taken,
        // so that it covers the time it was blocked for as well.
        if call(Syscall::TimerGetoverrun.raw(), a0(id)) != Some(0) {
            return Err("timer_getoverrun counted for a signal nobody has taken");
        }
        let task = crate::handlers::current_task_id();
        let shared = crate::handlers::shared_pending_key(task);
        let sigalrm = crate::handlers::sig_bit(SIGALRM);
        if crate::handlers::take_signal_at(shared, sigalrm, Some(now)).is_none() {
            return Err("the expiry queued no signal");
        }
        if call(Syscall::TimerGetoverrun.raw(), a0(id)) != Some(2) {
            return Err("timer_getoverrun did not report the two expiries the signal stood for");
        }
        // Reading does not consume the count. The natural use is to read it
        // inside the handler and again afterwards, and a self-clearing
        // counter would make the second read lie.
        if call(Syscall::TimerGetoverrun.raw(), a0(id)) != Some(2) {
            return Err("timer_getoverrun reset the count when it was read");
        }
        // `common_timer_set` clears both halves, so re-arming starts over
        // and a count from the previous arming cannot leak through.
        if call(
            Syscall::TimerSettime.raw(),
            a3(id, TIMER_ABSTIME, new.as_ptr() as u64, 0),
        ) != Some(0)
        {
            return Err("re-arming the timer should succeed");
        }
        if call(Syscall::TimerGetoverrun.raw(), a0(id)) != Some(0) {
            return Err("timer_settime did not clear the overrun count");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_time_timer_getoverrun_reports_delivered_count
);

// ── Periodic timers do not restart themselves ─────────────────────────
//
// Linux restarts a periodic timer when its signal is taken, so that a tiny
// interval cannot keep a CPU in the timer interrupt
// (`posixtimer_deliver_signal`, `posixtimer_rearm_itimer`). NARF's expiry
// callbacks used to restart the timer. These use an interval long enough that
// doing so fails the test instead of hanging it.

const TIMER_SIGNAL: u32 = 14; // SIGALRM
pub(crate) const PERIOD_NS: u64 = 1_000_000;

fn timer_signal_pending() -> bool {
    crate::signal_pending_of(FAKE_TASK) & crate::handlers::sig_bit(TIMER_SIGNAL) != 0
}

/// Let `ns` pass, expiring this CPU's timers: the harness may run with
/// interrupts masked. Returns early once `until` holds, and whether it does.
pub(crate) fn let_timers_run(ns: u64, until: impl Fn() -> bool) -> bool {
    use narf_scheduler::narf_time::{hrtimer, monotonic_ns};
    let end = monotonic_ns().saturating_add(ns);
    while !until() && monotonic_ns() < end {
        hrtimer::hrtimer_run_softirq();
        core::hint::spin_loop();
    }
    until()
}

fn take_timer_signal() -> bool {
    crate::handlers::sigwait_take(FAKE_TASK, crate::handlers::sig_bit(TIMER_SIGNAL)).is_some()
}

/// `(remaining, interval)` from `timer_gettime`.
fn timer_left(id: u64) -> Result<(u64, u64), &'static str> {
    let mut cur = [0u64; 4];
    if call(Syscall::TimerGettime.raw(), a1(id, cur.as_mut_ptr() as u64)) != Some(0) {
        return Err("timer_gettime failed");
    }
    Ok((
        cur[2] * 1_000_000_000 + cur[3],
        cur[0] * 1_000_000_000 + cur[1],
    ))
}

pub(crate) fn arm_periodic(id: u64) -> Result<(), &'static str> {
    let new = [0u64, PERIOD_NS, 0, PERIOD_NS];
    match call(
        Syscall::TimerSettime.raw(),
        a3(id, 0, new.as_ptr() as u64, 0),
    ) {
        Some(0) => Ok(()),
        _ => Err("timer_settime failed"),
    }
}

fn smoke_abi_time_periodic_timer_waits_for_its_signal() -> TestResult {
    use crate::posix_timer::__test_timer_queued as queued;
    with_setup(|| {
        let id = make_timer()?;
        let running = || queued(FAKE_TASK, Some(id as u32));
        arm_periodic(id)?;
        if !let_timers_run(500_000_000, timer_signal_pending) {
            return Err("the periodic timer never raised its signal");
        }
        if running() {
            return Err("the expiry restarted a timer whose signal nobody has taken");
        }
        // The signal stays pending for many periods; `timer_gettime` reports
        // the time to the next one all the same.
        let_timers_run(6 * PERIOD_NS, || false);
        let (left, interval) = timer_left(id)?;
        if left == 0 || left > PERIOD_NS || interval != PERIOD_NS || running() {
            return Err("timer_gettime of a timer waiting for its signal is wrong");
        }
        if !take_timer_signal() || timer_signal_pending() {
            return Err("the timer's signal could not be taken");
        }
        if !running() && !let_timers_run(0, timer_signal_pending) {
            return Err("taking the signal did not restart the timer");
        }
        if call(Syscall::TimerGetoverrun.raw(), a0(id)).is_none_or(|n| n < 5) {
            return Err("the periods that passed were not counted as overrun");
        }

        // Discarded because it is ignored: the timer stops, and runs again
        // once there is a handler (`posixtimer_sig_unignore`).
        if !let_timers_run(500_000_000, timer_signal_pending) {
            return Err("the restarted timer did not expire");
        }
        let install = |handler: u64| {
            let act = [handler, 0, 0, 0];
            let sig = u64::from(TIMER_SIGNAL);
            call(
                Syscall::RtSigaction.raw(),
                a3(sig, act.as_ptr() as u64, 0, 8),
            ) == Some(0)
        };
        if !install(1) {
            return Err("cannot install SIG_IGN");
        }
        if let_timers_run(3 * PERIOD_NS, || timer_signal_pending() || running()) {
            return Err("a timer kept running with its signal ignored");
        }
        if !install(0x40_0000) {
            return Err("cannot install a handler");
        }
        if !timer_signal_pending() || running() {
            return Err("a handler did not get the signal the timer had raised");
        }
        if !take_timer_signal() || !let_timers_run(500_000_000, timer_signal_pending) {
            return Err("the timer did not run again after SIG_IGN was lifted");
        }

        // An expiry that finds the signal ignored raises none, and the timer
        // waits for a handler from then on.
        if !install(1) {
            return Err("cannot go back to SIG_IGN");
        }
        arm_periodic(id)?;
        if !let_timers_run(500_000_000, || !running()) || timer_signal_pending() {
            return Err("an ignored expiry raised its signal or restarted the timer");
        }
        if !install(0x40_0000) || !timer_signal_pending() || running() {
            return Err("a handler did not get the signal of an ignored expiry");
        }

        // Delivery takes the signal like any other consumer.
        struct NoFrame(SyscallArgs);
        impl crate::TrapContext for NoFrame {
            fn args(&self) -> &SyscallArgs {
                &self.0
            }
            fn set_return(&mut self, _: crate::SyscallReturn) {}
            fn user_rsp(&self) -> u64 {
                0
            }
            fn rip(&self) -> u64 {
                0
            }
            fn set_rip(&mut self, _: u64) {}
            fn redirect_to_kernel(&mut self, _: u64, _: u64) -> bool {
                false
            }
            fn returning_to_user(&self) -> bool {
                true
            }
            // Refused, the frame would cost the task its life (SIGSEGV).
            fn deliver_signal(&mut self, _: &crate::SigDeliveryParams) -> bool {
                true
            }
        }
        let mut ctx = NoFrame(SyscallArgs::default());
        crate::default_signal_delivery(&mut ctx, crate::handlers::SYSCALL_NUM_NONE);
        if !running() && !let_timers_run(0, timer_signal_pending) {
            return Err("delivery did not restart the timer");
        }
        match call(Syscall::TimerDelete.raw(), a0(id)) {
            Some(0) => Ok(()),
            _ => Err("timer_delete failed"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_time_periodic_timer_waits_for_its_signal
);

/// `common_hrtimer_arm` starts no timer for SIGEV_NONE: nobody is told of an
/// expiry, so there is nothing to interrupt for. `timer_gettime` works the
/// time left out.
fn smoke_abi_time_sigev_none_timer_never_interrupts() -> TestResult {
    use crate::posix_timer::__test_timer_queued as queued;
    with_setup(|| {
        let mut sigevent = [0i32; 16];
        sigevent[2] = TIMER_SIGNAL as i32;
        sigevent[3] = 1; // SIGEV_NONE
        let mut id = [0i32; 1];
        if call(
            Syscall::TimerCreate.raw(),
            a2(1, sigevent.as_ptr() as u64, id.as_mut_ptr() as u64),
        ) != Some(0)
        {
            return Err("timer_create(SIGEV_NONE) failed");
        }
        let id = id[0] as u64;
        arm_periodic(id)?;
        if queued(FAKE_TASK, Some(id as u32)) {
            return Err("a SIGEV_NONE timer was started");
        }
        let_timers_run(4 * PERIOD_NS, || false);
        let (left, interval) = timer_left(id)?;
        if left == 0 || left > PERIOD_NS || interval != PERIOD_NS {
            return Err("a periodic SIGEV_NONE timer does not report its next period");
        }
        let once = [0u64, 0, 0, PERIOD_NS];
        if call(
            Syscall::TimerSettime.raw(),
            a3(id, 0, once.as_ptr() as u64, 0),
        ) != Some(0)
        {
            return Err("timer_settime failed");
        }
        let_timers_run(2 * PERIOD_NS, || false);
        if timer_left(id)? != (0, 0) {
            return Err("an expired one-shot SIGEV_NONE timer must report no time left");
        }
        if timer_signal_pending() {
            return Err("a SIGEV_NONE timer raised a signal");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_time_sigev_none_timer_never_interrupts
);

/// ITIMER_REAL, as above (`posixtimer_rearm_itimer`).
fn smoke_abi_time_periodic_itimer_real_waits_for_sigalrm() -> TestResult {
    use crate::posix_timer::__test_timer_queued as queued;
    with_setup(|| {
        let itimer = |usec: u64| {
            let new = [0u64, usec, 0, usec];
            call(Syscall::Setitimer.raw(), a2(0, new.as_ptr() as u64, 0)) == Some(0)
        };
        if !itimer(PERIOD_NS / 1000) {
            return Err("setitimer failed");
        }
        for _ in 0..2 {
            if !let_timers_run(500_000_000, timer_signal_pending) {
                return Err("ITIMER_REAL never raised SIGALRM");
            }
            let_timers_run(3 * PERIOD_NS, || false);
            if queued(FAKE_TASK, None) {
                return Err("ITIMER_REAL ran on with its SIGALRM still pending");
            }
            if !take_timer_signal() {
                return Err("SIGALRM could not be taken");
            }
        }
        if !itimer(0) || queued(FAKE_TASK, None) {
            return Err("disarming ITIMER_REAL left it running");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_time_periodic_itimer_real_waits_for_sigalrm
);

/// `begin_new_exec` runs `exit_itimers` and `flush_itimer_signals`: the new
/// program has none of the old one's POSIX timers, nor a signal from one,
/// which by default would kill it. `setitimer` timers and signals from other
/// senders carry over. An exec that fails changes nothing.
fn smoke_abi_time_exec_deletes_posix_timers() -> TestResult {
    use crate::posix_timer::__test_timer_queued as queued;
    const SIGUSR1: u32 = 10;
    let pending =
        |signum: u32| crate::signal_pending_of(FAKE_TASK) & crate::handlers::sig_bit(signum) != 0;
    let image = crate::abi_execve_pagein_tests::build_exec_elf(1, 1, 1);
    with_programs(
        "/abi-exectimer",
        "abi-exectimer",
        &[("prog", image.as_slice())],
        || {
            let alarm = make_timer()?;
            let mut sigevent = [0i32; 16];
            sigevent[2] = SIGUSR1 as i32; // sigev_notify 0 is SIGEV_SIGNAL
            let mut usr1 = [0i32; 1];
            if call(
                Syscall::TimerCreate.raw(),
                a2(1, sigevent.as_ptr() as u64, usr1.as_mut_ptr() as u64),
            ) != Some(0)
            {
                return Err("timer_create(SIGUSR1) failed");
            }
            // Another process sends SIGUSR1 as well.
            let shared = crate::handlers::shared_pending_key(FAKE_TASK);
            if crate::handlers::__test_queue_signal(shared, SIGUSR1, -1, 7, 1).is_none() {
                return Err("cannot queue SIGUSR1");
            }
            let usr1 = usr1[0] as u64;
            arm_periodic(alarm)?;
            arm_periodic(usr1)?;
            let expired = || pending(TIMER_SIGNAL) && !queued(FAKE_TASK, Some(usr1 as u32));
            if !let_timers_run(500_000_000, expired) {
                return Err("the timers never raised their signals");
            }
            let minute = [0u64, 0, 60, 0];
            if call(Syscall::Setitimer.raw(), a2(0, minute.as_ptr() as u64, 0)) != Some(0) {
                return Err("setitimer failed");
            }

            let missing = b"/abi-exectimer/missing\0";
            let prog = b"/abi-exectimer/prog\0";
            let exec = |path: &[u8]| call(Syscall::Execve.raw(), a2(path.as_ptr() as u64, 0, 0));
            if exec(missing) != Some(ENOENT) {
                return Err("exec of a missing file was not -ENOENT");
            }
            if timer_left(alarm).is_err() || !pending(TIMER_SIGNAL) {
                return Err("a failed exec deleted the caller's timers");
            }
            // The harness has no user task to enter the new image with, so a
            // successful exec ends in -ENOSYS.
            if exec(prog) != Some(ENOSYS) {
                return Err("the exec did not reach the new image");
            }
            if timer_left(alarm).is_ok() || timer_left(usr1).is_ok() {
                return Err("a POSIX timer survived exec");
            }
            if pending(TIMER_SIGNAL) {
                return Err("a deleted timer's signal reached the new program");
            }
            let usr1 = crate::handlers::sig_bit(SIGUSR1);
            let sent = crate::handlers::sigwait_take_locked(shared, usr1);
            if sent.and_then(|(_, info)| info).map(|info| info.value) != Some(7) {
                return Err("exec dropped a signal another process had queued");
            }
            if pending(SIGUSR1) {
                return Err("exec kept a deleted timer's signal behind a queued one");
            }
            if !queued(FAKE_TASK, None) {
                return Err("exec stopped ITIMER_REAL");
            }
            Ok(())
        },
    )
}
kernel_test_in!("syscall_abi", smoke_abi_time_exec_deletes_posix_timers);

/// A timerid this task does not own is -EINVAL.
///
/// `scoped_timer_get_or_fail(timer_id)` expands to `return -EINVAL` when the
/// lookup misses, so a deleted timer and a never-existing id answer the same
/// way — not -ESRCH, and not -EBADF.
fn smoke_abi_time_timer_getoverrun_unknown_id_is_einval() -> TestResult {
    with_setup(|| {
        // A timerid that named a real timer and no longer does.
        let stale = stale_timer()?;
        if call(Syscall::TimerGetoverrun.raw(), a0(stale)) != Some(EINVAL) {
            return Err("timer_getoverrun on a deleted timer must be -EINVAL");
        }
        // And one that never named anything. Both a plausible id and one
        // past the id space, since those take different arms.
        for id in [0x4242u64, u64::from(u32::MAX)] {
            if call(Syscall::TimerGetoverrun.raw(), a0(id)) != Some(EINVAL) {
                return Err("timer_getoverrun on an unowned timerid must be -EINVAL");
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_time_timer_getoverrun_unknown_id_is_einval
);

/// The syscall number is wired on both arches.
///
/// `timer_getoverrun` was absent from `LINUX_TABLE` entirely, which — since
/// the dispatcher now answers -ENOSYS for a number it has no entry for —
/// would leave this reachable only as "unsupported". x86_64 puts it at 225
/// and the generic (arm64) table at 109, and the two are easy to transpose
/// because the surrounding timer numbers are not in the same order.
fn smoke_abi_time_timer_getoverrun_is_routed() -> TestResult {
    with_setup(|| {
        let raw = Syscall::TimerGetoverrun.raw();
        #[cfg(target_arch = "x86_64")]
        if raw != 225 {
            return Err("timer_getoverrun is not at x86_64 number 225");
        }
        #[cfg(target_arch = "aarch64")]
        if raw != 109 {
            return Err("timer_getoverrun is not at the generic number 109");
        }
        // Routed, not answered by the not-implemented arm.
        let id = make_timer()?;
        let r = call_raw(raw, a0(id));
        if r.status != SyscallReturn::OK {
            return Err("timer_getoverrun did not reach a handler");
        }
        if r.value as i64 == -38 {
            return Err("timer_getoverrun was answered by the -ENOSYS arm");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_time_timer_getoverrun_is_routed);

/// Dynamic (PHC) clock fds as Linux `kernel/time/posix-clock.c`: the fd
/// mode is the only authority — `pc_clock_settime` checks
/// `timespec64_valid_strict` (-EINVAL), then FMODE_WRITE (-EACCES);
/// `pc_clock_adjtime` refuses modes != 0 without FMODE_WRITE (-EACCES).
/// Neither checks CAP_SYS_TIME (unlike CLOCK_REALTIME).
fn smoke_abi_time_precision_clock_fd_and_permissions() -> TestResult {
    use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
    #[derive(Debug)]
    struct Clock {
        ns: AtomicU64,
        ppb: AtomicI32,
        alive: AtomicBool,
    }
    impl narf_time::phc::HardwareClock for Clock {
        fn read_ns(&self) -> Result<u64, i32> {
            if self.alive.load(Ordering::Acquire) {
                Ok(self.ns.load(Ordering::Relaxed))
            } else {
                Err(19)
            }
        }
        fn set_ns(&self, n: u64) -> Result<(), i32> {
            self.read_ns()?;
            self.ns.store(n, Ordering::Relaxed);
            Ok(())
        }
        fn adjust(&self, d: i64, p: i32) -> Result<(), i32> {
            self.read_ns()?;
            self.ns.fetch_add(d as u64, Ordering::Relaxed);
            self.ppb.store(p, Ordering::Relaxed);
            Ok(())
        }
        fn frequency_ppb(&self) -> i32 {
            self.ppb.load(Ordering::Relaxed)
        }
        fn max_adjust_ppb(&self) -> u32 {
            62_499_999
        }
    }
    struct Registered(u32);
    impl Drop for Registered {
        fn drop(&mut self) {
            narf_time::phc::unregister(self.0);
        }
    }
    with_setup(|| {
        let clock = alloc::sync::Arc::new(Clock {
            ns: AtomicU64::new(7_000_000_123),
            ppb: AtomicI32::new(0),
            alive: AtomicBool::new(true),
        });
        let index = narf_time::phc::register(clock.clone());
        let _registered = Registered(index);
        let file =
            narf_filesystem::devfs_ptp::PtpFile::open(index).ok_or("registered PHC unavailable")?;
        let fd = crate::fd::install(
            FAKE_TASK,
            crate::fd::FdEntry {
                ops: file.clone(),
                offset: 0,
                flags: 0,
                status_flags: 2,
            },
        )
        .ok_or("PHC fd allocation")?;
        let id = ((!(fd as i32) << 3) | 3) as i64 as u64;
        let mut ts = [0u64; 2];
        if call(Syscall::ClockGetTime.raw(), a1(id, ts.as_mut_ptr() as u64)) != Some(0)
            || ts != [7, 123]
        {
            return Err("dynamic clock fd did not read hardware time");
        }
        let input = [9u64, 456];
        // No capabilities at all: a writable descriptor is enough.
        crate::handlers::__test_set_caps(FAKE_TASK, 0, 0);
        if call(Syscall::ClockSetTime.raw(), a1(id, input.as_ptr() as u64)) != Some(0)
            || clock.ns.load(Ordering::Relaxed) != 9_000_000_456
        {
            return Err("PHC settime on a writable fd needed more than the fd mode");
        }
        // `timespec64_valid_strict`: sec >= KTIME_SEC_MAX is -EINVAL.
        let ktime_sec_max = (i64::MAX / 1_000_000_000) as u64;
        let huge = [ktime_sec_max, 0];
        if call(Syscall::ClockSetTime.raw(), a1(id, huge.as_ptr() as u64)) != Some(EINVAL)
            || clock.ns.load(Ordering::Relaxed) != 9_000_000_456
        {
            return Err("PHC settime accepted sec >= KTIME_SEC_MAX");
        }
        let ro = crate::fd::install(
            FAKE_TASK,
            crate::fd::FdEntry {
                ops: file,
                offset: 0,
                flags: 0,
                status_flags: 0,
            },
        )
        .ok_or("read-only PHC fd")?;
        let roid = ((!(ro as i32) << 3) | 3) as i64 as u64;
        if call(Syscall::ClockSetTime.raw(), a1(roid, input.as_ptr() as u64)) != Some(EACCES) {
            return Err("read-only PHC descriptor allowed settime");
        }
        // The timespec is validated before the descriptor's mode.
        let bad_nsec = [1u64, 1_000_000_000];
        if call(
            Syscall::ClockSetTime.raw(),
            a1(roid, bad_nsec.as_ptr() as u64),
        ) != Some(EINVAL)
            || call(Syscall::ClockSetTime.raw(), a1(roid, huge.as_ptr() as u64)) != Some(EINVAL)
        {
            return Err("read-only fd + invalid timespec not -EINVAL");
        }
        // adjtime, still without capabilities: ADJ_FREQUENCY on the
        // writable fd, -EACCES on the read-only one, and a modes-0 read
        // (any fd) returns the dialed frequency exactly.
        let mut tx = [0u64; 26];
        tx[0] = 2;
        tx[2] = 65536;
        if call(Syscall::ClockAdjtime.raw(), a1(id, tx.as_mut_ptr() as u64)) != Some(0)
            || clock.ppb.load(Ordering::Relaxed) != 1000
        {
            return Err("PHC scaled frequency conversion wrong");
        }
        if call(
            Syscall::ClockAdjtime.raw(),
            a1(roid, tx.as_mut_ptr() as u64),
        ) != Some(EACCES)
        {
            return Err("read-only PHC descriptor allowed ADJ_FREQUENCY");
        }
        let mut read = [0u64; 26];
        if call(
            Syscall::ClockAdjtime.raw(),
            a1(roid, read.as_mut_ptr() as u64),
        ) != Some(0)
            || read[2] != 65536
        {
            return Err("modes-0 PHC read did not return the dialed frequency");
        }
        crate::handlers::__test_set_caps(FAKE_TASK, u64::MAX, u64::MAX);
        clock.alive.store(false, Ordering::Release);
        narf_time::phc::unregister(index);
        if call(Syscall::ClockGetTime.raw(), a1(id, ts.as_mut_ptr() as u64)) != Some(-19) {
            return Err("removed PHC still answered");
        }
        crate::fd::with_table(FAKE_TASK, |table| table.close(fd));
        if call(Syscall::ClockGetTime.raw(), a1(id, ts.as_mut_ptr() as u64)) != Some(EINVAL) {
            return Err("closed PHC fd remained a clock");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_time_precision_clock_fd_and_permissions
);

// ── NTP steering of the clocks programs read ──────────────────────────

fn clock_gettime_ns(clock: u64) -> Option<i128> {
    let mut ts = [0i64; 2];
    match call(
        Syscall::ClockGetTime.raw(),
        a1(clock, ts.as_mut_ptr() as u64),
    ) {
        Some(0) => Some(i128::from(ts[0]) * 1_000_000_000 + i128::from(ts[1])),
        _ => None,
    }
}

/// `clock` read between two readings of `reference`: `[before, clock, after]`.
/// Of five tries the tightest wins, so an interrupt between the reads costs
/// nothing.
fn bracketed(clock: u64, reference: &dyn Fn() -> Option<i128>) -> Option<[i128; 3]> {
    let mut best: Option<[i128; 3]> = None;
    for _ in 0..5 {
        let before = reference()?;
        let c = clock_gettime_ns(clock)?;
        let after = reference()?;
        if best.is_none_or(|[b, _, a]| after - before < a - b) {
            best = Some([before, c, after]);
        }
    }
    best
}

/// How much faster than `reference` the syscall clock `clock` advances over a
/// busy wait, in ppm: the least and the most that the readings allow.
///
/// The clock was read at some time between the two readings of the reference
/// around it, and nothing says when. If the readings take 50 us, as they can
/// on an emulated CPU that shares its host with others, that leaves 250 ppm
/// open after 200 ms at either end. So the wait goes on, up to 1.6 s, until
/// the readings leave no more than 40 ppm open. More than 100 ppm at the end
/// measures nothing.
fn clock_rate_ppm(
    clock: u64,
    reference: &dyn Fn() -> Option<i128>,
) -> Result<(i64, i64), &'static str> {
    const LONGEST: i128 = 1_600_000_000;
    let [before0, c0, after0] = bracketed(clock, reference).ok_or("clock_gettime failed")?;
    let mut wait = 200_000_000;
    loop {
        while reference().ok_or("clock_gettime failed")? < after0 + wait {
            core::hint::spin_loop();
        }
        let [before1, c1, after1] = bracketed(clock, reference).ok_or("clock_gettime failed")?;
        let ppm = |elapsed: i128| ((c1 - c0 - elapsed) * 1_000_000 / elapsed) as i64;
        let (least, most) = (ppm(after1 - before0), ppm(before1 - after0));
        if most - least <= 40 {
            return Ok((least, most));
        }
        if wait >= LONGEST {
            return if most - least <= 100 {
                Ok((least, most))
            } else {
                Err("reading a clock took too long to measure its rate")
            };
        }
        wait *= 2;
    }
}

/// `adjtimex(ADJ_FREQUENCY)` steers CLOCK_MONOTONIC, CLOCK_BOOTTIME and
/// CLOCK_REALTIME and leaves CLOCK_MONOTONIC_RAW alone, as Linux does:
/// `timekeeping_adjust` scales `tk->tkr_mono.mult`, which all three share,
/// while `tkr_raw` keeps the clocksource's own multiplier. NARF answered
/// CLOCK_MONOTONIC (and RAW, and BOOTTIME) from the counter clock, so a
/// time daemon's frequency correction never reached it.
fn smoke_abi_time_ntp_frequency_steers_monotonic_not_raw() -> TestResult {
    with_setup(|| {
        let set_freq = |scaled_ppm: i64| {
            let mut tx = [0u64; TX_WORDS];
            tx[TX_MODES] = ADJ_FREQUENCY;
            tx[TX_FREQ] = scaled_ppm as u64;
            call(Syscall::Adjtimex.raw(), a0(tx.as_mut_ptr() as u64))
        };
        // The counter clock, read without a system call: the shorter the two
        // readings around a clock, the less is left open. CLOCK_MONOTONIC_RAW
        // is held to it below.
        let kernel = || Some(i128::from(narf_scheduler::narf_time::local_clock()));
        if set_freq(500 << 16).is_none() {
            return Err("adjtimex(ADJ_FREQUENCY) failed");
        }
        let verdict = (|| {
            for (clock, what) in [
                (
                    CLOCK_MONOTONIC,
                    "ADJ_FREQUENCY +500 ppm did not steer CLOCK_MONOTONIC",
                ),
                (
                    CLOCK_BOOTTIME,
                    "ADJ_FREQUENCY +500 ppm did not steer CLOCK_BOOTTIME",
                ),
                (
                    CLOCK_REALTIME,
                    "ADJ_FREQUENCY +500 ppm did not steer CLOCK_REALTIME",
                ),
            ] {
                // Discriminator for #2654: report the measured rate, so
                // the next failure tells a no-op steer (ppm ~0) from a
                // wrong-scale one. Same Box::leak pattern as the
                // timer-pump discriminator (#2659).
                let (least, most) = clock_rate_ppm(clock, &kernel)?;
                if most < 480 || least > 520 {
                    let msg = alloc::format!("{what} (measured {least} to {most} ppm)");
                    let s: &'static str = alloc::boxed::Box::leak(msg.into_boxed_str());
                    return Err(s);
                }
            }
            let (least, most) = clock_rate_ppm(CLOCK_MONOTONIC_RAW, &kernel)?;
            if most < -20 || least > 20 {
                let msg = alloc::format!(
                    "CLOCK_MONOTONIC_RAW must keep the counter's rate (measured {least} to {most} ppm)"
                );
                let s: &'static str = alloc::boxed::Box::leak(msg.into_boxed_str());
                return Err(s);
            }
            Ok(())
        })();
        let restored = set_freq(0);
        verdict?;
        if restored.is_none() {
            return Err("restoring frequency 0 failed");
        }
        let (least, most) = clock_rate_ppm(CLOCK_MONOTONIC, &kernel)?;
        if most < -20 || least > 20 {
            let msg = alloc::format!(
                "frequency 0 must return CLOCK_MONOTONIC to the counter's rate (measured {least} to {most} ppm)"
            );
            let s: &'static str = alloc::boxed::Box::leak(msg.into_boxed_str());
            return Err(s);
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/clock-steer",
    smoke_abi_time_ntp_frequency_steers_monotonic_not_raw
);

/// Every wait takes its time of CLOCK_MONOTONIC, whatever rate NTP gives that
/// clock: all Linux hrtimers run on `ktime_get`. NARF measured relative sleeps,
/// ITIMER_REAL and the timeouts of `poll` and `futex` with the counter, so that
/// with the clock 10% slow they ended when a tenth of their time was left.
fn smoke_abi_time_waits_follow_the_steered_clock() -> TestResult {
    const NAP: u64 = 20_000_000;
    const LIMIT: u64 = 10_000_000_000;
    let nap = [0u64, NAP];
    let one_shot = [0u64, 0, 0, NAP];
    let set_tick = |usec: u64| {
        let mut tx = [0u64; TX_WORDS];
        tx[TX_MODES] = ADJ_TICK;
        tx[TX_TICK] = usec;
        call(Syscall::Adjtimex.raw(), a0(tx.as_mut_ptr() as u64)).is_some_and(|ret| ret >= 0)
    };
    let sleep = |clock: u64| {
        let args = a3(clock, 0, nap.as_ptr() as u64, 0);
        call(Syscall::ClockNanosleep.raw(), args) == Some(0)
    };
    let timer = || {
        let Ok(id) = make_timer() else { return false };
        let args = a3(id, 0, one_shot.as_ptr() as u64, 0);
        call(Syscall::TimerSettime.raw(), args) == Some(0)
            && let_timers_run(LIMIT, timer_signal_pending)
            && take_timer_signal()
    };
    let timerfd = || {
        let Ok(fd) = make_timerfd() else { return false };
        let args = a3(fd, 0, one_shot.as_ptr() as u64, 0);
        let mut pollfd = [fd as u32, 1]; // POLLIN
        let pollfd = pollfd.as_mut_ptr() as u64;
        call(Syscall::TimerfdSettime.raw(), args) == Some(0)
            && let_timers_run(LIMIT, || {
                call(Syscall::Poll.raw(), a2(pollfd, 1, 0)) == Some(1)
            })
    };
    let itimer_real = || {
        let new = [0u64, 0, 0, NAP / 1000];
        call(Syscall::Setitimer.raw(), a2(0, new.as_ptr() as u64, 0)) == Some(0)
            && let_timers_run(LIMIT, timer_signal_pending)
            && take_timer_signal()
    };
    with_setup(|| {
        let waits: [(&dyn Fn() -> bool, &str); 7] = [
            (
                &|| sleep(CLOCK_MONOTONIC),
                "clock_nanosleep(CLOCK_MONOTONIC)",
            ),
            (&|| sleep(CLOCK_REALTIME), "clock_nanosleep(CLOCK_REALTIME)"),
            (&|| sleep(CLOCK_BOOTTIME), "clock_nanosleep(CLOCK_BOOTTIME)"),
            (
                &|| call(Syscall::Poll.raw(), a2(0, 0, NAP / 1_000_000)) == Some(0),
                "poll",
            ),
            (&timer, "timer_settime"),
            (&timerfd, "timerfd_settime"),
            (&itimer_real, "setitimer(ITIMER_REAL)"),
        ];
        if !set_tick(9_000) {
            return Err("adjtimex(ADJ_TICK) failed");
        }
        let mut bad = None;
        for (wait, what) in waits {
            let now = || clock_gettime_ns(CLOCK_MONOTONIC).unwrap_or(0);
            let start = now();
            let waited = wait();
            let took = now() - start;
            if !waited || took < i128::from(NAP) {
                bad = Some((what, waited, took));
                break;
            }
        }
        if !set_tick(DEFAULT_TICK_USEC as u64) {
            return Err("restoring the tick failed");
        }
        let Some((what, waited, took)) = bad else {
            return Ok(());
        };
        let msg = alloc::format!(
            "{what}: {} after {took} of {NAP} ns of CLOCK_MONOTONIC",
            if waited { "ended" } else { "failed" }
        );
        Err(alloc::boxed::Box::leak(msg.into_boxed_str()))
    })
}
kernel_test_in!(
    "syscall_abi/clock-steer",
    smoke_abi_time_waits_follow_the_steered_clock
);
