// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Grace-period mode: Linux `rcu_expedited` / `rcu_normal`.
//!
//! `kernel/rcu/update.c` keeps two integers, set by the `rcupdate.` boot
//! parameters and by `/sys/kernel/rcu_expedited` / `/sys/kernel/rcu_normal`
//! (`kernel/ksysfs.c`, `kstrtoint(buf, 0, ..)`). `synchronize_rcu()` takes the
//! expedited path when `rcu_gp_is_expedited()`; `synchronize_rcu_expedited()`
//! falls back to the normal path when `rcu_gp_is_normal()`, so `rcu_normal`
//! wins when both are set. `rcupdate.rcu_normal_after_boot` sets `rcu_normal`
//! at the end of in-kernel boot (`rcu_end_inkernel_boot`).
//!
//! The grace-period paths read one derived byte ([`MODE`]) with a relaxed
//! load; the integers themselves are only touched by their writers and the
//! sysfs/module-parameter readers.
//!
//! LINUX-GAP: Linux also expedites every grace period during in-kernel boot
//! (`rcu_expedited_nesting` starts at 1 and `rcu_end_inkernel_boot` drops
//! it). NARF does not: its boot grace periods are short already, and the
//! kernel-test harness never ends boot, so it would run every test expedited.

use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use narf_lib::sync::IrqSafeSpinLock;

const EXPEDITED: u8 = 1 << 0;
const NORMAL: u8 = 1 << 1;

/// `rcu_expedited != 0` and `rcu_normal != 0`, for the grace-period paths.
static MODE: AtomicU8 = AtomicU8::new(0);

/// `rcu_expedited`, `rcu_normal`, `rcu_normal_after_boot` — the values as
/// written. Writers are rare (sysfs, boot), so one lock keeps them and
/// [`MODE`] consistent.
#[derive(Clone, Copy, Debug)]
struct Knobs {
    expedited: i32,
    normal: i32,
    normal_after_boot: i32,
}

static KNOBS: IrqSafeSpinLock<Knobs> = IrqSafeSpinLock::new(Knobs {
    expedited: 0,
    normal: 0,
    normal_after_boot: 0,
});

static BOOT_PARAMS_APPLIED: AtomicBool = AtomicBool::new(false);
static BOOT_ENDED: AtomicBool = AtomicBool::new(false);

fn update(f: impl FnOnce(&mut Knobs)) {
    let mut k = KNOBS.lock();
    f(&mut k);
    let mode =
        if k.expedited != 0 { EXPEDITED } else { 0 } | if k.normal != 0 { NORMAL } else { 0 };
    MODE.store(mode, Ordering::Relaxed);
}

/// `rcu_gp_is_expedited()`: synchronous grace-period waits take the
/// expedited path.
#[inline]
pub fn gp_is_expedited() -> bool {
    MODE.load(Ordering::Relaxed) & EXPEDITED != 0
}

/// `rcu_gp_is_normal()`: expedited grace-period waits fall back to the
/// normal path.
#[inline]
pub fn gp_is_normal() -> bool {
    MODE.load(Ordering::Relaxed) & NORMAL != 0
}

/// Which path a synchronous wait takes: `expedite_requested` is the caller's
/// choice (`synchronize_rcu_expedited` vs `synchronize_rcu`).
#[inline]
pub(crate) fn take_expedited_path(expedite_requested: bool) -> bool {
    let mode = MODE.load(Ordering::Relaxed);
    (expedite_requested || mode & EXPEDITED != 0) && mode & NORMAL == 0
}

/// `READ_ONCE(rcu_expedited)` (`rcu_expedited_show`).
pub fn expedited() -> i32 {
    KNOBS.lock().expedited
}

/// `rcu_expedited = v` (`rcu_expedited_store`).
pub fn set_expedited(v: i32) {
    update(|k| k.expedited = v);
}

/// `READ_ONCE(rcu_normal)` (`rcu_normal_show`).
pub fn normal() -> i32 {
    KNOBS.lock().normal
}

/// `rcu_normal = v` (`rcu_normal_store`).
pub fn set_normal(v: i32) {
    update(|k| k.normal = v);
}

/// `rcupdate.rcu_normal_after_boot`.
pub fn normal_after_boot() -> i32 {
    KNOBS.lock().normal_after_boot
}

/// `kstrtoint(s, 0, ..)` as `param_set_int` applies it: optional sign,
/// `0x` hex or leading-`0` octal, nothing else.
fn kstrtoint(s: &str) -> Option<i32> {
    let (neg, s) = match s.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, s.strip_prefix('+').unwrap_or(s)),
    };
    let (digits, radix) = if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        (h, 16)
    } else if s.len() > 1 && s.starts_with('0') {
        (&s[1..], 8)
    } else {
        (s, 10)
    };
    if digits.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
        return None;
    }
    let v = i64::from_str_radix(digits, radix).ok()?;
    i32::try_from(if neg { -v } else { v }).ok()
}

/// `parameq`: `-` and `_` are interchangeable in a parameter name.
fn param_eq(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .all(|(x, y)| x == y || (x == b'-' || x == b'_') && (y == b'-' || y == b'_'))
}

/// Apply the `rcupdate.rcu_expedited=`, `rcupdate.rcu_normal=` and
/// `rcupdate.rcu_normal_after_boot=` boot parameters (`module_param(..,
/// int, 0444)` under `MODULE_PARAM_PREFIX "rcupdate."`). A value that is
/// not an integer leaves the parameter unchanged, as `parse_args` rejects
/// it. Later occurrences win. Runs once; later calls do nothing, so a
/// runtime sysfs write is never undone.
pub fn apply_boot_params(cmdline: &str) {
    if BOOT_PARAMS_APPLIED.swap(true, Ordering::AcqRel) {
        return;
    }
    for tok in cmdline.split_ascii_whitespace() {
        let Some((key, value)) = tok.split_once('=') else {
            continue;
        };
        let Some(param) = key.strip_prefix("rcupdate.") else {
            continue;
        };
        let Some(v) = kstrtoint(value) else {
            continue;
        };
        if param_eq(param, "rcu_expedited") {
            update(|k| k.expedited = v);
        } else if param_eq(param, "rcu_normal") {
            update(|k| k.normal = v);
        } else if param_eq(param, "rcu_normal_after_boot") {
            update(|k| k.normal_after_boot = v);
        }
    }
}

/// `rcu_end_inkernel_boot`: `if (rcu_normal_after_boot) WRITE_ONCE(rcu_normal,
/// 1);`. Runs once.
pub fn end_inkernel_boot() {
    if BOOT_ENDED.swap(true, Ordering::AcqRel) {
        return;
    }
    update(|k| {
        if k.normal_after_boot != 0 {
            k.normal = 1;
        }
    });
}

/// Test-only: restore every knob to its default and allow the boot
/// parameters to be applied again.
#[doc(hidden)]
pub fn __reset_for_test() {
    update(|k| {
        *k = Knobs {
            expedited: 0,
            normal: 0,
            normal_after_boot: 0,
        }
    });
    BOOT_PARAMS_APPLIED.store(false, Ordering::Release);
    BOOT_ENDED.store(false, Ordering::Release);
}

fn smoke_rcu_gp_mode_knobs() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let saved = *KNOBS.lock();
    let applied = BOOT_PARAMS_APPLIED.load(Ordering::Acquire);
    let ended = BOOT_ENDED.load(Ordering::Acquire);
    let r = (|| {
        __reset_for_test();
        if gp_is_expedited() || gp_is_normal() || take_expedited_path(false) {
            return Err("defaults are not normal-by-default");
        }
        if !take_expedited_path(true) {
            return Err("an explicit expedited wait did not take the expedited path");
        }
        set_expedited(3);
        if !gp_is_expedited() || !take_expedited_path(false) || expedited() != 3 {
            return Err("rcu_expedited did not expedite synchronize_rcu");
        }
        set_normal(1);
        if take_expedited_path(true) || take_expedited_path(false) {
            return Err("rcu_normal did not win over rcu_expedited");
        }
        __reset_for_test();
        apply_boot_params(
            "quiet rcupdate.rcu-expedited=0x2 rcupdate.rcu_normal=junk rcupdate.rcu_normal_after_boot=1",
        );
        if expedited() != 2 || normal() != 0 || normal_after_boot() != 1 {
            return Err("rcupdate.* boot parameters were misparsed");
        }
        apply_boot_params("rcupdate.rcu_expedited=0");
        if expedited() != 2 {
            return Err("a second boot-parameter pass changed a knob");
        }
        end_inkernel_boot();
        if normal() != 1 || !gp_is_normal() {
            return Err("rcu_normal_after_boot did not set rcu_normal");
        }
        if kstrtoint("-010") != Some(-8) || kstrtoint("").is_some() || kstrtoint("1 ").is_some() {
            return Err("kstrtoint(.., 0) disagrees with Linux");
        }
        Ok(())
    })();
    update(|k| *k = saved);
    BOOT_PARAMS_APPLIED.store(applied, Ordering::Release);
    BOOT_ENDED.store(ended, Ordering::Release);
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
narf_kernel_test::kernel_test_in!("rcu/gp_mode", smoke_rcu_gp_mode_knobs);
