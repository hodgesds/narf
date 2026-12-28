// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The clocksource list and its selection (`kernel/time/clocksource.c`).
//!
//! NARF's timekeeper reads one counter: the TSC on x86_64
//! ([`crate::raw_cycles`]) and CNTPCT_EL0 on aarch64, registered under the
//! names Linux gives them (`tsc`, `arch_sys_counter`). That is the whole
//! clocksource list; the HPET calibrates and drives clockevents but never
//! keeps time. So the selection always lands on the one counter:
//!
//! - An override (`clocksource=` boot parameter, `current_clocksource`
//!   write) is recorded as Linux records it (`override_name`), and
//!   `clocksource_select` keeps the current counter when the override names
//!   nothing registered — what Linux does for an unknown name.
//! - Unbinding the current clocksource with no replacement is `-EBUSY`
//!   (`clocksource_unbind`); an unknown name is `-ENODEV`.
//!
//! LINUX-GAP: no second clocksource is registered (HPET, ACPI PM timer,
//! kvm-clock), because switching the timekeeper's counter at run time
//! would need a cross-counter handover of `monotonic_ns` that NARF does not
//! have. Linux's `jiffies` clocksource, hidden from the list in one-shot
//! tick mode, is not registered either.

extern crate alloc;

use alloc::string::String;

use narf_lib::sync::IrqSafeSpinLock;

/// `CS_NAME_LEN`.
pub const CS_NAME_LEN: usize = 32;

/// The timekeeper's counter, by its Linux clocksource name.
#[cfg(not(target_arch = "aarch64"))]
const CURRENT: &str = "tsc";
#[cfg(target_arch = "aarch64")]
const CURRENT: &str = "arch_sys_counter";

/// Why an unbind was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnbindError {
    /// No registered clocksource has the name (`-ENODEV`).
    NoDevice,
    /// It is in use and nothing can replace it (`-EBUSY`).
    Busy,
}

/// `override_name`.
static OVERRIDE: IrqSafeSpinLock<narf_lib::tcb_arena::TcbString> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbString::new());

/// `curr_clocksource->name`.
pub fn current() -> &'static str {
    CURRENT
}

/// `clocksource_list`, in rating order. Every entry is valid for
/// high-resolution timers, so the one-shot-mode filter of
/// `available_clocksource_show` removes none.
pub fn available() -> &'static [&'static str] {
    &[CURRENT]
}

/// The recorded override (empty for none).
pub fn override_name() -> String {
    String::from(OVERRIDE.lock().as_str())
}

/// `sysfs_get_uname`: the name in a sysfs write, without its trailing
/// newline; `None` (`-EINVAL`) when the write is empty or as long as
/// `CS_NAME_LEN`.
pub fn sysfs_get_uname(buf: &[u8]) -> Option<String> {
    if buf.is_empty() || buf.len() >= CS_NAME_LEN {
        return None;
    }
    let name = buf.strip_suffix(b"\n").unwrap_or(buf);
    Some(String::from_utf8_lossy(name).into_owned())
}

/// `current_clocksource_store` after `sysfs_get_uname`: record the
/// override and reselect. Selection keeps [`current`] whatever the name.
pub fn set_override(name: &str) {
    *OVERRIDE.lock() = narf_lib::tcb_arena::TcbString::copy_from_str(name);
}

/// `__setup("clocksource=", boot_override_clocksource)`: the last
/// `clocksource=` on the command line, truncated to `CS_NAME_LEN - 1`
/// bytes (`strscpy`).
pub fn apply_boot_param(cmdline: &str) {
    let Some(name) = cmdline
        .split_ascii_whitespace()
        .filter_map(|t| t.strip_prefix("clocksource="))
        .next_back()
    else {
        return;
    };
    let mut end = name.len().min(CS_NAME_LEN - 1);
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    set_override(&name[..end]);
}

/// `unbind_clocksource_store` after `sysfs_get_uname`.
pub fn unbind(name: &str) -> Result<(), UnbindError> {
    if !available().contains(&name) {
        return Err(UnbindError::NoDevice);
    }
    // `clocksource_unbind(cs)`: `cs == curr_clocksource`, and
    // `clocksource_select_fallback` finds no other.
    Err(UnbindError::Busy)
}

fn smoke_time_clocksource_selection() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let saved = override_name();
    let r = (|| {
        if available() != [current()] {
            return Err("the clocksource list is not the timekeeper's counter");
        }
        if sysfs_get_uname(b"hpet\n").as_deref() != Some("hpet")
            || sysfs_get_uname(b"").is_some()
            || sysfs_get_uname(&[b'a'; CS_NAME_LEN]).is_some()
            || sysfs_get_uname(&[b'a'; CS_NAME_LEN - 1]).is_none()
        {
            return Err("sysfs_get_uname length or newline handling differs");
        }
        set_override("hpet");
        if override_name() != "hpet" || current() != CURRENT {
            return Err("an override of an unregistered name changed the clocksource");
        }
        apply_boot_param("quiet clocksource=acpi_pm clocksource=tsc");
        if override_name() != "tsc" {
            return Err("the last clocksource= did not win");
        }
        if unbind("hpet") != Err(UnbindError::NoDevice)
            || unbind(current()) != Err(UnbindError::Busy)
        {
            return Err("unbind did not answer ENODEV / EBUSY");
        }
        Ok(())
    })();
    set_override(&saved);
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
narf_kernel_test::kernel_test_in!("time/clocksource", smoke_time_clocksource_selection);
