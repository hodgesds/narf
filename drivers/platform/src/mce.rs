// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The machine-check poll loop and default notifier over
//! `narf_arch::x86_64::mce_core` (Linux `arch/x86/kernel/cpu/mce/core.c`:
//! `mcheck_init_device`, the per-CPU `mce_timer`, `mcheck_late_init` and
//! `mce_default_notifier`).
//!
//! One task stands in for Linux's per-CPU timers: it keeps a deadline per
//! CPU, polls each CPU whose deadline passed (on that CPU, through
//! `mce_core::poll_cpu`) and re-arms it at the interval the poll returns.
//! A change of `check_interval`, `ignore_ce` or a bank control bumps
//! `mce_core::generation`, and the loop re-arms every CPU.

use core::fmt::Write;

use narf_arch::x86_64::mce_core::{self as mce, McRecord};
use narf_lib::percpu::MAX_CPUS;

/// The longest the loop sleeps before looking at the generation again.
const MAX_NAP_MS: u64 = 1000;

/// `mce_default_notifier` → `__print_mce`: print what no decoder handled,
/// or everything with `print_all`.
fn default_notifier(rec: &McRecord, handled: bool) {
    if handled && !mce::print_all() {
        return;
    }
    let mut w = narf_console::Writer;
    let _ = writeln!(
        w,
        "mce: [Hardware Error]: CPU {}: Machine Check: {:x} Bank {}: {:016x}",
        rec.cpu, rec.mcgstatus, rec.bank, rec.status
    );
    if rec.addr != 0 || rec.misc != 0 || rec.synd != 0 {
        let _ = writeln!(
            w,
            "mce: [Hardware Error]: ADDR {:x} MISC {:x} SYND {:x} IPID {:x}",
            rec.addr, rec.misc, rec.synd, rec.ipid
        );
    }
}

fn now_ms() -> u64 {
    narf_time::wall::monotonic_ns() / 1_000_000
}

async fn poll_loop() {
    let mut deadline = [0u64; MAX_CPUS];
    let mut seen = mce::generation();
    loop {
        let now = now_ms();
        let g = mce::generation();
        if g != seen {
            seen = g;
            for (cpu, d) in deadline.iter_mut().enumerate() {
                let iv = mce::next_interval_ms(cpu as u32);
                *d = if iv == 0 {
                    u64::MAX
                } else {
                    now.saturating_add(iv)
                };
            }
        }
        // A smoke owns the banks while a fake set is installed.
        if !mce::fake_active() {
            for (cpu, d) in deadline.iter_mut().enumerate() {
                if *d > now || !narf_lib::smp::is_online(cpu as u32) {
                    continue;
                }
                let (_, iv) = mce::poll_cpu(cpu as u32);
                *d = if iv == 0 {
                    u64::MAX
                } else {
                    now.saturating_add(iv)
                };
            }
        }
        let next = deadline.iter().copied().min().unwrap_or(u64::MAX);
        let nap = next.saturating_sub(now).clamp(1, MAX_NAP_MS);
        narf_time::sleep_ms(nap).await;
    }
}

/// `mcheck_init_device`'s part: set every CPU's banks up and install the
/// default notifier. Records found now wait for [`late_init`].
pub fn init() {
    if !narf_arch::x86_64::mce::is_supported() {
        return;
    }
    mce::set_default_notifier(default_notifier);
    mce::init();
}

/// `mcheck_late_init`: hand the queued records to the (now registered)
/// decoders and start polling.
pub fn late_init() {
    if !narf_arch::x86_64::mce::is_supported() {
        return;
    }
    mce::late_init();
    narf_scheduler::spawn(poll_loop());
}

pub fn register_initcalls() {
    use narf_init::{InitResult, Stage};
    narf_init::register(Stage::Arch, "mce", || {
        init();
        InitResult::Ok
    });
    narf_init::register(Stage::Late, "mce-late", || {
        late_init();
        InitResult::Ok
    });
}
