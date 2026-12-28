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
//! `mce_core::generation`, and the loop re-arms every CPU. Each pass also
//! hands what `#MC` logged (`mce_exc`'s record pool) to the decoder chain,
//! as Linux's `mce_work` does after `mce_irq_work`.

use narf_arch::x86_64::mce_core::{self as mce, McRecord};
use narf_arch::x86_64::mce_exc;

/// The longest the loop sleeps before looking at the generation again.
const MAX_NAP_MS: u64 = 1000;

/// `mce_default_notifier` → `__print_mce`: print what no decoder handled,
/// or everything with `print_all`.
fn default_notifier(rec: &McRecord, handled: bool) {
    if handled && !mce::print_all() {
        return;
    }
    let _ = mce_exc::write_mce(&mut narf_console::Writer, rec);
}

fn now_ms() -> u64 {
    narf_time::wall::monotonic_ns() / 1_000_000
}

async fn poll_loop() {
    // One deadline per CPU id that exists, not per `MAX_CPUS`: the future
    // lives as long as the kernel. A CPU id that appears later starts at 0
    // (poll now) and the intervals are recomputed for every CPU.
    let mut deadline: alloc::vec::Vec<u64> = alloc::vec::Vec::new();
    let mut seen = mce::generation();
    loop {
        let now = now_ms();
        let g = mce::generation();
        let bound = narf_lib::smp::cpu_id_bound();
        if deadline.len() < bound {
            deadline.resize(bound, 0);
            seen = g.wrapping_sub(1);
        }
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
            mce_exc::drain();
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
    narf_scheduler::spawn_in_domain(poll_loop(), narf_lib::id::DomainId::ACPI);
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
