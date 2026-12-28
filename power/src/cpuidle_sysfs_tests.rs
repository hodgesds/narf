// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! cpuidle sysfs formats against Linux `drivers/cpuidle/sysfs.c`, and the
//! accounting and `disable` behaviour behind them
//! (`drivers/cpuidle/cpuidle.c::cpuidle_enter_state`).

#[cfg(target_arch = "x86_64")]
use alloc::string::String;
#[cfg(target_arch = "x86_64")]
use alloc::sync::Arc;

use narf_filesystem::sysfs::Kobject;
use narf_filesystem::FsError;
use narf_kernel_test::{kernel_test_in, TestResult};
#[cfg(target_arch = "x86_64")]
use narf_power_core::executor;
#[cfg(target_arch = "x86_64")]
use narf_power_core::{CState, IdleHints};

#[cfg(target_arch = "x86_64")]
use super::register_cpu;
use super::{register_global, register_lpit};
use narf_lib::tcb_arena::TcbArc;

fn smoke_cpuidle_sysfs_global_files() -> TestResult {
    let root = Kobject::new_root("cpu");
    register_global(&root, narf_power_core::bootstrap_idle_governor_authority());
    let Some(dir) = root.get_child("cpuidle") else {
        return TestResult::Fail("cpuidle directory missing");
    };
    let before = narf_power_core::current_idle_governor_name();
    let r = (|| {
        let available = dir.attr_show("available_governors").unwrap_or_default();
        if !available.starts_with("linear-scan menu ") || !available.ends_with(" \n") {
            return Err("available_governors must list each name and a space, then \\n");
        }
        let driver = alloc::format!("{}\n", super::current_driver().unwrap_or("none"));
        if cfg!(target_arch = "x86_64") && driver != "acpi_idle\n" {
            return Err("x86_64's driver is acpi_idle");
        }
        if dir.attr_show("current_driver") != Some(driver) {
            return Err("current_driver differs from the idle driver in use");
        }
        let current = alloc::format!("{}\n", before.unwrap_or("none"));
        if dir.attr_show("current_governor") != Some(current.clone())
            || dir.attr_show("current_governor_ro") != Some(current)
        {
            return Err("current_governor{,_ro} must name the installed governor");
        }
        if dir.attr_store("current_governor", b"bogus\n") != Some(Err(FsError::InvalidData))
            || dir.attr_store("current_governor", b"  \n") != Some(Err(FsError::InvalidData))
        {
            return Err("an unknown governor must be EINVAL");
        }
        if !before.is_some_and(|n| super::BUILTIN_GOVERNORS.contains(&n)) {
            // A struct_ops governor is attached; switching would detach it.
            return Ok(());
        }
        if dir.attr_store("current_governor", b"menu\n") != Some(Ok(()))
            || narf_power_core::current_idle_governor_name() != Some("menu")
            || dir.attr_store("current_governor", b"linear-scan extra") != Some(Ok(()))
            || narf_power_core::current_idle_governor_name() != Some("linear-scan")
            || dir.attr_show("current_governor_ro").as_deref() != Some("linear-scan\n")
        {
            return Err("current_governor store must switch to the named governor");
        }
        Ok(())
    })();
    if let Some(name) = before {
        let _ = dir.attr_store("current_governor", name.as_bytes());
    }
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("power/cpuidle_sysfs", smoke_cpuidle_sysfs_global_files);

#[cfg(target_arch = "x86_64")]
fn show(dir: &TcbArc<Kobject>, state: usize, attr: &str) -> Option<String> {
    dir.get_child(&alloc::format!("state{state}"))?
        .attr_show(attr)
}

#[cfg(target_arch = "x86_64")]
fn store(
    dir: &TcbArc<Kobject>,
    state: usize,
    attr: &str,
    data: &[u8],
) -> Option<Result<(), FsError>> {
    dir.get_child(&alloc::format!("state{state}"))?
        .attr_store(attr, data)
}

#[cfg(target_arch = "x86_64")]
fn shown_u64(dir: &TcbArc<Kobject>, state: usize, attr: &str) -> Option<u64> {
    show(dir, state, attr)?.strip_suffix('\n')?.parse().ok()
}

#[cfg(target_arch = "x86_64")]
fn cpuidle_table_case(cpu: usize, hints: IdleHints) -> Result<(), &'static str> {
    let power = narf_power_core::bootstrap_power_authority();
    let root = Kobject::new_root("cpu");
    // POLL, C1 and the fixture's state (residency 100 µs).
    if register_cpu(&root, cpu, power) != 3 {
        return Err("the table must hold POLL, C1 and the registered state");
    }
    let dir = root
        .get_child(&alloc::format!("cpu{cpu}"))
        .and_then(|c| c.get_child("cpuidle"))
        .ok_or("cpuN/cpuidle missing")?;
    if show(&dir, 0, "name").as_deref() != Some("POLL\n")
        || show(&dir, 0, "desc").as_deref() != Some("CPUIDLE CORE POLL IDLE\n")
        || show(&dir, 0, "power").as_deref() != Some("4294967295\n")
        || show(&dir, 0, "latency").as_deref() != Some("0\n")
        || show(&dir, 0, "residency").as_deref() != Some("0\n")
        || show(&dir, 0, "default_status").as_deref() != Some("enabled\n")
        || show(&dir, 0, "disable").as_deref() != Some("0\n")
    {
        return Err("state0 differs from cpuidle_poll_state_init");
    }
    let c1_desc = show(&dir, 1, "desc");
    if show(&dir, 1, "name").as_deref() != Some("C1\n")
        || !matches!(
            c1_desc.as_deref(),
            Some("ACPI HLT\n") | Some("MWAIT 0x00\n")
        )
        || show(&dir, 1, "power").as_deref() != Some("0\n")
        || show(&dir, 2, "name").as_deref() != Some("C2\n")
        || show(&dir, 2, "desc").as_deref() != Some("<null>\n")
        || show(&dir, 2, "latency").as_deref() != Some("50\n")
        || show(&dir, 2, "residency").as_deref() != Some("100\n")
    {
        return Err("C-state names/descs/latencies differ from acpi_idle's");
    }

    // disable: the governor never gets a disabled state.
    if executor::prepare_idle(hints).state().id != 3 {
        return Err("long idle did not select the deep state");
    }
    if store(&dir, 2, "disable", b"1\n") != Some(Ok(()))
        || show(&dir, 2, "disable").as_deref() != Some("1\n")
        || executor::prepare_idle(hints).state().id != 1
    {
        return Err("a disabled state must be skipped");
    }
    if store(&dir, 1, "disable", b"1") != Some(Ok(()))
        || executor::prepare_idle(hints).state().id != 0
    {
        return Err("with every C-state disabled POLL must remain");
    }
    if store(&dir, 2, "disable", b"x") != Some(Err(FsError::InvalidData))
        || store(&dir, 1, "disable", b"0x0") != Some(Ok(()))
        || store(&dir, 2, "disable", b"0") != Some(Ok(()))
        || executor::prepare_idle(hints).state().id != 3
    {
        return Err("re-enabling must restore the deep state");
    }

    // usage / time / above / below (cpuidle_enter_state).
    let deep = executor::prepare_idle(hints);
    executor::reflect_idle(cpu, deep, narf_time::ns_to_cycles(10_000));
    let time = shown_u64(&dir, 2, "time").ok_or("time unreadable")?;
    if shown_u64(&dir, 2, "usage") != Some(1)
        || !(9..=10).contains(&time)
        || shown_u64(&dir, 2, "above") != Some(1)
        || shown_u64(&dir, 2, "below") != Some(0)
    {
        return Err("a 10 us stay in a 100 us state must count usage, time and above");
    }
    // The 10 us history now steers the menu governor to C1.
    let shallow = executor::prepare_idle(hints);
    if shallow.state().id != 1 {
        return Err("short history did not select C1");
    }
    executor::reflect_idle(cpu, shallow, narf_time::ns_to_cycles(500_000));
    if shown_u64(&dir, 1, "usage") != Some(1)
        || shown_u64(&dir, 1, "above") != Some(0)
        || shown_u64(&dir, 1, "below") != Some(1)
    {
        return Err("a 500 us stay in C1 must count below (C2 would have fit)");
    }

    // POLL entries and rejected plans.
    for state in [1, 2] {
        let _ = store(&dir, state, "disable", b"1");
    }
    let wake = core::sync::atomic::AtomicU32::new(0);
    let was_enabled = narf_arch::interrupts_enabled();
    let poll_before = shown_u64(&dir, 0, "usage").ok_or("usage unreadable")?;
    let poll = executor::prepare_idle(hints);
    // SAFETY: on the preparing CPU with IRQs masked; the plan is POLL, so
    // entry is one relax and never waits.
    unsafe {
        narf_arch::disable_interrupts();
        let _ = executor::enter_idle(poll, &wake, 0);
    }
    // A table change between selection and entry rejects the plan.
    let stale = executor::prepare_idle(hints);
    executor::set_idle_latency_limit(&power, cpu, u64::MAX).map_err(|_| "latency limit")?;
    // SAFETY: as above; the stale plan returns before any entry.
    let entered = unsafe { executor::enter_idle(stale, &wake, 0) };
    if was_enabled {
        // SAFETY: restore the caller's interrupt state.
        unsafe { narf_arch::enable_interrupts() };
    }
    if poll.state().id != 0 || stale.state().id != 0 || entered {
        return Err("with C-states disabled the plan must be POLL");
    }
    if shown_u64(&dir, 0, "usage") != Some(poll_before + 1)
        || shown_u64(&dir, 0, "rejected") != Some(1)
        || shown_u64(&dir, 0, "above") != Some(0)
    {
        return Err("POLL must count its entry and the rejected plan");
    }
    Ok(())
}

/// x86_64's acpi_idle table; aarch64's psci_idle one is
/// `psci_idle::tests::smoke_cpuidle_sysfs_psci_states`.
#[cfg(target_arch = "x86_64")]
fn smoke_cpuidle_sysfs_states_disable_and_accounting() -> TestResult {
    let governor = narf_power_core::current_idle_governor_name();
    narf_power_core::init();
    let power = narf_power_core::bootstrap_power_authority();
    let registered = narf_power_core::register_cstate(
        &power,
        CState {
            id: 3,
            exit_latency_us: 50,
            target_residency_us: 100,
            power_draw_mw: 100,
            entry: || {},
        },
    );
    let _ = narf_power_core::install_idle_governor(
        &narf_power_core::bootstrap_idle_governor_authority(),
        narf_power_core::MenuGovernor,
    );
    executor::refresh_local_idle_states();
    let cpu = narf_lib::percpu::current_cpu();
    let hints = IdleHints {
        cpu,
        now_cycles: 0,
        next_deadline_cycles: None,
    };
    let r = match registered {
        Ok(()) => cpuidle_table_case(cpu, hints),
        Err(_) => Err("could not register the fixture state"),
    };
    // Back to the defaults; the boot governor returns if it was menu.
    narf_power_core::init();
    if governor == Some("menu") {
        let _ = narf_power_core::install_idle_governor(
            &narf_power_core::bootstrap_idle_governor_authority(),
            narf_power_core::MenuGovernor,
        );
    }
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "power/cpuidle_sysfs",
    smoke_cpuidle_sysfs_states_disable_and_accounting
);

/// `acpi_lpit.c`: each residency file exists only for a counter the LPIT
/// describes, and shows `"%llu\n"` microseconds or the read's error.
fn smoke_cpuidle_sysfs_lpit_residency_files() -> TestResult {
    use narf_acpi::lpit::{self, GenericAddress, LpitCounters, LpitFiles, Residency};
    static COUNTER: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
    COUNTER.store(72_000, core::sync::atomic::Ordering::SeqCst);
    let dir = Kobject::new_root("cpuidle");
    register_lpit(
        &dir,
        LpitFiles {
            system: true,
            cpu: false,
        },
    );
    let counter = |bit_width| Residency {
        gaddr: GenericAddress {
            space_id: lpit::ACPI_ADR_SPACE_SYSTEM_MEMORY,
            bit_width,
            bit_offset: 0,
            access_width: 3,
            address: 0xfe00_013c,
        },
        frequency: 24_000,
    };
    let saved = lpit::__test_swap_state(
        LpitCounters {
            mem: Some(counter(32)),
            ffh: None,
        },
        COUNTER.as_ptr() as u64,
    );
    let r = (|| {
        let names = dir.attr_names();
        if names.contains(&"low_power_idle_cpu_residency_us")
            || !names.contains(&"low_power_idle_system_residency_us")
        {
            return Err("only the described counter may get a residency file");
        }
        if dir
            .attr_show_result("low_power_idle_system_residency_us")
            .as_deref()
            != Ok("3000000\n")
        {
            return Err("the system residency must show %llu\\n microseconds");
        }
        lpit::__test_swap_state(
            LpitCounters {
                mem: Some(counter(12)),
                ffh: None,
            },
            COUNTER.as_ptr() as u64,
        );
        if dir.attr_show_result("low_power_idle_system_residency_us") != Err(FsError::InvalidData) {
            return Err("an unreadable width must be EINVAL");
        }
        Ok(())
    })();
    lpit::__test_swap_state(saved.0, saved.1);
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!(
    "power/cpuidle_sysfs",
    smoke_cpuidle_sysfs_lpit_residency_files
);
