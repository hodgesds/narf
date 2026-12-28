// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `psci_idle` against drivers/cpuidle/cpuidle-psci.c and
//! dt_idle_states.c, and its cpuidle sysfs projection against
//! drivers/cpuidle/sysfs.c.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_bus::of_cpu::FdtBuilder;
use narf_filesystem::sysfs::Kobject;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_power_core::{executor, IdleHints};

use super::{cpu_states, probe, publish, DtIdleState, InitError};
use narf_lib::tcb_arena::TcbArc;

/// `psci_power_state_is_valid` in the original format.
fn valid(state: u32) -> bool {
    state & !0x0301_ffff == 0
}

fn loses_context(state: u32) -> bool {
    state & (1 << 16) != 0
}

/// Two CPUs: cpu@0 lists its states in `cpu-idle-states`, cpu@1 through
/// its power domain's `domain-idle-states`. `cpu0_extra` adds properties
/// to cpu@0's retention state.
fn blob(cpu0_method: &str, ret_param: Option<u32>, ret_residency: bool) -> Vec<u8> {
    let mut b = FdtBuilder::new();
    b.begin("cpus")
        .cells("#address-cells", &[1])
        .cells("#size-cells", &[0]);
    b.begin("cpu@0")
        .string("device_type", "cpu")
        .cells("reg", &[0])
        .string("enable-method", cpu0_method)
        .cells("cpu-idle-states", &[0x20, 0x22, 0x21])
        .end();
    b.begin("cpu@100")
        .string("device_type", "cpu")
        .cells("reg", &[0x100])
        .string("enable-method", "psci")
        .cells("power-domains", &[0x30])
        .end();
    b.begin("idle-states");
    b.begin("cpu-retention-state-long-name")
        .string("compatible", "arm,idle-state")
        .cells("entry-latency-us", &[40])
        .cells("exit-latency-us", &[100])
        .string("idle-state-name", "CPU retention");
    if ret_residency {
        b.cells("min-residency-us", &[150]);
    }
    if let Some(param) = ret_param {
        b.cells("arm,psci-suspend-param", &[param]);
    }
    b.cells("phandle", &[0x20]).end();
    b.begin("cpu-sleep@1")
        .string("compatible", "arm,idle-state")
        .cells("wakeup-latency-us", &[300])
        .cells("entry-latency-us", &[1])
        .cells("exit-latency-us", &[1])
        .cells("min-residency-us", &[1000])
        .cells("arm,psci-suspend-param", &[0x0001_0033])
        .prop("local-timer-stop", &[])
        .cells("phandle", &[0x21])
        .end();
    b.begin("cpu-disabled")
        .string("compatible", "arm,idle-state")
        .string("status", "disabled")
        .cells("phandle", &[0x22])
        .end();
    b.end();
    b.begin("power-domains");
    b.begin("cpu-pd1")
        .cells("#power-domain-cells", &[0])
        .cells("domain-idle-states", &[0x20])
        .cells("phandle", &[0x30])
        .end();
    b.end();
    b.end();
    b.finish()
}

fn smoke_psci_idle_dt_states() -> TestResult {
    let good = blob("psci", Some(0x0000_0001), true);
    let Ok(cpu0) = cpu_states(&good, 0, &valid) else {
        return TestResult::Fail("cpu@0's states did not parse");
    };
    let retention = DtIdleState {
        // strscpy into CPUIDLE_NAME_LEN: 15 bytes.
        name: String::from("cpu-retention-s"),
        desc: String::from("CPU retention"),
        exit_latency_us: 140,
        target_residency_us: 150,
        power_state: 1,
        timer_stop: false,
    };
    let sleep = DtIdleState {
        name: String::from("cpu-sleep"),
        desc: String::from("cpu-sleep"),
        exit_latency_us: 300,
        target_residency_us: 1000,
        power_state: 0x0001_0033,
        timer_stop: true,
    };
    // The disabled node is skipped; wakeup-latency-us wins over entry+exit.
    if cpu0 != [retention.clone(), sleep.clone()] {
        return TestResult::Fail("init_state_node values differ");
    }
    if cpu_states(&good, 0x100, &valid) != Ok(alloc::vec![retention.clone()]) {
        return TestResult::Fail("domain-idle-states must come before cpu-idle-states");
    }
    if !retention.enterable(&loses_context) || sleep.enterable(&loses_context) {
        return TestResult::Fail("only a retention state without local-timer-stop is enterable");
    }
    for (dt, aff, want) in [
        (blob("spin-table", Some(1), true), 0, InitError::NotPsci),
        (blob("psci", None, true), 0, InitError::BadParam),
        // Bit 30 is outside the original power_state format.
        (blob("psci", Some(1 << 30), true), 0, InitError::BadParam),
        (blob("psci", Some(1), false), 0, InitError::BadState),
        (good.clone(), 0x200, InitError::NoCpuNode),
    ] {
        if cpu_states(&dt, aff, &valid) != Err(want) {
            return TestResult::Fail("a broken CPU description must fail like psci_idle_init_cpu");
        }
    }
    // One broken CPU disables the driver for all (psci_cpuidle_probe).
    if probe(&blob("spin-table", Some(1), true), &[0x100, 0], &valid) != Err(InitError::NotPsci)
        || probe(&good, &[0, 0x100], &valid).map(|s| s.len()) != Ok(2)
    {
        return TestResult::Fail("probe must be all-or-nothing");
    }
    // No DT states: no driver.
    let mut b = FdtBuilder::new();
    b.begin("cpus").cells("#address-cells", &[1]);
    b.begin("cpu@0")
        .string("device_type", "cpu")
        .cells("reg", &[0])
        .string("enable-method", "psci")
        .end();
    b.end();
    if cpu_states(&b.finish(), 0, &valid) != Err(InitError::NoStates) {
        return TestResult::Fail("a CPU with only WFI must not get a driver");
    }
    TestResult::Pass
}
kernel_test_in!("power/cpuidle_sysfs", smoke_psci_idle_dt_states);

fn show(dir: &TcbArc<Kobject>, state: usize, attr: &str) -> Option<String> {
    dir.get_child(&alloc::format!("state{state}"))?
        .attr_show(attr)
}

fn shown_u64(dir: &TcbArc<Kobject>, state: usize, attr: &str) -> Option<u64> {
    show(dir, state, attr)?.strip_suffix('\n')?.parse().ok()
}

fn disable(dir: &TcbArc<Kobject>, state: usize, on: bool) -> bool {
    dir.get_child(&alloc::format!("state{state}"))
        .and_then(|k| k.attr_store("disable", if on { b"1" } else { b"0" }))
        == Some(Ok(()))
}

fn psci_table_case(cpu: usize, hints: IdleHints) -> Result<(), &'static str> {
    let power = narf_power_core::bootstrap_power_authority();
    let aff = narf_arch::aarch64::cpu::mpidr_aff();
    let states = alloc::vec![
        DtIdleState {
            name: String::from("cpu-ret"),
            desc: String::from("CPU retention"),
            exit_latency_us: 50,
            target_residency_us: 100,
            power_state: 1,
            timer_stop: false,
        },
        DtIdleState {
            name: String::from("cpu-off"),
            desc: String::from("CPU power down"),
            exit_latency_us: 500,
            target_residency_us: 2000,
            power_state: 0x0001_0000,
            timer_stop: false,
        },
    ];
    if publish(&power, &[aff], &[states], &loses_context) != 1 || !super::active() {
        return Err("publish must register the retention state");
    }
    executor::refresh_local_idle_states();
    let root = Kobject::new_root("cpu");
    // WFI and the retention state; POLL is internal, the power-down
    // state is never entered.
    if crate::cpuidle_sysfs::register_cpu(&root, cpu, power) != 2
        || crate::cpuidle_sysfs::current_driver() != Some("psci_idle")
    {
        return Err("the psci_idle table must hold WFI and the retention state");
    }
    let dir = root
        .get_child(&alloc::format!("cpu{cpu}"))
        .and_then(|c| c.get_child("cpuidle"))
        .ok_or("cpuN/cpuidle missing")?;
    for (state, attr, want) in [
        (0, "name", "WFI\n"),
        (0, "desc", "ARM WFI\n"),
        (0, "power", "4294967295\n"),
        (0, "latency", "1\n"),
        (0, "residency", "1\n"),
        (0, "default_status", "enabled\n"),
        (0, "disable", "0\n"),
        (1, "name", "cpu-ret\n"),
        (1, "desc", "CPU retention\n"),
        (1, "power", "0\n"),
        (1, "latency", "50\n"),
        (1, "residency", "100\n"),
    ] {
        if show(&dir, state, attr).as_deref() != Some(want) {
            return Err("state files differ from cpuidle-psci's");
        }
    }
    if dir.get_child("state2").is_some() {
        return Err("only two states may be shown");
    }
    let deep = executor::idle_state_usage(cpu)
        .and_then(|rows| rows.get(2).map(|r| r.state.id))
        .ok_or("no deep state")?;
    if executor::prepare_idle(hints).state().id != deep {
        return Err("long idle did not select the retention state");
    }
    if !disable(&dir, 1, true) || executor::prepare_idle(hints).state().id != 1 {
        return Err("a disabled state must be skipped");
    }
    // menu's "no states enabled, must use 0": WFI, never POLL.
    let last = executor::prepare_idle(hints);
    if !disable(&dir, 0, true) || executor::prepare_idle(hints).state().id != 1 || last.polls() {
        return Err("with every state disabled WFI must remain");
    }
    if !disable(&dir, 0, false)
        || !disable(&dir, 1, false)
        || executor::prepare_idle(hints).state().id != deep
    {
        return Err("re-enabling must restore the retention state");
    }

    // usage / time / above / below; WFI has no shallower state.
    let plan = executor::prepare_idle(hints);
    executor::reflect_idle(cpu, plan, narf_time::ns_to_cycles(10_000));
    if shown_u64(&dir, 1, "usage") != Some(1)
        || shown_u64(&dir, 1, "above") != Some(1)
        || shown_u64(&dir, 1, "below") != Some(0)
    {
        return Err("a 10 us stay in a 100 us state must count usage and above");
    }
    let wfi = executor::prepare_idle(hints);
    if wfi.state().id != 1 {
        return Err("short history did not select WFI");
    }
    executor::reflect_idle(cpu, wfi, narf_time::ns_to_cycles(500_000));
    if shown_u64(&dir, 0, "usage") != Some(1)
        || shown_u64(&dir, 0, "above") != Some(0)
        || shown_u64(&dir, 0, "below") != Some(1)
    {
        return Err("a 500 us stay in WFI must count below and never above");
    }

    // A table change between selection and entry rejects the plan.
    let stale = executor::prepare_idle(hints);
    executor::set_idle_latency_limit(&power, cpu, u64::MAX).map_err(|_| "latency limit")?;
    let wake = core::sync::atomic::AtomicU32::new(0);
    let was_enabled = narf_arch::interrupts_enabled();
    // SAFETY: on the preparing CPU with IRQs masked; the plan is stale, so
    // enter_idle returns before any hardware entry.
    let entered = unsafe {
        narf_arch::disable_interrupts();
        let entered = executor::enter_idle(stale, &wake, 0);
        if was_enabled {
            narf_arch::enable_interrupts();
        }
        entered
    };
    if entered || shown_u64(&dir, 0, "rejected") != Some(1) {
        return Err("a stale WFI plan must count as rejected");
    }
    Ok(())
}

fn smoke_cpuidle_sysfs_psci_states() -> TestResult {
    let governor = narf_power_core::current_idle_governor_name();
    narf_power_core::init();
    super::__reset_for_test();
    let _ = narf_power_core::install_idle_governor(
        &narf_power_core::bootstrap_idle_governor_authority(),
        narf_power_core::MenuGovernor,
    );
    let cpu = narf_lib::percpu::current_cpu();
    let r = psci_table_case(
        cpu,
        IdleHints {
            cpu,
            now_cycles: 0,
            next_deadline_cycles: None,
        },
    );
    // Back to the defaults, then the boot discovery.
    narf_power_core::init();
    super::__reset_for_test();
    let _ = super::discover(&narf_power_core::bootstrap_power_authority());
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
kernel_test_in!("power/cpuidle_sysfs", smoke_cpuidle_sysfs_psci_states);
