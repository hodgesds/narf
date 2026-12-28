// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What the firmware answers for a CPU that goes off or on, and a CPU that really
//! goes there and back.

use narf_capabilities::{Cap, Invoke};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::smp_call::call_on_cpu;
use narf_scheduler::cpu_hotplug::{cpu_down, cpu_up, hotpluggable};
use narf_scheduler::cpu_lifecycle::CpuLifecycle;
use narf_scheduler::CpuId;

use super::*;

/// `cpu_psci_cpu_disable`, `smp_spin_table_ops` and `psci_to_linux_errno`.
fn smoke_arm64_cpu_off_refusals() -> TestResult {
    if may_go_off(true, false) != Ok(()) {
        return TestResult::Fail("a CPU of PSCI cannot go off");
    }
    if [false, true].map(|tos| may_go_off(false, tos)) != [Err(HotPlugError::Unsupported); 2] {
        return TestResult::Fail("a CPU without cpu_die goes off");
    }
    if may_go_off(true, true) != Err(HotPlugError::Denied) {
        return TestResult::Fail("the CPU of a trusted OS goes off");
    }
    if boot_error(PsciError::NotSupported) != (HotPlugError::Unsupported, -95)
        || boot_error(PsciError::Denied) != (HotPlugError::Denied, -1)
    {
        return TestResult::Fail("CPU_ON that is refused has the wrong errno");
    }
    for status in [
        PsciError::InvalidParams,
        PsciError::AlreadyOn,
        PsciError::OnPending,
        PsciError::InternalFail,
        PsciError::NotPresent,
        PsciError::InvalidAddress,
    ] {
        if boot_error(status) != (HotPlugError::Firmware, -22) {
            return TestResult::Fail("CPU_ON that fails is not -EINVAL");
        }
    }
    TestResult::Pass
}
kernel_test_in!("frame/cpu_hotplug", smoke_arm64_cpu_off_refusals);

/// What a CPU sets up when it starts, and keeps.
const REGISTERS: usize = 7;

/// One of the [`REGISTERS`] of the running CPU.
fn read(which: u64) -> u64 {
    macro_rules! mrs {
        ($name:literal) => {{
            let value: u64;
            // SAFETY: readable at EL1, without a side effect.
            unsafe {
                core::arch::asm!(
                    concat!("mrs {v}, ", $name),
                    v = out(reg) value,
                    options(nomem, nostack, preserves_flags)
                );
            }
            value
        }};
    }
    match which {
        // The overflow and IRQ stacks.
        0 => mrs!("tpidr_el1"),
        1 => mrs!("vbar_el1"),
        2 => mrs!("mair_el1"),
        3 => mrs!("tcr_el1"),
        4 => mrs!("ttbr1_el1"),
        5 => mrs!("cntkctl_el1"),
        _ => mrs!("cpacr_el1"),
    }
}

/// The first entry of the running CPU's TTBR0 table.
fn low_entry(_: u64) -> u64 {
    let root: u64;
    // SAFETY: readable at EL1. The table is in RAM, which the direct map covers.
    unsafe {
        core::arch::asm!("mrs {v}, ttbr0_el1", v = out(reg) root, options(nomem, nostack));
        let table = narf_memory::PhysAddr::new(root & 0x0000_ffff_ffff_f000);
        table.kernel_ptr::<u64>().read_volatile()
    }
}

/// A CPU that was off is set up as it was, on the stacks that it had, off the
/// identity map that it started on, and has its timer interrupt.
fn smoke_arm64_cpu_off_and_on() -> TestResult {
    let online = narf_lib::smp::online_bitmap();
    let Some(cpu) = online.last().filter(|&cpu| hotpluggable(CpuId(cpu as u32))) else {
        return TestResult::Skip("no CPU of this machine can go off");
    };
    let id = CpuId(cpu as u32);
    let cap: Cap<CpuLifecycle, Invoke> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let registers = || -> [Option<u64>; REGISTERS] {
        core::array::from_fn(|which| call_on_cpu(id.0, read, which as u64).ok())
    };
    // `lo_L0[0]` as `boot.S` builds it for `ap_idmap`.
    let identity = (smp::kernel_ttbr0() + 4096) | 3;
    let ticks = || narf_interrupts::aarch64::timer::timer_ticks_for(id.0);

    let before = registers();
    if before.contains(&None) {
        return TestResult::Fail("the CPU does not answer");
    }
    // The second time finds what the first one left.
    for _ in 0..2 {
        if cpu_down(id, &cap) != Ok(()) || narf_lib::smp::is_online(id.0) {
            return TestResult::Fail("the CPU did not go off");
        }
        let limit = Deadline::after_ms(20_000);
        let off = || psci::affinity_info(smp::mpidr_of(id.0), 0) == psci::AFFINITY_LEVEL_OFF;
        if !responsive_spin_until(off, limit) {
            return TestResult::Fail("the firmware does not know that the CPU is off");
        }
        let ticks_before = ticks();
        if cpu_up(id, &cap) != Ok(()) || narf_lib::smp::online_bitmap() != online {
            return TestResult::Fail("the CPU did not come back");
        }
        if registers() != before {
            return TestResult::Fail("the CPU is not set up as it was");
        }
        if call_on_cpu(id.0, low_entry, 0).is_ok_and(|entry| entry == identity) {
            return TestResult::Fail("the CPU still has the identity map");
        }
        let limit = Deadline::after_ms(20_000);
        if !responsive_spin_until(|| ticks() != ticks_before, limit) {
            return TestResult::Fail("the CPU does not get its timer interrupt");
        }
    }
    TestResult::Pass
}
kernel_test_in!("frame/cpu_hotplug", smoke_arm64_cpu_off_and_on);
