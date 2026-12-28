// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Pressure stall smokes: `test_state`'s rules, state time recording, the
//! averaging arithmetic against Linux's figures, and a task's stalls landing
//! in its groups (and following a move) with real time.

use alloc::format;
use alloc::string::String;
use alloc::vec;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::tcb_arena::TcbArc;

use super::{
    counted, update_averages, Averages, GroupCpu, Pct, PsiGroup, PsiTask, Resource, PSI_FREQ_NS,
    TSK_IOWAIT as IOWAIT, TSK_MEMSTALL as MEMSTALL, TSK_ONCPU as ONCPU, TSK_RUNNING as RUNNING,
};

const IO_SOME: u8 = 1 << super::IO_SOME;
const IO_FULL: u8 = 1 << super::IO_FULL;
const MEM_SOME: u8 = 1 << super::MEM_SOME;
const MEM_FULL: u8 = 1 << super::MEM_FULL;
const CPU_SOME: u8 = 1 << super::CPU_SOME;
const CPU_FULL: u8 = 1 << super::CPU_FULL;
const NONIDLE: u8 = 1 << super::NONIDLE;

/// The states a CPU holding tasks in `tasks` is in.
fn mask_of(tasks: &[u8], system: bool) -> u8 {
    let mut cpu = GroupCpu::default();
    for &flags in tasks {
        cpu.change(0, counted(flags), 0, system);
    }
    cpu.state_mask
}

/// One state's three averages as `psi_show` prints them.
fn avgs_of(a: &Averages, state: usize) -> String {
    let [a10, a60, a300] = a.avg[state];
    format!("{} {} {}", Pct(a10), Pct(a60), Pct(a300))
}

/// `test_state`: some/full for each resource, cpu full only in cgroups.
fn smoke_psi_state_rules() -> TestResult {
    let cases: &[(&[u8], bool, u8, &str)] = &[
        (&[], false, 0, "an empty CPU is idle"),
        (
            &[RUNNING | ONCPU],
            false,
            NONIDLE,
            "one running task stalls nothing",
        ),
        (
            &[RUNNING | ONCPU, RUNNING],
            false,
            CPU_SOME | NONIDLE,
            "a waiting runnable task is cpu some",
        ),
        (
            &[RUNNING],
            false,
            CPU_SOME | CPU_FULL | NONIDLE,
            "runnable with none on the CPU is cpu full in a cgroup",
        ),
        (
            &[RUNNING],
            true,
            CPU_SOME | NONIDLE,
            "the system is never cpu full",
        ),
        (
            &[IOWAIT],
            false,
            IO_SOME | IO_FULL | NONIDLE,
            "iowait with nothing running is io full",
        ),
        (
            &[IOWAIT, RUNNING | ONCPU],
            false,
            IO_SOME | NONIDLE,
            "iowait beside a running task is io some",
        ),
        (
            &[MEMSTALL | RUNNING | ONCPU],
            false,
            MEM_SOME | MEM_FULL | NONIDLE,
            "reclaiming on the CPU is memory full",
        ),
        (
            &[MEMSTALL, RUNNING | ONCPU],
            false,
            MEM_SOME | NONIDLE,
            "a sleeping memstall beside a working task is memory some",
        ),
        (
            &[MEMSTALL],
            false,
            MEM_SOME | MEM_FULL | NONIDLE,
            "a lone sleeping memstall is memory full",
        ),
    ];
    for &(tasks, system, want, what) in cases {
        if mask_of(tasks, system) != want {
            return TestResult::Fail(what);
        }
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/psi", smoke_psi_state_rules);

/// One 2 s period fully stalled moves avg10 to Linux's 18.11, avg60 to
/// 3.27 and avg300 to 0.68; idle periods then decay them, missed ones
/// included.
fn smoke_psi_averages_match_linux() -> TestResult {
    let mut a = Averages {
        next_update: PSI_FREQ_NS,
        ..Averages::default()
    };
    a.total[0] = PSI_FREQ_NS;
    update_averages(&mut a, PSI_FREQ_NS);
    if avgs_of(&a, 0) != "18.11 3.27 0.68" {
        return TestResult::Fail("one stalled period does not give 18.11 3.27 0.68");
    }
    if avgs_of(&a, 1) != "0.00 0.00 0.00" {
        return TestResult::Fail("an unstalled state moved off zero");
    }
    // The next update comes two periods late: three periods of decay.
    let [before10, ..] = a.avg[0];
    update_averages(&mut a, 4 * PSI_FREQ_NS);
    let [after10, ..] = a.avg[0];
    // 0.819^3 of what it was: between half and six tenths.
    if after10 <= before10 / 2 || after10 >= before10 * 6 / 10 {
        return TestResult::Fail("idle periods did not decay avg10 as Linux does");
    }
    if a.next_update != 5 * PSI_FREQ_NS {
        return TestResult::Fail("missed periods did not move the next update on");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/psi", smoke_psi_averages_match_linux);

/// A task's memory and I/O stalls land in every group of its process, with
/// the time they really lasted, and follow the process to a new group.
fn smoke_psi_task_stalls_reach_groups() -> TestResult {
    if !super::enabled() {
        return TestResult::Skip("PSI accounting is switched off (psi=0)");
    }
    const PID: u64 = 4_300_000_201;
    const MS: u64 = 1_000_000;
    let busy = |ms: u64| {
        let end = narf_time::monotonic_ns() + ms * MS;
        while narf_time::monotonic_ns() < end {
            core::hint::spin_loop();
        }
    };
    let child = PsiGroup::new();
    let parent = PsiGroup::new();
    let other = PsiGroup::new();
    super::set_process_groups(
        PID,
        Some(vec![TcbArc::clone(&child), TcbArc::clone(&parent)]),
    );
    let task = PsiTask::new();
    task.__test_bind(PID);

    // 20 ms reclaiming on the CPU: memory some and full.
    task.__test_arrive(0);
    task.__test_memstall(true);
    busy(20);
    task.__test_memstall(false);
    // 20 ms asleep on I/O: io some and full.
    task.__test_mark_iowait();
    task.__test_depart(0, false);
    busy(20);
    task.__test_wake(0);
    task.__test_arrive(0);

    let in_range = |us: u64| (15_000..=200_000).contains(&us);
    let result = (|| {
        for g in [&child, &parent] {
            if !in_range(g.total_us(Resource::Memory, false))
                || !in_range(g.total_us(Resource::Memory, true))
            {
                return TestResult::Fail("a 20 ms memstall is not in its groups' memory totals");
            }
            if !in_range(g.total_us(Resource::Io, false))
                || !in_range(g.total_us(Resource::Io, true))
            {
                return TestResult::Fail("a 20 ms iowait is not in its groups' io totals");
            }
            if g.total_us(Resource::Cpu, false) > 2_000 {
                return TestResult::Fail("a lone task counted cpu pressure");
            }
        }
        // Move the process: its next stall counts in the new group only.
        super::set_process_groups(PID, Some(vec![TcbArc::clone(&other)]));
        task.__test_bind(PID);
        let before = child.total_us(Resource::Memory, false);
        task.__test_memstall(true);
        busy(20);
        task.__test_memstall(false);
        if !in_range(other.total_us(Resource::Memory, false)) {
            return TestResult::Fail("a stall after the move is not in the new group");
        }
        if child.total_us(Resource::Memory, false) > before + 2_000 {
            return TestResult::Fail("a stall after the move still counted in the old group");
        }
        TestResult::Pass
    })();
    task.__test_exit();
    super::set_process_groups(PID, None);
    result
}
kernel_test_in!("scheduler/psi", smoke_psi_task_stalls_reach_groups);
