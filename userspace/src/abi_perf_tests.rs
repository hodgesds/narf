// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance — perf_event_open group.
//!
//! Covers perf_event_open parameter validation, CPU checking,
//! task checks, and configuration validation.

#[path = "abi_perf_software_tests.rs"]
#[cfg(feature = "kernel-test")]
mod software_clock_tests;

#[path = "abi_perf_sched_tests.rs"]
#[cfg(feature = "kernel-test")]
mod sched_tests;

#[path = "abi_perf_hotplug_tests.rs"]
#[cfg(feature = "kernel-test")]
mod hotplug_tests;

#[path = "abi_perf_mmap_tests.rs"]
mod mmap_accounting_tests;

#[path = "abi_perf_output_tests.rs"]
mod output_tests;

#[path = "abi_perf_wakeup_tests.rs"]
mod wakeup_tests;

#[path = "abi_perf_pfnmap_tests.rs"]
mod pfnmap_tests;

#[path = "abi_perf_rdpmc_tests.rs"]
mod rdpmc_tests;

#[path = "abi_perf_cgroup_tests.rs"]
#[cfg(all(feature = "kernel-test", feature = "cgroup"))]
mod cgroup_tests;

use crate::abi_test_support::*;
use narf_linux_perf_uapi::{
    PerfEventAttr, PERF_ATTR_FLAG_BPF_EVENT, PERF_ATTR_FLAG_EXCLUDE_KERNEL,
    PERF_ATTR_FLAG_EXCLUDE_USER, PERF_ATTR_FLAG_FREQ, PERF_ATTR_FLAG_INHERIT,
    PERF_ATTR_FLAG_WATERMARK, PERF_COUNT_SW_ALIGNMENT_FAULTS, PERF_COUNT_SW_BPF_OUTPUT,
    PERF_COUNT_SW_CGROUP_SWITCHES, PERF_COUNT_SW_CONTEXT_SWITCHES, PERF_COUNT_SW_CPU_CLOCK,
    PERF_COUNT_SW_CPU_MIGRATIONS, PERF_COUNT_SW_DUMMY, PERF_COUNT_SW_EMULATION_FAULTS,
    PERF_COUNT_SW_PAGE_FAULTS, PERF_COUNT_SW_PAGE_FAULTS_MAJ, PERF_COUNT_SW_PAGE_FAULTS_MIN,
    PERF_COUNT_SW_TASK_CLOCK, PERF_TYPE_SOFTWARE,
};

const PERF_FORMAT_TOTAL_TIME_ENABLED: u64 = 1 << 0;
const PERF_FORMAT_TOTAL_TIME_RUNNING: u64 = 1 << 1;
const PERF_FORMAT_ID: u64 = 1 << 2;
const PERF_FORMAT_GROUP: u64 = 1 << 3;
const PERF_FORMAT_LOST: u64 = 1 << 4;

const PERF_EVENT_IOC_ENABLE: u64 = 0x2400;
const PERF_EVENT_IOC_DISABLE: u64 = 0x2401;
const PERF_EVENT_IOC_REFRESH: u64 = 0x2402;
const PERF_EVENT_IOC_RESET: u64 = 0x2403;
const PERF_EVENT_IOC_PERIOD: u64 = 0x4008_2404;
const PERF_EVENT_IOC_SET_OUTPUT: u64 = 0x2405;
const PERF_EVENT_IOC_ID: u64 = 0x8008_2407;
const PERF_EVENT_IOC_PAUSE_OUTPUT: u64 = 0x4004_2409;

fn smoke_abi_perf_event_open_validation() -> TestResult {
    with_setup(|| {
        let rotated: [usize; 4] =
            core::array::from_fn(|offset| crate::perf_event::rotation_index_for_test(2, offset, 4));
        if rotated != [2, 3, 0, 1] {
            return Err("perf multiplex cursor did not wrap fairly");
        }
        if crate::perf_event::advance_rotation_cursor_for_test(u64::MAX, 7, 3) != 3
            || crate::perf_event::advance_rotation_cursor_for_test(7, 7, 3) != 3
            || crate::perf_event::advance_rotation_cursor_for_test(7, 8, 3) != 4
        {
            return Err("perf multiplex cursor advanced without a task switch");
        }
        if !crate::perf_event::multiplex_quantum_due_for_test(0, 1)
            || crate::perf_event::multiplex_quantum_due_for_test(1, 1_000_000)
            || !crate::perf_event::multiplex_quantum_due_for_test(1, 1_000_001)
        {
            return Err("perf multiplex timer quantum boundary is incorrect");
        }
        if core::mem::size_of::<PerfEventAttr>() != 144
            || core::mem::offset_of!(PerfEventAttr, config) != 8
            || core::mem::offset_of!(PerfEventAttr, flags) != 40
            || core::mem::offset_of!(PerfEventAttr, sig_data) != 120
        {
            return Err("PerfEventAttr does not match Linux PERF_ATTR_SIZE_VER9 layout");
        }

        // Test 1: attr_ptr == 0 -> expect EFAULT (-14)
        match call(
            Syscall::PerfEventOpen.raw(),
            a3(0, 0, -1i32 as u64, -1i32 as u64),
        ) {
            Some(EFAULT) => {}
            _ => return Err("perf_event_open(NULL) did not return EFAULT"),
        }

        // Test 2: invalid CPU -> expect EINVAL (-22)
        let attr = PerfEventAttr {
            type_: 1, // PERF_TYPE_SOFTWARE
            size: core::mem::size_of::<PerfEventAttr>() as u32,
            config: 9, // PERF_COUNT_SW_DUMMY
            ..PerfEventAttr::default()
        };

        match call(
            Syscall::PerfEventOpen.raw(),
            a3(&attr as *const _ as u64, 0, 9999, -1i32 as u64),
        ) {
            Some(EINVAL) => {}
            _ => return Err("perf_event_open(invalid CPU) did not return EINVAL"),
        }

        // Test 3: invalid PID -> expect ESRCH (-3)
        match call(
            Syscall::PerfEventOpen.raw(),
            a3(&attr as *const _ as u64, 9999, -1i32 as u64, -1i32 as u64),
        ) {
            Some(ESRCH) => {}
            _ => return Err("perf_event_open(invalid PID) did not return ESRCH"),
        }

        // Test 4: invalid group_fd -> expect EBADF (-9)
        match call(
            Syscall::PerfEventOpen.raw(),
            a3(&attr as *const _ as u64, 0, -1i32 as u64, 9999),
        ) {
            Some(EBADF) => {}
            _ => return Err("perf_event_open(invalid group_fd) did not return EBADF"),
        }

        // Test 5: unsupported type/config -> expect EOPNOTSUPP (-95)
        let bad_attr = PerfEventAttr {
            type_: 9999, // invalid type
            size: core::mem::size_of::<PerfEventAttr>() as u32,
            ..PerfEventAttr::default()
        };

        match call(
            Syscall::PerfEventOpen.raw(),
            a3(&bad_attr as *const _ as u64, 0, -1i32 as u64, -1i32 as u64),
        ) {
            Some(EOPNOTSUPP) => {}
            _ => return Err("perf_event_open(unsupported type) did not return EOPNOTSUPP"),
        }

        // aarch64 currently has only the cycle-counting backend. It must not
        // accept programmable events and return plausible-looking zeroes.
        #[cfg(target_arch = "aarch64")]
        {
            let instructions_attr = PerfEventAttr {
                type_: 0,  // PERF_TYPE_HARDWARE
                config: 1, // PERF_COUNT_HW_INSTRUCTIONS
                ..attr
            };
            match call(
                Syscall::PerfEventOpen.raw(),
                a3(
                    &instructions_attr as *const _ as u64,
                    0,
                    -1i32 as u64,
                    -1i32 as u64,
                ),
            ) {
                Some(EOPNOTSUPP) => {}
                _ => return Err("aarch64 accepted an unimplemented programmable PMU event"),
            }
            let raw_attr = PerfEventAttr {
                type_: 4, // PERF_TYPE_RAW
                config: 0x08,
                ..attr
            };
            match call(
                Syscall::PerfEventOpen.raw(),
                a3(&raw_attr as *const _ as u64, 0, -1i32 as u64, -1i32 as u64),
            ) {
                Some(EOPNOTSUPP) => {}
                _ => return Err("aarch64 accepted an unimplemented raw PMU event"),
            }
        }

        let task_cpu_clock_attr = PerfEventAttr {
            type_: 1,
            config: 0, // PERF_COUNT_SW_CPU_CLOCK
            ..attr
        };
        match call(
            Syscall::PerfEventOpen.raw(),
            a3(
                &task_cpu_clock_attr as *const _ as u64,
                0,
                -1i32 as u64,
                -1i32 as u64,
            ),
        ) {
            Some(fd) if fd >= 0 => {}
            _ => return Err("perf_event_open rejected exact task CPU clock accounting"),
        }

        let exact_cpu_clock_attr = PerfEventAttr {
            type_: 1,
            config: 0,     // PERF_COUNT_SW_CPU_CLOCK
            flags: 1 << 5, // exclude_kernel
            ..attr
        };
        let cpu_clock_fd = match call(
            Syscall::PerfEventOpen.raw(),
            a3(
                &exact_cpu_clock_attr as *const _ as u64,
                -1i32 as u64,
                narf_lib::percpu::current_cpu() as u64,
                -1i32 as u64,
            ),
        ) {
            Some(fd) if fd >= 0 => fd as u32,
            _ => return Err("exact per-CPU user clock was not admitted"),
        };
        crate::perf_event::on_task_switch(0xfeed, true);
        for _ in 0..10_000 {
            core::hint::black_box(());
        }
        crate::perf_event::on_task_switch(0xfeed, false);
        let mut cpu_clock_count = [0u8; 8];
        if call(
            Syscall::Read.raw(),
            a2(cpu_clock_fd as u64, cpu_clock_count.as_mut_ptr() as u64, 8),
        ) != Some(8)
            || u64::from_ne_bytes(cpu_clock_count) == 0
        {
            return Err("per-CPU user clock did not report scheduler execution");
        }
        let _ = call(Syscall::Close.raw(), a0(cpu_clock_fd as u64));

        let pinned_attr = PerfEventAttr {
            flags: 1 << 2, // pinned
            ..attr
        };
        let pinned_fd = match call(
            Syscall::PerfEventOpen.raw(),
            a3(
                &pinned_attr as *const _ as u64,
                0,
                -1i32 as u64,
                -1i32 as u64,
            ),
        ) {
            Some(fd) if fd >= 0 => fd as u32,
            _ => return Err("perf_event_open rejected a pinned group leader"),
        };
        let constrained_member = PerfEventAttr {
            flags: 1 << 3, // exclusive is leader-only
            ..attr
        };
        match call(
            Syscall::PerfEventOpen.raw(),
            a3(
                &constrained_member as *const _ as u64,
                0,
                -1i32 as u64,
                pinned_fd as u64,
            ),
        ) {
            Some(EINVAL) => {}
            _ => return Err("perf_event_open admitted an exclusive group member"),
        }
        let _ = call(Syscall::Close.raw(), a0(pinned_fd as u64));

        let hardware_privilege_filter = PerfEventAttr {
            type_: 0,      // PERF_TYPE_HARDWARE
            config: 0,     // cycles
            flags: 1 << 5, // exclude_kernel
            ..attr
        };
        let filtered_result = call(
            Syscall::PerfEventOpen.raw(),
            a3(
                &hardware_privilege_filter as *const _ as u64,
                0,
                -1i32 as u64,
                -1i32 as u64,
            ),
        );
        match filtered_result {
            Some(fd) if fd >= 0 => {
                let _ = call(Syscall::Close.raw(), a0(fd as u64));
            }
            #[cfg(target_arch = "x86_64")]
            Some(error) if error == -crate::errno::ENODEV => {
                // TCG's x86 `-cpu max` currently advertises no architectural
                // PMU. ENODEV allows perf's software fallback; backend filter
                // encoding is covered in arch/pmu.
            }
            _ => return Err("hardware exclude_kernel filter was not programmed"),
        }

        let zero_frequency = PerfEventAttr {
            flags: PERF_ATTR_FLAG_FREQ,
            ..attr
        };
        match call(
            Syscall::PerfEventOpen.raw(),
            a3(
                &zero_frequency as *const _ as u64,
                0,
                -1i32 as u64,
                -1i32 as u64,
            ),
        ) {
            Some(EINVAL) => {}
            _ => return Err("perf_event_open accepted zero frequency mode"),
        }

        // perf record opens this per-CPU dummy event to consume BPF lifecycle
        // sideband records. NARF has no BPF runtime, so its watermark-selected
        // record domain is truthfully empty and the fd remains readable as a
        // real zero-count software event.
        let empty_bpf_sideband = PerfEventAttr {
            flags: PERF_ATTR_FLAG_BPF_EVENT | PERF_ATTR_FLAG_WATERMARK,
            wakeup_events_or_watermark: 1,
            ..attr
        };
        let sideband_fd = match call(
            Syscall::PerfEventOpen.raw(),
            a3(
                &empty_bpf_sideband as *const _ as u64,
                -1i32 as u64,
                narf_lib::percpu::current_cpu() as u64,
                -1i32 as u64,
            ),
        ) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("perf_event_open rejected the empty BPF sideband event"),
        };
        let _ = call(Syscall::Close.raw(), a0(sideband_fd));

        // Test 6: Unknown flags -> expect EINVAL (-22)
        match call(
            Syscall::PerfEventOpen.raw(),
            SyscallArgs {
                arg0: &attr as *const _ as u64,
                arg1: 0,
                arg2: -1i32 as u64,
                arg3: -1i32 as u64,
                arg4: 1 << 30, // unknown flag
                ..SyscallArgs::default()
            },
        ) {
            Some(EINVAL) => {}
            _ => return Err("perf_event_open(unknown flags) did not return EINVAL"),
        }

        // A stack dump is of whole words and fits a record's 16-bit size.
        for sample_stack_user in [12, u32::from(u16::MAX), 1 << 16] {
            let bad_stack = PerfEventAttr {
                sample_period_or_freq: 1000,
                sample_type: 1 << 13,
                sample_stack_user,
                ..attr
            };
            match call(
                Syscall::PerfEventOpen.raw(),
                a3(&bad_stack as *const _ as u64, 0, -1i32 as u64, -1i32 as u64),
            ) {
                Some(EINVAL) => {}
                _ => return Err("perf_event_open took a stack size that Linux refuses"),
            }
        }

        // PERF_SAMPLE_WEIGHT and PERF_SAMPLE_WEIGHT_STRUCT are two views of
        // the same Linux ABI union and cannot be selected together.
        let conflicting_weight_attr = PerfEventAttr {
            sample_period_or_freq: 1000,
            sample_type: (1 << 14) | (1 << 24),
            ..attr
        };
        match call(
            Syscall::PerfEventOpen.raw(),
            a3(
                &conflicting_weight_attr as *const _ as u64,
                0,
                -1i32 as u64,
                -1i32 as u64,
            ),
        ) {
            Some(EINVAL) => {}
            _ => return Err("perf_event_open accepted conflicting weight sample fields"),
        }

        // PERF_FLAG_PID_CGROUP with cpu -1 is EINVAL before anything else
        // looks at `pid` (perf_event_open).
        match call(
            Syscall::PerfEventOpen.raw(),
            SyscallArgs {
                arg0: &attr as *const _ as u64,
                arg1: 0,
                arg2: -1i32 as u64,
                arg3: -1i32 as u64,
                arg4: 4,
                ..SyscallArgs::default()
            },
        ) {
            Some(EINVAL) => {}
            _ => return Err("perf_event_open(PID_CGROUP, cpu -1) did not return EINVAL"),
        }

        // Test 7: Size less than PERF_ATTR_SIZE_VER0 -> expect E2BIG (-7)
        let mut short_attr = attr;
        short_attr.size = 32; // invalid size
        match call(
            Syscall::PerfEventOpen.raw(),
            a3(
                &short_attr as *const _ as u64,
                0,
                -1i32 as u64,
                -1i32 as u64,
            ),
        ) {
            Some(-7) => {} // E2BIG
            _ => return Err("perf_event_open(size too small) did not return E2BIG"),
        }

        // Test 8: Size greater than 4096 -> expect E2BIG (-7)
        let mut huge_attr = attr;
        huge_attr.size = 8192; // invalid size
        match call(
            Syscall::PerfEventOpen.raw(),
            a3(&huge_attr as *const _ as u64, 0, -1i32 as u64, -1i32 as u64),
        ) {
            Some(-7) => {} // E2BIG
            _ => return Err("perf_event_open(size too large) did not return E2BIG"),
        }

        // Test 9: Reserved fields non-zero -> expect EINVAL (-22)
        let mut res_attr = attr;
        res_attr.__reserved_2 = 1;
        match call(
            Syscall::PerfEventOpen.raw(),
            a3(&res_attr as *const _ as u64, 0, -1i32 as u64, -1i32 as u64),
        ) {
            Some(EINVAL) => {}
            _ => return Err("perf_event_open(reserved_2 non-zero) did not return EINVAL"),
        }

        // Test 10: Successful creation & read
        let sw_attr = PerfEventAttr {
            type_: 1, // PERF_TYPE_SOFTWARE
            size: core::mem::size_of::<PerfEventAttr>() as u32,
            config: 9, // PERF_COUNT_SW_DUMMY
            ..PerfEventAttr::default()
        };

        let fd = match call(
            Syscall::PerfEventOpen.raw(),
            a3(&sw_attr as *const _ as u64, 0, -1i32 as u64, -1i32 as u64),
        ) {
            Some(f) if f >= 0 => f as u32,
            _ => return Err("perf_event_open(valid software event) failed to create fd"),
        };

        // Linux kernel/events/core.c::__perf_read returns -ENOSPC when count
        // is smaller than event->read_size.
        let mut small_buf = [0u8; 4];
        if call(
            Syscall::Read.raw(),
            a2(fd as u64, small_buf.as_mut_ptr() as u64, 4),
        ) != Some(-28)
        {
            return Err("read from perf fd with buffer < 8 bytes did not return -ENOSPC");
        }

        // Read into valid 8-byte buffer -> expect success (returns 8)
        let mut valid_buf = [0u8; 8];
        match call(
            Syscall::Read.raw(),
            a2(fd as u64, valid_buf.as_mut_ptr() as u64, 8),
        ) {
            Some(8) => {
                let val = u64::from_ne_bytes(valid_buf);
                if val != 0 {
                    return Err("PERF_COUNT_SW_DUMMY did not return its specified zero count");
                }
            }
            _ => return Err("read from perf fd into valid 8-byte buffer did not return 8"),
        }

        // Test 11: Close the FD
        match call(Syscall::Close.raw(), a0(fd as u64)) {
            Some(0) => {}
            _ => return Err("close of perf event fd failed"),
        }

        // Test 12: Cloexec flag
        let fd_cloexec = match call(
            Syscall::PerfEventOpen.raw(),
            SyscallArgs {
                arg0: &sw_attr as *const _ as u64,
                arg1: 0,
                arg2: -1i32 as u64,
                arg3: -1i32 as u64,
                arg4: 8, // PERF_FLAG_FD_CLOEXEC
                ..SyscallArgs::default()
            },
        ) {
            Some(f) if f >= 0 => f as u32,
            _ => return Err("perf_event_open with CLOEXEC flag failed to create fd"),
        };

        let is_cloexec = crate::fd::with_table(FAKE_TASK, |t| {
            t.get(fd_cloexec)
                .map(|entry| (entry.flags & crate::fd::FD_CLOEXEC) != 0)
        })
        .flatten()
        .unwrap_or(false);

        if !is_cloexec {
            return Err("fd created with PERF_FLAG_FD_CLOEXEC did not have FD_CLOEXEC flag set");
        }

        let _ = call(Syscall::Close.raw(), a0(fd_cloexec as u64));

        // Test 13: perf-stat read format and the counting-control ioctls.
        let stat_attr = PerfEventAttr {
            type_: 1,
            size: core::mem::size_of::<PerfEventAttr>() as u32,
            config: 9, // PERF_COUNT_SW_DUMMY
            read_format: PERF_FORMAT_TOTAL_TIME_ENABLED
                | PERF_FORMAT_TOTAL_TIME_RUNNING
                | PERF_FORMAT_ID,
            flags: 1, // disabled
            ..PerfEventAttr::default()
        };
        let stat_fd = match call(
            Syscall::PerfEventOpen.raw(),
            a3(&stat_attr as *const _ as u64, 0, -1i32 as u64, -1i32 as u64),
        ) {
            Some(f) if f >= 0 => f as u32,
            _ => return Err("perf_event_open(stat-format event) failed"),
        };

        let mut id = 0u64;
        match call(
            Syscall::Ioctl.raw(),
            a2(stat_fd as u64, PERF_EVENT_IOC_ID, &mut id as *mut _ as u64),
        ) {
            Some(0) if id != 0 => {}
            _ => return Err("PERF_EVENT_IOC_ID did not return a stable non-zero id"),
        }
        if call(
            Syscall::Ioctl.raw(),
            a2(stat_fd as u64, PERF_EVENT_IOC_RESET, 0),
        ) != Some(0)
            || call(
                Syscall::Ioctl.raw(),
                a2(stat_fd as u64, PERF_EVENT_IOC_ENABLE, 0),
            ) != Some(0)
        {
            return Err("perf reset/enable ioctl failed");
        }

        let mut stat_read = [0u64; 4];
        match call(
            Syscall::Read.raw(),
            a2(
                stat_fd as u64,
                stat_read.as_mut_ptr() as u64,
                core::mem::size_of_val(&stat_read) as u64,
            ),
        ) {
            Some(32) => {}
            _ => return Err("perf stat-format read did not return four u64 words"),
        }
        if stat_read[1] == 0
            || stat_read[2] == 0
            || stat_read[2] > stat_read[1]
            || stat_read[3] != id
        {
            return Err("perf stat-format time/id fields are invalid");
        }
        if call(
            Syscall::Ioctl.raw(),
            a2(stat_fd as u64, PERF_EVENT_IOC_DISABLE, 0),
        ) != Some(0)
        {
            return Err("PERF_EVENT_IOC_DISABLE failed");
        }
        let mut stopped_a = [0u64; 4];
        let mut stopped_b = [0u64; 4];
        let _ = call(
            Syscall::Read.raw(),
            a2(
                stat_fd as u64,
                stopped_a.as_mut_ptr() as u64,
                core::mem::size_of_val(&stopped_a) as u64,
            ),
        );
        let _ = call(
            Syscall::Read.raw(),
            a2(
                stat_fd as u64,
                stopped_b.as_mut_ptr() as u64,
                core::mem::size_of_val(&stopped_b) as u64,
            ),
        );
        if stopped_a != stopped_b {
            return Err("disabled perf event continued accumulating");
        }
        let _ = call(Syscall::Close.raw(), a0(stat_fd as u64));

        // Test 14: enable_on_exec remains stopped until the target commits exec.
        let exec_attr = PerfEventAttr {
            flags: 1 | (1 << 12), // disabled | enable_on_exec
            ..stat_attr
        };
        let exec_fd = match call(
            Syscall::PerfEventOpen.raw(),
            a3(&exec_attr as *const _ as u64, 0, -1i32 as u64, -1i32 as u64),
        ) {
            Some(f) if f >= 0 => f as u32,
            _ => return Err("perf_event_open(enable_on_exec) failed"),
        };
        let mut exec_before = [u64::MAX; 4];
        let _ = call(
            Syscall::Read.raw(),
            a2(
                exec_fd as u64,
                exec_before.as_mut_ptr() as u64,
                core::mem::size_of_val(&exec_before) as u64,
            ),
        );
        if exec_before[0] != 0 || exec_before[1] != 0 {
            return Err("enable_on_exec event started before exec");
        }
        crate::perf_event::on_exec(crate::handlers::current_task_id(), &[], &[], "/test");
        let mut exec_after = [0u64; 4];
        let _ = call(
            Syscall::Read.raw(),
            a2(
                exec_fd as u64,
                exec_after.as_mut_ptr() as u64,
                core::mem::size_of_val(&exec_after) as u64,
            ),
        );
        if exec_after[1] == 0 {
            return Err("enable_on_exec event did not start at exec commit");
        }
        let task = crate::handlers::current_task_id();
        crate::perf_event::on_process_exit(
            crate::handlers::task_to_pid_raw(task).unwrap_or(task),
            task,
        );
        let mut exit_stopped_a = [0u64; 4];
        let mut exit_stopped_b = [0u64; 4];
        let _ = call(
            Syscall::Read.raw(),
            a2(
                exec_fd as u64,
                exit_stopped_a.as_mut_ptr() as u64,
                core::mem::size_of_val(&exit_stopped_a) as u64,
            ),
        );
        let _ = call(
            Syscall::Read.raw(),
            a2(
                exec_fd as u64,
                exit_stopped_b.as_mut_ptr() as u64,
                core::mem::size_of_val(&exit_stopped_b) as u64,
            ),
        );
        if exit_stopped_a != exit_stopped_b {
            return Err("perf event continued after target process exit");
        }
        let _ = call(Syscall::Close.raw(), a0(exec_fd as u64));

        // Test 15: linked group wire shape and group-wide lifecycle ioctls.
        let group_attr = PerfEventAttr {
            read_format: PERF_FORMAT_GROUP
                | PERF_FORMAT_TOTAL_TIME_ENABLED
                | PERF_FORMAT_TOTAL_TIME_RUNNING
                | PERF_FORMAT_ID,
            ..stat_attr
        };
        let group_read_fd = match call(
            Syscall::PerfEventOpen.raw(),
            a3(
                &group_attr as *const _ as u64,
                0,
                -1i32 as u64,
                -1i32 as u64,
            ),
        ) {
            Some(f) if f >= 0 => f as u32,
            _ => return Err("perf_event_open(group-format event) failed"),
        };
        match call(
            Syscall::PerfEventOpen.raw(),
            a3(&group_attr as *const _ as u64, 0, 0, group_read_fd as u64),
        ) {
            Some(EINVAL) => {}
            _ => return Err("perf group accepted mismatched CPU target"),
        }
        let group_member_fd = match call(
            Syscall::PerfEventOpen.raw(),
            a3(
                &group_attr as *const _ as u64,
                0,
                -1i32 as u64,
                group_read_fd as u64,
            ),
        ) {
            Some(f) if f >= 0 => f as u32,
            _ => return Err("perf_event_open(group member) failed"),
        };
        if call(
            Syscall::Ioctl.raw(),
            a2(group_read_fd as u64, PERF_EVENT_IOC_RESET, 1),
        ) != Some(0)
            || call(
                Syscall::Ioctl.raw(),
                a2(group_read_fd as u64, PERF_EVENT_IOC_ENABLE, 1),
            ) != Some(0)
        {
            return Err("group-wide RESET/ENABLE failed");
        }
        let mut group_read = [0u64; 7];
        match call(
            Syscall::Read.raw(),
            a2(
                group_read_fd as u64,
                group_read.as_mut_ptr() as u64,
                core::mem::size_of_val(&group_read) as u64,
            ),
        ) {
            Some(56)
                if group_read[0] == 2
                    && group_read[4] != 0
                    && group_read[6] != 0
                    && group_read[4] != group_read[6] => {}
            _ => return Err("PERF_FORMAT_GROUP read layout is invalid"),
        }
        if call(
            Syscall::Ioctl.raw(),
            a2(group_read_fd as u64, PERF_EVENT_IOC_DISABLE, 1),
        ) != Some(0)
        {
            return Err("group-wide DISABLE failed");
        }
        let _ = call(Syscall::Close.raw(), a0(group_member_fd as u64));
        let _ = call(Syscall::Close.raw(), a0(group_read_fd as u64));

        // Test 16: unknown read-format bits are rejected at open.
        let bad_format_attr = PerfEventAttr {
            read_format: 1 << 63,
            ..sw_attr
        };
        match call(
            Syscall::PerfEventOpen.raw(),
            a3(
                &bad_format_attr as *const _ as u64,
                0,
                -1i32 as u64,
                -1i32 as u64,
            ),
        ) {
            Some(EINVAL) => {}
            _ => return Err("perf_event_open accepted unknown read_format bits"),
        }

        // Test 17: counting fds expose Linux's metadata page and a
        // power-of-two data area. The same open-file description owns one
        // stable set of frames for the mapping's lifetime.
        let mmap_fd = match call(
            Syscall::PerfEventOpen.raw(),
            a3(&stat_attr as *const _ as u64, 0, -1i32 as u64, -1i32 as u64),
        ) {
            Some(f) if f >= 0 => f as u32,
            _ => return Err("perf_event_open(mmap event) failed"),
        };
        let mmap_ops =
            crate::fd::with_table(FAKE_TASK, |t| t.get(mmap_fd).map(|entry| entry.ops.clone()))
                .flatten()
                .ok_or("perf mmap fd was absent from the fd table")?;
        let ring = mmap_ops
            .mmap_backing(0, 3 * 4096)
            .map_err(|_| "valid perf mmap layout was rejected")?;
        let frames = ring.frames.clone();
        if frames.len() != 3 {
            return Err("perf mmap returned the wrong number of frames");
        }
        // SAFETY: `ring`, the mapping's owner, keeps these identity-mapped
        // physical frames live until it is dropped. Linux's u64 metadata fields are
        // naturally aligned within the first page.
        let read_meta = |offset: usize| unsafe {
            core::ptr::read_volatile(
                narf_memory::PhysAddr::new(frames[0] + offset as u64).kernel_ptr::<u64>(),
            )
        };
        if read_meta(1040) != 4096 || read_meta(1048) != 8192 {
            return Err("perf mmap data_offset/data_size metadata is invalid");
        }
        if read_meta(1024) != 0 || read_meta(1032) != 0 {
            return Err("new perf mmap ring did not start empty");
        }
        let repeated = mmap_ops
            .mmap_backing(0, 3 * 4096)
            .map_err(|_| "repeated perf mmap was rejected")?;
        if repeated.frames != frames {
            return Err("repeated perf mmap returned different backing frames");
        }
        if mmap_ops.mmap_backing(0, 4 * 4096).is_ok()
            || mmap_ops.mmap_backing(4096, 3 * 4096).is_ok()
        {
            return Err("perf mmap accepted an invalid layout or offset");
        }
        let _ = call(Syscall::Close.raw(), a0(mmap_fd as u64));

        // Test 18: a due sample becomes a Linux PERF_RECORD_SAMPLE in the
        // mmap data ring and makes the fd POLLIN-readable. `perf_mmap`
        // refuses the ring of a per-task event its children inherit, so the
        // inherited event is bound to this CPU, as perf record binds one per
        // CPU.
        let sample_attr = PerfEventAttr {
            type_: 1, // PERF_TYPE_SOFTWARE
            size: core::mem::size_of::<PerfEventAttr>() as u32,
            config: 9, // PERF_COUNT_SW_DUMMY
            sample_period_or_freq: 0,
            sample_type: (1 << 0) // IP
                | (1 << 1) // TID
                | (1 << 2) // TIME
                | (1 << 3) // ADDR (not available for cycles/dummy)
                | (1 << 4) // READ
                | (1 << 5) // CALLCHAIN (context marker and leaf IP)
                | (1 << 6) // ID
                | (1 << 7) // CPU
                | (1 << 8) // PERIOD
                | (1 << 23), // CODE_PAGE_SIZE (unmapped test IP => unavailable)
            read_format: PERF_FORMAT_LOST,
            flags: 1 | PERF_ATTR_FLAG_INHERIT | PERF_ATTR_FLAG_WATERMARK | (1 << 18), // disabled + inherit + byte watermark + sample_id_all
            wakeup_events_or_watermark: 104,
            ..PerfEventAttr::default()
        };
        let per_task_fd = match call(
            Syscall::PerfEventOpen.raw(),
            a3(
                &sample_attr as *const _ as u64,
                0,
                -1i32 as u64,
                -1i32 as u64,
            ),
        ) {
            Some(f) if f >= 0 => f as u32,
            _ => return Err("perf_event_open(inherited per-task event) failed"),
        };
        let per_task_ops = crate::fd::with_table(FAKE_TASK, |t| {
            t.get(per_task_fd).map(|entry| entry.ops.clone())
        })
        .flatten()
        .ok_or("inherited per-task fd was absent from the fd table")?;
        if !matches!(
            per_task_ops.mmap_backing(0, 3 * 4096),
            Err(narf_filesystem::FsError::InvalidData)
        ) {
            return Err("an inherited per-task event's ring was not EINVAL");
        }
        drop(per_task_ops);
        let _ = call(Syscall::Close.raw(), a0(per_task_fd as u64));
        let sample_cpu = narf_lib::percpu::current_cpu() as u64;
        let sample_fd = match call(
            Syscall::PerfEventOpen.raw(),
            a3(&sample_attr as *const _ as u64, 0, sample_cpu, -1i32 as u64),
        ) {
            Some(f) if f >= 0 => f as u32,
            _ => return Err("perf_event_open(sample event) failed"),
        };
        let sample_ops = crate::fd::with_table(FAKE_TASK, |t| {
            t.get(sample_fd).map(|entry| entry.ops.clone())
        })
        .flatten()
        .ok_or("perf sample fd was absent from the fd table")?;
        let sample_ring = sample_ops
            .mmap_backing(0, 3 * 4096)
            .map_err(|_| "perf sample mmap failed")?;
        let sample_frames = sample_ring.frames.clone();
        if call(
            Syscall::Ioctl.raw(),
            a2(sample_fd as u64, PERF_EVENT_IOC_ENABLE, 0),
        ) != Some(0)
        {
            return Err("enabling sampled perf event failed");
        }
        let sample_parent = FAKE_TASK;
        if !crate::perf_event::event_tracks_task_for_test(sample_fd, sample_parent) {
            return Err("perf event did not retain its opening task");
        }
        let sample_pid = crate::handlers::task_to_pid_raw(sample_parent).unwrap_or(sample_parent);
        crate::perf_event::on_fork(sample_pid, 77, sample_parent, 88);
        if !crate::perf_event::event_tracks_task_for_test(sample_fd, 88) {
            return Err("perf inherit did not attach the child task");
        }
        if call(
            Syscall::Ioctl.raw(),
            a2(sample_fd as u64, PERF_EVENT_IOC_PAUSE_OUTPUT, 1),
        ) != Some(0)
        {
            return Err("pausing perf output failed");
        }
        crate::perf_event::sample_from_irq_for_test(88, 0xDEAD_BEEF);
        // SAFETY: sample_ops owns the metadata frame.
        if unsafe {
            core::ptr::read_volatile(
                narf_memory::PhysAddr::new(sample_frames[0] + 1024).kernel_ptr::<u64>(),
            )
        } != 0
        {
            return Err("paused perf output still committed a record");
        }
        if call(
            Syscall::Ioctl.raw(),
            a2(sample_fd as u64, PERF_EVENT_IOC_PAUSE_OUTPUT, 0),
        ) != Some(0)
        {
            return Err("resuming perf output failed");
        }
        crate::perf_event::sample_from_irq_for_test(88, 0x1234_5678);
        // SAFETY: sample_ops owns all three identity-mapped frames here.
        let data_head = unsafe {
            core::ptr::read_volatile(
                narf_memory::PhysAddr::new(sample_frames[0] + 1024).kernel_ptr::<u64>(),
            )
        };
        if data_head == 0 {
            return Err("inherited perf event did not sample its child task");
        }
        // The sample lost while paused is reported first: a 56-byte
        // PERF_RECORD_LOST (with its sample_id_all trailer), then the
        // 112-byte sample.
        if data_head != 56 + 112 {
            return Err("perf LOST and sample records have the wrong wire size");
        }
        // SAFETY: both records start at the beginning of data page 0.
        let records = unsafe {
            core::slice::from_raw_parts(
                narf_memory::PhysAddr::new(sample_frames[1]).kernel_ptr::<u8>(),
                data_head as usize,
            )
        };
        let (lost, record) = records.split_at(56);
        if u32::from_ne_bytes(lost[0..4].try_into().unwrap()) != 2 // PERF_RECORD_LOST
            || u16::from_ne_bytes(lost[6..8].try_into().unwrap()) != 56
            || lost[8..16] != record[40..48] // its id is the sample's ID
            || u64::from_ne_bytes(lost[16..24].try_into().unwrap()) != 1
        {
            return Err("a sample lost to a paused ring was not reported as Linux does");
        }
        // The callchain is PERF_CONTEXT_KERNEL and the address; CODE_PAGE_SIZE
        // follows it.
        if u32::from_ne_bytes(record[0..4].try_into().unwrap()) != 9
            || u16::from_ne_bytes(record[6..8].try_into().unwrap()) != 112
            || u64::from_ne_bytes(record[8..16].try_into().unwrap()) != 0x1234_5678
            || u64::from_ne_bytes(record[32..40].try_into().unwrap()) != 0 // ADDR
            || u64::from_ne_bytes(record[40..48].try_into().unwrap()) == 0 // ID
            || u64::from_ne_bytes(record[48..56].try_into().unwrap())
                != narf_lib::percpu::current_cpu() as u64 // CPU + reserved
            || u64::from_ne_bytes(record[56..64].try_into().unwrap()) != 0 // PERIOD
            || u64::from_ne_bytes(record[64..72].try_into().unwrap()) != 0 // READ value
            || u64::from_ne_bytes(record[72..80].try_into().unwrap()) != 1 // READ lost
            || u64::from_ne_bytes(record[80..88].try_into().unwrap()) != 2 // CALLCHAIN nr
            || u64::from_ne_bytes(record[88..96].try_into().unwrap()) != -128i64 as u64
            || u64::from_ne_bytes(record[96..104].try_into().unwrap()) != 0x1234_5678
            || u64::from_ne_bytes(record[104..112].try_into().unwrap()) != 0
        {
            return Err("PERF_RECORD_SAMPLE wire layout is invalid");
        }
        if sample_ops.poll_readiness() & narf_filesystem::POLL_IN == 0
            || !sample_ops.readiness_notifies()
        {
            return Err("sampled perf fd did not become POLLIN-readable");
        }
        let redirect_fd = match call(
            Syscall::PerfEventOpen.raw(),
            a3(&sample_attr as *const _ as u64, 0, sample_cpu, -1i32 as u64),
        ) {
            Some(f) if f >= 0 => f as u32,
            _ => return Err("perf_event_open(redirect event) failed"),
        };
        if call(
            Syscall::Ioctl.raw(),
            a2(
                redirect_fd as u64,
                PERF_EVENT_IOC_SET_OUTPUT,
                sample_fd as u64,
            ),
        ) != Some(0)
            || call(
                Syscall::Ioctl.raw(),
                a2(redirect_fd as u64, PERF_EVENT_IOC_ENABLE, 0),
            ) != Some(0)
        {
            return Err("redirecting perf output failed");
        }
        crate::perf_event::sample_from_irq_for_test(sample_parent, 0x8765_4321);
        // Both the target event and redirected event commit a 112-byte sample
        // to the target ring; the redirected event has no mmap of its own.
        // SAFETY: sample_ops owns the mapped metadata frame.
        let redirected_head = unsafe {
            core::ptr::read_volatile(
                narf_memory::PhysAddr::new(sample_frames[0] + 1024).kernel_ptr::<u64>(),
            )
        };
        if redirected_head != data_head + 224 {
            return Err("PERF_EVENT_IOC_SET_OUTPUT did not share the target ring");
        }
        if call(
            Syscall::Ioctl.raw(),
            a2(redirect_fd as u64, PERF_EVENT_IOC_SET_OUTPUT, u64::MAX),
        ) != Some(0)
        {
            return Err("detaching redirected perf output failed");
        }
        let _ = call(Syscall::Close.raw(), a0(redirect_fd as u64));
        for _ in 0..200 {
            crate::perf_event::sample_from_irq_for_test(88, 0x1234_5678);
        }
        let mut lost_read = [0u8; 16];
        if call(
            Syscall::Read.raw(),
            a2(
                sample_fd as u64,
                lost_read.as_mut_ptr() as u64,
                lost_read.len() as u64,
            ),
        ) != Some(16)
            || u64::from_ne_bytes(lost_read[8..16].try_into().unwrap()) == 0
        {
            return Err("PERF_FORMAT_LOST did not report ring drops");
        }
        // Free the ring and trigger one more sample. The pending loss must be
        // emitted first with the sample_id_all trailer perf uses to resolve
        // the owning event.
        // SAFETY: sample_ops owns the metadata and two data frames.
        let full_head = unsafe {
            core::ptr::read_volatile(
                narf_memory::PhysAddr::new(sample_frames[0] + 1024).kernel_ptr::<u64>(),
            )
        };
        // SAFETY: userspace owns data_tail in perf_event_mmap_page.
        unsafe {
            core::ptr::write_volatile(
                narf_memory::PhysAddr::new(sample_frames[0] + 1032).kernel_mut_ptr::<u64>(),
                full_head,
            );
        }
        crate::perf_event::sample_from_irq_for_test(88, 0xCAFE_BABE);
        // SAFETY: sample_ops owns the metadata frame.
        let recovered_head = unsafe {
            core::ptr::read_volatile(
                narf_memory::PhysAddr::new(sample_frames[0] + 1024).kernel_ptr::<u64>(),
            )
        };
        if recovered_head != full_head + 168 {
            return Err("PERF_RECORD_LOST and following sample have wrong combined size");
        }
        let ring_byte = |absolute: u64| {
            let ring_offset = absolute as usize & (2 * 4096 - 1);
            // SAFETY: the selected byte is inside one of the two data frames.
            unsafe {
                *narf_memory::PhysAddr::new(
                    sample_frames[1 + ring_offset / 4096] + (ring_offset % 4096) as u64,
                )
                .kernel_ptr::<u8>()
            }
        };
        let ring_u32 = |absolute: u64| {
            u32::from_ne_bytes(core::array::from_fn(|i| ring_byte(absolute + i as u64)))
        };
        let ring_u16 = |absolute: u64| {
            u16::from_ne_bytes(core::array::from_fn(|i| ring_byte(absolute + i as u64)))
        };
        let ring_u64 = |absolute: u64| {
            u64::from_ne_bytes(core::array::from_fn(|i| ring_byte(absolute + i as u64)))
        };
        let child_pid = crate::handlers::task_to_pid_raw(88).unwrap_or(88) as u32;
        if ring_u32(full_head) != 2
            || ring_u16(full_head + 6) != 56
            || ring_u64(full_head + 8) == 0
            || ring_u64(full_head + 8) != ring_u64(full_head + 40)
            || ring_u32(full_head + 24) != child_pid
            || ring_u32(full_head + 28) != 88
        {
            return Err("PERF_RECORD_LOST sample_id_all wire encoding is invalid");
        }
        crate::perf_event::on_thread_exit(77, 88);
        let _ = call(Syscall::Close.raw(), a0(sample_fd as u64));

        // Test 19: real lifecycle callbacks encode COMM/FORK/EXIT records,
        // including the requested sample_id_all identity trailer.
        let metadata_attr = PerfEventAttr {
            type_: 1,
            size: core::mem::size_of::<PerfEventAttr>() as u32,
            config: 9, // PERF_COUNT_SW_DUMMY
            sample_type: (1 << 1) // TID
                | (1 << 2) // TIME
                | (1 << 6) // ID
                | (1 << 7) // CPU
                | (1 << 16), // IDENTIFIER
            flags: (1 << 9) // comm
                | (1 << 13) // task
                | (1 << 18) // sample_id_all
                | (1 << 17) // mmap_data
                | (1 << 23), // mmap2 (also covers executable mappings)
            ..PerfEventAttr::default()
        };
        let metadata_fd = match call(
            Syscall::PerfEventOpen.raw(),
            a3(
                &metadata_attr as *const _ as u64,
                0,
                -1i32 as u64,
                -1i32 as u64,
            ),
        ) {
            Some(f) if f >= 0 => f as u32,
            _ => return Err("perf_event_open(metadata event) failed"),
        };
        let metadata_ops = crate::fd::with_table(FAKE_TASK, |t| {
            t.get(metadata_fd).map(|entry| entry.ops.clone())
        })
        .flatten()
        .ok_or("perf metadata fd was absent from the fd table")?;
        let metadata_ring = metadata_ops
            .mmap_backing(0, 3 * 4096)
            .map_err(|_| "perf metadata mmap failed")?;
        let metadata_frames = metadata_ring.frames.clone();
        let task = crate::handlers::current_task_id();
        let pid = crate::handlers::task_to_pid_raw(task).unwrap_or(task);
        crate::perf_event::on_mmap(task, -1, 0x4000_0000, 0x2000, 0, 5, 0x22);
        crate::perf_event::on_mmap(task, -1, 0x5000_0000, 0x3000, 0, 3, 0x21);
        crate::perf_event::on_comm(task, "worker");
        crate::perf_event::on_fork(pid, 77, task, 88);
        // Every thread's exit is one record; the process's exit adds none.
        crate::perf_event::on_thread_exit(pid, task);
        crate::perf_event::on_process_exit(pid, task);
        // SAFETY: metadata_ring, the mapping owner, keeps these
        // identity-mapped frames live.
        let metadata_head = unsafe {
            core::ptr::read_volatile(
                narf_memory::PhysAddr::new(metadata_frames[0] + 1024).kernel_ptr::<u64>(),
            )
        };
        if metadata_head != 448 {
            return Err("perf metadata records have the wrong combined wire size");
        }
        // SAFETY: all three records fit contiguously in the first data page.
        let records = unsafe {
            core::slice::from_raw_parts(
                narf_memory::PhysAddr::new(metadata_frames[1]).kernel_ptr::<u8>(),
                metadata_head as usize,
            )
        };
        let header = |offset: usize| {
            (
                u32::from_ne_bytes(records[offset..offset + 4].try_into().unwrap()),
                u16::from_ne_bytes(records[offset + 6..offset + 8].try_into().unwrap()),
            )
        };
        if header(0) != (10, 120)
            || header(120) != (10, 120)
            || header(240) != (3, 64)
            || header(304) != (7, 72)
            || header(376) != (4, 72)
        {
            return Err("perf MMAP2/COMM/FORK/EXIT wire headers are invalid");
        }
        if u64::from_ne_bytes(records[16..24].try_into().unwrap()) != 0x4000_0000
            || u32::from_ne_bytes(records[64..68].try_into().unwrap()) != 5
            || u32::from_ne_bytes(records[68..72].try_into().unwrap()) != 2
            || &records[72..79] != b"//anon\0"
            || u16::from_ne_bytes(records[124..126].try_into().unwrap()) != (1 << 13)
            || u32::from_ne_bytes(records[184..188].try_into().unwrap()) != 3
            || u32::from_ne_bytes(records[188..192].try_into().unwrap()) != 1
            || &records[256..263] != b"worker\0"
            || u32::from_ne_bytes(records[312..316].try_into().unwrap()) != 77
            || u32::from_ne_bytes(records[320..324].try_into().unwrap()) != 88
        {
            return Err("perf metadata record payloads are invalid");
        }
        let _ = call(Syscall::Close.raw(), a0(metadata_fd as u64));

        // Test 20: task-scoped hardware events own a real current-CPU PMU
        // context and report retired work instead of counting peer tasks.
        {
            #[cfg(target_arch = "x86_64")]
            let pmu_available = narf_arch::x86_64::pmu::detect().is_some();
            #[cfg(target_arch = "aarch64")]
            let pmu_available = narf_arch::aarch64::pmu::available();
            if !pmu_available {
                return Ok(());
            }
            let hardware_attr = PerfEventAttr {
                type_: 0, // PERF_TYPE_HARDWARE
                size: core::mem::size_of::<PerfEventAttr>() as u32,
                config: 0, // PERF_COUNT_HW_CPU_CYCLES
                ..PerfEventAttr::default()
            };
            let hardware_fd = match call(
                Syscall::PerfEventOpen.raw(),
                a3(
                    &hardware_attr as *const _ as u64,
                    0,
                    -1i32 as u64,
                    -1i32 as u64,
                ),
            ) {
                Some(fd) if fd >= 0 => fd as u32,
                _ => return Err("task-scoped hardware event was not admitted"),
            };
            for _ in 0..10_000 {
                core::hint::black_box(());
            }
            let mut count = [0u8; 8];
            if call(
                Syscall::Read.raw(),
                a2(hardware_fd as u64, count.as_mut_ptr() as u64, 8),
            ) != Some(8)
                || u64::from_ne_bytes(count) == 0
            {
                return Err("task-scoped hardware counter did not report real execution");
            }
            let _ = call(Syscall::Close.raw(), a0(hardware_fd as u64));

            #[cfg(target_arch = "x86_64")]
            let initial_period = 1000;
            #[cfg(target_arch = "aarch64")]
            let initial_period = 100_000;
            let sampling_hardware_attr = PerfEventAttr {
                sample_period_or_freq: initial_period,
                sample_type: 1, // PERF_SAMPLE_IP
                flags: 1,       // disabled
                ..hardware_attr
            };
            let period_fd = match call(
                Syscall::PerfEventOpen.raw(),
                a3(
                    &sampling_hardware_attr as *const _ as u64,
                    0,
                    -1i32 as u64,
                    -1i32 as u64,
                ),
            ) {
                Some(fd) if fd >= 0 => fd as u32,
                _ => return Err("disabled hardware sampling event was not admitted"),
            };
            // Too long to end while the test runs: the overflows below are its
            // own.
            let new_period = 1u64 << 40;
            if call(
                Syscall::Ioctl.raw(),
                a2(
                    period_fd as u64,
                    PERF_EVENT_IOC_PERIOD,
                    &new_period as *const u64 as u64,
                ),
            ) != Some(0)
            {
                return Err("PERF_EVENT_IOC_PERIOD rejected an exact disabled update");
            }
            let set_period = |period: u64| {
                call(
                    Syscall::Ioctl.raw(),
                    a2(
                        period_fd as u64,
                        PERF_EVENT_IOC_PERIOD,
                        &period as *const u64 as u64,
                    ),
                )
            };
            if set_period(0) != Some(EINVAL) || set_period(1 << 63) != Some(EINVAL) {
                return Err("PERF_EVENT_IOC_PERIOD accepted a period that is none");
            }

            if call(
                Syscall::Ioctl.raw(),
                a2(period_fd as u64, PERF_EVENT_IOC_REFRESH, 2),
            ) != Some(0)
                || crate::perf_event::event_refresh_state_for_test(period_fd)
                    != Some((true, 2, false))
            {
                return Err("PERF_EVENT_IOC_REFRESH did not arm two overflows");
            }
            if set_period(1 << 41) != Some(0)
                || crate::perf_event::event_refresh_state_for_test(period_fd)
                    != Some((true, 2, false))
            {
                return Err("PERF_EVENT_IOC_PERIOD failed on a running event");
            }
            let task = crate::handlers::current_task_id();
            crate::perf_event::sample_from_irq_for_test(task, 0x1111);
            if crate::perf_event::event_refresh_state_for_test(period_fd) != Some((true, 1, false))
            {
                return Err("first refreshed overflow did not consume one credit");
            }
            crate::perf_event::sample_from_irq_for_test(task, 0x2222);
            if crate::perf_event::event_refresh_state_for_test(period_fd) != Some((false, 0, true))
            {
                return Err("last refreshed overflow did not stop with HUP");
            }
            let _ = call(Syscall::Close.raw(), a0(period_fd as u64));

            let inherited_sampling_attr = PerfEventAttr {
                flags: 1 | PERF_ATTR_FLAG_INHERIT,
                ..sampling_hardware_attr
            };
            let inherited_fd = match call(
                Syscall::PerfEventOpen.raw(),
                a3(
                    &inherited_sampling_attr as *const _ as u64,
                    0,
                    -1i32 as u64,
                    -1i32 as u64,
                ),
            ) {
                Some(fd) if fd >= 0 => fd as u32,
                _ => return Err("inherited sampling event was not admitted"),
            };
            if call(
                Syscall::Ioctl.raw(),
                a2(inherited_fd as u64, PERF_EVENT_IOC_REFRESH, 1),
            ) != Some(EINVAL)
            {
                return Err("PERF_EVENT_IOC_REFRESH accepted an inherited event");
            }
            let _ = call(Syscall::Close.raw(), a0(inherited_fd as u64));
        }

        let trace_attr = PerfEventAttr {
            type_: 2, // PERF_TYPE_TRACEPOINT
            size: core::mem::size_of::<PerfEventAttr>() as u32,
            config: 0x5a17,
            sample_period_or_freq: 1,
            sample_type: 1 << 10, // PERF_SAMPLE_RAW
            flags: 1,             // disabled
            ..PerfEventAttr::default()
        };
        let trace_fd = match call(
            Syscall::PerfEventOpen.raw(),
            a3(
                &trace_attr as *const _ as u64,
                0,
                -1i32 as u64,
                -1i32 as u64,
            ),
        ) {
            Some(fd) if fd >= 0 => fd as u32,
            _ => return Err("tracepoint perf event was not admitted"),
        };
        let trace_ops = crate::fd::with_table(FAKE_TASK, |table| {
            table.get(trace_fd).map(|entry| entry.ops.clone())
        })
        .flatten()
        .ok_or("tracepoint fd missing")?;
        let trace_ring = trace_ops
            .mmap_backing(0, 3 * 4096)
            .map_err(|_| "tracepoint mmap failed")?;
        let trace_frames = trace_ring.frames.clone();
        if call(
            Syscall::Ioctl.raw(),
            a2(trace_fd as u64, PERF_EVENT_IOC_ENABLE, 0),
        ) != Some(0)
        {
            return Err("tracepoint enable failed");
        }
        narf_tracing::emit_event(0x5a17, &[0xaa, 0xbb, 0xcc]);
        #[cfg(feature = "kernel-test")]
        if !crate::perf_event::sample_drain_pending_for_test() {
            return Err("tracepoint did not schedule its deferred consumer");
        }
        crate::perf_event::drain_irq_samples();
        // SAFETY: trace_ops owns the metadata and data frames.
        let trace_head = unsafe {
            core::ptr::read_volatile(
                narf_memory::PhysAddr::new(trace_frames[0] + 1024).kernel_ptr::<u64>(),
            )
        };
        if trace_head != 16 {
            return Err("tracepoint did not emit one aligned PERF_RECORD_SAMPLE");
        }
        // SAFETY: the committed record occupies the first data-ring bytes.
        let trace_record = unsafe {
            core::slice::from_raw_parts(
                narf_memory::PhysAddr::new(trace_frames[1]).kernel_ptr::<u8>(),
                trace_head as usize,
            )
        };
        if u32::from_ne_bytes(trace_record[0..4].try_into().unwrap()) != 9
            || u32::from_ne_bytes(trace_record[8..12].try_into().unwrap()) != 3
            || trace_record[12..15] != [0xaa, 0xbb, 0xcc]
        {
            return Err("tracepoint PERF_SAMPLE_RAW payload was malformed");
        }
        narf_tracing::fire(0x5a17, narf_tracing::ProbeArgs::two(0x11, 0x22));
        crate::perf_event::drain_irq_samples();
        // SAFETY: trace_ops retains the metadata frame.
        let probe_head = unsafe {
            core::ptr::read_volatile(
                narf_memory::PhysAddr::new(trace_frames[0] + 1024).kernel_ptr::<u64>(),
            )
        };
        if probe_head != 64 {
            return Err("dynamic probe did not emit a perf raw sample");
        }
        // SAFETY: the second record starts immediately after the 16-byte event.
        let probe_record = unsafe {
            core::slice::from_raw_parts(
                narf_memory::PhysAddr::new(trace_frames[1] + 16).kernel_ptr::<u8>(),
                48,
            )
        };
        if u32::from_ne_bytes(probe_record[8..12].try_into().unwrap()) != 32
            || u64::from_ne_bytes(probe_record[12..20].try_into().unwrap()) != 0x11
            || u64::from_ne_bytes(probe_record[20..28].try_into().unwrap()) != 0x22
        {
            return Err("dynamic probe argument payload was malformed");
        }
        let _ = call(Syscall::Close.raw(), a0(trace_fd as u64));

        let sigtrap_attr = PerfEventAttr {
            type_: 2, // PERF_TYPE_TRACEPOINT (architecture-neutral sampling)
            config: 0x5a18,
            sample_period_or_freq: 1,
            sample_type: 1,               // PERF_SAMPLE_IP
            flags: (1 << 36) | (1 << 37), // remove_on_exec | sigtrap
            sig_data: 0xfeed_cafe,
            ..attr
        };
        let sigtrap_fd = match call(
            Syscall::PerfEventOpen.raw(),
            a3(
                &sigtrap_attr as *const _ as u64,
                0,
                -1i32 as u64,
                -1i32 as u64,
            ),
        ) {
            Some(fd) if fd >= 0 => fd as u32,
            _ => return Err("SIGTRAP sampling event was not admitted"),
        };
        let task = crate::handlers::current_task_id();
        if !crate::perf_event::sample_fd_for_test(sigtrap_fd, task, 0x1234) {
            return Err("SIGTRAP test perf event was not sampled");
        }
        if crate::handlers::signal_pending_bits(task) & (1 << (5 - 1)) == 0 {
            return Err("perf overflow did not mark SIGTRAP pending");
        }
        match crate::handlers::take_sigqueue_info(task, 5) {
            Some((6, 0xfeed_cafe, 0)) => {}
            Some((6, 0, 0)) => return Err("perf overflow lost sig_data"),
            Some(_) => return Err("perf overflow queued malformed TRAP_PERF metadata"),
            None => return Err("perf overflow did not queue TRAP_PERF metadata"),
        }
        crate::handlers::clear_signal_pending(task, 5);
        let _ = call(Syscall::Close.raw(), a0(sigtrap_fd as u64));

        Ok(())
    })
}
kernel_test_in!("syscall_abi/perf", smoke_abi_perf_event_open_validation);

/// `perf_event_open` reports errors in Linux's order: what `perf_copy_attr`
/// and the syscall check on the attr alone, then EMFILE from
/// `get_unused_fd_flags`, then the group fd, the task and the event
/// (`perf_event_alloc`). A failed open gives its descriptor back.
fn smoke_abi_perf_event_open_error_order() -> TestResult {
    with_setup(|| {
        use narf_linux_perf_uapi::{
            PERF_ATTR_FLAG_INHERIT_THREAD, PERF_FLAG_PID_CGROUP, PERF_SAMPLE_CGROUP,
            PERF_SAMPLE_MAX,
        };
        let open = |attr: &PerfEventAttr, pid: i32, cpu: i32, group_fd: i32, flags: u64| {
            call(
                Syscall::PerfEventOpen.raw(),
                SyscallArgs {
                    arg0: attr as *const _ as u64,
                    arg1: pid as u64,
                    arg2: cpu as u64,
                    arg3: group_fd as u64,
                    arg4: flags,
                    ..SyscallArgs::default()
                },
            )
        };
        let attr = PerfEventAttr {
            type_: PERF_TYPE_SOFTWARE,
            size: core::mem::size_of::<PerfEventAttr>() as u32,
            config: PERF_COUNT_SW_DUMMY,
            ..PerfEventAttr::default()
        };

        // perf_copy_attr's own checks.
        let past_max = PerfEventAttr {
            sample_type: PERF_SAMPLE_MAX,
            ..attr
        };
        if open(&past_max, 0, -1, -1, 0) != Some(EINVAL) {
            return Err("a sample_type bit past PERF_SAMPLE_MAX was not EINVAL");
        }
        let cgroup_sample = PerfEventAttr {
            sample_type: PERF_SAMPLE_CGROUP,
            ..attr
        };
        // "#ifndef CONFIG_CGROUP_PERF": with perf cgroups it is a sample field
        // like any other.
        match open(&cgroup_sample, 0, -1, -1, 0) {
            Some(fd) if cfg!(feature = "cgroup") && fd >= 0 => {
                let _ = call(Syscall::Close.raw(), a0(fd as u64));
            }
            Some(EINVAL) if !cfg!(feature = "cgroup") => {}
            _ => return Err("PERF_SAMPLE_CGROUP did not follow whether there are perf cgroups"),
        }
        let thread_only = PerfEventAttr {
            flags: PERF_ATTR_FLAG_INHERIT_THREAD,
            ..attr
        };
        if open(&thread_only, 0, -1, -1, 0) != Some(EINVAL) {
            return Err("inherit_thread without inherit was not EINVAL");
        }
        let top_bit_period = PerfEventAttr {
            sample_period_or_freq: 1 << 63,
            sample_type: 1,
            ..attr
        };
        if open(&top_bit_period, 0, -1, -1, 0) != Some(EINVAL) {
            return Err("a sample period with bit 63 set was not EINVAL");
        }
        // The group fd before the task.
        if open(&attr, 9999, -1, 9999, 0) != Some(EBADF) {
            return Err("a bad group fd did not outrank a missing task");
        }
        // A cgroup event on a CPU: perf_cgroup_connect, which refuses an fd
        // that is not a cgroup directory (EBADF), or every cgroup without
        // CONFIG_CGROUP_PERF (EINVAL); the group fd still comes first.
        let not_a_cgroup = if cfg!(feature = "cgroup") {
            EBADF
        } else {
            EINVAL
        };
        if open(&attr, 0, 0, -1, PERF_FLAG_PID_CGROUP) != Some(not_a_cgroup) {
            return Err("a cgroup event on an fd that is no cgroup was not refused");
        }
        if open(&attr, 0, 0, 9999, PERF_FLAG_PID_CGROUP) != Some(EBADF) {
            return Err("a cgroup event's bad group fd was not EBADF");
        }

        let probe_next = || -> Result<u32, &'static str> {
            let fd = match open(&attr, 0, -1, -1, 0) {
                Some(fd) if fd >= 0 => fd as u32,
                _ => return Err("a valid perf_event_open failed"),
            };
            let _ = call(Syscall::Close.raw(), a0(fd as u64));
            Ok(fd)
        };
        let next_before = probe_next()?;
        let unsupported = PerfEventAttr {
            type_: 0x7fff,
            ..attr
        };
        if !matches!(open(&unsupported, 0, -1, -1, 0), Some(e) if e < 0 && e != EMFILE) {
            return Err("an unknown PMU type was not refused");
        }
        if open(&attr, 9999, -1, -1, 0) != Some(ESRCH) {
            return Err("a missing task was not ESRCH");
        }
        if probe_next()? != next_before {
            return Err("a failed perf_event_open kept its descriptor");
        }

        // Out of descriptors: EMFILE before every lookup and event check, and
        // after every attr check.
        if !crate::handlers::__test_set_rlimit(FAKE_TASK, 7, next_before as u64, 4096) {
            return Err("lower RLIMIT_NOFILE");
        }
        if open(&unsupported, 0, -1, -1, 0) != Some(EMFILE)
            || open(&attr, 9999, -1, -1, 0) != Some(EMFILE)
            || open(&attr, 0, -1, 9999, 0) != Some(EMFILE)
            || open(&attr, 0, 9999, -1, 0) != Some(EMFILE)
            || open(&attr, 0, 0, -1, PERF_FLAG_PID_CGROUP) != Some(EMFILE)
            || open(&attr, -1, -1, -1, 0) != Some(EMFILE)
        {
            return Err("perf_event_open reported a later error before EMFILE");
        }
        if open(&past_max, 0, -1, -1, 0) != Some(EINVAL)
            || open(&attr, 0, -1, -1, 1 << 30) != Some(EINVAL)
            || open(&attr, 0, -1, -1, PERF_FLAG_PID_CGROUP) != Some(EINVAL)
        {
            return Err("perf_event_open reported EMFILE before an attr error");
        }
        if open(&attr, 0, -1, -1, 0) != Some(EMFILE) {
            return Err("a valid perf_event_open past RLIMIT_NOFILE was not EMFILE");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/perf", smoke_abi_perf_event_open_error_order);

/// Seven software events count for real; two still do not.
///
/// For each implemented event, open it task-bound (pid 0) and CPU-wide
/// (pid -1, this CPU), enable both, drive exactly one occurrence through
/// the `note_sw_event` hook the trap/switch/cgroup paths call, and assert
/// both reads move by the driven amount. A note for a foreign task moves
/// the CPU-wide total but never the task-bound event. Sampling stays
/// counting-only (`sample_period != 0` → EOPNOTSUPP), and the two events
/// with no countable source (emulation-faults, bpf-output) still decline
/// as EOPNOTSUPP.
///
/// Preemption bounds: a timer tick can switch this task out mid-test,
/// which adds a real context switch (and, if the task resumes on another
/// CPU, a real migration). The context-switch and migration deltas are
/// therefore `>= 1` where a tick could add, never exact; the other five
/// events have no background source in this harness and assert exact.
fn smoke_perf_software_counting_events() -> TestResult {
    with_setup(|| {
        // Install the attribution hook explicitly: the test drives the
        // hook the phenomenon paths call, so it must not depend on boot
        // order having installed it already.
        narf_lib::perf::set_sw_event_hook(crate::perf_event::note_task_sw_event);
        let cpu = narf_lib::percpu::current_cpu();
        let open_event = |config: u64, pid: i64, cpu: i64| -> Result<u32, &'static str> {
            let attr = PerfEventAttr {
                type_: PERF_TYPE_SOFTWARE,
                size: core::mem::size_of::<PerfEventAttr>() as u32,
                config,
                ..PerfEventAttr::default()
            };
            match call(
                Syscall::PerfEventOpen.raw(),
                a3(
                    &attr as *const _ as u64,
                    pid as u64,
                    cpu as u64,
                    -1i32 as u64,
                ),
            ) {
                Some(fd) if fd >= 0 => Ok(fd as u32),
                _ => Err("perf_event_open rejected an implemented software event"),
            }
        };
        let read_count = |fd: u32| -> Result<u64, &'static str> {
            let mut buf = [0u64; 1];
            match call(
                Syscall::Read.raw(),
                a2(fd as u64, buf.as_mut_ptr() as u64, 8),
            ) {
                Some(8) => Ok(buf[0]),
                _ => Err("perf event read did not return one u64 count"),
            }
        };
        let enable = |fd: u32| -> Result<(), &'static str> {
            if call(Syscall::Ioctl.raw(), a2(fd as u64, PERF_EVENT_IOC_RESET, 0)) != Some(0)
                || call(
                    Syscall::Ioctl.raw(),
                    a2(fd as u64, PERF_EVENT_IOC_ENABLE, 0),
                ) != Some(0)
            {
                return Err("perf reset/enable ioctl failed");
            }
            Ok(())
        };
        // A preemption can add a real switch (and a real migration) to
        // these two; every other event has no background source here.
        let preemption_adds = |config: u64| {
            config == PERF_COUNT_SW_CONTEXT_SWITCHES || config == PERF_COUNT_SW_CPU_MIGRATIONS
        };
        for config in [
            PERF_COUNT_SW_PAGE_FAULTS,
            PERF_COUNT_SW_CONTEXT_SWITCHES,
            PERF_COUNT_SW_CPU_MIGRATIONS,
            PERF_COUNT_SW_PAGE_FAULTS_MIN,
            PERF_COUNT_SW_PAGE_FAULTS_MAJ,
            PERF_COUNT_SW_ALIGNMENT_FAULTS,
            PERF_COUNT_SW_CGROUP_SWITCHES,
        ] {
            let task_fd = open_event(config, 0, -1)?;
            let cpu_fd = open_event(config, -1, cpu as i64)?;
            enable(task_fd)?;
            enable(cpu_fd)?;
            let base_task = read_count(task_fd)?;
            let base_cpu = read_count(cpu_fd)?;
            narf_lib::perf::note_sw_event(FAKE_TASK, config);
            let task_after = read_count(task_fd)?;
            let cpu_after = read_count(cpu_fd)?;
            if preemption_adds(config) {
                if task_after < base_task + 1 || cpu_after < base_cpu + 1 {
                    return Err("software counter did not move on a driven occurrence");
                }
            } else if task_after != base_task + 1 || cpu_after != base_cpu + 1 {
                return Err("software counter did not move by exactly one driven occurrence");
            }
            // A foreign task's occurrence moves the CPU-wide total but
            // never this task's event. (For the two switch events a
            // preemption could add to the task-bound count too, so the
            // no-move check runs only for the other five.)
            narf_lib::perf::note_sw_event(FAKE_TASK + 1, config);
            if !preemption_adds(config) {
                if read_count(task_fd)? != task_after {
                    return Err("foreign task occurrence leaked into a task-bound counter");
                }
                if read_count(cpu_fd)? != cpu_after + 1 {
                    return Err("foreign task occurrence did not move the CPU-wide counter");
                }
            } else if read_count(cpu_fd)? < cpu_after + 1 {
                return Err("foreign task occurrence did not move the CPU-wide counter");
            }
            let _ = call(Syscall::Close.raw(), a0(task_fd as u64));
            let _ = call(Syscall::Close.raw(), a0(cpu_fd as u64));
        }
        // Counting-only: sampling a software counter still declines.
        for config in [
            PERF_COUNT_SW_PAGE_FAULTS,
            PERF_COUNT_SW_CONTEXT_SWITCHES,
            PERF_COUNT_SW_CPU_MIGRATIONS,
            PERF_COUNT_SW_PAGE_FAULTS_MIN,
            PERF_COUNT_SW_PAGE_FAULTS_MAJ,
            PERF_COUNT_SW_ALIGNMENT_FAULTS,
            PERF_COUNT_SW_CGROUP_SWITCHES,
        ] {
            let attr = PerfEventAttr {
                type_: PERF_TYPE_SOFTWARE,
                size: core::mem::size_of::<PerfEventAttr>() as u32,
                config,
                sample_type: 1, // PERF_SAMPLE_IP
                sample_period_or_freq: 1000,
                ..PerfEventAttr::default()
            };
            match call(
                Syscall::PerfEventOpen.raw(),
                a3(&attr as *const _ as u64, 0, -1i32 as u64, -1i32 as u64),
            ) {
                Some(EOPNOTSUPP) => {}
                _ => {
                    return Err("perf_event_open sampled a counting-only software event");
                }
            }
        }
        // Still no countable source, still EOPNOTSUPP — never estimated
        // and never silently zero: emulation has no instruction-emulation
        // path in the tree, and bpf-output is a sink, not a counter.
        for config in [PERF_COUNT_SW_EMULATION_FAULTS, PERF_COUNT_SW_BPF_OUTPUT] {
            let attr = PerfEventAttr {
                type_: PERF_TYPE_SOFTWARE,
                size: core::mem::size_of::<PerfEventAttr>() as u32,
                config,
                ..PerfEventAttr::default()
            };
            match call(
                Syscall::PerfEventOpen.raw(),
                a3(&attr as *const _ as u64, 0, -1i32 as u64, -1i32 as u64),
            ) {
                Some(EOPNOTSUPP) => {}
                _ => {
                    return Err(
                        "perf_event_open accepted a software event with no counting backend",
                    );
                }
            }
        }
        for config in [
            PERF_COUNT_SW_DUMMY,
            PERF_COUNT_SW_CPU_CLOCK,
            PERF_COUNT_SW_TASK_CLOCK,
        ] {
            let fd = open_event(config, 0, -1)?;
            let _ = call(Syscall::Close.raw(), a0(fd as u64));
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/perf", smoke_perf_software_counting_events);

/// The switch hook itself counts context switches and detects migrations:
/// a switch-out/in pair on one CPU is one context switch and no migration, and
/// the first switch-in of a task that the scheduler moved to this CPU is one.
fn smoke_perf_software_switch_migration() -> TestResult {
    with_setup(|| {
        narf_lib::perf::set_sw_event_hook(crate::perf_event::note_task_sw_event);
        let cpu = narf_lib::percpu::current_cpu();
        let open_event = |config: u64, pid: i64, cpu: i64| -> Result<u32, &'static str> {
            let attr = PerfEventAttr {
                type_: PERF_TYPE_SOFTWARE,
                size: core::mem::size_of::<PerfEventAttr>() as u32,
                config,
                ..PerfEventAttr::default()
            };
            match call(
                Syscall::PerfEventOpen.raw(),
                a3(
                    &attr as *const _ as u64,
                    pid as u64,
                    cpu as u64,
                    -1i32 as u64,
                ),
            ) {
                Some(fd) if fd >= 0 => Ok(fd as u32),
                _ => Err("perf_event_open rejected a switch/migration event"),
            }
        };
        let read_count = |fd: u32| -> Result<u64, &'static str> {
            let mut buf = [0u64; 1];
            match call(
                Syscall::Read.raw(),
                a2(fd as u64, buf.as_mut_ptr() as u64, 8),
            ) {
                Some(8) => Ok(buf[0]),
                _ => Err("perf event read did not return one u64 count"),
            }
        };
        let enable = |fd: u32| -> Result<(), &'static str> {
            if call(Syscall::Ioctl.raw(), a2(fd as u64, PERF_EVENT_IOC_RESET, 0)) != Some(0)
                || call(
                    Syscall::Ioctl.raw(),
                    a2(fd as u64, PERF_EVENT_IOC_ENABLE, 0),
                ) != Some(0)
            {
                return Err("perf reset/enable ioctl failed");
            }
            Ok(())
        };
        let ctx_task = open_event(PERF_COUNT_SW_CONTEXT_SWITCHES, 0, -1)?;
        let ctx_cpu = open_event(PERF_COUNT_SW_CONTEXT_SWITCHES, -1, cpu as i64)?;
        let mig_task = open_event(PERF_COUNT_SW_CPU_MIGRATIONS, 0, -1)?;
        let mig_cpu = open_event(PERF_COUNT_SW_CPU_MIGRATIONS, -1, cpu as i64)?;
        for fd in [ctx_task, ctx_cpu, mig_task, mig_cpu] {
            enable(fd)?;
        }
        let base_ctx_task = read_count(ctx_task)?;
        let base_ctx_cpu = read_count(ctx_cpu)?;
        let base_mig_task = read_count(mig_task)?;
        let base_mig_cpu = read_count(mig_cpu)?;
        // One switch-out/in pair through the hook this scheduler calls.
        // A timer tick can add a real switch, so the context-switch
        // delta is a lower bound; a same-CPU pair is never a migration.
        crate::perf_event::on_task_switch(FAKE_TASK, false);
        crate::perf_event::on_task_switch(FAKE_TASK, true);
        if read_count(ctx_task)? < base_ctx_task + 1 || read_count(ctx_cpu)? < base_ctx_cpu + 1 {
            return Err("switch hook did not count a driven context switch");
        }
        if read_count(mig_task)? != base_mig_task || read_count(mig_cpu)? != base_mig_cpu {
            return Err("same-CPU switch pair counted a migration");
        }
        // A task whose slice starts here after it ran on another CPU counts one
        // migration, at its first switch-in. Without interrupts no switch of
        // another task comes in between.
        let migrate = |migrated: bool| {
            narf_lib::sync::without_interrupts(|| {
                narf_lib::perf::slice_starts(migrated);
                crate::perf_event::on_task_switch(FAKE_TASK, true);
                crate::perf_event::on_task_switch(FAKE_TASK, true);
            });
        };
        let base_mig_cpu = read_count(mig_cpu)?;
        migrate(true);
        if read_count(mig_task)? != base_mig_task + 1 {
            return Err("a task that came from another CPU did not count exactly one migration");
        }
        if narf_lib::percpu::current_cpu() == cpu && read_count(mig_cpu)? <= base_mig_cpu {
            return Err("a migration to a CPU did not count there");
        }
        // One that ran here before counts none.
        migrate(false);
        if read_count(mig_task)? != base_mig_task + 1 {
            return Err("a task that stayed on its CPU counted a migration");
        }
        crate::perf_event::on_task_switch(FAKE_TASK, false);
        for fd in [ctx_task, ctx_cpu, mig_task, mig_cpu] {
            let _ = call(Syscall::Close.raw(), a0(fd as u64));
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/perf", smoke_perf_software_switch_migration);

/// A context switch to a task of another cgroup counts one cgroup switch, for
/// the task that leaves the CPU (`perf_event_task_sched_out`). A switch within
/// a cgroup counts none, nor does moving a task to another one.
#[cfg(feature = "cgroup")]
fn smoke_perf_software_cgroup_switch_counts() -> TestResult {
    with_setup(|| {
        narf_lib::perf::set_sw_event_hook(crate::perf_event::note_task_sw_event);
        let attr = PerfEventAttr {
            type_: PERF_TYPE_SOFTWARE,
            size: core::mem::size_of::<PerfEventAttr>() as u32,
            config: PERF_COUNT_SW_CGROUP_SWITCHES,
            ..PerfEventAttr::default()
        };
        let fd = match call(
            Syscall::PerfEventOpen.raw(),
            a3(&attr as *const _ as u64, 0, -1i32 as u64, -1i32 as u64),
        ) {
            Some(fd) if fd >= 0 => fd as u32,
            _ => return Err("perf_event_open rejected a cgroup-switches event"),
        };
        if call(Syscall::Ioctl.raw(), a2(fd as u64, PERF_EVENT_IOC_RESET, 0)) != Some(0)
            || call(
                Syscall::Ioctl.raw(),
                a2(fd as u64, PERF_EVENT_IOC_ENABLE, 0),
            ) != Some(0)
        {
            return Err("perf reset/enable ioctl failed");
        }
        let read_count = || -> Result<u64, &'static str> {
            let mut buf = [0u64; 1];
            match call(
                Syscall::Read.raw(),
                a2(fd as u64, buf.as_mut_ptr() as u64, 8),
            ) {
                Some(8) => Ok(buf[0]),
                _ => Err("perf event read did not return one u64 count"),
            }
        };
        let base = read_count()?;
        let dir = b"/sys/fs/cgroup/t_perf_cg\0";
        // Keep the hierarchy clean even if an assertion below fails.
        narf_filesystem::cgroupfs::task_exited(FAKE_TASK);
        let _ = call_rmdir(dir.as_ptr() as u64);
        let outcome = (|| {
            if call_mkdir(dir.as_ptr() as u64, 0o755) != Some(0) {
                return Err("mkdir of perf test cgroup failed");
            }
            narf_filesystem::cgroupfs::attach_by_path("/t_perf_cg", FAKE_TASK)
                .map_err(|_| "attaching the test task to the perf test cgroup failed")?;
            if read_count()? != base {
                return Err("moving a task to another cgroup counted a cgroup switch");
            }
            // `next` runs on this CPU after `prev`. With interrupts off, no
            // switch of the scheduler's own comes in between.
            let switch = |prev: u64, next: u64| {
                narf_lib::sync::without_interrupts(|| {
                    crate::perf_event::on_task_switch(prev, false);
                    crate::perf_event::on_task_switch(next, true);
                });
            };
            switch(FAKE_TASK, FAKE_TASK);
            if read_count()? != base {
                return Err("a switch within a cgroup counted a cgroup switch");
            }
            // The other task is in the root.
            switch(FAKE_TASK, FAKE_TASK + 1);
            if read_count()? != base + 1 {
                return Err("a switch to another cgroup did not count for the outgoing task");
            }
            switch(FAKE_TASK + 1, FAKE_TASK);
            if read_count()? != base + 1 {
                return Err("a switch from another cgroup counted for the incoming task");
            }
            Ok(())
        })();
        narf_filesystem::cgroupfs::task_exited(FAKE_TASK);
        let _ = call_rmdir(dir.as_ptr() as u64);
        let _ = call(Syscall::Close.raw(), a0(fd as u64));
        outcome
    })
}
#[cfg(feature = "cgroup")]
kernel_test_in!("syscall_abi/perf", smoke_perf_software_cgroup_switch_counts);

#[cfg(feature = "kernel-test")]
fn perf_exclusive_gate_follows_group_lifetime() -> TestResult {
    use crate::perf_event::exclusive_event_count_for_test as count;
    use narf_linux_perf_uapi::{PERF_ATTR_FLAG_EXCLUSIVE, PERF_ATTR_FLAG_REMOVE_ON_EXEC};

    with_setup(|| {
        let open = |flags| {
            let attr = PerfEventAttr {
                type_: PERF_TYPE_SOFTWARE,
                config: PERF_COUNT_SW_DUMMY,
                size: core::mem::size_of::<PerfEventAttr>() as u32,
                flags,
                ..PerfEventAttr::default()
            };
            call(
                Syscall::PerfEventOpen.raw(),
                a3(&attr as *const _ as u64, 0, -1i32 as u64, -1i32 as u64),
            )
            .filter(|&fd| fd >= 0)
            .ok_or("could not open dummy group leader")
        };
        let baseline = count();
        let ordinary = open(0)?;
        if count() != baseline {
            return Err("ordinary leader enabled exclusive conflict scans");
        }
        let first = open(PERF_ATTR_FLAG_EXCLUSIVE)?;
        let second = open(PERF_ATTR_FLAG_EXCLUSIVE | PERF_ATTR_FLAG_REMOVE_ON_EXEC)?;
        if count() != baseline + 2 {
            return Err("exclusive group leaders were not both counted");
        }
        crate::perf_event::on_exec(FAKE_TASK, &[], &[], "/test");
        if count() != baseline + 1 {
            return Err("exec did not unpublish exactly one exclusive leader");
        }
        let _ = call(Syscall::Close.raw(), a0(second as u64));
        if count() != baseline + 1 {
            return Err("close unpublished the removed exclusive leader twice");
        }
        let _ = call(Syscall::Close.raw(), a0(first as u64));
        let _ = call(Syscall::Close.raw(), a0(ordinary as u64));
        if count() != baseline {
            return Err("closing the last exclusive leader left the gate enabled");
        }
        Ok(())
    })
}
#[cfg(feature = "kernel-test")]
kernel_test_in!(
    "syscall_abi/perf",
    perf_exclusive_gate_follows_group_lifetime
);

/// A context switch and a software event of a task go on, and are counted, while
/// something else has the registry of all events: they need the lists of the task
/// and of the CPU alone.
#[cfg(feature = "kernel-test")]
fn smoke_abi_perf_hooks_need_no_registry() -> TestResult {
    with_setup(|| {
        narf_lib::perf::set_sw_event_hook(crate::perf_event::note_task_sw_event);
        let open = |config: u64| {
            let attr = PerfEventAttr {
                type_: PERF_TYPE_SOFTWARE,
                config,
                size: core::mem::size_of::<PerfEventAttr>() as u32,
                ..PerfEventAttr::default()
            };
            call(
                Syscall::PerfEventOpen.raw(),
                a3(&attr as *const _ as u64, 0, -1i32 as u64, -1i32 as u64),
            )
            .filter(|&fd| fd >= 0)
            .ok_or("could not open a software event")
        };
        let read = |fd: i64| {
            let mut count = 0u64;
            call(
                Syscall::Read.raw(),
                a2(fd as u64, &mut count as *mut u64 as u64, 8),
            )
            .filter(|&len| len == 8)
            .map(|_| count)
            .ok_or("a software event did not read as one word")
        };
        let faults = open(PERF_COUNT_SW_PAGE_FAULTS)?;
        let switches = open(PERF_COUNT_SW_CONTEXT_SWITCHES)?;
        let before = (read(faults)?, read(switches)?);
        crate::perf_event::with_registry_locked_for_test(|| {
            narf_lib::perf::note_sw_event(FAKE_TASK, PERF_COUNT_SW_PAGE_FAULTS);
            crate::perf_event::on_task_switch(FAKE_TASK, false);
            crate::perf_event::on_task_switch(FAKE_TASK, true);
        });
        let after = (read(faults)?, read(switches)?);
        for fd in [faults, switches] {
            let _ = call(Syscall::Close.raw(), a0(fd as u64));
        }
        if after.0 != before.0 + 1 || after.1 != before.1 + 1 {
            return Err("an event was passed over while the registry was locked");
        }
        Ok(())
    })
}
#[cfg(feature = "kernel-test")]
kernel_test_in!("syscall_abi/perf", smoke_abi_perf_hooks_need_no_registry);

/// An event for a task whose CPU is between two tasks is not taken in there and
/// then, and not forgotten either; one for a task that is switched in is.
#[cfg(feature = "kernel-test")]
fn smoke_abi_perf_install_waits_for_a_switch() -> TestResult {
    with_setup(|| {
        let attr = PerfEventAttr {
            type_: PERF_TYPE_SOFTWARE,
            config: PERF_COUNT_SW_PAGE_FAULTS,
            size: core::mem::size_of::<PerfEventAttr>() as u32,
            ..PerfEventAttr::default()
        };
        let Some(fd) = call(
            Syscall::PerfEventOpen.raw(),
            a3(&attr as *const _ as u64, 0, -1i32 as u64, -1i32 as u64),
        )
        .filter(|&fd| fd >= 0) else {
            return Err("could not open a software event");
        };
        crate::perf_event::on_task_switch(FAKE_TASK, false);
        let between = crate::perf_event::install_waits_for_test(FAKE_TASK);
        let none = crate::perf_event::install_waits_for_test(FAKE_TASK + 1000);
        crate::perf_event::on_task_switch(FAKE_TASK, true);
        let running = crate::perf_event::install_waits_for_test(FAKE_TASK);
        crate::perf_event::on_task_switch(FAKE_TASK, false);
        let _ = call(Syscall::Close.raw(), a0(fd as u64));
        if !between {
            return Err("an event that came between two tasks was forgotten");
        }
        if none || running {
            return Err("an install waits for a switch with nothing to wait for");
        }
        Ok(())
    })
}
#[cfg(feature = "kernel-test")]
kernel_test_in!(
    "syscall_abi/perf",
    smoke_abi_perf_install_waits_for_a_switch
);

/// A hook about a task looks at the events of that task and of the CPU it runs
/// on, as Linux reaches them from the task and the CPU: an event opened for
/// one task is no work for another, an inherited one is there for as long as
/// the child lives, and a closed one is gone from every list. A task that no
/// event concerns does not look at the lists at all.
#[cfg(feature = "kernel-test")]
fn smoke_abi_perf_hooks_walk_only_their_context() -> TestResult {
    use crate::perf_event::{events_walked_for_test as walked, hook_idle_for_test as idle};

    with_setup(|| {
        let (child, other) = (FAKE_TASK + 1, FAKE_TASK + 2);
        let cpu = narf_lib::percpu::current_cpu();
        let open = |pid: i64, cpu: i64| {
            let attr = PerfEventAttr {
                type_: PERF_TYPE_SOFTWARE,
                config: PERF_COUNT_SW_DUMMY,
                size: core::mem::size_of::<PerfEventAttr>() as u32,
                flags: if pid == 0 { PERF_ATTR_FLAG_INHERIT } else { 0 },
                ..PerfEventAttr::default()
            };
            call(
                Syscall::PerfEventOpen.raw(),
                a3(
                    &attr as *const _ as u64,
                    pid as u64,
                    cpu as u64,
                    -1i32 as u64,
                ),
            )
            .filter(|&fd| fd >= 0)
            .ok_or("could not open a dummy event")
        };
        let close = |fd: i64| {
            let _ = call(Syscall::Close.raw(), a0(fd as u64));
        };
        let all = || [FAKE_TASK, child, other].map(|task| walked(task, cpu));
        let before = all();
        // An event that another test left may concern every task.
        let was_idle = idle(other);
        let expect = |own: [usize; 3], shared: usize, what: &'static str| {
            for ((now, was), own) in all().into_iter().zip(before).zip(own) {
                if now != (was.0 + own, was.1 + own + shared) {
                    return Err(what);
                }
            }
            Ok(())
        };

        let mut fds = alloc::vec::Vec::new();
        for _ in 0..8 {
            fds.push(open(0, -1)?);
        }
        expect([8, 0, 0], 0, "a task's events were not in its list alone")?;
        if idle(FAKE_TASK) || idle(other) != was_idle {
            return Err("a task's events were not those of its hooks alone");
        }
        crate::perf_event::on_fork(FAKE_TASK, child, FAKE_TASK, child);
        expect(
            [8, 8, 0],
            0,
            "a forked child does not have what it inherited",
        )?;
        let wide = open(-1, cpu as i64)?;
        expect(
            [8, 8, 0],
            1,
            "a CPU event was not in the list of its CPU alone",
        )?;
        if idle(other) {
            return Err("the hooks of a task passed over a CPU event");
        }
        crate::perf_event::on_thread_exit(child, child);
        expect([8, 0, 0], 1, "an exited child kept the events it inherited")?;
        crate::perf_event::on_fork(FAKE_TASK, child, FAKE_TASK, child);
        close(wide);
        for fd in fds {
            close(fd);
        }
        expect([0, 0, 0], 0, "a closed event stayed in a list")?;
        if idle(other) != was_idle {
            return Err("a closed event still counted for the hooks of every task");
        }
        Ok(())
    })
}
#[cfg(feature = "kernel-test")]
kernel_test_in!(
    "syscall_abi/perf_switch",
    smoke_abi_perf_hooks_walk_only_their_context
);

/// `perf_event_validate_size`: a group read is at most 16 KiB, so a sibling
/// that would make it larger is refused with E2BIG, and one whose leader
/// reads no group is not. Closing siblings makes room again.
#[cfg(feature = "kernel-test")]
fn smoke_abi_perf_group_read_size_is_bounded() -> TestResult {
    /// `{ nr; { value, id, lost } [nr] }` in 16 KiB: 682 values, the leader's
    /// and those of its siblings.
    const SIBLINGS: usize = (16 * 1024 - 8) / 24 - 1;
    with_setup(|| {
        let open = |read_format: u64, leader: i64| {
            let attr = PerfEventAttr {
                type_: PERF_TYPE_SOFTWARE,
                config: PERF_COUNT_SW_DUMMY,
                size: core::mem::size_of::<PerfEventAttr>() as u32,
                read_format,
                ..PerfEventAttr::default()
            };
            call(
                Syscall::PerfEventOpen.raw(),
                a3(&attr as *const _ as u64, 0, -1i32 as u64, leader as u64),
            )
            .unwrap_or(i64::MIN)
        };
        let close = |fd: i64| {
            let _ = call(Syscall::Close.raw(), a0(fd as u64));
        };
        let group = PERF_FORMAT_GROUP | PERF_FORMAT_ID | PERF_FORMAT_LOST;
        let leader = open(group, -1);
        if leader < 0 {
            return Err("the group leader did not open");
        }
        let siblings: alloc::vec::Vec<i64> = (0..SIBLINGS).map(|_| open(0, leader)).collect();
        let past = open(0, leader);
        close(siblings[0]);
        let again = open(0, leader);
        for fd in siblings[1..].iter().chain([&past, &again, &leader]) {
            if *fd >= 0 {
                close(*fd);
            }
        }
        if siblings.iter().any(|fd| *fd < 0) {
            return Err("a sibling was refused although the group read fits");
        }
        if past != E2BIG {
            return Err("a sibling past a 16 KiB group read was not E2BIG");
        }
        if again < 0 {
            return Err("a closed sibling still counted for the size of the read");
        }
        Ok(())
    })
}
#[cfg(feature = "kernel-test")]
kernel_test_in!(
    "syscall_abi/perf",
    smoke_abi_perf_group_read_size_is_bounded
);

/// "Do not allow a recursive hierarchy": a group has one leader, so an event
/// that is a sibling itself takes none (EINVAL), and its leader still does. A
/// sibling that is closed leaves nothing behind in the group.
#[cfg(feature = "kernel-test")]
fn smoke_abi_perf_group_is_one_level_deep() -> TestResult {
    use crate::perf_event::group_entries_for_test as entries;

    with_setup(|| {
        let open = |leader: i64| {
            let attr = PerfEventAttr {
                type_: PERF_TYPE_SOFTWARE,
                config: PERF_COUNT_SW_DUMMY,
                size: core::mem::size_of::<PerfEventAttr>() as u32,
                ..PerfEventAttr::default()
            };
            call(
                Syscall::PerfEventOpen.raw(),
                a3(&attr as *const _ as u64, 0, -1i32 as u64, leader as u64),
            )
            .unwrap_or(i64::MIN)
        };
        let close = |fd: i64| {
            if fd >= 0 {
                let _ = call(Syscall::Close.raw(), a0(fd as u64));
            }
        };
        let leader = open(-1);
        if leader < 0 {
            return Err("the group leader did not open");
        }
        let sibling = open(leader);
        let nested = open(sibling);
        let second = open(leader);
        let grown = entries(leader as u32);
        for fd in [sibling, nested, second] {
            close(fd);
        }
        let left = entries(leader as u32);
        close(leader);
        if sibling < 0 || second < 0 || grown != Some(2) {
            return Err("a leader did not take two siblings");
        }
        if nested != EINVAL {
            return Err("a sibling as the group's leader was not EINVAL");
        }
        if left != Some(0) {
            return Err("a closed sibling left an entry with its leader");
        }
        Ok(())
    })
}
#[cfg(feature = "kernel-test")]
kernel_test_in!("syscall_abi/perf", smoke_abi_perf_group_is_one_level_deep);

/// The context-switch hook's fast gates (Linux `perf_sched_events` plus the
/// per-task `perf_event_ctxp` test) follow event lifetime exactly: a
/// task-bound event marks its target, an inherited child is marked at fork and
/// unmarked at exit, close unmarks everything, and per-CPU events never mark a
/// task. A leaked mark costs a slow path; a missing one would leave a task's
/// counters unscheduled.
#[cfg(feature = "kernel-test")]
fn smoke_abi_perf_switch_gates_follow_event_lifetime() -> TestResult {
    with_setup(|| {
        let attr = PerfEventAttr {
            size: core::mem::size_of::<PerfEventAttr>() as u32,
            type_: 1,  // PERF_TYPE_SOFTWARE
            config: 0, // PERF_COUNT_SW_CPU_CLOCK
            flags: PERF_ATTR_FLAG_INHERIT,
            ..PerfEventAttr::default()
        };
        // A child whose filter slot differs from the parent's, so each count
        // below observes exactly one task.
        let parent_slot = crate::perf_event::__test_perf_switch_gates(FAKE_TASK).3;
        let child = (FAKE_TASK + 1..FAKE_TASK + 64)
            .find(|&t| crate::perf_event::__test_perf_switch_gates(t).3 != parent_slot)
            .ok_or("no distinct filter slot near the fixture task")?;
        let (bound0, user0, parent0, _) = crate::perf_event::__test_perf_switch_gates(FAKE_TASK);
        let child0 = crate::perf_event::__test_perf_switch_gates(child).2;

        // Per-CPU events (perf top / perf record -a) leave the task gates alone.
        let cpu_attr = PerfEventAttr {
            flags: PERF_ATTR_FLAG_EXCLUDE_KERNEL,
            ..attr
        };
        let cpu_fd = match call(
            Syscall::PerfEventOpen.raw(),
            a3(
                &cpu_attr as *const _ as u64,
                -1i32 as u64,
                narf_lib::percpu::current_cpu() as u64,
                -1i32 as u64,
            ),
        ) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("per-CPU cpu-clock open failed"),
        };
        let (bound, user, parent, _) = crate::perf_event::__test_perf_switch_gates(FAKE_TASK);
        if bound != bound0 || parent != parent0 || user != user0 + 1 {
            return Err("a per-CPU event changed the task-switch gates");
        }
        let _ = call(Syscall::Close.raw(), a0(cpu_fd));
        if crate::perf_event::__test_perf_switch_gates(FAKE_TASK).1 != user0 {
            return Err("closing a per-CPU user clock left its accounting gate set");
        }

        let fd = match call(
            Syscall::PerfEventOpen.raw(),
            a3(&attr as *const _ as u64, 0, -1i32 as u64, -1i32 as u64),
        ) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("task cpu-clock open failed"),
        };
        let (bound, _, parent, _) = crate::perf_event::__test_perf_switch_gates(FAKE_TASK);
        if bound != bound0 + 1 || parent != parent0 + 1 {
            return Err("a task-bound event did not mark its target");
        }
        crate::perf_event::on_fork(FAKE_TASK, child, FAKE_TASK, child);
        if crate::perf_event::__test_perf_switch_gates(child).2 != child0 + 1 {
            return Err("an inherited child was not marked at fork");
        }
        crate::perf_event::on_thread_exit(child, child);
        if crate::perf_event::__test_perf_switch_gates(child).2 != child0 {
            return Err("an exited inherited child stayed marked");
        }
        // A second inherited child stays live until close drops the event.
        crate::perf_event::on_fork(FAKE_TASK, child, FAKE_TASK, child);
        let _ = call(Syscall::Close.raw(), a0(fd));
        let (bound, _, parent, _) = crate::perf_event::__test_perf_switch_gates(FAKE_TASK);
        if bound != bound0
            || parent != parent0
            || crate::perf_event::__test_perf_switch_gates(child).2 != child0
        {
            return Err("closing a task-bound event left task marks behind");
        }
        // The hook is a no-op for an unmarked task: it must not fault or
        // block even with no event in the registry.
        crate::perf_event::on_task_switch(child, true);
        crate::perf_event::on_task_switch(child, false);
        Ok(())
    })
}
#[cfg(feature = "kernel-test")]
kernel_test_in!(
    "syscall_abi/perf_switch",
    smoke_abi_perf_switch_gates_follow_event_lifetime
);

fn smoke_abi_perf_inherited_software_clock_survives_thread_exit() -> TestResult {
    with_setup(|| {
        const CHILD_TID: u64 = 0x5045_5246_4348;
        const CHILD_PID: u64 = 0x5045_5246_4350;
        const CHILD_USER_NS: u64 = 7_000_000;
        const CHILD_KERNEL_NS: u64 = 3_000_000;

        let mut fds = [0u32; 3];
        let filters = [
            0,
            PERF_ATTR_FLAG_EXCLUDE_KERNEL,
            PERF_ATTR_FLAG_EXCLUDE_USER,
        ];
        let mut before = [0u64; 3];
        for (index, filter) in filters.into_iter().enumerate() {
            let attr = PerfEventAttr {
                type_: 1, // PERF_TYPE_SOFTWARE
                size: core::mem::size_of::<PerfEventAttr>() as u32,
                config: 1, // PERF_COUNT_SW_TASK_CLOCK
                flags: PERF_ATTR_FLAG_INHERIT | filter,
                ..PerfEventAttr::default()
            };
            fds[index] = match call(
                Syscall::PerfEventOpen.raw(),
                a3(&attr as *const _ as u64, 0, -1i32 as u64, -1i32 as u64),
            ) {
                Some(fd) if fd >= 0 => fd as u32,
                _ => return Err("inherited task-clock event open failed"),
            };
            let mut raw = [0u8; 8];
            if call(
                Syscall::Read.raw(),
                a2(fds[index] as u64, raw.as_mut_ptr() as u64, raw.len() as u64),
            ) != Some(8)
            {
                return Err("initial inherited task-clock read failed");
            }
            before[index] = u64::from_ne_bytes(raw);
        }

        let parent_tid = crate::handlers::current_task_id();
        let parent_pid = crate::handlers::task_to_pid_raw(parent_tid).unwrap_or(parent_tid);
        // A registered stand-in child: CPU time lives on the task.
        struct Release;
        impl Drop for Release {
            fn drop(&mut self) {
                crate::task::release_task(CHILD_TID);
            }
        }
        let _child = (
            crate::task::Task::new_registered(CHILD_TID, CHILD_PID),
            Release,
        );
        crate::perf_event::on_fork(parent_pid, CHILD_PID, parent_tid, CHILD_TID);
        if !crate::handlers::__test_account_cpu_ns(CHILD_TID, CHILD_USER_NS)
            || !crate::handlers::__test_account_kernel_ns(CHILD_TID, CHILD_KERNEL_NS)
        {
            return Err("stand-in child task was not registered");
        }

        let mut live = [0u64; 3];
        for (index, fd) in fds.iter().copied().enumerate() {
            let mut raw = [0u8; 8];
            if call(
                Syscall::Read.raw(),
                a2(fd as u64, raw.as_mut_ptr() as u64, raw.len() as u64),
            ) != Some(8)
            {
                return Err("live inherited task-clock read failed");
            }
            live[index] = u64::from_ne_bytes(raw);
        }
        // Linux ignores privilege exclusion modifiers for software task and
        // CPU clocks: task-clock, task-clock:u, and task-clock:k all count the
        // same scheduled task time. Hardware events test the filters above.
        let expected = [CHILD_USER_NS + CHILD_KERNEL_NS; 3];
        for index in 0..expected.len() {
            if live[index].saturating_sub(before[index]) != expected[index] {
                return Err("inherited software task-clock diverged by privilege filter");
            }
        }

        // The real observer runs before task-table cleanup. Reproduce both
        // phases and prove the terminal value remains monotonic afterward.
        crate::perf_event::on_thread_exit(CHILD_PID, CHILD_TID);
        crate::handlers::__test_reset_cpu_times_for(CHILD_TID);
        for (index, fd) in fds.iter().copied().enumerate() {
            let mut retired = [0u8; 8];
            if call(
                Syscall::Read.raw(),
                a2(fd as u64, retired.as_mut_ptr() as u64, retired.len() as u64),
            ) != Some(8)
            {
                return Err("retired inherited task-clock read failed");
            }
            if u64::from_ne_bytes(retired) != live[index] {
                return Err("inherited task time changed at thread exit");
            }
            let _ = call(Syscall::Close.raw(), a0(fd as u64));
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/perf",
    smoke_abi_perf_inherited_software_clock_survives_thread_exit
);

/// `begin_new_exec` calls `perf_event_exit_task` for a program that is not
/// dumpable: an event keeps the count it has and sees nothing of the task from
/// then on, whether it was opened on the task or inherited by it. An exec of any
/// other program changes nothing.
#[cfg(feature = "kernel-test")]
fn smoke_abi_perf_events_end_at_an_exec_that_is_not_dumpable() -> TestResult {
    const CHILD: u64 = 0x5045_5246_4360;
    use crate::handlers::__test_account_cpu_ns;
    use crate::perf_event::{event_tracks_task_for_test, on_exec, on_fork};
    use crate::proc_task::set_dumpable_of_image;
    let marks = |task| crate::perf_event::__test_perf_switch_gates(task).2;
    with_setup(|| {
        crate::task::release_task(CHILD);
        let _child = crate::task::Task::new_registered(CHILD, CHILD);
        let marked = [marks(FAKE_TASK), marks(CHILD)];
        let attr = PerfEventAttr {
            type_: PERF_TYPE_SOFTWARE,
            size: core::mem::size_of::<PerfEventAttr>() as u32,
            config: PERF_COUNT_SW_TASK_CLOCK,
            flags: PERF_ATTR_FLAG_INHERIT,
            ..PerfEventAttr::default()
        };
        let fd = call(
            Syscall::PerfEventOpen.raw(),
            a3(&attr as *const _ as u64, 0, -1i32 as u64, -1i32 as u64),
        );
        let fd = match fd {
            Some(fd) if fd >= 0 => fd as u32,
            _ => return Err("task-clock event open failed"),
        };
        let count = || {
            let mut raw = [0u8; 8];
            let read = call(
                Syscall::Read.raw(),
                a2(fd.into(), raw.as_mut_ptr() as u64, 8),
            );
            (read == Some(8)).then(|| u64::from_ne_bytes(raw))
        };
        // Whether the count of the event goes up with the time of `task`.
        let counts = |task| {
            let before = count();
            __test_account_cpu_ns(task, 1_000_000) && count() != before
        };
        let follows = |task| event_tracks_task_for_test(fd, task);
        let result = (|| {
            on_fork(FAKE_TASK, CHILD, FAKE_TASK, CHILD);
            on_exec(FAKE_TASK, &[], &[], "/test");
            on_exec(CHILD, &[], &[], "/test");
            if ![FAKE_TASK, CHILD]
                .into_iter()
                .all(|task| follows(task) && counts(task))
            {
                return Err("an ordinary exec ended the event");
            }
            set_dumpable_of_image(CHILD, false);
            let before = count();
            on_exec(CHILD, &[], &[], "/test");
            if count() != before || follows(CHILD) || counts(CHILD) {
                return Err("an inherited event followed its task into a private program");
            }
            if !follows(FAKE_TASK) || !counts(FAKE_TASK) {
                return Err("an exec of the child ended the event of its parent");
            }
            set_dumpable_of_image(FAKE_TASK, false);
            let before = count();
            on_exec(FAKE_TASK, &[], &[], "/test");
            if before.is_none() || count() != before || follows(FAKE_TASK) || counts(FAKE_TASK) {
                return Err("an event followed its task into a private program");
            }
            if [marks(FAKE_TASK), marks(CHILD)] != marked {
                return Err("an event that ended left its task marked");
            }
            Ok(())
        })();
        set_dumpable_of_image(FAKE_TASK, true);
        let _ = call(Syscall::Close.raw(), a0(fd.into()));
        crate::handlers::__test_reset_cpu_times_for(FAKE_TASK);
        crate::task::release_task(CHILD);
        result?;
        if [marks(FAKE_TASK), marks(CHILD)] != marked {
            return Err("closing an event that had ended unmarked a task again");
        }
        Ok(())
    })
}
#[cfg(feature = "kernel-test")]
kernel_test_in!(
    "syscall_abi/perf",
    smoke_abi_perf_events_end_at_an_exec_that_is_not_dumpable
);

#[cfg(target_arch = "aarch64")]
fn smoke_abi_perf_pmuv3_overflow_record() -> TestResult {
    with_setup(|| {
        let attr = PerfEventAttr {
            type_: 0,
            size: core::mem::size_of::<PerfEventAttr>() as u32,
            config: 0,
            sample_period_or_freq: 200_000,
            sample_type: 1,
            flags: 1,
            ..PerfEventAttr::default()
        };
        let fd = match call(
            Syscall::PerfEventOpen.raw(),
            a3(
                &attr as *const _ as u64,
                -1i32 as u64,
                narf_lib::percpu::current_cpu() as u64,
                -1i32 as u64,
            ),
        ) {
            Some(fd) if fd >= 0 => fd as u32,
            _ => return Err("system-wide PMUv3 cycles event was not admitted"),
        };
        let ops = crate::fd::with_table(FAKE_TASK, |table| {
            table.get(fd).map(|entry| entry.ops.clone())
        })
        .flatten()
        .ok_or("PMUv3 fd missing")?;
        let ring = ops
            .mmap_backing(0, 3 * 4096)
            .map_err(|_| "PMUv3 mmap failed")?;
        let frames = ring.frames.clone();
        if call(
            Syscall::Ioctl.raw(),
            a2(fd as u64, PERF_EVENT_IOC_REFRESH, 1),
        ) != Some(0)
        {
            return Err("PMUv3 one-overflow refresh failed");
        }
        let live_period = 100_000u64;
        if call(
            Syscall::Ioctl.raw(),
            a2(
                fd as u64,
                PERF_EVENT_IOC_PERIOD,
                &live_period as *const u64 as u64,
            ),
        ) != Some(0)
        {
            return Err("PMUv3 live period update failed");
        }
        // SAFETY: kernel test executes at EL1 and owns the PMUv3 cycle counter.
        if unsafe { narf_arch::aarch64::sysreg::read_pmcntenset_el0() } & (1 << 31) == 0 {
            return Err("PMUv3 cycle enable bit was not set by ioctl enable");
        }
        struct IrqMaskRestore(bool);
        impl Drop for IrqMaskRestore {
            fn drop(&mut self) {
                if self.0 {
                    // SAFETY: restore the kernel-test harness's masked entry
                    // state after the real PPI delivery window.
                    unsafe { narf_arch::disable_interrupts() };
                }
            }
        }
        let restore_mask = !narf_arch::interrupts_enabled();
        if restore_mask {
            // SAFETY: the PMUv3 overflow PPI is configured and armed above;
            // this opens a real IRQ-delivery window for the synchronous
            // kernel-test harness, which normally runs with DAIF.I set.
            unsafe { narf_arch::enable_interrupts() };
        }
        let _irq_mask_restore = IrqMaskRestore(restore_mask);
        for _ in 0..200 {
            for _ in 0..10_000 {
                core::hint::black_box(());
            }
            crate::perf_event::drain_irq_samples();
            // SAFETY: ops owns this mapped metadata frame.
            if unsafe {
                core::ptr::read_volatile(
                    narf_memory::PhysAddr::new(frames[0] + 1024).kernel_ptr::<u64>(),
                )
            } != 0
            {
                if crate::perf_event::event_refresh_state_for_test(fd) != Some((false, 0, true)) {
                    return Err("real PMUv3 overflow did not exhaust refresh budget");
                }
                // SAFETY: kernel test executes at EL1 and still owns the counter.
                if unsafe { narf_arch::aarch64::sysreg::read_pmcntenset_el0() } & (1 << 31) != 0 {
                    return Err("refresh exhaustion left PMUv3 cycle counter enabled");
                }
                let _ = call(Syscall::Close.raw(), a0(fd as u64));
                return Ok(());
            }
        }
        if narf_interrupts::fire_count(23) != 0 {
            return Err("PMUv3 PPI dispatched without a drained sample");
        }
        // SAFETY: kernel test executes at EL1 and owns the PMUv3 cycle counter.
        if unsafe { narf_arch::aarch64::sysreg::read_pmcntenset_el0() } & (1 << 31) == 0 {
            return Err("PMUv3 cycle enable bit did not remain set");
        }
        // SAFETY: kernel test executes at EL1 and owns the PMUv3 cycle counter.
        if unsafe { narf_arch::aarch64::sysreg::read_pmintenset_el1() } & (1 << 31) == 0 {
            return Err("PMUv3 interrupt enable bit did not remain set");
        }
        // SAFETY: kernel test executes at EL1 and owns the PMUv3 cycle counter.
        if unsafe { narf_arch::aarch64::sysreg::read_pmovsclr_el0() } & (1 << 31) != 0 {
            return Err("PMUv3 overflow pending without PPI dispatch");
        }
        // SAFETY: kernel test executes at EL1 and owns the PMUv3 cycle counter.
        let raw = unsafe { narf_arch::aarch64::sysreg::read_pmccntr_el0() };
        let preload = 0u64.wrapping_sub(live_period);
        if raw == preload {
            return Err("PMUv3 cycle counter did not advance after enable");
        }
        if raw > preload {
            return Err("PMUv3 cycle counter advanced but did not reach overflow");
        }
        Err("PMUv3 overflow produced no mmap sample")
    })
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("syscall_abi/perf", smoke_abi_perf_pmuv3_overflow_record);

#[cfg(target_arch = "aarch64")]
fn smoke_abi_perf_pmuv3_programmable_overflow_record() -> TestResult {
    with_setup(|| {
        let attr = PerfEventAttr {
            type_: 4,     // PERF_TYPE_RAW
            config: 0x11, // ARM PMUv3 CPU cycles
            size: core::mem::size_of::<PerfEventAttr>() as u32,
            sample_period_or_freq: 100_000,
            sample_type: 1,
            flags: 1,
            ..PerfEventAttr::default()
        };
        let fd = match call(
            Syscall::PerfEventOpen.raw(),
            a3(&attr as *const _ as u64, 0, -1i32 as u64, -1i32 as u64),
        ) {
            Some(fd) if fd >= 0 => fd as u32,
            _ => return Err("PMUv3 programmable event was not admitted"),
        };
        let ops = crate::fd::with_table(FAKE_TASK, |table| {
            table.get(fd).map(|entry| entry.ops.clone())
        })
        .flatten()
        .ok_or("PMUv3 programmable fd missing")?;
        let ring = ops
            .mmap_backing(0, 3 * 4096)
            .map_err(|_| "PMUv3 programmable mmap failed")?;
        let frames = ring.frames.clone();
        if call(
            Syscall::Ioctl.raw(),
            a2(fd as u64, PERF_EVENT_IOC_ENABLE, 0),
        ) != Some(0)
        {
            return Err("PMUv3 programmable enable failed");
        }
        struct IrqMaskRestore(bool);
        impl Drop for IrqMaskRestore {
            fn drop(&mut self) {
                if self.0 {
                    // SAFETY: restore the kernel-test harness's masked entry state.
                    unsafe { narf_arch::disable_interrupts() };
                }
            }
        }
        let restore_mask = !narf_arch::interrupts_enabled();
        if restore_mask {
            // SAFETY: the test has routed and armed the PMU PPI above.
            unsafe { narf_arch::enable_interrupts() };
        }
        let _irq_mask_restore = IrqMaskRestore(restore_mask);
        for _ in 0..200 {
            for _ in 0..10_000 {
                core::hint::black_box(());
            }
            crate::perf_event::drain_irq_samples();
            // SAFETY: ops owns this mapped metadata frame for the test duration.
            if unsafe {
                core::ptr::read_volatile(
                    narf_memory::PhysAddr::new(frames[0] + 1024).kernel_ptr::<u64>(),
                )
            } != 0
            {
                let _ = call(Syscall::Close.raw(), a0(fd as u64));
                return Ok(());
            }
        }
        let _ = call(Syscall::Close.raw(), a0(fd as u64));
        Err("PMUv3 programmable overflow produced no mmap sample")
    })
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!(
    "syscall_abi/perf",
    smoke_abi_perf_pmuv3_programmable_overflow_record
);

#[cfg(target_arch = "aarch64")]
fn smoke_abi_perf_pmuv3_frequency_record() -> TestResult {
    with_setup(|| {
        let attr = PerfEventAttr {
            type_: 0,
            size: core::mem::size_of::<PerfEventAttr>() as u32,
            config: 0,
            sample_period_or_freq: 1_000,
            sample_type: 1,
            flags: 1 | (1 << 10),
            ..PerfEventAttr::default()
        };
        let fd = match call(
            Syscall::PerfEventOpen.raw(),
            a3(&attr as *const _ as u64, 0, -1i32 as u64, -1i32 as u64),
        ) {
            Some(fd) if fd >= 0 => fd as u32,
            _ => return Err("PMUv3 frequency event was not admitted"),
        };
        let ops = crate::fd::with_table(FAKE_TASK, |table| {
            table.get(fd).map(|entry| entry.ops.clone())
        })
        .flatten()
        .ok_or("PMUv3 frequency fd missing")?;
        let ring = ops
            .mmap_backing(0, 3 * 4096)
            .map_err(|_| "PMUv3 frequency mmap failed")?;
        let frames = ring.frames.clone();
        if call(
            Syscall::Ioctl.raw(),
            a2(fd as u64, PERF_EVENT_IOC_ENABLE, 0),
        ) != Some(0)
        {
            return Err("PMUv3 frequency enable failed");
        }
        let restore_mask = !narf_arch::interrupts_enabled();
        if restore_mask {
            // SAFETY: the test has routed and armed the PMU PPI above.
            unsafe { narf_arch::enable_interrupts() };
        }
        for _ in 0..400 {
            for _ in 0..10_000 {
                core::hint::black_box(());
            }
            crate::perf_event::drain_irq_samples();
            // SAFETY: ops owns this mapped metadata frame for the test duration.
            if unsafe {
                core::ptr::read_volatile(
                    narf_memory::PhysAddr::new(frames[0] + 1024).kernel_ptr::<u64>(),
                )
            } >= 32
            {
                if restore_mask {
                    // SAFETY: restore the kernel-test harness's masked entry state.
                    unsafe { narf_arch::disable_interrupts() };
                }
                let _ = call(Syscall::Close.raw(), a0(fd as u64));
                return Ok(());
            }
        }
        if restore_mask {
            // SAFETY: restore the kernel-test harness's masked entry state.
            unsafe { narf_arch::disable_interrupts() };
        }
        let _ = call(Syscall::Close.raw(), a0(fd as u64));
        Err("PMUv3 frequency overflow produced no mmap sample")
    })
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("syscall_abi/perf", smoke_abi_perf_pmuv3_frequency_record);

/// `perf_check_permission`: paranoid gates kernel/CPU-wide/raw events and
/// a named task needs ptrace access. The sysctl used to be stored but
/// never consulted by `perf_event_open`, so an unprivileged task could
/// open a system-wide kernel profile at the default level 2.
fn smoke_abi_perf_paranoid_permission() -> TestResult {
    with_setup(|| {
        use narf_filesystem::procfs::sys_kernel::{perf_event_paranoid, set_perf_event_paranoid};
        let saved_paranoid = perf_event_paranoid();
        let open = |attr: &PerfEventAttr, pid: i32, cpu: i32| {
            call(
                Syscall::PerfEventOpen.raw(),
                a3(
                    attr as *const _ as u64,
                    pid as u64,
                    cpu as u64,
                    -1i32 as u64,
                ),
            )
        };
        let dummy = |flags: u64, sample_type: u64| PerfEventAttr {
            type_: PERF_TYPE_SOFTWARE,
            size: core::mem::size_of::<PerfEventAttr>() as u32,
            config: PERF_COUNT_SW_DUMMY,
            flags,
            sample_type,
            ..PerfEventAttr::default()
        };
        // Unprivileged: ordinary uid, no CAP_PERFMON/CAP_SYS_ADMIN/
        // CAP_SYS_PTRACE (the harness otherwise holds every capability).
        let caps = u64::MAX & !((1u64 << 38) | (1u64 << 21) | (1u64 << 19));
        crate::handlers::__test_set_caps(FAKE_TASK, caps, caps);
        crate::handlers::__test_set_fsids(FAKE_TASK, 1000, 1000);
        let _ = set_perf_event_paranoid(2);

        // Level 2: kernel-inclusive task event refused, user-only admitted.
        if open(&dummy(0, 0), 0, -1) != Some(EACCES) {
            return Err("paranoid 2 admitted a kernel-inclusive event unprivileged");
        }
        match open(&dummy(PERF_ATTR_FLAG_EXCLUDE_KERNEL, 0), 0, -1) {
            Some(fd) if fd >= 0 => {
                let _ = call(Syscall::Close.raw(), a0(fd as u64));
            }
            _ => return Err("paranoid 2 refused a user-only task event"),
        }
        // Level 2 (and 1): CPU-wide refused even user-only.
        if open(&dummy(PERF_ATTR_FLAG_EXCLUDE_KERNEL, 0), -1, 0) != Some(EACCES) {
            return Err("paranoid 2 admitted a CPU-wide event unprivileged");
        }
        // Kernel addresses: in a call chain, unless its kernel part is excluded
        // too, and physical ones.
        const CALLCHAIN: u64 = 1 << 5;
        const PHYS_ADDR: u64 = 1 << 19;
        const EXCLUDE_CALLCHAIN_KERNEL: u64 = 1 << 21;
        for sample_type in [CALLCHAIN, PHYS_ADDR] {
            if open(&dummy(PERF_ATTR_FLAG_EXCLUDE_KERNEL, sample_type), 0, -1) != Some(EACCES) {
                return Err("paranoid 2 admitted samples of kernel addresses unprivileged");
            }
        }
        let user_chain = PERF_ATTR_FLAG_EXCLUDE_KERNEL | EXCLUDE_CALLCHAIN_KERNEL;
        match open(&dummy(user_chain, CALLCHAIN), 0, -1) {
            Some(fd) if fd >= 0 => {
                let _ = call(Syscall::Close.raw(), a0(fd as u64));
            }
            _ => return Err("paranoid 2 refused a user-only call chain"),
        }
        // Raw samples refused at every level above -1.
        if open(&dummy(PERF_ATTR_FLAG_EXCLUDE_KERNEL, 1 << 10), 0, -1) != Some(EACCES) {
            return Err("paranoid 2 admitted PERF_SAMPLE_RAW unprivileged");
        }
        // Level 0: CPU-wide and kernel admitted, raw still refused.
        let _ = set_perf_event_paranoid(0);
        match open(&dummy(0, 0), -1, 0) {
            Some(fd) if fd >= 0 => {
                let _ = call(Syscall::Close.raw(), a0(fd as u64));
            }
            _ => return Err("paranoid 0 refused a CPU-wide kernel event"),
        }
        if open(&dummy(PERF_ATTR_FLAG_EXCLUDE_KERNEL, 1 << 10), 0, -1) != Some(EACCES) {
            return Err("paranoid 0 admitted PERF_SAMPLE_RAW unprivileged");
        }
        // CAP_PERFMON alone bypasses level 2, at an ordinary uid.
        let _ = set_perf_event_paranoid(2);
        crate::handlers::__test_set_caps(FAKE_TASK, 1u64 << 38, 1u64 << 38);
        match open(&dummy(0, 0), -1, 0) {
            Some(fd) if fd >= 0 => {
                let _ = call(Syscall::Close.raw(), a0(fd as u64));
            }
            _ => return Err("CAP_PERFMON did not bypass paranoid 2"),
        }
        crate::handlers::__test_set_caps(FAKE_TASK, u64::MAX, u64::MAX);
        crate::handlers::__test_set_fsids(FAKE_TASK, 0, 0);
        let _ = set_perf_event_paranoid(saved_paranoid);
        Ok(())
    })
}
kernel_test_in!("syscall_abi/perf", smoke_abi_perf_paranoid_permission);

/// `get_callchain_buffers`: an event may not ask for longer call chains than
/// `kernel.perf_event_max_stack`, and one that samples none may ask for
/// anything. `defer_callchain` is accepted, as in Linux.
fn smoke_abi_perf_sample_max_stack() -> TestResult {
    with_setup(|| {
        use narf_filesystem::procfs::sys_kernel::perf_event_max_stack;
        use narf_linux_perf_uapi::{PERF_ATTR_FLAG_DEFER_CALLCHAIN, PERF_ATTR_FLAG_DEFER_OUTPUT};
        const CALLCHAIN: u64 = 1 << 5;
        const EOVERFLOW: i64 = -crate::errno::EOVERFLOW;
        let limit = u16::try_from(perf_event_max_stack());
        let Some(limit) = limit.ok().filter(|&limit| limit < u16::MAX) else {
            return Err("kernel.perf_event_max_stack is above every sample_max_stack");
        };
        let open = |sample_type: u64, sample_max_stack: u16, flags: u64| {
            let attr = PerfEventAttr {
                type_: PERF_TYPE_SOFTWARE,
                size: core::mem::size_of::<PerfEventAttr>() as u32,
                config: PERF_COUNT_SW_DUMMY,
                sample_type,
                sample_max_stack,
                flags,
                ..PerfEventAttr::default()
            };
            let result = call(
                Syscall::PerfEventOpen.raw(),
                a3(&attr as *const _ as u64, 0, -1i32 as u64, -1i32 as u64),
            );
            if let Some(fd) = result.filter(|&fd| fd >= 0) {
                let _ = call(Syscall::Close.raw(), a0(fd as u64));
            }
            result
        };
        let admitted = |result: Option<i64>| result.is_some_and(|fd| fd >= 0);
        if open(CALLCHAIN, limit + 1, 0) != Some(EOVERFLOW)
            || open(CALLCHAIN, u16::MAX, 0) != Some(EOVERFLOW)
        {
            return Err("perf_event_open took a chain longer than perf_event_max_stack");
        }
        if !admitted(open(CALLCHAIN, limit, 0)) || !admitted(open(CALLCHAIN, 0, 0)) {
            return Err("perf_event_open refused a chain within perf_event_max_stack");
        }
        if !admitted(open(0, u16::MAX, 0)) {
            return Err("sample_max_stack was checked without PERF_SAMPLE_CALLCHAIN");
        }
        let deferred = PERF_ATTR_FLAG_DEFER_CALLCHAIN | PERF_ATTR_FLAG_DEFER_OUTPUT;
        if !admitted(open(CALLCHAIN, 0, deferred)) {
            return Err("perf_event_open refused defer_callchain");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/perf", smoke_abi_perf_sample_max_stack);

/// What another CPU does to an event it does while nothing there holds the
/// event's locks, and otherwise asks to be called again.
#[cfg(target_arch = "x86_64")]
fn smoke_abi_perf_locked_event_is_left_alone() -> TestResult {
    with_setup(|| {
        let attr = PerfEventAttr {
            type_: PERF_TYPE_SOFTWARE,
            size: core::mem::size_of::<PerfEventAttr>() as u32,
            config: PERF_COUNT_SW_DUMMY,
            ..PerfEventAttr::default()
        };
        let Some(fd) = call(
            Syscall::PerfEventOpen.raw(),
            a3(&attr as *const _ as u64, 0, -1i32 as u64, -1i32 as u64),
        )
        .filter(|&fd| fd >= 0) else {
            return Err("could not open a dummy event");
        };
        let left_alone = crate::perf_event::locked_event_is_left_alone_for_test(fd as u32);
        let _ = call(Syscall::Close.raw(), a0(fd as u64));
        if left_alone != Some(true) {
            return Err("a call for a locked event did not leave it alone");
        }
        Ok(())
    })
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "syscall_abi/perf",
    smoke_abi_perf_locked_event_is_left_alone
);
